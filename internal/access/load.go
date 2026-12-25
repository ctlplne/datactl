package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// maxFacts bounds what one graph may hold in memory. A larger source is
// reported as not evaluated instead of being answered from a part of its facts.
const maxFacts = 2_000_000

// ErrTooLarge means a source has more permission facts than one evaluation
// may load.
var ErrTooLarge = errors.New("access: the source has too many principals and memberships to evaluate at once")

// ErrNotFound means the object or principal does not exist in this tenant.
var ErrNotFound = errors.New("access: not found")

// valid is the condition for facts that hold at a time. The zero time means
// now: then only the end counts, because the clock that stamped a fact and the
// one of this process may differ.
func valid(at time.Time, arg string) string { //nolint:unparam // the caller names the placeholder that it passes
	if at.IsZero() {
		return "ended_at IS NULL AND " + arg + "::timestamptz IS NULL"
	}
	return "first_seen_at <= " + arg + " AND (ended_at IS NULL OR ended_at > " + arg + ")"
}

func timeArg(at time.Time) any {
	if at.IsZero() {
		return nil
	}
	return at
}

// LoadGraph reads the principals and memberships of a source as they were known
// at a time. The zero time means now.
func LoadGraph(ctx context.Context, tx db.Tx, source ids.UUID, at time.Time) (*Graph, error) {
	var kind string
	var collected *time.Time
	if err := tx.QueryRow(ctx, "SELECT kind, access_at FROM sources WHERE id = $1", source.String()).Scan(&kind, &collected); err != nil {
		if db.IsNoRows(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id::text, provider_id, kind, name, email, enabled, attributes, COALESCE(identity_id::text, '') FROM principals
		WHERE source_id = $1 AND `+valid(at, "$2")+` LIMIT $3`, source.String(), timeArg(at), maxFacts+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ps []*Principal
	for rows.Next() {
		p := &Principal{}
		var id, identity string
		var attrs []byte
		if err := rows.Scan(&id, &p.ProviderID, &p.Kind, &p.Name, &p.Email, &p.Enabled, &attrs, &identity); err != nil {
			return nil, err
		}
		if p.ID, err = ids.ParseUUID(id); err != nil {
			return nil, err
		}
		if identity != "" {
			if p.Identity, err = ids.ParseUUID(identity); err != nil {
				return nil, err
			}
		}
		if err := json.Unmarshal(attrs, &p.Attributes); err != nil {
			return nil, err
		}
		ps = append(ps, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ps) > maxFacts {
		return nil, ErrTooLarge
	}
	erows, err := tx.Query(ctx, `SELECT id::text, member_id::text, group_id::text, inherits, condition, expires_at, change_ref, attributes, first_seen_at FROM memberships
		WHERE source_id = $1 AND `+valid(at, "$2")+` LIMIT $3`, source.String(), timeArg(at), maxFacts+1)
	if err != nil {
		return nil, err
	}
	defer erows.Close()
	var es []*Edge
	for erows.Next() {
		e := &Edge{}
		var id, member, group string
		var exp *time.Time
		var attrs []byte
		if err := erows.Scan(&id, &member, &group, &e.Inherits, &e.Condition, &exp, &e.ChangeRef, &attrs, &e.Since); err != nil {
			return nil, err
		}
		if err := parseIDs(map[*ids.UUID]string{&e.ID: id, &e.Member: member, &e.Group: group}); err != nil {
			return nil, err
		}
		if exp != nil {
			e.ExpiresAt = *exp
		}
		if err := json.Unmarshal(attrs, &e.Attributes); err != nil {
			return nil, err
		}
		es = append(es, e)
	}
	if err := erows.Err(); err != nil {
		return nil, err
	}
	if len(ps)+len(es) > maxFacts {
		return nil, ErrTooLarge
	}
	asked := at
	if at.IsZero() {
		at = time.Now().UTC() // decides only which permissions have expired
	}
	g := NewGraph(source, kind, at, ps, es)
	if g.unread, err = groupGaps(ctx, tx, source, asked); err != nil {
		return nil, err
	}
	if collected != nil {
		g.CollectedAt, g.Complete = *collected, true
	}
	return g, nil
}

func parseIDs(m map[*ids.UUID]string) error {
	for to, s := range m {
		u, err := ids.ParseUUID(s)
		if err != nil {
			return err
		}
		*to = u
	}
	return nil
}

// LoadObject reads an object and the containers around it.
func LoadObject(ctx context.Context, tx db.Tx, id ids.UUID) (*Object, ids.UUID, error) {
	rows, err := tx.Query(ctx, `WITH RECURSIVE up AS (
			SELECT id, parent_id, source_id, kind, name, path, attributes, protection, provider_id, columns, 0 AS depth FROM objects WHERE id = $1
			UNION ALL
			SELECT o.id, o.parent_id, o.source_id, o.kind, o.name, o.path, o.attributes, o.protection, o.provider_id, NULL::jsonb, up.depth + 1 FROM objects o JOIN up ON o.id = up.parent_id WHERE up.depth < 64)
		SELECT id::text, source_id::text, kind, name, path, attributes, protection, provider_id, columns FROM up ORDER BY depth`, id.String())
	if err != nil {
		return nil, ids.Nil, err
	}
	defer rows.Close()
	var first *Object
	var source ids.UUID
	for rows.Next() {
		o := &Object{}
		var oid, sid, provider string
		var attrs, protection, cols []byte
		if err := rows.Scan(&oid, &sid, &o.Kind, &o.Name, &o.Path, &attrs, &protection, &provider, &cols); err != nil {
			return nil, ids.Nil, err
		}
		if err := parseIDs(map[*ids.UUID]string{&o.ID: oid, &source: sid}); err != nil {
			return nil, ids.Nil, err
		}
		if err := o.fill(attrs, protection, cols, provider); err != nil {
			return nil, ids.Nil, err
		}
		if first == nil {
			first = o
		} else {
			first.Within = append(first.Within, o)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, ids.Nil, err
	}
	if first == nil {
		return nil, ids.Nil, ErrNotFound
	}
	return first, source, nil
}

const grantColumns = `id::text, object_id::text, principal_id::text, actions, native, effect, columns, condition, expires_at, change_ref, attributes, first_seen_at`

// LoadGrants reads the grants on objects as they were known at a time.
func LoadGrants(ctx context.Context, tx db.Tx, objects []ids.UUID, at time.Time) ([]*Grant, error) {
	list := make([]string, len(objects))
	for i, o := range objects {
		list[i] = o.String()
	}
	rows, err := tx.Query(ctx, "SELECT "+grantColumns+` FROM grants WHERE object_id = ANY($1::uuid[]) AND `+valid(at, "$2")+`
		ORDER BY id LIMIT $3`, list, timeArg(at), maxFacts+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out, err := scanGrants(rows)
	if err == nil && len(out) > maxFacts {
		return nil, ErrTooLarge
	}
	return out, err
}

type scanner interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
}

func scanGrants(rows scanner) ([]*Grant, error) {
	var out []*Grant
	for rows.Next() {
		g := &Grant{}
		var id, object, principal, effect string
		var exp *time.Time
		var attrs []byte
		if err := rows.Scan(&id, &object, &principal, &g.Actions, &g.Native, &effect, &g.Columns, &g.Condition, &exp, &g.ChangeRef, &attrs, &g.Since); err != nil {
			return nil, err
		}
		if err := parseIDs(map[*ids.UUID]string{&g.ID: id, &g.Object: object, &g.Principal: principal}); err != nil {
			return nil, err
		}
		g.Deny = effect == "deny"
		if exp != nil {
			g.ExpiresAt = *exp
		}
		if err := json.Unmarshal(attrs, &g.Attributes); err != nil {
			return nil, fmt.Errorf("grant %s: %w", id, err)
		}
		if g.Attributes == nil {
			g.Attributes = map[string]string{}
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func objectIDs(o *Object) []ids.UUID {
	var out []ids.UUID
	for _, x := range o.chain() {
		out = append(out, x.ID)
	}
	return out
}

// LoadEvaluator prepares the answer for one object and action.
func LoadEvaluator(ctx context.Context, tx db.Tx, object ids.UUID, action string, at time.Time) (*Evaluator, error) {
	o, source, err := LoadObject(ctx, tx, object)
	if err != nil {
		return nil, err
	}
	g, err := LoadGraph(ctx, tx, source, at)
	if err != nil {
		return nil, err
	}
	grants, err := LoadGrants(ctx, tx, objectIDs(o), at)
	if err != nil {
		return nil, err
	}
	if err := markObjects(ctx, tx, []*Object{o}, at); err != nil {
		return nil, err
	}
	return NewEvaluator(g, o, action, grants), nil
}

// Evaluators prepares the answers for many objects of one graph. Objects that
// are gone are missing in the result.
func Evaluators(ctx context.Context, tx db.Tx, g *Graph, objects []ids.UUID, action string, at time.Time) (map[ids.UUID]*Evaluator, error) {
	out := map[ids.UUID]*Evaluator{}
	for chunk := range slices.Chunk(objects, reachBatch) {
		objs, _, err := loadObjects(ctx, tx, texts(chunk))
		if err != nil {
			return nil, err
		}
		if err := markObjects(ctx, tx, objs, at); err != nil {
			return nil, err
		}
		seen := map[ids.UUID]bool{}
		var all []ids.UUID
		for _, o := range objs {
			for _, x := range objectIDs(o) {
				if !seen[x] {
					seen[x] = true
					all = append(all, x)
				}
			}
		}
		grants, err := LoadGrants(ctx, tx, all, at)
		if err != nil {
			return nil, err
		}
		// Each evaluator gets the grants of its own object and containers only:
		// handing all of them to each would cost the square of a batch.
		by := map[ids.UUID][]*Grant{}
		for _, x := range grants {
			by[x.Object] = append(by[x.Object], x)
		}
		for _, o := range objs {
			var mine []*Grant
			for _, x := range objectIDs(o) {
				mine = append(mine, by[x]...)
			}
			out[o.ID] = NewEvaluator(g, o, action, mine)
		}
	}
	return out, nil
}
