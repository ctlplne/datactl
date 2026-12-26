package exposure

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Challenge says that one factor of one object should not count.
type Challenge struct {
	ID          string     `json:"id"`
	Object      string     `json:"object_id"`
	Path        string     `json:"path"`
	Factor      string     `json:"factor"`
	Reason      string     `json:"reason"`
	Until       time.Time  `json:"until"`
	State       string     `json:"state" enum:"asked,confirmed,refused,ended,expired"`
	AskedBy     string     `json:"asked_by"`
	AskedByID   string     `json:"asked_by_id" doc:"Requester ID. Display names may be shared or changed."`
	AskedAt     time.Time  `json:"asked_at"`
	DecidedBy   string     `json:"decided_by,omitempty"`
	DecidedByID string     `json:"decided_by_id,omitempty" doc:"ID of the person who decided the challenge"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
	DecideNote  string     `json:"decision_note,omitempty"`
}

const challengeColumns = `c.id::text, c.object_id::text, o.path, c.factor, c.reason, c.until, c.state, COALESCE((SELECT display_name FROM users u WHERE u.id = c.asked_by),''), c.asked_at,
	COALESCE((SELECT display_name FROM users u WHERE u.id = c.decided_by),''), c.decided_at, c.decision_note, c.asked_by::text, COALESCE(c.decided_by::text,'')`

const challengeFrom = " FROM exposure_challenges c JOIN objects o ON o.id = c.object_id JOIN sources s ON s.id = c.source_id "

func scanChallenge(r interface{ Scan(...any) error }) (Challenge, error) {
	var c Challenge
	var id, object, asker, decider string
	if err := r.Scan(&id, &object, &c.Path, &c.Factor, &c.Reason, &c.Until, &c.State, &c.AskedBy, &c.AskedAt, &c.DecidedBy, &c.DecidedAt, &c.DecideNote, &asker, &decider); err != nil {
		return c, err
	}
	u, err := ids.ParseUUID(id)
	if err != nil {
		return c, err
	}
	o, err := ids.ParseUUID(object)
	if err != nil {
		return c, err
	}
	c.ID, c.Object = ids.Format("xch", u), ids.Format("obj", o)
	a, err := ids.ParseUUID(asker)
	if err != nil {
		return c, err
	}
	c.AskedByID = ids.Format("usr", a)
	if decider != "" {
		d, err := ids.ParseUUID(decider)
		if err != nil {
			return c, err
		}
		c.DecidedByID = ids.Format("usr", d)
	}
	return c, nil
}

// Challenges lists challenges within the caller's scope, newest first.
func (s *Service) Challenges(ctx context.Context, p *authn.Principal, state string, object, after ids.UUID, limit int) ([]Challenge, error) {
	out := []Challenge{}
	all, sources, sites := p.Access.Filter(authz.AccessRead)
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+challengeColumns+challengeFrom+`WHERE ($1 OR s.id = ANY($2::uuid[]) OR s.site_id = ANY($3::uuid[])) AND ($4 = '' OR c.state = $4)
			AND ($5::uuid IS NULL OR c.object_id = $5) AND ($6::uuid IS NULL OR c.id < $6) ORDER BY c.id DESC LIMIT $7`, all, sources, sites, state, optional(object), optional(after), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanChallenge(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

func optional(u ids.UUID) *string {
	if u.IsNil() {
		return nil
	}
	t := u.String()
	return &t
}

// may checks a permission at a source. Somebody who may not even see the source
// learns nothing about it.
func may(ctx context.Context, tx db.Tx, p *authn.Principal, source ids.UUID, perm authz.Permission) error {
	var site *string
	if err := tx.QueryRow(ctx, "SELECT site_id::text FROM sources WHERE id = $1", source.String()).Scan(&site); err != nil {
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		return err
	}
	var at ids.UUID
	if site != nil {
		var err error
		if at, err = ids.ParseUUID(*site); err != nil {
			return err
		}
	}
	switch {
	case p.Access.CanOn(perm, source, at):
		return nil
	case p.Access.CanOn(authz.AccessRead, source, at):
		return ErrDenied
	}
	return ErrNotFound
}

// AskChallenge is the input of a new challenge.
type AskChallenge struct {
	Factor string    `json:"factor" enum:"sensitivity,volume,base,public,everybody,outside,agents,unapproved,people,machines,coverage,unowned,unused"`
	Reason string    `json:"reason" minLength:"10" maxLength:"2000" doc:"Why the factor should not count for this object"`
	Until  time.Time `json:"until" doc:"At most a year from now"`
}

type ranked struct {
	source ids.UUID
	facts  record
}

func load(ctx context.Context, tx db.Tx, object ids.UUID) (*ranked, error) {
	var source string
	var raw []byte
	err := tx.QueryRow(ctx, "SELECT source_id::text, facts FROM exposure_scores WHERE object_id = $1", object.String()).Scan(&source, &raw)
	if db.IsNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	out := &ranked{}
	if out.source, err = ids.ParseUUID(source); err != nil {
		return nil, err
	}
	return out, json.Unmarshal(raw, &out.facts)
}

// Ask records that somebody says a factor should not count.
func (s *Service) Ask(ctx context.Context, p *authn.Principal, object ids.UUID, in AskChallenge) (*Challenge, error) {
	now := s.now()
	if !in.Until.After(now) || in.Until.After(now.AddDate(1, 0, 1)) {
		return nil, fmt.Errorf("%w: a challenge ends within a year", ErrInvalid)
	}
	if !slices.Contains(order, in.Factor) {
		return nil, fmt.Errorf("%w: unknown factor", ErrInvalid)
	}
	id := ids.New()
	return s.withChallenge(ctx, p, id, func(ctx context.Context, tx db.Tx) error {
		r, err := load(ctx, tx, object)
		if err != nil {
			return err
		}
		if err := may(ctx, tx, p, r.source, authz.ExposureChallenge); err != nil {
			return err
		}
		if x := factors(r.facts.Facts)[in.Factor]; x.Unknown {
			return fmt.Errorf("%w: datactl does not know this factor. Read the source so that it does; what is unknown cannot be set aside", ErrState)
		} else if x.Value == 0 {
			return fmt.Errorf("%w: the factor adds nothing now", ErrState)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO exposure_challenges (tenant_id, id, object_id, source_id, factor, reason, until, asked_by, asked_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
			p.Tenant.String(), id.String(), object.String(), r.source.String(), in.Factor, strings.TrimSpace(in.Reason), in.Until.UTC(), p.ID.String(), now); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: this factor of the object is challenged already", ErrState)
			}
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "exposure.challenge.ask", Outcome: audit.Success, Target: challengeTarget(id),
			Detail: map[string]any{"object": ids.Format("obj", object), "factor": in.Factor, "until": in.Until.UTC().Format(time.RFC3339)}})
	})
}

func challengeTarget(id ids.UUID) audit.Target {
	return audit.Target{Type: "exposure_challenge", ID: ids.Format("xch", id)}
}

func (s *Service) withChallenge(ctx context.Context, p *authn.Principal, id ids.UUID, fn func(ctx context.Context, tx db.Tx) error) (*Challenge, error) {
	var out Challenge
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := fn(ctx, tx); err != nil {
			return err
		}
		var err error
		out, err = scanChallenge(tx.QueryRow(ctx, "SELECT "+challengeColumns+challengeFrom+"WHERE c.id = $1", id.String()))
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func lockChallenge(ctx context.Context, tx db.Tx, id ids.UUID) (source, object, asked ids.UUID, factor, state string, until time.Time, err error) {
	var src, obj, by string
	err = tx.QueryRow(ctx, "SELECT source_id::text, object_id::text, asked_by::text, factor, state, until FROM exposure_challenges WHERE id = $1 FOR UPDATE", id.String()).Scan(&src, &obj, &by, &factor, &state, &until)
	if db.IsNoRows(err) {
		err = ErrNotFound
		return
	}
	if err != nil {
		return
	}
	if source, err = ids.ParseUUID(src); err != nil {
		return
	}
	if object, err = ids.ParseUUID(obj); err != nil {
		return
	}
	asked, err = ids.ParseUUID(by)
	return
}

// Decide confirms or refuses what somebody else asked for.
func (s *Service) Decide(ctx context.Context, p *authn.Principal, id ids.UUID, confirm bool, note string) (*Challenge, error) {
	return s.withChallenge(ctx, p, id, func(ctx context.Context, tx db.Tx) error {
		source, object, asked, factor, state, until, err := lockChallenge(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := may(ctx, tx, p, source, authz.ExposureConfirm); err != nil {
			return err
		}
		switch {
		case state != "asked":
			return fmt.Errorf("%w: it is %s", ErrState, state)
		case asked == p.ID:
			return ErrOwnWork
		case confirm && !until.After(s.now()):
			return fmt.Errorf("%w: the date that was asked for has passed", ErrState)
		}
		to, name, value := "refused", "exposure.challenge.refuse", (*float64)(nil)
		if confirm {
			r, err := load(ctx, tx, object)
			if err != nil {
				return err
			}
			x := factors(r.facts.Facts)[factor]
			if x.Unknown {
				return fmt.Errorf("%w: the factor became unknown since it was challenged", ErrState)
			}
			to, name, value = "confirmed", "exposure.challenge.confirm", &x.Value
		}
		if _, err := tx.Exec(ctx, "UPDATE exposure_challenges SET state = $1, decided_by = $2, decided_at = $3, decision_note = $4, confirmed_value = $5 WHERE id = $6",
			to, p.ID.String(), s.now(), strings.TrimSpace(note), value, id.String()); err != nil {
			return err
		}
		if confirm {
			if err := Enqueue(ctx, tx, p.Tenant, source); err != nil {
				return err
			}
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: name, Outcome: audit.Success, Target: challengeTarget(id)})
	})
}

// End takes a challenge back. The factor counts again.
func (s *Service) End(ctx context.Context, p *authn.Principal, id ids.UUID) (*Challenge, error) {
	return s.withChallenge(ctx, p, id, func(ctx context.Context, tx db.Tx) error {
		source, _, asked, _, state, _, err := lockChallenge(ctx, tx, id)
		if err != nil {
			return err
		}
		perm := authz.ExposureConfirm
		if asked == p.ID {
			perm = authz.ExposureChallenge
		}
		if err := may(ctx, tx, p, source, perm); err != nil {
			return err
		}
		if state != "asked" && state != "confirmed" {
			return fmt.Errorf("%w: it is %s", ErrState, state)
		}
		if _, err := tx.Exec(ctx, "UPDATE exposure_challenges SET state = 'ended', ended_by = $1, ended_at = $2 WHERE id = $3", p.ID.String(), s.now(), id.String()); err != nil {
			return err
		}
		if err := Enqueue(ctx, tx, p.Tenant, source); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "exposure.challenge.end", Outcome: audit.Success, Target: challengeTarget(id)})
	})
}

// Tick ends challenges whose date has passed and has ranked again what changed
// or was not looked at for a day.
func (s *Service) Tick(ctx context.Context, tenant ids.UUID) (int, error) {
	n := 0
	now := s.now()
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "UPDATE exposure_challenges SET state = 'expired', ended_at = $1 WHERE state IN ('asked','confirmed') AND until <= $1 RETURNING source_id::text", now)
		if err != nil {
			return err
		}
		ended, err := scanIDs(rows)
		if err != nil {
			return err
		}
		if len(ended) > 0 {
			if err := audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "exposure.challenge.expire", Outcome: audit.Success, Detail: map[string]any{"count": len(ended)}}); err != nil {
				return err
			}
		}
		for _, src := range ended {
			if err := Enqueue(ctx, tx, tenant, src); err != nil {
				return err
			}
		}
		// A source is due when it was never ranked, something marked it, a person
		// reviewed a finding since, or a day has passed: permissions expire and
		// content turns stale with time alone.
		rows, err = tx.Query(ctx, `SELECT s.id::text FROM sources s LEFT JOIN exposure_sources x ON x.source_id = s.id
			WHERE s.status <> 'retired' AND (x.source_id IS NULL OR x.computed_at IS NULL OR x.dirty > x.computed OR x.computed_at < $1::timestamptz - interval '1 day'
				OR EXISTS (SELECT 1 FROM finding_reviews r JOIN findings f ON f.id = r.finding_id WHERE f.source_id = s.id AND r.at > x.computed_at)) ORDER BY s.id LIMIT 100`, now)
		if err != nil {
			return err
		}
		due, err := scanIDs(rows)
		if err != nil {
			return err
		}
		n = len(due)
		for _, src := range due {
			if err := enqueueJob(ctx, tx, tenant, src); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}
