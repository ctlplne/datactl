package privacy

import (
	"context"
	"fmt"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// HoldScope is one thing that a legal hold covers.
type HoldScope struct {
	Kind           string `json:"kind" enum:"source,object,identifier" doc:"object covers what is inside it too; identifier covers requests of one person"`
	Target         string `json:"target_id,omitempty" maxLength:"40" doc:"src_… or obj_…"`
	IdentifierKind string `json:"identifier_kind,omitempty" enum:"email,phone,customer_number,name,"`
	Value          string `json:"value,omitempty" maxLength:"320" doc:"Only in a new hold. It is stored as a keyed hash and cannot be read back"`
}

// Hold stops deletion and retention for what it covers.
type Hold struct {
	ID         string      `json:"id"`
	Name       string      `json:"name" doc:"Short name for people, such as H-2"`
	Title      string      `json:"title"`
	Reason     string      `json:"reason,omitempty"`
	State      string      `json:"state" enum:"proposed,active,ended" doc:"Only an approved hold covers anything"`
	InForce    bool        `json:"in_force" doc:"Approved, begun and not past its end"`
	Scopes     []HoldScope `json:"scopes" nullable:"false"`
	BeginsAt   time.Time   `json:"begins_at"`
	EndsAt     *time.Time  `json:"ends_at,omitempty"`
	CreatedBy  string      `json:"created_by"`
	CreatedAt  time.Time   `json:"created_at"`
	ApprovedBy string      `json:"approved_by,omitempty"`
	ApprovedAt *time.Time  `json:"approved_at,omitempty"`
	EndedBy    string      `json:"ended_by,omitempty"`
	EndedAt    *time.Time  `json:"ended_at,omitempty"`
}

// NewHold proposes a hold.
type NewHold struct {
	Title    string      `json:"title" minLength:"3" maxLength:"200" doc:"Name the matter, not a person"`
	Reason   string      `json:"reason" minLength:"3" maxLength:"2000"`
	Scopes   []HoldScope `json:"scopes" minItems:"1" maxItems:"200" nullable:"false"`
	BeginsAt *time.Time  `json:"begins_at,omitempty"`
	EndsAt   *time.Time  `json:"ends_at,omitempty" doc:"Without it the hold lasts until somebody ends it"`
}

// heldRecords says which holds cover the records of a request at a time.
func heldRecords(ctx context.Context, tx db.Tx, request ids.UUID, at time.Time) (map[ids.UUID][]string, error) {
	rows, err := tx.Query(ctx, `WITH RECURSIVE up AS (
			SELECT r.id AS record, r.object_id AS object, 0 AS depth FROM privacy_records r WHERE r.request_id = $1
			UNION ALL SELECT up.record, o.parent_id, up.depth + 1 FROM up JOIN objects o ON o.id = up.object WHERE o.parent_id IS NOT NULL AND up.depth < 32)
		SELECT DISTINCT r.id::text, h.number FROM privacy_records r
		JOIN privacy_holds h ON h.state = 'active' AND h.begins_at <= $2 AND (h.ends_at IS NULL OR h.ends_at > $2)
		JOIN privacy_hold_scopes c ON c.hold_id = h.id
		WHERE r.request_id = $1 AND (c.kind = 'source' AND c.target_id = r.source_id
			OR c.kind = 'object' AND EXISTS (SELECT 1 FROM up WHERE up.record = r.id AND up.object = c.target_id)
			OR c.kind = 'identifier' AND EXISTS (SELECT 1 FROM privacy_identifiers i WHERE i.request_id = r.request_id AND i.hash = c.hash
				AND (i.kind = c.identifier_kind OR c.identifier_kind = 'name' AND i.kind = 'former_name')))
		ORDER BY 1, 2`, request.String(), at)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[ids.UUID][]string{}
	for rows.Next() {
		var text string
		var number int64
		if err := rows.Scan(&text, &number); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(text)
		if err != nil {
			return nil, err
		}
		out[u] = append(out[u], fmt.Sprintf("H-%d", number))
	}
	return out, rows.Err()
}

// applyHolds brings the records and tasks of a deletion or correction in line
// with the holds that are in force now.
func (s *Service) applyHolds(ctx context.Context, tx db.Tx, k sealer, request ids.UUID) error {
	r, err := loadRow(ctx, tx, request, true)
	if err != nil {
		return err
	}
	if r.kind != "deletion" && r.kind != "correction" {
		return nil
	}
	held, err := heldRecords(ctx, tx, request, s.now())
	if err != nil {
		return err
	}
	records, err := recordsOf(ctx, tx, request, ids.Nil)
	if err != nil {
		return err
	}
	released := map[ids.UUID]bool{}
	for _, x := range records {
		covered := len(held[x.id]) > 0
		switch {
		case !x.approved || x.state == "rejected" || x.verified != nil:
		case covered && x.disposition != "held":
			if _, err := tx.Exec(ctx, "UPDATE privacy_records SET disposition = 'held', expiry_at = NULL WHERE id = $1", x.id.String()); err != nil {
				return err
			}
		case !covered && x.disposition == "held":
			var source string
			if err := tx.QueryRow(ctx, "UPDATE privacy_records SET disposition = '' WHERE id = $1 RETURNING source_id::text", x.id.String()).Scan(&source); err != nil {
				return err
			}
			u, err := ids.ParseUUID(source)
			if err != nil {
				return err
			}
			released[u] = true
		}
	}
	// A task whose every record is held waits for the hold, not for a person.
	if _, err := tx.Exec(ctx, `UPDATE privacy_tasks t SET state = 'blocked', reason = 'legal_hold' WHERE t.request_id = $1 AND t.state = 'open' AND t.kind IN ('delete','correct')
		AND EXISTS (SELECT 1 FROM privacy_records r WHERE r.request_id = t.request_id AND r.source_id = t.source_id AND r.disposition = 'held')
		AND NOT EXISTS (SELECT 1 FROM privacy_records r WHERE r.request_id = t.request_id AND r.source_id = t.source_id AND r.approved AND r.state <> 'rejected' AND r.disposition = '')`,
		request.String()); err != nil {
		return err
	}
	// What was held is owed again, also when the request had been completed.
	for source := range released {
		if _, err := s.openTask(ctx, tx, k, request, source, taskKind(r.kind), "hold_released"); err != nil {
			return err
		}
	}
	if len(released) > 0 && r.state == "completed" {
		if _, err := tx.Exec(ctx, "UPDATE privacy_requests SET state = 'fulfilling', ended_at = NULL, ended_by = NULL, purge_after = NULL, watch_until = NULL, reopened = reopened + 1 WHERE id = $1", request.String()); err != nil {
			return err
		}
		return s.note(ctx, tx, nil, k, request, "reopen", "", map[string]any{"reason": "hold_released"})
	}
	return nil
}

// ProposeHold records a hold. It covers nothing before another person
// approved it.
func (s *Service) ProposeHold(ctx context.Context, p *authn.Principal, in NewHold) (*Hold, error) {
	title, err := bounded("title", in.Title, 3, 200)
	if err != nil {
		return nil, err
	}
	reason, err := bounded("reason", in.Reason, 3, 2000)
	if err != nil {
		return nil, err
	}
	now := s.now()
	begins := now
	if in.BeginsAt != nil {
		begins = in.BeginsAt.UTC()
	}
	if in.EndsAt != nil && !in.EndsAt.After(begins) {
		return nil, invalid("a hold ends after it begins")
	}
	if len(in.Scopes) == 0 || len(in.Scopes) > 200 {
		return nil, invalid("a hold covers at least one and at most 200 things")
	}
	id := ids.New()
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		k, err := s.keysOf(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		sealed, err := k.seal(reason, "hold", id)
		if err != nil {
			return err
		}
		heading, err := k.seal(title, "hold-title", id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('privacy/' || $1))", p.Tenant.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO privacy_holds (tenant_id, id, number, title, reason, state, created_by, created_at, begins_at, ends_at)
			VALUES ($1,$2,(SELECT COALESCE(max(number),0)+1 FROM privacy_holds),$3,$4,'proposed',$5,$6,$7,$8)`,
			p.Tenant.String(), id.String(), heading, sealed, p.ID.String(), now, begins, in.EndsAt); err != nil {
			return err
		}
		for _, sc := range in.Scopes {
			var target *string
			var hash []byte
			switch sc.Kind {
			case "source", "object":
				prefix, table := "src", "sources"
				if sc.Kind == "object" {
					prefix, table = "obj", "objects"
				}
				u, err := ids.Parse(prefix, sc.Target)
				if err != nil {
					return err
				}
				var yes bool
				if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM "+table+" WHERE id = $1)", u.String()).Scan(&yes); err != nil {
					return err
				}
				if !yes {
					return ErrNotFound
				}
				t := u.String()
				target = &t
			case "identifier":
				if err := oneOf("identifier_kind", sc.IdentifierKind, "email", "phone", "customer_number", "name"); err != nil {
					return err
				}
				norm := normalise(sc.IdentifierKind, sc.Value)
				if norm == "" {
					return invalid("that is not a %s", sc.IdentifierKind)
				}
				hash = k.hash(sc.IdentifierKind, norm)
			default:
				return invalid("a scope is a source, an object or an identifier")
			}
			if _, err := tx.Exec(ctx, "INSERT INTO privacy_hold_scopes (tenant_id, id, hold_id, kind, target_id, identifier_kind, hash) VALUES ($1,$2,$3,$4,$5,$6,$7)",
				p.Tenant.String(), ids.New().String(), id.String(), sc.Kind, target, sc.IdentifierKind, hash); err != nil {
				return err
			}
		}
		return s.record(ctx, tx, p, "privacy.hold.propose", "privacy_hold", ids.Format("phd", id), map[string]any{"scopes": len(in.Scopes)})
	})
	if err != nil {
		return nil, err
	}
	return s.hold(ctx, p, id)
}

// DecideHold approves or ends a hold.
func (s *Service) DecideHold(ctx context.Context, p *authn.Principal, id ids.UUID, action string) (*Hold, error) {
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var state, creator string
		err := tx.QueryRow(ctx, "SELECT state, created_by::text FROM privacy_holds WHERE id = $1 FOR UPDATE", id.String()).Scan(&state, &creator)
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		switch {
		case action == "approve" && state != "proposed", action == "end" && state == "ended":
			return ErrState
		case action == "approve" && creator == p.ID.String():
			return ErrOwnWork
		case action == "approve":
			_, err = tx.Exec(ctx, "UPDATE privacy_holds SET state = 'active', approved_by = $1, approved_at = $2 WHERE id = $3", p.ID.String(), s.now(), id.String())
		default:
			_, err = tx.Exec(ctx, "UPDATE privacy_holds SET state = 'ended', ended_by = $1, ended_at = $2 WHERE id = $3", p.ID.String(), s.now(), id.String())
		}
		if err != nil {
			return err
		}
		if err := s.record(ctx, tx, p, "privacy.hold."+action, "privacy_hold", ids.Format("phd", id), nil); err != nil {
			return err
		}
		return s.reapplyHolds(ctx, tx, p.Tenant)
	})
	if err != nil {
		return nil, err
	}
	return s.hold(ctx, p, id)
}

// reapplyHolds looks again at every request that a change of holds, or the
// passing of time, can concern.
func (s *Service) reapplyHolds(ctx context.Context, tx db.Tx, tenant ids.UUID) error {
	rows, err := tx.Query(ctx, `SELECT q.id::text FROM privacy_requests q WHERE q.kind IN ('deletion','correction') AND q.state NOT IN ('refused','withdrawn')
		AND (q.ended_at IS NULL OR EXISTS (SELECT 1 FROM privacy_records r WHERE r.request_id = q.id AND r.disposition = 'held'))
		AND EXISTS (SELECT 1 FROM privacy_records r WHERE r.request_id = q.id AND r.approved) ORDER BY q.id`)
	if err != nil {
		return err
	}
	found, err := collect(rows)
	if err != nil {
		return err
	}
	k, err := s.keysOf(ctx, tx, tenant)
	if err != nil {
		return err
	}
	for _, text := range found {
		id, err := ids.ParseUUID(text)
		if err != nil {
			return err
		}
		if err := s.applyHolds(ctx, tx, k, id); err != nil {
			return err
		}
		if err := s.progress(ctx, tx, k, id); err != nil {
			return err
		}
	}
	return nil
}

// Holds lists the legal holds, newest first.
func (s *Service) Holds(ctx context.Context, p *authn.Principal) ([]Hold, error) {
	return s.holds(ctx, p, ids.Nil)
}

func (s *Service) hold(ctx context.Context, p *authn.Principal, id ids.UUID) (*Hold, error) {
	out, err := s.holds(ctx, p, id)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, ErrNotFound
	}
	return &out[0], nil
}

func (s *Service) holds(ctx context.Context, p *authn.Principal, only ids.UUID) ([]Hold, error) {
	out := []Hold{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		k, err := s.keysOf(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT h.id::text, h.number, h.title, h.reason, h.state, h.begins_at, h.ends_at, h.created_at, h.approved_at, h.ended_at,
			COALESCE((SELECT display_name FROM users u WHERE u.id = h.created_by),''), COALESCE((SELECT display_name FROM users u WHERE u.id = h.approved_by),''),
			COALESCE((SELECT display_name FROM users u WHERE u.id = h.ended_by),'') FROM privacy_holds h WHERE $1::uuid IS NULL OR h.id = $1 ORDER BY h.number DESC LIMIT 500`, nilText(only))
		if err != nil {
			return err
		}
		defer rows.Close()
		var internal []ids.UUID
		for rows.Next() {
			var h Hold
			var id string
			var number int64
			var sealed, heading []byte
			if err := rows.Scan(&id, &number, &heading, &sealed, &h.State, &h.BeginsAt, &h.EndsAt, &h.CreatedAt, &h.ApprovedAt, &h.EndedAt, &h.CreatedBy, &h.ApprovedBy, &h.EndedBy); err != nil {
				return err
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			if err := k.open(heading, "hold-title", u, &h.Title); err != nil {
				return err
			}
			if seesPerson(p) {
				if err := k.open(sealed, "hold", u, &h.Reason); err != nil {
					return err
				}
			}
			now := s.now()
			h.ID, h.Name, h.Scopes = ids.Format("phd", u), fmt.Sprintf("H-%d", number), []HoldScope{}
			h.InForce = h.State == "active" && !h.BeginsAt.After(now) && (h.EndsAt == nil || h.EndsAt.After(now))
			out = append(out, h)
			internal = append(internal, u)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		for i, u := range internal {
			scopes, err := tx.Query(ctx, "SELECT kind, COALESCE(target_id::text,''), identifier_kind FROM privacy_hold_scopes WHERE hold_id = $1 ORDER BY id", u.String())
			if err != nil {
				return err
			}
			for scopes.Next() {
				var x HoldScope
				var target string
				if err := scopes.Scan(&x.Kind, &target, &x.IdentifierKind); err != nil {
					scopes.Close()
					return err
				}
				prefix := "src"
				if x.Kind == "object" {
					prefix = "obj"
				}
				if x.Target, err = public(prefix, target); err != nil {
					scopes.Close()
					return err
				}
				out[i].Scopes = append(out[i].Scopes, x)
			}
			scopes.Close()
			if err := scopes.Err(); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}
