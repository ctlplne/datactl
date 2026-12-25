package stewards

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
)

// Person is somebody who answers for a target.
type Person struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Via       string     `json:"via" doc:"What the person accepted: the target itself or something around it"`
	AwayUntil *time.Time `json:"away_until,omitempty"`
	id        ids.UUID
}

// UUID returns the user ID.
func (p *Person) UUID() ids.UUID { return p.id }

// Route is everybody who has accepted a role for a target. The nearest
// acceptance counts, so the owner of one folder comes before the owner of the
// whole share.
type Route struct {
	Owner     *Person `json:"owner,omitempty"`
	Deputy    *Person `json:"deputy,omitempty"`
	Custodian *Person `json:"custodian,omitempty"`
	Responder *Person `json:"responder,omitempty"`
}

// Of returns the person for a role, or nil.
func (r Route) Of(role string) *Person {
	switch role {
	case "owner":
		return r.Owner
	case "deputy":
		return r.Deputy
	case "custodian":
		return r.Custodian
	case "responder":
		return r.Responder
	}
	return nil
}

// Route finds the people for a target. Only active accounts count.
func (s *Service) Route(ctx context.Context, tx db.Tx, typ string, id ids.UUID) (Route, error) {
	var out Route
	rows, err := tx.Query(ctx, `WITH RECURSIVE chain AS (
			SELECT 'object'::text AS typ, o.id, o.parent_id, o.source_id, 0 AS far, o.path AS name FROM objects o WHERE $1 = 'object' AND o.id = $2
			UNION ALL
			SELECT 'object', o.id, o.parent_id, o.source_id, c.far + 1, o.path FROM objects o JOIN chain c ON o.id = c.parent_id WHERE c.far < 64
		), around AS (
			SELECT typ, id, far, name FROM chain
			UNION ALL SELECT 'source', s.id, 1000, s.name FROM sources s WHERE s.id = (SELECT source_id FROM chain LIMIT 1)
			UNION ALL SELECT $1, $2, 0, '' WHERE $1 <> 'object'
		)
		SELECT DISTINCT ON (w.role) w.role, u.id::text, u.display_name, a.typ, a.name, u.away_until FROM stewardships w JOIN around a ON a.typ = w.target_type AND a.id = w.target_id
		JOIN users u ON u.id = w.user_id WHERE w.status = 'accepted' AND u.status = 'active' ORDER BY w.role, a.far`, typ, id.String())
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var role, user, via, name string
		p := &Person{}
		if err := rows.Scan(&role, &user, &p.Name, &via, &name, &p.AwayUntil); err != nil {
			return out, err
		}
		if p.id, err = ids.ParseUUID(user); err != nil {
			return out, err
		}
		p.ID, p.Via = ids.Format("usr", p.id), strings.TrimSpace(via+" "+name)
		if p.AwayUntil != nil && !p.AwayUntil.After(s.now()) {
			p.AwayUntil = nil
		}
		switch role {
		case "owner":
			out.Owner = p
		case "deputy":
			out.Deputy = p
		case "custodian":
			out.Custodian = p
		case "responder":
			out.Responder = p
		}
	}
	return out, rows.Err()
}

// Suggestion is somebody who could own a target, with the reason.
type Suggestion struct {
	User     string `json:"user_id"`
	Name     string `json:"name"`
	Evidence string `json:"evidence"`
	Strength string `json:"strength" enum:"strong,weak"`
}

// Suggest looks for people who already act as owners at the source.
func (s *Service) Suggest(ctx context.Context, p *authn.Principal, typ, id string) ([]Suggestion, error) {
	out := []Suggestion{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		t, err := resolve(ctx, tx, typ, id)
		if err != nil {
			return err
		}
		if !t.allows(p, authz.InventoryRead) {
			return ErrNotFound
		}
		if t.source.IsNil() {
			return nil
		}
		// The accounts that own the object at the provider, or most of what is
		// in the source, and are known to belong to a person here.
		rows, err := tx.Query(ctx, `
			WITH mine AS (
				SELECT o.owner_ref AS ref, 'strong' AS strength, 'owns ' || o.path || ' at the source' AS evidence, 1 AS rank, 1::bigint AS n FROM objects o WHERE $1 = 'object' AND o.id = $2 AND o.owner_ref <> ''
				UNION ALL
				SELECT o.owner_ref, 'weak', 'owns ' || count(*) || ' objects in this source', 3, count(*) FROM objects o WHERE o.source_id = $3 AND o.owner_ref <> '' AND o.removed_at IS NULL GROUP BY o.owner_ref
			)
			SELECT DISTINCT ON (u.id) u.id::text, u.display_name, m.evidence || ' as ' || p.name, m.strength, m.rank, m.n FROM mine m
			JOIN principals p ON p.source_id = $3 AND p.ended_at IS NULL AND (p.name = m.ref OR p.provider_id = m.ref)
			LEFT JOIN identities i ON i.id = p.identity_id
			JOIN users u ON u.status = 'active' AND (u.id = i.user_id OR u.email_norm = lower(NULLIF(i.email, '')) OR u.email_norm = lower(NULLIF(p.email, '')))
			ORDER BY u.id, m.rank, m.n DESC`, t.Type, t.id.String(), t.source.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		type ranked struct {
			Suggestion
			rank int
			n    int64
		}
		var list []ranked
		for rows.Next() {
			var x ranked
			var user string
			if err := rows.Scan(&user, &x.Name, &x.Evidence, &x.Strength, &x.rank, &x.n); err != nil {
				return err
			}
			u, err := ids.ParseUUID(user)
			if err != nil {
				return err
			}
			x.User = ids.Format("usr", u)
			list = append(list, x)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		// Whoever connected the source at least knows whom to ask.
		var user, name string
		err = tx.QueryRow(ctx, "SELECT u.id::text, u.display_name FROM sources s JOIN users u ON u.id = s.created_by WHERE s.id = $1 AND u.status = 'active'", t.source.String()).Scan(&user, &name)
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		if err == nil {
			u, err := ids.ParseUUID(user)
			if err != nil {
				return err
			}
			if !slices.ContainsFunc(list, func(x ranked) bool { return x.User == ids.Format("usr", u) }) {
				list = append(list, ranked{Suggestion{ids.Format("usr", u), name, "connected this source to datactl and may know whom to ask", "weak"}, 9, 0})
			}
		}
		slices.SortStableFunc(list, func(a, b ranked) int {
			if a.rank != b.rank {
				return a.rank - b.rank
			}
			return int(min(max(b.n-a.n, -1), 1))
		})
		for _, x := range list[:min(len(list), 10)] {
			out = append(out, x.Suggestion)
		}
		return nil
	})
	return out, err
}

// Unowned is sensitive data in one source that nobody answers for.
type Unowned struct {
	Source     string       `json:"source_id"`
	SourceName string       `json:"source_name"`
	Restricted int64        `json:"restricted"`
	Sensitive  int64        `json:"sensitive" doc:"Restricted and confidential objects together"`
	Reason     string       `json:"reason" enum:"never_asked,waiting,late,declined,resigned,departed,withdrawn" doc:"What happened to the last person who was asked for the whole source"`
	Asked      *Stewardship `json:"asked,omitempty" doc:"Who was asked last"`
}

// UnownedSources lists sources with sensitive data that has no accepted owner,
// the worst first.
func (s *Service) UnownedSources(ctx context.Context, p *authn.Principal) ([]Unowned, error) {
	out := []Unowned{}
	all, sources, sites := p.Access.Filter(authz.InventoryRead)
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, `SELECT s.id::text, s.name, count(*) FILTER (WHERE o.max_tier = 'restricted'), count(*) FROM objects o JOIN sources s ON s.id = o.source_id
			WHERE o.removed_at IS NULL AND o.max_tier IN ('restricted','confidential') AND s.status <> 'retired' AND ($1 OR s.id = ANY($2::uuid[]) OR s.site_id = ANY($3::uuid[]))
			AND `+inventory.Unowned("o")+` GROUP BY s.id, s.name ORDER BY 3 DESC, 4 DESC, s.name LIMIT 500`, all, sources, sites)
		if err != nil {
			return err
		}
		var list []string
		for rows.Next() {
			var x Unowned
			var id string
			if err := rows.Scan(&id, &x.SourceName, &x.Restricted, &x.Sensitive); err != nil {
				rows.Close()
				return err
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				rows.Close()
				return err
			}
			x.Source = ids.Format("src", u)
			out, list = append(out, x), append(list, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for i := range out {
			last, err := s.scan(ctx, tx, "WHERE w.target_type = 'source' AND w.target_id = $1 AND w.role = 'owner' ORDER BY w.proposed_at DESC, w.id DESC LIMIT 1", list[i])
			if err != nil {
				return err
			}
			if err := s.fill(ctx, tx, last); err != nil {
				return err
			}
			out[i].Reason = "never_asked"
			if len(last) > 0 {
				w := last[0]
				out[i].Asked = &w
				switch {
				case w.Status == "proposed" && w.Overdue:
					out[i].Reason = "late"
				case w.Status == "proposed":
					out[i].Reason = "waiting"
				case w.Status == "declined":
					out[i].Reason = "declined"
				case w.EndReason != "":
					out[i].Reason = w.EndReason
				}
			}
		}
		return nil
	})
	return out, err
}

// Filter narrows a list of responsibilities.
type Filter struct {
	User    ids.UUID
	Status  string // proposed, accepted, open, late or ended
	Type    string
	Target  string
	After   ids.UUID
	Limit   int
	OnlyOwn bool // the caller asks about themself, whatever their roles are
}

// List returns responsibilities the caller may see, newest first. Everybody
// sees their own.
func (s *Service) List(ctx context.Context, p *authn.Principal, f Filter) ([]Stewardship, error) {
	var out []Stewardship
	all, sources, sites := p.Access.Filter(authz.InventoryRead)
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		target := ""
		if f.Target != "" {
			t, err := resolve(ctx, tx, f.Type, f.Target)
			if err != nil {
				return err
			}
			target = t.id.String()
		}
		user, after := "", ""
		if f.OnlyOwn {
			f.User = p.ID
		}
		if !f.User.IsNil() {
			user = f.User.String()
		}
		if !f.After.IsNil() {
			after = f.After.String()
		}
		var err error
		out, err = s.scan(ctx, tx, `WHERE ($1 OR w.user_id = $2
				OR w.target_type = 'source' AND EXISTS (SELECT 1 FROM sources s WHERE s.id = w.target_id AND (s.id = ANY($3::uuid[]) OR s.site_id = ANY($4::uuid[])))
				OR w.target_type = 'object' AND EXISTS (SELECT 1 FROM objects o JOIN sources s ON s.id = o.source_id WHERE o.id = w.target_id AND (s.id = ANY($3::uuid[]) OR s.site_id = ANY($4::uuid[]))))
			AND ($5 = '' OR w.user_id = $5::uuid) AND ($6 = '' OR w.target_type = $6) AND ($7 = '' OR w.target_id = $7::uuid)
			AND ($8 = '' OR w.status = $8 OR $8 = 'open' AND w.status IN ('proposed','accepted') OR $8 = 'late' AND (w.status = 'proposed' AND w.respond_by < $9 OR w.status = 'accepted' AND w.attest_by < $9))
			AND ($10 = '' OR w.id < $10::uuid) ORDER BY w.id DESC LIMIT $11`,
			all, p.ID.String(), sources, sites, user, f.Type, target, f.Status, s.now(), after, f.Limit)
		if err != nil {
			return fmt.Errorf("list responsibilities: %w", err)
		}
		return s.fill(ctx, tx, out)
	})
	return out, err
}

// SetAway says until when the caller's deputies answer.
func (s *Service) SetAway(ctx context.Context, p *authn.Principal, until *time.Time) error {
	if p.Kind != "user" {
		return ErrPersonal
	}
	if until != nil && !until.After(s.now()) {
		until = nil
	}
	if until != nil && until.Sub(s.now()) > 400*24*time.Hour {
		return fmt.Errorf("%w: hand the responsibility over instead of being away that long", ErrInvalid)
	}
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE users SET away_until = $1 WHERE id = $2", until, p.ID.String())
		return err
	})
}
