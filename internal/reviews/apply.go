package reviews

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// stepsPerChange is the bound of the change contract.
const stepsPerChange = 200

// Applied says what became of the removals of one source.
type Applied struct {
	Source  string `json:"source_id"`
	Change  string `json:"change_id,omitempty" doc:"Another person has to approve it"`
	Items   int    `json:"items" doc:"Removals that the change carries out"`
	Blocked int    `json:"blocked" doc:"Removals that are not part of it; each item says why"`
	Waiting int    `json:"waiting" doc:"Removals left for a further change, because one change has a bound"`
	Problem string `json:"problem,omitempty"`
}

type pending struct {
	id, object, principal ids.UUID
	state                 string
}

type plan struct {
	source   ids.UUID
	removals changes.Proposal
	items    []ids.UUID
	blocked  map[ids.UUID]string
	waiting  int
}

// prepare works out one change for a source. A removal is left out when it
// would end an access that a reviewer kept, or has not decided about.
func (s *Service) prepare(ctx context.Context, tx db.Tx, campaign, source ids.UUID) (*plan, error) {
	out := &plan{source: source, blocked: map[ids.UUID]string{}}
	rows, err := tx.Query(ctx, `SELECT id::text, object_id::text, principal_id::text, state FROM review_items
		WHERE campaign_id = $1 AND source_id = $2 AND result = '' AND state <> 'gone' AND change_id IS NULL ORDER BY id LIMIT $3`, campaign.String(), source.String(), maxItems)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var remove, keep []pending
	var objects []ids.UUID
	for rows.Next() {
		var id, object, principal string
		var x pending
		if err := rows.Scan(&id, &object, &principal, &x.state); err != nil {
			return nil, err
		}
		for _, f := range []struct {
			to   *ids.UUID
			from string
		}{{&x.id, id}, {&x.object, object}, {&x.principal, principal}} {
			if *f.to, err = ids.ParseUUID(f.from); err != nil {
				return nil, err
			}
		}
		objects = append(objects, x.object)
		if x.state == "remove" {
			remove = append(remove, x)
		} else {
			keep = append(keep, x)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(remove) == 0 {
		return out, nil
	}
	g, err := access.LoadGraph(ctx, tx, source, time.Time{})
	if err != nil {
		return nil, err
	}
	evaluators, err := access.Evaluators(ctx, tx, g, objects, "read", time.Time{})
	if err != nil {
		return nil, err
	}
	var all access.Removal
	var holders []ids.UUID
	for _, x := range remove {
		e := evaluators[x.object]
		if e == nil {
			out.blocked[x.id] = "the object is gone"
			continue
		}
		who := g.Principal(x.principal)
		// Taking away what everybody, a link or an unknown group has is meant to
		// reach whoever comes through it.
		others := who != nil && (who.Broad() || who.Opaque() || who.Kind == "link" || who.Kind == "group")
		fix, err := e.FixFor(x.principal)
		switch {
		case errors.Is(err, access.ErrNoFix):
			out.blocked[x.id] = "datactl cannot end this access at the source; somebody has to do it there"
			continue
		case errors.Is(err, access.ErrState), errors.Is(err, access.ErrNotFound):
			continue // gone already; the next look marks it
		case err != nil:
			return nil, err
		case len(fix.Others) > 0 && !others:
			out.blocked[x.id] = fmt.Sprintf("every way to end it also ends the access of %d others; propose that change yourself if it is meant", len(fix.Others))
			continue
		}
		rm := fix.Removal()
		with := access.Removal{Memberships: union(all.Memberships, rm.Memberships), Grants: union(all.Grants, rm.Grants)}
		if len(with.Memberships)+len(with.Grants) > stepsPerChange {
			out.waiting++
			continue
		}
		nextHolders := slices.Clone(holders)
		for _, id := range rm.Grants {
			if h := e.Holder(id); !h.IsNil() {
				nextHolders = append(nextHolders, h)
			}
		}
		affected, everybody := g.Affected(with, nextHolders)
		lost := 0
		for _, k := range keep {
			ke := evaluators[k.object]
			if ke == nil || !everybody && !affected[k.principal] {
				continue
			}
			if holds(ke.StateByID(k.principal)) && !holds(ke.After(with).StateByID(k.principal)) {
				lost++
			}
		}
		if lost > 0 {
			out.blocked[x.id] = fmt.Sprintf("removing it would also end %d accesses that were kept or are not decided", lost)
			continue
		}
		all, holders = with, nextHolders
		out.items = append(out.items, x.id)
	}
	for _, id := range all.Memberships {
		out.removals.Memberships = append(out.removals.Memberships, ids.Format("mem", id))
	}
	for _, id := range all.Grants {
		out.removals.Grants = append(out.removals.Grants, ids.Format("agr", id))
	}
	return out, nil
}

func union(a, b []ids.UUID) []ids.UUID {
	out := slices.Clone(a)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// Apply turns the decided removals into one reviewed change for each source.
// Nothing is written at any source here. It can be called again, for what was
// left or refused.
func (s *Service) Apply(ctx context.Context, p *authn.Principal, campaign ids.UUID) ([]Applied, error) {
	if !p.Access.Can(authz.ReviewsManage) || !p.Access.CanSomewhere(authz.ChangesPropose) {
		return nil, ErrDenied
	}
	var name, state string
	var sources []ids.UUID
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT name, state FROM review_campaigns WHERE id = $1", campaign.String()).Scan(&name, &state); err != nil {
			if db.IsNoRows(err) {
				return ErrNotFound
			}
			return err
		}
		rows, err := tx.Query(ctx, "SELECT DISTINCT source_id::text FROM review_items WHERE campaign_id = $1 AND state = 'remove' AND result = '' AND change_id IS NULL ORDER BY 1", campaign.String())
		if err != nil {
			return err
		}
		sources, err = scanIDs(rows)
		return err
	})
	if err != nil {
		return nil, err
	}
	if state != "open" && state != "closed" {
		return nil, fmt.Errorf("%w: the campaign is %s", ErrState, state)
	}
	out := []Applied{}
	for _, source := range sources {
		var pl *plan
		if err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
			pl, err = s.prepare(ctx, tx, campaign, source)
			return err
		}); err != nil {
			return nil, err
		}
		a := Applied{Source: ids.Format("src", source), Blocked: len(pl.blocked), Waiting: pl.waiting}
		change := ids.Nil
		if len(pl.items) > 0 {
			proposal := pl.removals
			proposal.Title = clip("Access review: "+name, 200)
			proposal.Reason = fmt.Sprintf("Reviewers of the access review %s decided to remove these accesses.", ids.Format("rvc", campaign))
			c, err := s.Changes.Propose(ctx, p, proposal)
			switch {
			case errors.Is(err, changes.ErrState), errors.Is(err, changes.ErrGone), errors.Is(err, changes.ErrInvalid), errors.Is(err, changes.ErrNotFound):
				a.Problem = strings.TrimPrefix(err.Error(), "changes: ")
				for _, id := range pl.items {
					pl.blocked[id] = clip(a.Problem, 500)
				}
				a.Blocked = len(pl.blocked)
			case err != nil:
				return nil, err
			default:
				if change, err = ids.Parse("chg", c.ID); err != nil {
					return nil, err
				}
				a.Change, a.Items = c.ID, len(pl.items)
			}
		}
		err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
			for _, id := range pl.items {
				if !change.IsNil() {
					if _, err := tx.Exec(ctx, "UPDATE review_items SET change_id = $1, blocked = '' WHERE id = $2 AND change_id IS NULL", change.String(), id.String()); err != nil {
						return err
					}
				}
			}
			for id, why := range pl.blocked {
				if _, err := tx.Exec(ctx, "UPDATE review_items SET blocked = $1 WHERE id = $2", why, id.String()); err != nil {
					return err
				}
			}
			if err := s.event(ctx, tx, p.Tenant, campaign, ids.Nil, p.ID, "change_proposed", a.Change); err != nil {
				return err
			}
			return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "review.apply", Outcome: audit.Success, Target: target(campaign),
				Detail: map[string]any{"source": a.Source, "change": a.Change, "items": a.Items, "blocked": a.Blocked}})
		})
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

type idRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

func scanIDs(rows idRows) ([]ids.UUID, error) {
	defer rows.Close()
	var out []ids.UUID
	for rows.Next() {
		var x string
		if err := rows.Scan(&x); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(x)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
