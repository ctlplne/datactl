package reviews

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

const refreshEvery = time.Hour

// Close ends the decisions of a campaign, or cancels it.
func (s *Service) Close(ctx context.Context, p *authn.Principal, id ids.UUID, cancel bool) (*Campaign, error) {
	if !p.Access.Can(authz.ReviewsManage) {
		return nil, ErrDenied
	}
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		c, err := lockCampaign(ctx, tx, id)
		if err != nil {
			return err
		}
		if c.state != "open" && (!cancel || c.state != "building") {
			return fmt.Errorf("%w: the campaign is %s", ErrState, c.state)
		}
		return s.end(ctx, tx, p.Tenant, id, p.ID, p.Actor(), cancel)
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

func (s *Service) end(ctx context.Context, tx db.Tx, tenant, id, by ids.UUID, actor audit.Actor, cancel bool) error {
	state := "closed"
	if cancel {
		state = "cancelled"
	}
	if _, err := tx.Exec(ctx, "UPDATE review_campaigns SET state = $1, closed_by = $2, closed_at = $3 WHERE id = $4", state, text(by), s.now(), id.String()); err != nil {
		return err
	}
	if !cancel {
		if err := s.enqueue(ctx, tx, tenant, id, JobClose); err != nil {
			return err
		}
	}
	var open int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM review_items WHERE campaign_id = $1 AND state = 'open'", id.String()).Scan(&open); err != nil {
		return err
	}
	if err := s.event(ctx, tx, tenant, id, ids.Nil, by, state, fmt.Sprintf("%d not decided", open)); err != nil {
		return err
	}
	return audit.Append(ctx, tx, tenant, audit.Event{Actor: actor, Action: "review." + map[bool]string{true: "cancel", false: "close"}[cancel], Outcome: audit.Success, Target: target(id),
		Detail: map[string]any{"undecided": open}})
}

// Finish looks at a closed campaign once more: what is gone, what was removed,
// and which accesses in scope appeared that nobody was asked about. It can be
// run again after an interruption; it counts from the start each time.
func (s *Service) Finish(ctx context.Context, tenant, id ids.UUID) error {
	if err := s.Refresh(ctx, tenant, id); err != nil {
		return err
	}
	var c *campaignRow
	var sources []reviewedSource
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) (err error) {
		if c, err = lockCampaign(ctx, tx, id); err != nil {
			return err
		}
		sources, _, err = sourcesOf(ctx, tx, c.scope)
		return err
	})
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil || c.state != "closed" {
		return err
	}
	size := batchSize
	if s.BatchSize > 0 {
		size = s.BatchSize
	}
	appeared := 0
	for _, source := range sources {
		var graph *access.Graph
		after := ids.Nil
		for {
			n := 0
			err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
				objects, tiers, err := batch(ctx, tx, source.id, c.scope, after, size)
				if err != nil || len(objects) == 0 {
					return err
				}
				n, after = len(objects), objects[len(objects)-1]
				if graph == nil {
					if graph, err = access.LoadGraph(ctx, tx, source.id, time.Time{}); errors.Is(err, access.ErrTooLarge) {
						n = 0
						return nil
					} else if err != nil {
						return err
					}
				}
				return s.inScope(ctx, tx, graph, c.scope, objects, tiers, func(f found) error {
					var known bool
					if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM review_items WHERE campaign_id = $1 AND object_id = $2 AND principal_id = $3)", id.String(), f.object.String(), f.principal.String()).Scan(&known); err != nil {
						return err
					}
					if !known {
						appeared++
					}
					return nil
				})
			})
			if err != nil {
				return err
			}
			if n < size {
				break
			}
		}
	}
	return s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE review_campaigns SET appeared = $1 WHERE id = $2", appeared, id.String()); err != nil {
			return err
		}
		return s.event(ctx, tx, tenant, id, ids.Nil, ids.Nil, "counted", fmt.Sprintf("%d accesses appeared during the review", appeared))
	})
}

type live struct {
	id, source, object, principal ids.UUID
	state, result, change         string
	changeState                   string
	appliedAt                     *time.Time
}

// Refresh looks again at the accesses of a campaign. An access that disappeared
// needs no decision; one that came back needs one again. A removal counts as
// done only when permissions that were read after the change show it.
func (s *Service) Refresh(ctx context.Context, tenant, id ids.UUID) error {
	size := 500
	after := ids.Nil
	graphs := map[ids.UUID]*access.Graph{}
	for {
		n := 0
		err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			rows, err := tx.Query(ctx, `SELECT i.id::text, i.source_id::text, i.object_id::text, i.principal_id::text, i.state, i.result, COALESCE(i.change_id::text,''), COALESCE(c.state,''), c.applied_at
				FROM review_items i LEFT JOIN changes c ON c.id = i.change_id WHERE i.campaign_id = $1 AND i.id > $2 AND i.state <> 'keep' AND i.result <> 'removed' ORDER BY i.id LIMIT $3 FOR UPDATE OF i`,
				id.String(), after.String(), size)
			if err != nil {
				return err
			}
			defer rows.Close()
			var list []live
			for rows.Next() {
				var x live
				var iid, source, object, principal string
				if err := rows.Scan(&iid, &source, &object, &principal, &x.state, &x.result, &x.change, &x.changeState, &x.appliedAt); err != nil {
					return err
				}
				for _, f := range []struct {
					to   *ids.UUID
					from string
				}{{&x.id, iid}, {&x.source, source}, {&x.object, object}, {&x.principal, principal}} {
					if *f.to, err = ids.ParseUUID(f.from); err != nil {
						return err
					}
				}
				list = append(list, x)
			}
			if err := rows.Err(); err != nil {
				return err
			}
			n = len(list)
			if n > 0 {
				after = list[n-1].id
			}
			return s.settle(ctx, tx, tenant, id, list, graphs)
		})
		if err != nil {
			return err
		}
		if n < size {
			break
		}
	}
	return s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE review_campaigns SET refreshed_at = $1 WHERE id = $2", s.now(), id.String())
		return err
	})
}

func (s *Service) settle(ctx context.Context, tx db.Tx, tenant, campaign ids.UUID, list []live, graphs map[ids.UUID]*access.Graph) error {
	bySource := map[ids.UUID][]live{}
	for _, x := range list {
		bySource[x.source] = append(bySource[x.source], x)
	}
	for source, items := range bySource {
		g := graphs[source]
		if g == nil {
			var alert string
			if err := tx.QueryRow(ctx, "SELECT alert FROM sources WHERE id = $1", source.String()).Scan(&alert); err != nil {
				return err
			}
			var err error
			g, err = access.LoadGraph(ctx, tx, source, time.Time{})
			if errors.Is(err, access.ErrTooLarge) {
				continue
			}
			if err != nil {
				return err
			}
			if alert == "access_lost" {
				g.Complete = false
			}
			graphs[source] = g
		}
		if !g.Complete {
			continue // nobody can say anything; what is unknown is not removed
		}
		var objects []ids.UUID
		for _, x := range items {
			objects = append(objects, x.object)
		}
		evaluators, err := access.Evaluators(ctx, tx, g, objects, "read", time.Time{})
		if err != nil {
			return err
		}
		for _, x := range items {
			e := evaluators[x.object]
			still := e != nil && holds(e.StateByID(x.principal))
			var unconfirmed *time.Time
			if e != nil {
				if at, unread := e.Unconfirmed(); unread {
					unconfirmed = &at
				}
			}
			if _, err := tx.Exec(ctx, "UPDATE review_items SET unconfirmed_since = $1 WHERE id = $2 AND unconfirmed_since IS DISTINCT FROM $1", unconfirmed, x.id.String()); err != nil {
				return err
			}
			// Where the source did not let datactl read, nothing is concluded:
			// not that an access is gone, and not that a removal worked.
			unread := unconfirmed != nil && !still
			state, result, change, blocked := x.state, x.result, x.change, ""
			switch x.changeState {
			case "refused", "cancelled", "expired", "failed":
				change, blocked, result = "", "the change was "+x.changeState, ""
			}
			switch {
			case change != "":
				// Only permissions read after the change say what it did.
				if x.appliedAt == nil || !g.CollectedAt.After(*x.appliedAt) {
					continue
				}
				switch {
				case unread:
					result = "not_verified"
				case still:
					result = "still_there"
				default:
					result = "removed"
				}
			case unread:
			case state == "remove" && !still:
				result = "removed"
			case state == "open" && !still:
				state = "gone"
			case state == "gone" && still:
				state = "open"
			}
			if state == x.state && result == x.result && change == x.change {
				continue
			}
			var verified *time.Time
			if result != "" {
				now := s.now()
				verified = &now
			}
			var ch *string
			if change != "" {
				ch = &change
			}
			if _, err := tx.Exec(ctx, "UPDATE review_items SET state = $1, result = $2, change_id = $3, blocked = CASE WHEN $4 <> '' THEN $4 ELSE blocked END, verified_at = $5 WHERE id = $6",
				state, result, ch, blocked, verified, x.id.String()); err != nil {
				return err
			}
			what := ""
			switch {
			case result != x.result && result != "":
				what = result // removed, still_there or not_verified
			case state != x.state && state == "gone":
				what = "gone"
			case state != x.state:
				what = "reappeared"
			}
			if what == "" {
				continue
			}
			if err := s.event(ctx, tx, tenant, campaign, x.id, ids.Nil, what, ""); err != nil {
				return err
			}
			if err := audit.Append(ctx, tx, tenant, itemAudit("review."+what, x.id, campaign)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Tick closes campaigns at their deadline, asks the fallback in place of people
// who left, reminds those who have not answered and looks at the accesses again
// once an hour.
func (s *Service) Tick(ctx context.Context, tenant ids.UUID) error {
	now := s.now()
	var due []ids.UUID
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id::text FROM review_campaigns WHERE state = 'open' AND deadline < $1 ORDER BY id LIMIT 100 FOR UPDATE", now)
		if err != nil {
			return err
		}
		over, err := scanIDs(rows)
		if err != nil {
			return err
		}
		for _, id := range over {
			if err := s.end(ctx, tx, tenant, id, ids.Nil, audit.System, false); err != nil {
				return err
			}
		}
		if err := s.reassign(ctx, tx, tenant); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, "SELECT id::text FROM review_campaigns WHERE state = 'open' AND $1::timestamptz >= COALESCE(reminded_at, opened_at) + reminder_hours * interval '1 hour' ORDER BY id LIMIT 100 FOR UPDATE", now)
		if err != nil {
			return err
		}
		remind, err := scanIDs(rows)
		if err != nil {
			return err
		}
		for _, id := range remind {
			var deadline time.Time
			if err := tx.QueryRow(ctx, "UPDATE review_campaigns SET reminded_at = $1 WHERE id = $2 RETURNING deadline", now, id.String()).Scan(&deadline); err != nil {
				return err
			}
			if err := s.tell(ctx, tx, tenant, id, deadline, now.Format("2006-01-02T15")); err != nil {
				return err
			}
		}
		rows, err = tx.Query(ctx, `SELECT c.id::text FROM review_campaigns c WHERE (c.state = 'open' OR c.state = 'closed' AND EXISTS (SELECT 1 FROM review_items i WHERE i.campaign_id = c.id AND i.state = 'remove' AND i.result IN ('','still_there','not_verified')))
			AND COALESCE(c.refreshed_at, c.opened_at) <= $1::timestamptz - $2::interval ORDER BY c.id LIMIT 20`, now, refreshEvery.String())
		if err != nil {
			return err
		}
		due, err = scanIDs(rows)
		return err
	})
	if err != nil {
		return err
	}
	for _, id := range due {
		if err := s.Refresh(ctx, tenant, id); err != nil {
			return err
		}
	}
	return nil
}

// reassign moves items of reviewers who left to the fallback.
func (s *Service) reassign(ctx context.Context, tx db.Tx, tenant ids.UUID) error {
	rows, err := tx.Query(ctx, `SELECT i.id::text, i.campaign_id::text, i.principal_id::text, c.fallback_id::text, c.deadline FROM review_items i JOIN review_campaigns c ON c.id = i.campaign_id
		JOIN users u ON u.id = i.reviewer_id WHERE c.state = 'open' AND i.state = 'open' AND u.status <> 'active' ORDER BY i.id LIMIT 500 FOR UPDATE OF i`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type move struct {
		item, campaign, principal, fallback ids.UUID
		deadline                            time.Time
	}
	var list []move
	for rows.Next() {
		var item, campaign, principal, fallback string
		var m move
		if err := rows.Scan(&item, &campaign, &principal, &fallback, &m.deadline); err != nil {
			return err
		}
		for _, f := range []struct {
			to   *ids.UUID
			from string
		}{{&m.item, item}, {&m.campaign, campaign}, {&m.principal, principal}, {&m.fallback, fallback}} {
			if *f.to, err = ids.ParseUUID(f.from); err != nil {
				return err
			}
		}
		list = append(list, m)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	moved := map[ids.UUID]time.Time{}
	for _, m := range list {
		next, as, err := s.fallbackFor(ctx, tx, m.principal, m.fallback)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE review_items SET reviewer_id = $1, asked_as = $2 WHERE id = $3", text(next), as, m.item.String()); err != nil {
			return err
		}
		if err := s.event(ctx, tx, tenant, m.campaign, m.item, ids.Nil, "reassigned", "the reviewer has no active account"); err != nil {
			return err
		}
		moved[m.campaign] = m.deadline
	}
	for campaign, deadline := range moved {
		if err := s.tell(ctx, tx, tenant, campaign, deadline, "reassigned/"+s.now().Format("2006-01-02T15")); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "review.reassign", Outcome: audit.Success, Target: target(campaign)}); err != nil {
			return err
		}
	}
	return nil
}
