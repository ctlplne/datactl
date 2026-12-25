package reviews

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/exposure"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
)

// holds reports an access that a person would want to review: usable now, in
// part, or after a step of one's own.
func holds(s access.State) bool {
	return s == access.Allowed || s == access.Limited || s == access.Possible
}

// found is one access in the scope of a campaign.
type found struct {
	object, principal ids.UUID
	tier              string
	answer            access.Access
	evaluator         *access.Evaluator
	lastUsed          *time.Time
	usageKnown        bool
	unconfirmed       *time.Time
}

// inScope calls yield for every access of the scope on the objects of one
// batch.
func (s *Service) inScope(ctx context.Context, tx db.Tx, g *access.Graph, scope Scope, objects []ids.UUID, tiers map[ids.UUID]string, yield func(found) error) error {
	evaluators, err := access.Evaluators(ctx, tx, g, objects, "read", time.Time{})
	if err != nil {
		return err
	}
	var since time.Time
	var used map[ids.UUID]map[ids.UUID]time.Time
	if s.Usage != nil {
		if since, used, err = s.Usage.LastUsed(ctx, tx, g.Source, objects); err != nil {
			return err
		}
	}
	for _, object := range objects {
		e := evaluators[object]
		if e == nil {
			continue
		}
		var unconfirmed *time.Time
		if at, unread := e.Unconfirmed(); unread {
			unconfirmed = &at
		}
		list := e.All() // by name, so that a resumed build goes the same way
		for _, a := range list {
			p := a.Principal
			if !holds(a.State) || scope.Outside && !p.Outside() {
				continue
			}
			if len(scope.Principals) > 0 && !slices.Contains(scope.Principals, ids.Format("prn", p.ID)) ||
				len(scope.Identities) > 0 && (p.Identity.IsNil() || !slices.Contains(scope.Identities, ids.Format("idn", p.Identity))) {
				continue
			}
			from := s.now().AddDate(0, 0, -max(scope.UnusedDays, 1))
			last, unsure := exposure.Recent(used, object, p.ID, from)
			f := found{object: object, principal: p.ID, tier: tiers[object], answer: a, evaluator: e, unconfirmed: unconfirmed,
				usageKnown: !since.IsZero() && (!last.IsZero() || !unsure)}
			if !last.IsZero() {
				f.lastUsed = &last
			}
			if d := scope.UnusedDays; d > 0 {
				// Without evidence for the whole time, or with a use that could
				// have been theirs, nobody can say that it was not used.
				if since.IsZero() || since.After(from) || !last.IsZero() && !last.Before(from) || unsure {
					continue
				}
			}
			if err := yield(f); err != nil {
				return err
			}
		}
	}
	return nil
}

type reviewedSource struct {
	id   ids.UUID
	name string
}

// sourcesOf lists the sources of a scope in a fixed order, and says which of
// them cannot be looked at.
func sourcesOf(ctx context.Context, tx db.Tx, scope Scope) (list []reviewedSource, limits []string, err error) {
	want := []string{}
	for _, x := range scope.Sources {
		u, err := ids.Parse("src", x)
		if err != nil {
			return nil, nil, err
		}
		want = append(want, u.String())
	}
	rows, err := tx.Query(ctx, "SELECT id::text, name, access_at IS NOT NULL AND alert <> 'access_lost' FROM sources WHERE status <> 'retired' AND (cardinality($1::uuid[]) = 0 OR id = ANY($1::uuid[])) ORDER BY id LIMIT 1000", want)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	limits = []string{}
	for rows.Next() {
		var id, name string
		var readable bool
		if err := rows.Scan(&id, &name, &readable); err != nil {
			return nil, nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, nil, err
		}
		if !readable {
			limits = append(limits, fmt.Sprintf("Who can read %s is not known: its permissions cannot be read. None of its access is in this review.", ids.Format("src", u)))
		}
		list = append(list, reviewedSource{u, name})
	}
	return list, limits, rows.Err()
}

// batch reads the next objects of a source that the scope covers.
func batch(ctx context.Context, tx db.Tx, source ids.UUID, scope Scope, after ids.UUID, size int) ([]ids.UUID, map[ids.UUID]string, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, max_tier FROM objects WHERE source_id = $1 AND removed_at IS NULL AND id > $2 AND kind = ANY($3) AND max_tier = ANY($4) ORDER BY id LIMIT $5`,
		source.String(), after.String(), inventory.ContentKinds, scope.Tiers, size)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var list []ids.UUID
	tiers := map[ids.UUID]string{}
	for rows.Next() {
		var id, tier string
		if err := rows.Scan(&id, &tier); err != nil {
			return nil, nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, nil, err
		}
		list = append(list, u)
		tiers[u] = tier
	}
	return list, tiers, rows.Err()
}

// unread counts content in scope that was never read, so its level is unknown.
func unread(ctx context.Context, tx db.Tx, sources []reviewedSource) (int64, error) {
	var list []string
	for _, x := range sources {
		list = append(list, x.id.String())
	}
	var n int64
	err := tx.QueryRow(ctx, "SELECT count(*) FROM objects WHERE source_id = ANY($1::uuid[]) AND removed_at IS NULL AND kind = ANY($2) AND max_tier = '' AND content_state NOT IN ('complete','sampled','empty')",
		list, inventory.ContentKinds).Scan(&n)
	return n, err
}

var errTooMany = errors.New("reviews: too many accesses")

type campaignRow struct {
	id, fallback, createdBy ids.UUID
	state                   string
	scope                   Scope
	deadline                time.Time
	source, items           int
	object                  ids.UUID
}

func lockCampaign(ctx context.Context, tx db.Tx, id ids.UUID) (*campaignRow, error) {
	c := &campaignRow{id: id}
	var fallback, by, object string
	var scope []byte
	err := tx.QueryRow(ctx, "SELECT fallback_id::text, created_by::text, state, scope, deadline, built_source, COALESCE(built_object::text, ''), items FROM review_campaigns WHERE id = $1 FOR UPDATE", id.String()).
		Scan(&fallback, &by, &c.state, &scope, &c.deadline, &c.source, &object, &c.items)
	if db.IsNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if c.fallback, err = ids.ParseUUID(fallback); err != nil {
		return nil, err
	}
	if c.createdBy, err = ids.ParseUUID(by); err != nil {
		return nil, err
	}
	if object != "" {
		if c.object, err = ids.ParseUUID(object); err != nil {
			return nil, err
		}
	}
	return c, json.Unmarshal(scope, &c.scope)
}

// Build finds the accesses of a campaign. One batch of objects and the place it
// reached are one transaction: a build that is interrupted goes on there and
// finds nothing twice.
func (s *Service) Build(ctx context.Context, tenant, id ids.UUID) error {
	size, most := batchSize, maxItems
	if s.BatchSize > 0 {
		size = s.BatchSize
	}
	if s.MaxItems > 0 {
		most = s.MaxItems
	}
	var graph *access.Graph
	for done := false; !done; {
		err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			c, err := lockCampaign(ctx, tx, id)
			if errors.Is(err, ErrNotFound) || err == nil && c.state != "building" {
				done = true
				return nil
			}
			if err != nil {
				return err
			}
			sources, limits, err := sourcesOf(ctx, tx, c.scope)
			if err != nil {
				return err
			}
			if c.source >= len(sources) {
				done = true
				return s.open(ctx, tx, tenant, c, sources, limits)
			}
			source := sources[c.source].id
			objects, tiers, err := batch(ctx, tx, source, c.scope, c.object, size)
			if err != nil {
				return err
			}
			added := 0
			if len(objects) > 0 {
				if graph == nil || graph.Source != source {
					graph, err = access.LoadGraph(ctx, tx, source, time.Time{})
					if errors.Is(err, access.ErrTooLarge) {
						graph, err = nil, nil
						objects = nil // said in the limits when the campaign opens
					}
					if err != nil {
						return err
					}
				}
			}
			if len(objects) > 0 && graph.Complete {
				approved, err := access.LoadApprovals(ctx, tx, source, s.now())
				if err != nil {
					return err
				}
				err = s.inScope(ctx, tx, graph, c.scope, objects, tiers, func(f found) error {
					ok, err := s.add(ctx, tx, tenant, c, source, f, approved)
					if err != nil {
						return err
					}
					if ok {
						if added++; c.items+added > most {
							return errTooMany
						}
					}
					return nil
				})
				if errors.Is(err, errTooMany) {
					done = true
					return s.fail(ctx, tx, tenant, c.id, fmt.Sprintf("The scope holds more than %d accesses. Narrow it: fewer sources, a higher level, or some identities only.", most))
				}
				if err != nil {
					return err
				}
			}
			// The next source, or the next objects of this one.
			next, object := c.source+1, ids.Nil
			if len(objects) >= size {
				next, object = c.source, objects[len(objects)-1]
			}
			_, err = tx.Exec(ctx, "UPDATE review_campaigns SET built_source = $1, built_object = $2, items = items + $3 WHERE id = $4", next, text(object), added, id.String())
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) fail(ctx context.Context, tx db.Tx, tenant, id ids.UUID, problem string) error {
	if _, err := tx.Exec(ctx, "DELETE FROM review_items WHERE campaign_id = $1", id.String()); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE review_campaigns SET state = 'failed', problem = $1, items = 0 WHERE id = $2", problem, id.String()); err != nil {
		return err
	}
	return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "review.fail", Outcome: audit.Failed, Target: target(id)})
}

func (s *Service) add(ctx context.Context, tx db.Tx, tenant ids.UUID, c *campaignRow, source ids.UUID, f found, approved *access.Approvals) (bool, error) {
	o := f.evaluator.Object()
	reviewer, as, err := s.reviewer(ctx, tx, f.object, f.principal, c.fallback)
	if err != nil {
		return false, err
	}
	var by string
	var until *time.Time
	if a := approved.Of(f.principal, o, "read"); a != nil {
		by, until = a.By, &a.Until
	}
	best := f.answer.Paths[0]
	since := best.Grant.Since
	for _, step := range best.Steps {
		if step.Since.After(since) {
			since = step.Since // the way exists since its newest part does
		}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO review_items (tenant_id, id, campaign_id, source_id, object_id, principal_id, tier, access_state, way, since, approved_by, approved_until, last_used, usage_known, reviewer_id, asked_as, unconfirmed_since)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) ON CONFLICT (tenant_id, campaign_id, object_id, principal_id) DO NOTHING`,
		tenant.String(), ids.New().String(), c.id.String(), source.String(), f.object.String(), f.principal.String(), f.tier, string(f.answer.State), f.evaluator.Words(best), since,
		by, until, f.lastUsed, f.usageKnown, text(reviewer), as, f.unconfirmed)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// own reports whether an account belongs to the reviewer, by the address of the
// account or the identity behind it.
func own(ctx context.Context, tx db.Tx, user, principal ids.UUID) (bool, error) {
	var yes bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users u, principals p LEFT JOIN identities i ON i.id = p.identity_id
		WHERE u.id = $1 AND p.id = $2 AND (i.user_id = u.id OR p.email <> '' AND lower(p.email) = u.email_norm OR i.email <> '' AND lower(i.email) = u.email_norm))`, user.String(), principal.String()).Scan(&yes)
	return yes, err
}

// reviewer finds who is asked about an access: the accepted owner, then the
// deputy, then the fallback, always somebody else than the one who has it.
func (s *Service) reviewer(ctx context.Context, tx db.Tx, object, principal, fallback ids.UUID) (ids.UUID, string, error) {
	route, err := s.Stewards.Route(ctx, tx, "object", object)
	if err != nil {
		return ids.Nil, "", err
	}
	for _, as := range []string{"owner", "deputy"} {
		p := route.Of(as)
		if p == nil || p.AwayUntil != nil {
			continue
		}
		mine, err := own(ctx, tx, p.UUID(), principal)
		if err != nil {
			return ids.Nil, "", err
		}
		if !mine {
			return p.UUID(), as, nil
		}
	}
	return s.fallbackFor(ctx, tx, principal, fallback)
}

func (s *Service) fallbackFor(ctx context.Context, tx db.Tx, principal, fallback ids.UUID) (ids.UUID, string, error) {
	var active bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND status = 'active')", fallback.String()).Scan(&active); err != nil {
		return ids.Nil, "", err
	}
	mine, err := own(ctx, tx, fallback, principal)
	if err != nil || mine || !active {
		return ids.Nil, "fallback", err
	}
	return fallback, "fallback", nil
}

// open lets the reviewers see their items and tells them.
func (s *Service) open(ctx context.Context, tx db.Tx, tenant ids.UUID, c *campaignRow, sources []reviewedSource, limits []string) error {
	n, err := unread(ctx, tx, sources)
	if err != nil {
		return err
	}
	if n > 0 {
		limits = append(limits, fmt.Sprintf("%d objects were never read, so nobody knows whether they hold data of the levels in scope. Their access is not in this review.", n))
	}
	var list []string
	for _, x := range sources {
		list = append(list, x.id.String())
	}
	var gaps int64
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM access_gaps WHERE source_id = ANY($1::uuid[]) AND ended_at IS NULL", list).Scan(&gaps); err != nil {
		return err
	}
	if gaps > 0 {
		limits = append(limits, fmt.Sprintf("Places whose permissions could not be read: %d. Access there is shown as last known, and somebody may have gained access who is not listed.", gaps))
	}
	for _, x := range sources {
		if _, err := access.LoadGraph(ctx, tx, x.id, time.Time{}); errors.Is(err, access.ErrTooLarge) {
			limits = append(limits, fmt.Sprintf("%s has too many accounts to evaluate. None of its access is in this review.", ids.Format("src", x.id)))
		} else if err != nil {
			return err
		}
	}
	raw, err := json.Marshal(limits)
	if err != nil {
		return err
	}
	now := s.now()
	if _, err := tx.Exec(ctx, "UPDATE review_campaigns SET state = 'open', opened_at = $1, reminded_at = $1, limits = $2 WHERE id = $3", now, raw, c.id.String()); err != nil {
		return err
	}
	if err := s.event(ctx, tx, tenant, c.id, ids.Nil, ids.Nil, "opened", ""); err != nil {
		return err
	}
	if err := s.tell(ctx, tx, tenant, c.id, c.deadline, "opened"); err != nil {
		return err
	}
	return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "review.open", Outcome: audit.Success, Target: target(c.id), Detail: map[string]any{"items": c.items}})
}

// tell notes to every reviewer how many decisions wait. The message names no
// data and nobody's access.
func (s *Service) tell(ctx context.Context, tx db.Tx, tenant, campaign ids.UUID, deadline time.Time, round string) error {
	if s.Notify == nil {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT i.reviewer_id::text, count(*) FROM review_items i JOIN users u ON u.id = i.reviewer_id AND u.status = 'active'
		WHERE i.campaign_id = $1 AND i.state = 'open' GROUP BY 1 ORDER BY 1 LIMIT 5000`, campaign.String())
	if err != nil {
		return err
	}
	type waiting struct {
		user ids.UUID
		n    int64
	}
	var list []waiting
	for rows.Next() {
		var user string
		var w waiting
		if err := rows.Scan(&user, &w.n); err != nil {
			rows.Close()
			return err
		}
		if w.user, err = ids.ParseUUID(user); err != nil {
			rows.Close()
			return err
		}
		list = append(list, w)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, w := range list {
		n := Note{Key: fmt.Sprintf("review/%s/%s/%s", campaign, round, w.user), Subject: fmt.Sprintf("Access review: %d decisions wait for you", w.n),
			Text: fmt.Sprintf("You are asked whether %d accesses to data should stay. Decide until %s.", w.n, deadline.UTC().Format(time.RFC3339)), Link: "/reviews/" + ids.Format("rvc", campaign)}
		if err := s.Notify(ctx, tx, tenant, w.user, n); err != nil {
			return err
		}
	}
	return nil
}
