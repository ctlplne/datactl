package exposure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
)

const (
	batchSize   = 500
	memoEntries = 100_000
	// Permissions older than this say nothing about who reads the data now.
	staleReach       = 8 * 24 * time.Hour
	staleReachManual = 31 * 24 * time.Hour
)

// Summary says what a computation did.
type Summary struct {
	Objects   int64 `json:"objects"`
	Changed   int64 `json:"changed"`
	Uncertain int64 `json:"uncertain"`
}

// reachFacts is the part of the facts that follows from the permissions, and is
// the same for every object with the same signature.
type reachFacts struct {
	people, outsiders, machines, agents, approved, unapproved, opaque int
	everybody, public                                                 bool
	paths                                                             map[string]int
}

type computation struct {
	s        *Service
	source   ids.UUID
	graph    *access.Graph // nil when who reads cannot be said
	unknown  string
	version  int
	weights  Weights
	owned    bool // the whole source has an accepted owner
	kinds    map[ids.UUID]string
	approved *access.Approvals
	memo     map[string]*reachFacts
	now      time.Time
}

// Compute ranks every data object of one source. Each batch is one transaction.
// Stopped in the middle, it leaves whole ranks and is run again.
func (s *Service) Compute(ctx context.Context, tenant, source ids.UUID) (*Summary, error) {
	started := time.Now()
	c := &computation{s: s, source: source, memo: map[string]*reachFacts{}, now: s.now()}
	var dirty int64
	err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		return c.prepare(ctx, tx, &dirty)
	})
	if errors.Is(err, ErrNotFound) {
		return &Summary{}, nil // the source is gone, and its ranks with it
	}
	if err != nil {
		return nil, err
	}
	size := batchSize
	if s.BatchSize > 0 {
		size = s.BatchSize
	}
	sum := &Summary{}
	after := ids.Nil
	for {
		n := 0
		err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) (err error) {
			var changed, uncertain int64
			after, n, changed, uncertain, err = c.batch(ctx, tx, tenant, after, size)
			sum.Changed += changed
			sum.Uncertain += uncertain
			return err
		})
		if err != nil {
			return nil, err
		}
		sum.Objects += int64(n)
		if n < size {
			break
		}
	}
	problem := ""
	if c.graph == nil {
		problem = c.unknown
	}
	return sum, s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "DELETE FROM exposure_scores e USING objects o WHERE o.id = e.object_id AND e.source_id = $1 AND o.removed_at IS NOT NULL", source.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO exposure_sources (tenant_id, source_id, dirty, computed, computed_at, weights_version, objects, problem, duration_ms) VALUES ($1,$2,$3,$3,$4,$5,$6,$7,$8)
			ON CONFLICT (tenant_id, source_id) DO UPDATE SET computed = $3, computed_at = $4, weights_version = $5, objects = $6, problem = $7, duration_ms = $8`,
			tenant.String(), source.String(), dirty, c.now, c.version, sum.Objects, problem, time.Since(started).Milliseconds()); err != nil {
			return err
		}
		if sum.Changed == 0 {
			return nil
		}
		return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "exposure.rank", Outcome: audit.Success, Target: audit.Target{Type: "source", ID: ids.Format("src", source)},
			Detail: map[string]any{"objects": sum.Objects, "changed": sum.Changed, "weights_version": c.version}})
	})
}

func (c *computation) prepare(ctx context.Context, tx db.Tx, dirty *int64) error {
	var schedule, alert string
	var read *time.Time
	err := tx.QueryRow(ctx, `SELECT s.schedule, s.alert, s.access_at, EXISTS (SELECT 1 FROM stewardships w WHERE w.target_type = 'source' AND w.target_id = s.id AND w.role = 'owner' AND w.status = 'accepted'),
		COALESCE((SELECT x.dirty FROM exposure_sources x WHERE x.source_id = s.id), 1) FROM sources s WHERE s.id = $1`, c.source.String()).Scan(&schedule, &alert, &read, &c.owned, dirty)
	if db.IsNoRows(err) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if c.version, c.weights, err = activeWeights(ctx, tx); err != nil {
		return err
	}
	old := staleReach
	if schedule == "manual" {
		old = staleReachManual
	}
	switch {
	case read == nil:
		c.unknown = "its permissions were never read"
		return nil
	case alert == "access_lost":
		c.unknown = "the source can no longer be read"
		return nil
	case c.now.Sub(*read) > old:
		c.unknown = "its permissions have not been read for too long"
		return nil
	}
	c.graph, err = access.LoadGraph(ctx, tx, c.source, time.Time{})
	if errors.Is(err, access.ErrTooLarge) {
		c.graph, c.unknown = nil, "the source has too many accounts and memberships to evaluate"
		return nil
	}
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, "SELECT i.id::text, i.kind FROM identities i WHERE i.id IN (SELECT p.identity_id FROM principals p WHERE p.source_id = $1)", c.source.String())
	if err != nil {
		return err
	}
	defer rows.Close()
	c.kinds = map[ids.UUID]string{}
	for rows.Next() {
		var id, kind string
		if err := rows.Scan(&id, &kind); err != nil {
			return err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return err
		}
		c.kinds[u] = kind
	}
	if err := rows.Err(); err != nil {
		return err
	}
	c.approved, err = access.LoadApprovals(ctx, tx, c.source, c.now)
	return err
}

type objectRow struct {
	id    ids.UUID
	facts Facts
}

type stored struct {
	score, version int
	facts          []byte
}

func (c *computation) batch(ctx context.Context, tx db.Tx, tenant, after ids.UUID, size int) (last ids.UUID, n int, changed, uncertain int64, err error) {
	rows, err := tx.Query(ctx, `SELECT o.id::text, o.max_tier, o.content_state, COALESCE(o.content_at IS NOT NULL AND (o.content_revision <> o.revision OR o.source_modified > o.content_at), false), o.owner_steward IS NOT NULL
		FROM objects o WHERE o.source_id = $1 AND o.removed_at IS NULL AND o.id > $2 AND o.kind = ANY($3) ORDER BY o.id LIMIT $4`, c.source.String(), after.String(), inventory.ContentKinds, size)
	if err != nil {
		return after, 0, 0, 0, err
	}
	defer rows.Close()
	var list []*objectRow
	by := map[ids.UUID]*objectRow{}
	var uuids []ids.UUID
	var texts []string
	for rows.Next() {
		var id string
		r := &objectRow{}
		var owned bool
		if err := rows.Scan(&id, &r.facts.Tier, &r.facts.Content, &r.facts.Stale, &owned); err != nil {
			return after, 0, 0, 0, err
		}
		if r.id, err = ids.ParseUUID(id); err != nil {
			return after, 0, 0, 0, err
		}
		r.facts.Owned = owned || c.owned
		list, uuids, texts = append(list, r), append(uuids, r.id), append(texts, id)
		by[r.id] = r
		last = r.id
	}
	if err := rows.Err(); err != nil {
		return after, 0, 0, 0, err
	}
	if len(list) == 0 {
		return after, 0, 0, 0, nil
	}
	if err := c.classes(ctx, tx, texts, by); err != nil {
		return last, 0, 0, 0, err
	}
	if err := c.reach(ctx, tx, uuids, by); err != nil {
		return last, 0, 0, 0, err
	}
	aside, err := loadAside(ctx, tx, texts, c.now)
	if err != nil {
		return last, 0, 0, 0, err
	}
	changed, uncertain, err = c.write(ctx, tx, tenant, list, texts, aside)
	return last, len(list), changed, uncertain, err
}

func (c *computation) classes(ctx context.Context, tx db.Tx, list []string, by map[ids.UUID]*objectRow) error {
	rows, err := tx.Query(ctx, `SELECT object_id::text, class_id, max(tier), sum(occurrences)::bigint FROM findings WHERE object_id = ANY($1::uuid[]) AND status IN ('open','confirmed') GROUP BY 1, 2 ORDER BY 1, 2`, list)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var cl Class
		if err := rows.Scan(&id, &cl.Class, &cl.Tier, &cl.Count); err != nil {
			return err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return err
		}
		if r := by[u]; r != nil {
			r.facts.Occurrences += cl.Count
			if len(r.facts.Classes) < 20 {
				r.facts.Classes = append(r.facts.Classes, cl)
			}
		}
	}
	return rows.Err()
}

// identity is what one person, service or agent amounts to for one object, over
// all of their accounts.
type identity struct {
	kind                string
	outside, unapproved bool
}

func (c *computation) kindOf(p *access.Principal) string {
	switch {
	case p.Kind == "anonymous":
		return "public"
	case p.Kind == "everyone":
		return "everybody"
	case p.Kind == "agent" || c.kinds[p.Identity] == "agent":
		return "agent"
	case p.Kind == "service" || p.Kind == "application" || c.kinds[p.Identity] == "service":
		return "machine"
	}
	return "person"
}

// evaluate counts who can read one object.
func (c *computation) evaluate(e *access.Evaluator, o *access.Object) *reachFacts {
	out := &reachFacts{paths: map[string]int{}}
	seen := map[ids.UUID]*identity{}
	e.Each(func(a access.Access) {
		if a.State != access.Allowed && a.State != access.Limited && a.State != access.Possible {
			return
		}
		p := a.Principal
		way := "group"
		switch best := a.Paths[0]; {
		case best.Broad:
			way, out.everybody = "everybody", true
		case len(best.Steps) == 0:
			way = "direct"
		}
		if p.Opaque() {
			out.opaque++
		}
		switch c.kindOf(p) {
		case "public":
			out.public = true
			return
		case "everybody":
			out.everybody = true
			return
		}
		key := p.ID
		if !p.Identity.IsNil() {
			key = p.Identity
		}
		x := seen[key]
		if x == nil {
			x = &identity{kind: c.kindOf(p)}
			seen[key] = x
			out.paths[way]++
		}
		x.outside = x.outside || p.Outside()
		x.unapproved = x.unapproved || c.approved.Of(p.ID, o, "read") == nil
	})
	for _, x := range seen {
		switch x.kind {
		case "agent":
			out.agents++
		case "machine":
			out.machines++
		default:
			out.people++
		}
		if x.outside {
			out.outsiders++
		}
		if x.unapproved {
			out.unapproved++
		} else {
			out.approved++
		}
	}
	return out
}

func (c *computation) reach(ctx context.Context, tx db.Tx, list []ids.UUID, by map[ids.UUID]*objectRow) error {
	if c.graph == nil {
		for _, r := range by {
			r.facts.ReachUnknown = c.unknown
		}
		return nil
	}
	evaluators, err := access.Evaluators(ctx, tx, c.graph, list, "read", time.Time{})
	if err != nil {
		return err
	}
	var since time.Time
	var used map[ids.UUID]map[ids.UUID]time.Time
	if c.s.Usage != nil {
		if since, used, err = c.s.Usage.LastUsed(ctx, tx, c.source, list); err != nil {
			return err
		}
	}
	collected := !since.IsZero() && !since.After(c.now.Add(-unusedAfter))
	for id, e := range evaluators {
		r := by[id]
		o := e.Object()
		// What the source did not let datactl read again may have changed.
		if since, unread := e.Unconfirmed(); unread {
			r.facts.ReachUnknown = "its permissions could not be confirmed since " + since.Format("2006-01-02") + "; what is counted was last known"
		}
		key := e.Signature()
		if c.approved.Names(id) {
			key += "/" + id.String()
		}
		x := c.memo[key]
		if x == nil {
			x = c.evaluate(e, o)
			if len(c.memo) >= memoEntries {
				clear(c.memo)
			}
			c.memo[key] = x
		}
		f := &r.facts
		f.People, f.Outsiders, f.Machines, f.Agents = x.people, x.outsiders, x.machines, x.agents
		f.Approved, f.Unapproved, f.Opaque = x.approved, x.unapproved, x.opaque
		f.Everybody, f.Public = x.everybody, x.public
		if len(x.paths) > 0 {
			f.Paths = maps.Clone(x.paths)
		}
		if collected {
			f.UsageKnown = true
			from := c.now.Add(-unusedAfter)
			e.Each(func(a access.Access) {
				if a.State != access.Allowed && a.State != access.Limited {
					return
				}
				switch last, unsure := Recent(used, id, a.Principal.ID, from); {
				case !last.IsZero() && !last.Before(from):
				case unsure:
					f.UsageKnown = false // somebody used it who is not named
				default:
					f.UnusedCount++
				}
			})
		}
	}
	return nil
}

func loadAside(ctx context.Context, tx db.Tx, objects []string, now time.Time) (map[ids.UUID]map[string]SetAside, error) {
	rows, err := tx.Query(ctx, `SELECT object_id::text, factor, confirmed_value, id::text FROM exposure_challenges WHERE object_id = ANY($1::uuid[]) AND state = 'confirmed' AND until > $2`, objects, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[ids.UUID]map[string]SetAside{}
	for rows.Next() {
		var object, factor, id string
		var value float64
		if err := rows.Scan(&object, &factor, &value, &id); err != nil {
			return nil, err
		}
		o, err := ids.ParseUUID(object)
		if err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		if out[o] == nil {
			out[o] = map[string]SetAside{}
		}
		out[o][factor] = SetAside{Value: value, ID: ids.Format("xch", u)}
	}
	return out, rows.Err()
}

// Cause is one factor that moved a rank.
type Cause struct {
	Factor string `json:"factor"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

func describe(f Factor) string {
	out := f.Why
	if f.Unknown {
		out = "unknown: " + out
	}
	if f.SetAside != "" {
		out += " (set aside)"
	}
	return fmt.Sprintf("%s [weight %d]", out, f.Weight)
}

// causes names the factors that differ between two rankings.
func causes(before, after Result) []Cause {
	was := map[string]Factor{}
	for _, f := range before.Factors {
		was[f.Name] = f
	}
	out := []Cause{}
	for _, f := range after.Factors {
		b := was[f.Name]
		if b.Value != f.Value || b.Unknown != f.Unknown || b.Weight != f.Weight || b.SetAside != f.SetAside {
			out = append(out, Cause{Factor: f.Name, Before: describe(b), After: describe(f)})
		}
	}
	return out
}

// record is how the facts of an object are stored: with the challenges that
// counted, so that the next computation can say what moved.
type record struct {
	Facts
	Aside map[string]SetAside `json:"set_aside,omitempty"`
}

func (c *computation) write(ctx context.Context, tx db.Tx, tenant ids.UUID, list []*objectRow, objects []string, aside map[ids.UUID]map[string]SetAside) (changed, uncertain int64, err error) {
	rows, err := tx.Query(ctx, "SELECT object_id::text, score, weights_version, facts FROM exposure_scores WHERE object_id = ANY($1::uuid[])", objects)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	old := map[string]stored{}
	for rows.Next() {
		var id string
		var x stored
		if err := rows.Scan(&id, &x.score, &x.version, &x.facts); err != nil {
			return 0, 0, err
		}
		old[id] = x
	}
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	versions := map[int]Weights{0: DefaultWeights(), c.version: c.weights}
	var (
		ids_, facts, tiers []string
		scores, known      []int32
		unsure             []bool
		hid, hobj, hcauses []string
		hscore             []int32
		hprevious          []*int32
	)
	for i, r := range list {
		res := Rank(r.facts, c.weights, aside[r.id])
		if res.Uncertain {
			uncertain++
		}
		raw, err := json.Marshal(record{r.facts, aside[r.id]})
		if err != nil {
			return 0, 0, err
		}
		x, had := old[objects[i]]
		var was record
		if had {
			if err := json.Unmarshal(x.facts, &was); err != nil {
				return 0, 0, err
			}
			again, err := json.Marshal(was)
			if err != nil {
				return 0, 0, err
			}
			if x.score == res.Score && x.version == c.version && bytes.Equal(again, raw) {
				continue
			}
		}
		ids_, facts, tiers = append(ids_, objects[i]), append(facts, string(raw)), append(tiers, r.facts.Tier)
		scores, known, unsure = append(scores, int32(res.Score)), append(known, int32(res.KnownScore)), append(unsure, res.Uncertain)
		var why []Cause
		var previous *int32
		if had {
			if x.score == res.Score {
				continue
			}
			w, ok := versions[x.version]
			if !ok {
				if w, err = weightsOf(ctx, tx, x.version); err != nil {
					return 0, 0, err
				}
				versions[x.version] = w
			}
			why = causes(Rank(was.Facts, w, was.Aside), res)
			p := int32(x.score)
			previous = &p
		} else {
			why = []Cause{}
		}
		encoded, err := json.Marshal(why)
		if err != nil {
			return 0, 0, err
		}
		hid, hobj, hcauses = append(hid, ids.New().String()), append(hobj, objects[i]), append(hcauses, string(encoded))
		hscore, hprevious = append(hscore, int32(res.Score)), append(hprevious, previous)
	}
	if len(ids_) == 0 {
		return 0, uncertain, nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO exposure_scores (tenant_id, object_id, source_id, score, known_score, uncertain, tier, facts, weights_version, computed_at, changed_at)
		SELECT $1, u.object, $2, u.score, u.known, u.uncertain, u.tier, u.facts::jsonb, $3, $4, $4 FROM unnest($5::uuid[], $6::int[], $7::int[], $8::bool[], $9::text[], $10::text[]) AS u(object, score, known, uncertain, tier, facts)
		ON CONFLICT (tenant_id, object_id) DO UPDATE SET score = EXCLUDED.score, known_score = EXCLUDED.known_score, uncertain = EXCLUDED.uncertain, tier = EXCLUDED.tier, facts = EXCLUDED.facts,
			weights_version = EXCLUDED.weights_version, computed_at = EXCLUDED.computed_at,
			changed_at = CASE WHEN exposure_scores.score <> EXCLUDED.score THEN EXCLUDED.changed_at ELSE exposure_scores.changed_at END`,
		tenant.String(), c.source.String(), c.version, c.now, ids_, scores, known, unsure, tiers, facts); err != nil {
		return 0, 0, fmt.Errorf("store ranks: %w", err)
	}
	if len(hid) > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO exposure_history (tenant_id, id, object_id, at, score, previous, weights_version, causes)
			SELECT $1, u.id, u.object, $2, u.score, u.previous, $3, u.causes::jsonb FROM unnest($4::uuid[], $5::uuid[], $6::int[], $7::int[], $8::text[]) AS u(id, object, score, previous, causes)`,
			tenant.String(), c.now, c.version, hid, hobj, hscore, hprevious, hcauses); err != nil {
			return 0, 0, fmt.Errorf("store history: %w", err)
		}
		// The history of an object is bounded.
		if _, err := tx.Exec(ctx, `DELETE FROM exposure_history h USING (SELECT id, row_number() OVER (PARTITION BY object_id ORDER BY at DESC, id DESC) AS n FROM exposure_history WHERE object_id = ANY($1::uuid[])) x
			WHERE h.id = x.id AND x.n > $2`, hobj, historyKept); err != nil {
			return 0, 0, err
		}
	}
	return int64(len(hid)), uncertain, nil
}

const historyKept = 100
