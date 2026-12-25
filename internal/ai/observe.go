package ai

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Bounds of one look and of one entry.
const (
	maxSeen      = 10_000
	maxFacts     = 500 // per entry
	maxKey       = 800
	maxName      = 300
	maxValue     = 600
	maxDescribed = 4000
)

// seen is something that a look found. Key is the evidence that recognises it
// again; a name alone is never one.
type seen struct {
	Key         string
	Kind        string
	Name        string
	Description string
	Parent      string // key of the server of a tool, resource or prompt
	Service     ids.UUID
	Facts       []fact
	Definition  []byte // canonical, with secrets removed
	Digest      string // of the definition or the model version
	Used        time.Time
	Listed      bool // a server: its definitions were listed completely
	Secondhand  bool // mentioned by others only, so it is not "seen" itself
}

type fact struct{ Attribute, Value, Basis string }

type edge struct {
	From, To, Kind, Basis string
	Uses                  int64
	Last                  time.Time
}

// batch is what one origin saw at one time.
type batch struct {
	Origin string
	Seen   []seen
	Edges  []edge
}

func (b *batch) add(x seen) { b.Seen = append(b.Seen, x) }

// found says what applying a batch did.
type found struct {
	New, Reviews int
}

type known struct {
	id       ids.UUID
	kind     string
	digest   string
	approved string
	status   string
	baseline bool
	listed   bool
	dests    []string
}

func clipKey(k string) string { return clean(k, maxKey) }

// lookup finds the entry an identity key stands for.
func lookup(ctx context.Context, tx db.Tx, key string) (*known, error) {
	var id string
	var k known
	err := tx.QueryRow(ctx, `SELECT a.id::text, a.kind, a.digest, a.approved_digest, a.status, a.baseline_at IS NOT NULL, a.listed_at IS NOT NULL, ARRAY(SELECT x::text FROM unnest(a.approved_destinations) x)
		FROM ai_identities i JOIN ai_assets a ON a.id = i.asset_id WHERE i.key = $1`, key).Scan(&id, &k.kind, &k.digest, &k.approved, &k.status, &k.baseline, &k.listed, &k.dests)
	if db.IsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	k.id, err = ids.ParseUUID(id)
	return &k, err
}

// apply stores what a look found, and opens a review for every change. It is
// idempotent: applying the same facts again changes only the times.
func (s *Service) apply(ctx context.Context, tx db.Tx, tenant ids.UUID, b batch) (found, error) {
	var out found
	if len(b.Seen) > maxSeen {
		b.Seen = b.Seen[:maxSeen]
	}
	if err := s.lockTenant(ctx, tx, tenant); err != nil {
		return out, err
	}
	now := s.now()
	byKey := map[string]*known{}
	// Servers before what they offer.
	slices.SortStableFunc(b.Seen, func(x, y seen) int {
		switch {
		case x.Parent == "" && y.Parent != "":
			return -1
		case x.Parent != "" && y.Parent == "":
			return 1
		}
		return 0
	})
	changed := false
	for _, x := range b.Seen {
		x.Key = clipKey(x.Key)
		x.Name = clean(x.Name, maxName)
		if x.Name == "" {
			x.Name = clean(x.Key, maxName)
		}
		x.Description = clean(x.Description, maxDescribed)
		k := byKey[x.Key]
		if k == nil {
			var err error
			if k, err = lookup(ctx, tx, x.Key); err != nil {
				return out, err
			}
		}
		var parent *known
		if x.Parent != "" {
			if parent = byKey[clipKey(x.Parent)]; parent == nil {
				var err error
				if parent, err = lookup(ctx, tx, clipKey(x.Parent)); err != nil {
					return out, err
				}
			}
		}
		if k == nil && !x.Service.IsNil() {
			// An agent that a person declared and linked to its identity.
			var id string
			err := tx.QueryRow(ctx, "SELECT id::text FROM ai_assets WHERE service_id = $1 AND merged_into IS NULL", x.Service.String()).Scan(&id)
			if err != nil && !db.IsNoRows(err) {
				return out, err
			}
			if err == nil {
				u, err := ids.ParseUUID(id)
				if err != nil {
					return out, err
				}
				if err := addIdentity(ctx, tx, tenant, u, x.Key, now); err != nil {
					return out, err
				}
				if k, err = lookup(ctx, tx, x.Key); err != nil {
					return out, err
				}
			}
		}
		if k == nil {
			id := ids.New()
			var pid *string
			if parent != nil {
				pid = nullable(parent.id)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO ai_assets (tenant_id, id, kind, name, name_key, description, parent_id, service_id, first_seen_at, last_seen_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)`, tenant.String(), id.String(), x.Kind, x.Name, fold(x.Name), x.Description, pid, nullable(x.Service), now); err != nil {
				return out, err
			}
			if err := addIdentity(ctx, tx, tenant, id, x.Key, now); err != nil {
				return out, err
			}
			k = &known{id: id, kind: x.Kind}
			out.New++
			changed = true
			if err := s.record(ctx, tx, tenant, audit.System, "ai.discovered", "ai_asset", ids.Format("ais", id), map[string]any{"kind": x.Kind, "origin": b.Origin}); err != nil {
				return out, err
			}
		}
		// A server that was listed before now offers something new. A gateway
		// may have seen it used before discovery read its definition.
		if parent != nil && parent.listed && x.Definition != nil && k.digest == "" {
			n, err := s.review(ctx, tx, tenant, k.id, "new_tool", "tool/"+k.id.String(), x.Digest, map[string]any{"server": ids.Format("ais", parent.id), "definition": json.RawMessage(x.Definition)})
			if err != nil {
				return out, err
			}
			out.Reviews += n
		}
		byKey[x.Key] = k
		if !x.Secondhand {
			if _, err := tx.Exec(ctx, `UPDATE ai_assets SET first_seen_at = COALESCE(first_seen_at, $2), last_seen_at = $2, gone_at = NULL, service_id = COALESCE(service_id, $3),
				description = CASE WHEN declared OR $4 = '' THEN description ELSE $4 END, listed_at = CASE WHEN $5 THEN $2 ELSE listed_at END WHERE id = $1`,
				k.id.String(), now, nullable(x.Service), x.Description, x.Listed); err != nil {
				return out, err
			}
			if _, err := tx.Exec(ctx, "UPDATE ai_identities SET last_seen_at = $1 WHERE key = $2", now, x.Key); err != nil {
				return out, err
			}
		}
		if !x.Used.IsZero() {
			if _, err := tx.Exec(ctx, "UPDATE ai_assets SET used_at = GREATEST(COALESCE(used_at, $2), $2), last_seen_at = GREATEST(COALESCE(last_seen_at, $2), $2), first_seen_at = COALESCE(first_seen_at, $2) WHERE id = $1", k.id.String(), x.Used); err != nil {
				return out, err
			}
		}
		n, err := s.version(ctx, tx, tenant, k, x, now)
		if err != nil {
			return out, err
		}
		out.Reviews += n
		for _, f := range x.Facts {
			n, fresh, err := s.addFact(ctx, tx, tenant, k, f, b.Origin, now)
			if err != nil {
				return out, err
			}
			out.Reviews += n
			changed = changed || fresh
		}
	}
	for _, e := range b.Edges {
		from, to := byKey[clipKey(e.From)], byKey[clipKey(e.To)]
		if from == nil || to == nil || from.id == to.id {
			continue
		}
		last := e.Last
		if last.IsZero() {
			last = now
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ai_links (tenant_id, from_id, to_id, kind, basis, first_seen_at, last_seen_at, uses) VALUES ($1,$2,$3,$4,$5,$6,$6,$7)
			ON CONFLICT (tenant_id, from_id, to_id, kind) DO UPDATE SET last_seen_at = GREATEST(ai_links.last_seen_at, EXCLUDED.last_seen_at), uses = EXCLUDED.uses,
			basis = CASE WHEN ai_links.basis = 'declared' THEN ai_links.basis ELSE EXCLUDED.basis END`,
			tenant.String(), from.id.String(), to.id.String(), e.Kind, e.Basis, last, e.Uses); err != nil {
			return out, err
		}
	}
	var all []string
	for _, k := range byKey {
		all = append(all, k.id.String())
	}
	// What was seen for the first time sets the baseline; later news is change.
	if _, err := tx.Exec(ctx, "UPDATE ai_assets SET baseline_at = $1 WHERE id = ANY($2::uuid[]) AND baseline_at IS NULL", now, all); err != nil {
		return out, err
	}
	if changed || out.Reviews > 0 {
		if err := s.reconsider(ctx, tx, tenant); err != nil {
			return out, err
		}
	}
	return out, nil
}

func addIdentity(ctx context.Context, tx db.Tx, tenant, asset ids.UUID, key string, now time.Time) error {
	_, err := tx.Exec(ctx, "INSERT INTO ai_identities (tenant_id, key, asset_id, first_seen_at, last_seen_at) VALUES ($1,$2,$3,$4,$4) ON CONFLICT DO NOTHING", tenant.String(), key, asset.String(), now)
	return err
}

// version notices a changed definition or model version.
func (s *Service) version(ctx context.Context, tx db.Tx, tenant ids.UUID, k *known, x seen, now time.Time) (int, error) {
	if x.Digest == "" {
		return 0, nil
	}
	if x.Definition != nil {
		if _, err := tx.Exec(ctx, `INSERT INTO ai_definitions (tenant_id, asset_id, digest, definition, first_seen_at, last_seen_at) VALUES ($1,$2,$3,$4,$5,$5)
			ON CONFLICT (tenant_id, asset_id, digest) DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at`, tenant.String(), k.id.String(), x.Digest, x.Definition, now); err != nil {
			return 0, err
		}
	}
	if k.digest == x.Digest {
		return 0, nil
	}
	old := k.digest
	k.digest = x.Digest
	if _, err := tx.Exec(ctx, "UPDATE ai_assets SET digest = $1, updated_at = $2 WHERE id = $3", x.Digest, now, k.id.String()); err != nil {
		return 0, err
	}
	if old == "" {
		return 0, nil
	}
	// A review of an earlier state is about something that is no longer there.
	if _, err := tx.Exec(ctx, "UPDATE ai_reviews SET state = 'superseded', decided_at = $1 WHERE asset_id = $2 AND state = 'open' AND kind IN ('definition_changed','new_model_version') AND digest <> $3", now, k.id.String(), x.Digest); err != nil {
		return 0, err
	}
	// Back at what was approved: nothing is left to decide.
	if x.Digest == k.approved {
		return 0, nil
	}
	kind, detail := "new_model_version", map[string]any{"before": old, "after": x.Digest}
	if x.Definition != nil {
		kind = "definition_changed"
		var prior []byte
		if err := tx.QueryRow(ctx, "SELECT definition FROM ai_definitions WHERE asset_id = $1 AND digest = $2", k.id.String(), firstOf(k.approved, old)).Scan(&prior); err != nil && !db.IsNoRows(err) {
			return 0, err
		}
		detail["changes"] = diffDefinitions(prior, x.Definition)
	}
	return s.review(ctx, tx, tenant, k.id, kind, "version/"+k.id.String(), x.Digest, detail)
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// review opens a review unless the same change is open already.
func (s *Service) review(ctx context.Context, tx db.Tx, tenant, asset ids.UUID, kind, key, digest string, detail map[string]any) (int, error) {
	raw, err := json.Marshal(detail)
	if err != nil {
		return 0, err
	}
	id := ids.New()
	tag, err := tx.Exec(ctx, `INSERT INTO ai_reviews (tenant_id, id, asset_id, kind, key, detail, digest, opened_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (tenant_id, key) WHERE state = 'open' DO NOTHING`, tenant.String(), id.String(), asset.String(), kind, key, raw, digest, s.now())
	if err != nil || tag.RowsAffected() == 0 {
		return 0, err
	}
	return 1, s.record(ctx, tx, tenant, audit.System, "ai.review.open", "ai_asset", ids.Format("ais", asset), map[string]any{"kind": kind, "review": ids.Format("air", id)})
}

// watched are attributes whose new values are a change somebody should look at.
var watched = map[string]string{"destination": "new_destination", "data_class": "new_data_class", "reaches_class": "new_data_class", "reaches_tier": "wider_permission", "route": "wider_permission"}

// addFact stores one statement. It reports whether the value is new for the
// entry from any origin.
func (s *Service) addFact(ctx context.Context, tx db.Tx, tenant ids.UUID, k *known, f fact, origin string, now time.Time) (reviews int, fresh bool, err error) {
	v := clean(f.Value, maxValue)
	if v == "" {
		return 0, false, nil
	}
	var same, others bool
	var total int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(bool_or(attribute = $2 AND value = $3), false), COALESCE(bool_or(attribute = $2 AND value <> $3), false), count(*) FROM ai_facts WHERE asset_id = $1`,
		k.id.String(), f.Attribute, v).Scan(&same, &others, &total); err != nil {
		return 0, false, err
	}
	if total >= maxFacts && !same {
		return 0, false, nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ai_facts (tenant_id, asset_id, attribute, value, basis, origin, first_seen_at, last_seen_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$7)
		ON CONFLICT (tenant_id, asset_id, attribute, value, basis, origin) DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at`,
		tenant.String(), k.id.String(), f.Attribute, v, f.Basis, origin, now); err != nil {
		return 0, false, err
	}
	kind := watched[f.Attribute]
	approved := k.status == "approved" || k.status == "restricted"
	if same || kind == "" || !k.baseline || !others && !approved {
		return 0, !same, nil
	}
	if f.Attribute == "destination" {
		if id, ok := strings.CutPrefix(v, "dst_"); ok {
			if u, err := ids.Parse("dst", "dst_"+id); err == nil && slices.Contains(k.dests, u.String()) {
				return 0, true, nil
			}
		}
	}
	n, err := s.review(ctx, tx, tenant, k.id, kind, f.Attribute+"/"+k.id.String()+"/"+v, "", map[string]any{"attribute": f.Attribute, "new": v})
	return n, true, err
}

// Change is one difference between two definitions.
type Change struct {
	Field  string `json:"field"`
	Before string `json:"before,omitempty" doc:"Untrusted text"`
	After  string `json:"after,omitempty" doc:"Untrusted text"`
}

const maxChanges = 100

// diffDefinitions lists what differs by name: descriptions, schema members and
// annotations.
func diffDefinitions(before, after []byte) []Change {
	a, b := map[string]string{}, map[string]string{}
	flatten(a, "", parsed(before), 0)
	flatten(b, "", parsed(after), 0)
	var names []string
	for k := range a {
		names = append(names, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	out := []Change{}
	for _, n := range names {
		if a[n] == b[n] {
			continue
		}
		if len(out) == maxChanges {
			out = append(out, Change{Field: "…", After: "more differences than are listed"})
			break
		}
		out = append(out, Change{Field: clean(n, 200), Before: clean(a[n], 500), After: clean(b[n], 500)})
	}
	return out
}

func parsed(raw []byte) any {
	var v any
	_ = json.Unmarshal(raw, &v)
	return v
}

func flatten(out map[string]string, path string, v any, depth int) {
	m, ok := v.(map[string]any)
	if ok && depth < 8 && len(out) < 2000 {
		for k, x := range m {
			p := k
			if path != "" {
				p = path + "." + k
			}
			flatten(out, p, x, depth+1)
		}
		if len(m) == 0 && path != "" {
			out[path] = "{}"
		}
		return
	}
	if v == nil || path == "" {
		return
	}
	if t, ok := v.(string); ok {
		out[path] = t
		return
	}
	raw, _ := json.Marshal(v)
	out[path] = string(raw)
}
