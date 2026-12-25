// Package classifiers manages customer classes and classification rules and
// builds each tenant's engine from the built-in detectors and those rules.
package classifiers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

// Loader builds and caches engines. An engine is rebuilt when the tenant's
// rules or class tiers change.
type Loader struct {
	DB        *db.DB
	Keys      *keys.Manager
	Detectors []classify.Detector
	Bundle    classify.BundleFunc

	mu    sync.Mutex
	cache map[ids.UUID]cachedEngine
}

type cachedEngine struct {
	revision string
	engine   *classify.Engine
}

// remapRule is a reviewed correction.
type remapRule struct {
	id, kind, class, to string
	field, container    string // empty matches any
}

type fieldRule struct {
	Field     string `json:"field"`
	Container string `json:"container,omitempty"`
	ToClass   string `json:"to_class,omitempty"`
}

type tierRule struct {
	Tier string `json:"tier"`
}

type exactRule struct {
	Count     int `json:"count"`
	MaxLength int `json:"max_length"`
}

// Engine returns the current engine of a tenant.
func (l *Loader) Engine(ctx context.Context, tenant ids.UUID) (*classify.Engine, error) {
	var revision string
	if err := l.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) (err error) {
		revision, err = Revision(ctx, tx)
		return err
	}); err != nil {
		return nil, err
	}
	l.mu.Lock()
	c, ok := l.cache[tenant]
	l.mu.Unlock()
	if ok && c.revision == revision {
		return c.engine, nil
	}
	var eng *classify.Engine
	if err := l.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) (err error) {
		eng, err = l.build(ctx, tx, tenant)
		return err
	}); err != nil {
		return nil, err
	}
	l.mu.Lock()
	if l.cache == nil {
		l.cache = map[ids.UUID]cachedEngine{}
	}
	l.cache[tenant] = cachedEngine{revision, eng}
	l.mu.Unlock()
	return eng, nil
}

// Revision identifies the active rule set and custom tiers.
func Revision(ctx context.Context, tx db.Tx) (string, error) {
	var rev string
	err := tx.QueryRow(ctx, `SELECT COALESCE(md5((SELECT string_agg(id::text || ':' || version, ',' ORDER BY id) FROM classifier_rules WHERE status = 'active') || '|' ||
		COALESCE((SELECT string_agg(class_id || ':' || tier, ',' ORDER BY class_id) FROM custom_classes WHERE retired_at IS NULL), '')), 'none')`).Scan(&rev)
	return rev, err
}

// Spec is one active rule in a form that any enforcement point can use without
// the database.
type Spec struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind"`
	Class      string          `json:"class"`
	Version    int             `json:"version"`
	Definition json.RawMessage `json:"definition"`
	// Key and Hashes carry an exact-value list as keyed hashes. The key is
	// derived for this rule only.
	Key    []byte `json:"key,omitempty"`
	Hashes []byte `json:"hashes,omitempty"`
}

// RuleSet is everything a tenant changed about classification.
type RuleSet struct {
	Revision string            `json:"revision"`
	Rules    []Spec            `json:"rules"`
	Tiers    map[string]string `json:"tiers"`
}

// Export reads the active rule set.
func (l *Loader) Export(ctx context.Context, tx db.Tx, tenant ids.UUID) (*RuleSet, error) {
	rs := &RuleSet{Rules: []Spec{}, Tiers: map[string]string{}}
	var err error
	if rs.Revision, err = Revision(ctx, tx); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, "SELECT class_id, tier FROM custom_classes WHERE retired_at IS NULL")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c, t string
		if err := rows.Scan(&c, &t); err != nil {
			rows.Close()
			return nil, err
		}
		rs.Tiers[c] = t
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, "SELECT id::text, kind, class_id, definition, sealed, version FROM classifier_rules WHERE status = 'active' ORDER BY id")
	if err != nil {
		return nil, err
	}
	type loaded struct {
		Spec
		raw    string
		sealed []byte
	}
	var list []loaded
	for rows.Next() {
		var r loaded
		if err := rows.Scan(&r.raw, &r.Kind, &r.Class, &r.Definition, &r.sealed, &r.Version); err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, r := range list {
		u, err := ids.ParseUUID(r.raw)
		if err != nil {
			return nil, err
		}
		r.ID = ids.Format("rul", u)
		if r.Kind == "exact" {
			key, data, err := openValues(ctx, tx, l.Keys, tenant, u, r.sealed)
			if err != nil {
				return nil, err
			}
			r.Key, r.Hashes = key.Bytes(), data
		}
		rs.Rules = append(rs.Rules, r.Spec)
	}
	return rs, nil
}

func (l *Loader) build(ctx context.Context, tx db.Tx, tenant ids.UUID) (*classify.Engine, error) {
	rs, err := l.Export(ctx, tx, tenant)
	if err != nil {
		return nil, err
	}
	return BuildEngine(rs, l.Detectors, l.Bundle)
}

// BuildEngine combines built-in detectors with a tenant rule set. The server,
// the workers and the gateways all use it, so a value is classified the same
// way at rest and in motion.
func BuildEngine(rs *RuleSet, builtin []classify.Detector, bundle classify.BundleFunc) (*classify.Engine, error) {
	tiers := map[string]taxonomy.Tier{}
	for c, t := range rs.Tiers {
		tiers[c] = taxonomy.Tier(t)
	}
	detectors := slices.Clone(builtin)
	var remaps []remapRule
	for _, r := range rs.Rules {
		version := fmt.Sprint(r.Version)
		switch r.Kind {
		case "term":
			var def classify.TermDefinition
			if err := json.Unmarshal(r.Definition, &def); err != nil {
				return nil, err
			}
			d, err := classify.NewTermDetector(r.ID, version, r.Class, def)
			if err != nil {
				return nil, err
			}
			detectors = append(detectors, d)
		case "exact":
			var def exactRule
			if err := json.Unmarshal(r.Definition, &def); err != nil {
				return nil, err
			}
			key, err := crypto.KeyFromBytes(r.Key)
			if err != nil {
				return nil, err
			}
			detectors = append(detectors, classify.NewExactDetector(r.ID, version, r.Class, &hashSet{key: key, data: r.Hashes, max: def.MaxLength}))
		case "suppress", "reclassify":
			var def fieldRule
			if err := json.Unmarshal(r.Definition, &def); err != nil {
				return nil, err
			}
			remaps = append(remaps, remapRule{id: r.ID, kind: r.Kind, class: r.Class, to: def.ToClass, field: def.Field, container: def.Container})
		case "tier":
			var def tierRule
			if err := json.Unmarshal(r.Definition, &def); err != nil {
				return nil, err
			}
			tiers[r.Class] = taxonomy.Tier(def.Tier)
		default:
			return nil, fmt.Errorf("classifiers: this version does not know rule kind %q", r.Kind)
		}
	}
	return classify.NewEngine(classify.Options{
		Detectors: detectors, Bundle: bundle, Revision: rs.Revision,
		Tier: func(class string) (taxonomy.Tier, bool) { t, ok := tiers[class]; return t, ok },
		Remap: func(class, field, container string) (string, string, bool) {
			for _, r := range remaps {
				if class != r.class || r.field != "" && r.field != field || r.container != "" && r.container != container {
					continue
				}
				if r.kind == "suppress" {
					return "", r.id, true
				}
				return r.to, r.id, true
			}
			return class, "", false
		},
	}), nil
}

// hashSet is a sorted list of truncated keyed hashes.
type hashSet struct {
	key  crypto.Key
	data []byte
	max  int
}

const hashSize = 16

func (h *hashSet) Contains(v string) bool {
	want := h.key.Lookup("value", v)[:hashSize]
	n := len(h.data) / hashSize
	i := sort.Search(n, func(i int) bool { return bytes.Compare(h.data[i*hashSize:(i+1)*hashSize], want) >= 0 })
	return i < n && bytes.Equal(h.data[i*hashSize:(i+1)*hashSize], want)
}

func (h *hashSet) MaxLength() int { return h.max }

func exactDomain(rule ids.UUID) string { return "exact-values/" + rule.String() }

func openValues(ctx context.Context, tx db.Tx, km *keys.Manager, tenant, rule ids.UUID, sealed []byte) (crypto.Key, []byte, error) {
	lookup, err := km.Data(ctx, tx, tenant, keys.Lookup)
	if err != nil {
		return crypto.Key{}, nil, err
	}
	secrets, err := km.Data(ctx, tx, tenant, keys.Secrets)
	if err != nil {
		return crypto.Key{}, nil, err
	}
	data, err := secrets.Open(sealed, exactDomain(rule))
	return lookup.Derive(exactDomain(rule)), data, err
}

// sealValues hashes and seals a customer value list.
func sealValues(ctx context.Context, tx db.Tx, km *keys.Manager, tenant, rule ids.UUID, values []string) ([]byte, exactRule, error) {
	lookup, err := km.Data(ctx, tx, tenant, keys.Lookup)
	if err != nil {
		return nil, exactRule{}, err
	}
	secrets, err := km.Data(ctx, tx, tenant, keys.Secrets)
	if err != nil {
		return nil, exactRule{}, err
	}
	key := lookup.Derive(exactDomain(rule))
	uniq := map[string]bool{}
	maxLen := 0
	for _, v := range values {
		n := classify.NormalizeExact(v)
		if len(n) < 4 || len(n) > 200 {
			continue
		}
		uniq[n] = true
		maxLen = max(maxLen, len(n))
	}
	if len(uniq) == 0 {
		return nil, exactRule{}, fmt.Errorf("%w: the list has no usable value; each needs at least 4 letters or digits", ErrInvalid)
	}
	hashes := make([][]byte, 0, len(uniq))
	for v := range uniq {
		hashes = append(hashes, key.Lookup("value", v)[:hashSize])
	}
	slices.SortFunc(hashes, bytes.Compare)
	sealed, err := secrets.Seal(bytes.Join(hashes, nil), exactDomain(rule))
	return sealed, exactRule{Count: len(uniq), MaxLength: maxLen}, err
}

// describe renders a rule for people.
func describe(kind, class string, def json.RawMessage) string {
	var f fieldRule
	switch kind {
	case "term":
		var d classify.TermDefinition
		if json.Unmarshal(def, &d) != nil {
			return ""
		}
		return fmt.Sprintf("Reports %s where one of %d terms appears, weighing %d context words.", class, len(d.Terms), len(d.Context))
	case "exact":
		var d exactRule
		if json.Unmarshal(def, &d) != nil {
			return ""
		}
		return fmt.Sprintf("Reports %s for any of %d supplied values. Values are kept only as keyed hashes.", class, d.Count)
	case "suppress":
		if json.Unmarshal(def, &f) != nil {
			return ""
		}
		return fmt.Sprintf("Does not report %s in %s.", class, where(f))
	case "reclassify":
		if json.Unmarshal(def, &f) != nil {
			return ""
		}
		return fmt.Sprintf("Reports %s as %s in %s.", class, f.ToClass, where(f))
	case "tier":
		var d tierRule
		if json.Unmarshal(def, &d) != nil {
			return ""
		}
		return fmt.Sprintf("Treats %s as %s.", class, d.Tier)
	}
	return ""
}

func where(f fieldRule) string {
	var parts []string
	if f.Field != "" {
		parts = append(parts, "fields named "+f.Field)
	}
	if f.Container != "" {
		parts = append(parts, "objects named "+f.Container)
	}
	if len(parts) == 0 {
		return "every field"
	}
	return strings.Join(parts, " of ")
}
