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

func (l *Loader) build(ctx context.Context, tx db.Tx, tenant ids.UUID) (*classify.Engine, error) {
	rev, err := Revision(ctx, tx)
	if err != nil {
		return nil, err
	}
	tiers := map[string]taxonomy.Tier{}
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
		tiers[c] = taxonomy.Tier(t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	detectors := slices.Clone(l.Detectors)
	var remaps []remapRule
	rows, err = tx.Query(ctx, "SELECT id::text, kind, class_id, definition, sealed, version FROM classifier_rules WHERE status = 'active' ORDER BY id")
	if err != nil {
		return nil, err
	}
	type loaded struct {
		id, kind, class string
		def, sealed     []byte
		version         int
	}
	var rules []loaded
	for rows.Next() {
		var r loaded
		if err := rows.Scan(&r.id, &r.kind, &r.class, &r.def, &r.sealed, &r.version); err != nil {
			rows.Close()
			return nil, err
		}
		rules = append(rules, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, r := range rules {
		u, err := ids.ParseUUID(r.id)
		if err != nil {
			return nil, err
		}
		name, version := ids.Format("rul", u), fmt.Sprint(r.version)
		switch r.kind {
		case "term":
			var def classify.TermDefinition
			if err := json.Unmarshal(r.def, &def); err != nil {
				return nil, err
			}
			d, err := classify.NewTermDetector(name, version, r.class, def)
			if err != nil {
				return nil, err
			}
			detectors = append(detectors, d)
		case "exact":
			var def exactRule
			if err := json.Unmarshal(r.def, &def); err != nil {
				return nil, err
			}
			set, err := l.openSet(ctx, tx, tenant, u, r.sealed, def.MaxLength)
			if err != nil {
				return nil, err
			}
			detectors = append(detectors, classify.NewExactDetector(name, version, r.class, set))
		case "suppress", "reclassify":
			var def fieldRule
			if err := json.Unmarshal(r.def, &def); err != nil {
				return nil, err
			}
			remaps = append(remaps, remapRule{id: name, kind: r.kind, class: r.class, to: def.ToClass, field: def.Field, container: def.Container})
		case "tier":
			var def tierRule
			if err := json.Unmarshal(r.def, &def); err != nil {
				return nil, err
			}
			tiers[r.class] = taxonomy.Tier(def.Tier)
		}
	}
	return classify.NewEngine(classify.Options{
		Detectors: detectors, Bundle: l.Bundle, Revision: rev,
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
	key    crypto.Key
	domain string
	data   []byte
	max    int
}

const hashSize = 16

func (h *hashSet) Contains(v string) bool {
	want := h.key.Lookup(h.domain, v)[:hashSize]
	n := len(h.data) / hashSize
	i := sort.Search(n, func(i int) bool { return bytes.Compare(h.data[i*hashSize:(i+1)*hashSize], want) >= 0 })
	return i < n && bytes.Equal(h.data[i*hashSize:(i+1)*hashSize], want)
}

func (h *hashSet) MaxLength() int { return h.max }

func exactDomain(rule ids.UUID) string { return "exact-values/" + rule.String() }

func (l *Loader) openSet(ctx context.Context, tx db.Tx, tenant, rule ids.UUID, sealed []byte, maxLen int) (*hashSet, error) {
	lookup, err := l.Keys.Data(ctx, tx, tenant, keys.Lookup)
	if err != nil {
		return nil, err
	}
	secrets, err := l.Keys.Data(ctx, tx, tenant, keys.Secrets)
	if err != nil {
		return nil, err
	}
	data, err := secrets.Open(sealed, exactDomain(rule))
	if err != nil {
		return nil, err
	}
	return &hashSet{key: lookup, domain: exactDomain(rule), data: data, max: maxLen}, nil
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
		hashes = append(hashes, lookup.Lookup(exactDomain(rule), v)[:hashSize])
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
