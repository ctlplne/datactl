package classifiers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

// Errors mapped to API answers.
var (
	ErrInvalid  = errors.New("classifiers: invalid rule")
	ErrNotFound = errors.New("classifiers: not found")
	ErrConflict = errors.New("classifiers: conflict")
)

func init() {
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrConflict, http.StatusConflict, "conflict")
}

// Service manages classes and rules.
type Service struct {
	DB     *db.DB
	Keys   *keys.Manager
	Loader *Loader
	// OnChange runs in the transaction that activates or retires a rule, so
	// that gateways receive the new rules with the same commit.
	OnChange func(ctx context.Context, tx db.Tx, tenant ids.UUID) error
}

func (s *Service) changed(ctx context.Context, tx db.Tx, tenant ids.UUID) error {
	if s.OnChange == nil {
		return nil
	}
	return s.OnChange(ctx, tx, tenant)
}

// Class is a built-in or customer class with its effective tier.
type Class struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Family      string   `json:"family"`
	Tier        string   `json:"tier" enum:"public,internal,confidential,restricted"`
	DefaultTier string   `json:"default_tier"`
	Description string   `json:"description"`
	Programs    []string `json:"programs"`
	Custom      bool     `json:"custom"`
}

// Rule is a customer rule.
type Rule struct {
	ID          string          `json:"id"`
	Kind        string          `json:"kind" enum:"term,exact,suppress,reclassify,tier"`
	Class       string          `json:"class"`
	Name        string          `json:"name"`
	Definition  json.RawMessage `json:"definition"`
	Summary     string          `json:"summary"`
	Status      string          `json:"status" enum:"draft,active,retired"`
	Version     int             `json:"version"`
	Impact      *Impact         `json:"impact,omitempty"`
	CreatedBy   string          `json:"created_by,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	ActivatedBy string          `json:"activated_by,omitempty"`
	ActivatedAt *time.Time      `json:"activated_at,omitempty"`
}

// Impact predicts what activation changes.
type Impact struct {
	FindingsChanged int64    `json:"findings_changed" doc:"Stored findings that change at once"`
	ObjectsRescan   int64    `json:"objects_rescan" doc:"Objects that the next scan inspects again"`
	Examples        []string `json:"examples" doc:"Object paths, never values"`
	At              string   `json:"at"`
}

// RuleInput creates a rule.
type RuleInput struct {
	Kind      string                   `json:"kind" enum:"term,exact,suppress,reclassify,tier"`
	Class     string                   `json:"class" maxLength:"96"`
	Name      string                   `json:"name" minLength:"1" maxLength:"200"`
	Term      *classify.TermDefinition `json:"term,omitempty"`
	Positive  []string                 `json:"positive_examples,omitempty" maxItems:"200" doc:"Passages where the term is sensitive. Used once to propose context words; not stored."`
	Negative  []string                 `json:"negative_examples,omitempty" maxItems:"200" doc:"Passages where the term is harmless. Used once; not stored."`
	Values    []string                 `json:"values,omitempty" maxItems:"100000" doc:"Exact values, stored only as keyed hashes"`
	Field     string                   `json:"field,omitempty" maxLength:"200"`
	Container string                   `json:"container,omitempty" maxLength:"500"`
	ToClass   string                   `json:"to_class,omitempty" maxLength:"96"`
	Tier      string                   `json:"tier,omitempty" enum:"public,internal,confidential,restricted,"`
	NewClass  *NewClass                `json:"new_class,omitempty" doc:"Create the customer class together with its first rule"`
}

// NewClass defines a customer class.
type NewClass struct {
	Name        string `json:"name" minLength:"1" maxLength:"120"`
	Tier        string `json:"tier" enum:"public,internal,confidential,restricted"`
	Description string `json:"description" maxLength:"500"`
}

var slugPattern = regexp.MustCompile(`[^a-z0-9]+`)

// CustomID derives a class ID from a name.
func CustomID(name string) string {
	s := strings.Trim(slugPattern.ReplaceAllString(strings.ToLower(name), "_"), "_")
	if len(s) > 60 {
		s = strings.Trim(s[:60], "_")
	}
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		s = "c_" + s
	}
	return taxonomy.CustomPrefix + s
}

// Classes lists every class with the tenant's tiers.
func (s *Service) Classes(ctx context.Context, tenant ids.UUID) ([]Class, error) {
	var out []Class
	err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		out = nil
		over := map[string]string{}
		rows, err := tx.Query(ctx, "SELECT class_id, definition->>'tier' FROM classifier_rules WHERE kind = 'tier' AND status = 'active'")
		if err != nil {
			return err
		}
		for rows.Next() {
			var c, t string
			if err := rows.Scan(&c, &t); err != nil {
				rows.Close()
				return err
			}
			over[c] = t
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, c := range taxonomy.Builtin() {
			x := Class{ID: c.ID, Name: c.Name, Family: c.Family, Tier: string(c.Tier), DefaultTier: string(c.Tier), Description: c.Description, Programs: c.Programs}
			if x.Programs == nil {
				x.Programs = []string{}
			}
			if t, ok := over[c.ID]; ok {
				x.Tier = t
			}
			out = append(out, x)
		}
		rows, err = tx.Query(ctx, "SELECT class_id, name, tier, description FROM custom_classes WHERE retired_at IS NULL ORDER BY class_id")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			x := Class{Family: "custom", Custom: true, Programs: []string{}}
			if err := rows.Scan(&x.ID, &x.Name, &x.Tier, &x.Description); err != nil {
				return err
			}
			x.DefaultTier = x.Tier
			if t, ok := over[x.ID]; ok {
				x.Tier = t
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

func classExists(ctx context.Context, tx db.Tx, id string) (bool, error) {
	if _, ok := taxonomy.Lookup(id); ok {
		return true, nil
	}
	var ok bool
	err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM custom_classes WHERE class_id = $1 AND retired_at IS NULL)", id).Scan(&ok)
	return ok, err
}

// CreateRule stores a draft. It takes effect only after activation.
func (s *Service) CreateRule(ctx context.Context, p *authn.Principal, in RuleInput) (*Rule, error) {
	var out *Rule
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = s.createRule(ctx, tx, p, in)
		return err
	})
	return out, err
}

// CreateRuleTx drafts a rule inside a caller's transaction, so that a review
// and the rule it proposes are stored together.
func (s *Service) CreateRuleTx(ctx context.Context, tx db.Tx, p *authn.Principal, in RuleInput) (*Rule, error) {
	return s.createRule(ctx, tx, p, in)
}

// CopyFinding records a corrected class next to the original finding.
func (s *Service) CopyFinding(ctx context.Context, tx db.Tx, id ids.UUID, class string) error {
	ok, err := classExists(ctx, tx, class)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: unknown class %q", ErrInvalid, class)
	}
	tier := string(taxonomy.TierOf(class))
	if err := tx.QueryRow(ctx, "SELECT COALESCE((SELECT definition->>'tier' FROM classifier_rules WHERE kind = 'tier' AND status = 'active' AND class_id = $1), (SELECT tier FROM custom_classes WHERE class_id = $1), $2)", class, tier).Scan(&tier); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO findings (tenant_id, id, source_id, object_id, field, class_id, tier, confidence, occurrences, distinct_count, distinct_exact, examined, data_state, signals, contrary, detectors, locations, status, status_reason, first_seen_at, last_seen_at, last_scan_id)
		SELECT f.tenant_id, new_id(), f.source_id, f.object_id, f.field, $1, $2, f.confidence, f.occurrences, f.distinct_count, f.distinct_exact, f.examined, f.data_state,
			f.signals || jsonb_build_array(jsonb_build_object('kind','review','detail','a reviewer chose this class','weight',0)), f.contrary, f.detectors, f.locations, 'confirmed', 'review', f.first_seen_at, f.last_seen_at, f.last_scan_id
		FROM findings f WHERE f.id = $3
		ON CONFLICT (tenant_id, object_id, field, class_id) DO UPDATE SET status = 'confirmed', status_reason = 'review', resolved_at = NULL`, class, tier, id.String())
	return err
}

func (s *Service) createRule(ctx context.Context, tx db.Tx, p *authn.Principal, in RuleInput) (*Rule, error) {
	id := ids.New()
	if in.NewClass != nil {
		if in.Class != "" {
			return nil, fmt.Errorf("%w: give either an existing class or a new one", ErrInvalid)
		}
		in.Class = CustomID(in.NewClass.Name)
		if _, err := tx.Exec(ctx, "INSERT INTO custom_classes (tenant_id, class_id, name, tier, description, created_by) VALUES ($1,$2,$3,$4,$5,$6)",
			p.Tenant.String(), in.Class, in.NewClass.Name, in.NewClass.Tier, in.NewClass.Description, p.ID.String()); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return nil, fmt.Errorf("%w: a class named %q already exists", ErrConflict, in.NewClass.Name)
			}
			return nil, err
		}
	}
	ok, err := classExists(ctx, tx, in.Class)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: unknown class %q", ErrInvalid, in.Class)
	}
	var def any
	var sealed []byte
	switch in.Kind {
	case "term":
		if in.Term == nil {
			return nil, fmt.Errorf("%w: a term rule needs terms", ErrInvalid)
		}
		if len(in.Positive)+len(in.Negative) > 0 && len(in.Term.Context) == 0 {
			in.Term.Context = classify.LearnContext(in.Term.Terms, in.Positive, in.Negative)
			if in.Term.Bias == 0 {
				in.Term.Bias = classify.DefaultTermBias
			}
		}
		if err := in.Term.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		def = in.Term
	case "exact":
		var ex exactRule
		if sealed, ex, err = sealValues(ctx, tx, s.Keys, p.Tenant, id, in.Values); err != nil {
			return nil, err
		}
		def = ex
	case "suppress", "reclassify":
		f := fieldRule{Field: classify.NormalizeField(in.Field), Container: strings.ToLower(in.Container), ToClass: in.ToClass}
		if f.Field == "" && f.Container == "" {
			return nil, fmt.Errorf("%w: name a field or an object; a rule for every field would hide real findings", ErrInvalid)
		}
		if in.Kind == "suppress" {
			f.ToClass = ""
		} else if ok, err := classExists(ctx, tx, in.ToClass); err != nil {
			return nil, err
		} else if !ok || in.ToClass == in.Class {
			return nil, fmt.Errorf("%w: choose a different existing class", ErrInvalid)
		}
		def = f
	case "tier":
		if !taxonomy.Tier(in.Tier).Valid() {
			return nil, fmt.Errorf("%w: choose a tier", ErrInvalid)
		}
		def = tierRule{Tier: in.Tier}
	default:
		return nil, fmt.Errorf("%w: kind %q", ErrInvalid, in.Kind)
	}
	raw, err := json.Marshal(def)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, "INSERT INTO classifier_rules (tenant_id, id, kind, class_id, name, definition, sealed, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
		p.Tenant.String(), id.String(), in.Kind, in.Class, in.Name, raw, sealed, p.ID.String()); err != nil {
		return nil, err
	}
	if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "classifier.create", Outcome: audit.Success,
		Target: audit.Target{Type: "classifier_rule", ID: ids.Format("rul", id)}, Detail: map[string]any{"kind": in.Kind, "class": in.Class}}); err != nil {
		return nil, err
	}
	r, err := getRule(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	imp, err := s.impact(ctx, tx, r)
	if err != nil {
		return nil, err
	}
	r.Impact = imp
	doc, err := json.Marshal(imp)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, "UPDATE classifier_rules SET impact = $1 WHERE id = $2", doc, id.String())
	return r, err
}

func (s *Service) impact(ctx context.Context, tx db.Tx, r *Rule) (*Impact, error) {
	imp := &Impact{Examples: []string{}, At: time.Now().UTC().Format(time.RFC3339)}
	switch r.Kind {
	case "suppress", "reclassify":
		var f fieldRule
		if err := json.Unmarshal(r.Definition, &f); err != nil {
			return nil, err
		}
		rows, err := tx.Query(ctx, `SELECT o.path, count(*) OVER () FROM findings f JOIN objects o ON o.id = f.object_id
			WHERE f.class_id = $1 AND f.status IN ('open','confirmed') AND ($2 = '' OR f.field = $2) AND ($3 = '' OR lower(o.name) = $3) ORDER BY o.path LIMIT 5`, r.Class, f.Field, f.Container)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var p string
			if err := rows.Scan(&p, &imp.FindingsChanged); err != nil {
				return nil, err
			}
			imp.Examples = append(imp.Examples, p)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	case "tier":
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM findings WHERE class_id = $1 AND status IN ('open','confirmed')", r.Class).Scan(&imp.FindingsChanged); err != nil {
			return nil, err
		}
	}
	err := tx.QueryRow(ctx, "SELECT count(*) FROM objects WHERE removed_at IS NULL AND content_at IS NOT NULL AND content_state IN ('complete','sampled','partial','masked')").Scan(&imp.ObjectsRescan)
	return imp, err
}

// Activate makes a rule effective. Corrections and tiers apply to stored
// findings at once; every change also reaches the next scan.
func (s *Service) Activate(ctx context.Context, p *authn.Principal, id ids.UUID) (*Rule, error) {
	var out *Rule
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		r, err := getRule(ctx, tx, id)
		if err != nil {
			return err
		}
		if r.Status != "draft" {
			return fmt.Errorf("%w: only a draft can be activated", ErrConflict)
		}
		if err := s.activate(ctx, tx, p, id, r); err != nil {
			return err
		}
		if err := s.changed(ctx, tx, p.Tenant); err != nil {
			return err
		}
		out, err = getRule(ctx, tx, id)
		return err
	})
	return out, err
}

func (s *Service) activate(ctx context.Context, tx db.Tx, p *authn.Principal, id ids.UUID, r *Rule) error {
	if _, err := tx.Exec(ctx, "UPDATE classifier_rules SET status = 'active', activated_by = $1, activated_at = now() WHERE id = $2", p.ID.String(), id.String()); err != nil {
		return err
	}
	changed, err := applyToStored(ctx, tx, id, r)
	if err != nil {
		return err
	}
	return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "classifier.activate", Outcome: audit.Success,
		Target: audit.Target{Type: "classifier_rule", ID: r.ID}, Detail: map[string]any{"kind": r.Kind, "class": r.Class, "findings_changed": changed}})
}

func applyToStored(ctx context.Context, tx db.Tx, id ids.UUID, r *Rule) (int64, error) {
	var objects []string
	collect := func(query string, args ...any) (int64, error) {
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return 0, err
		}
		defer rows.Close()
		var n int64
		for rows.Next() {
			var o string
			if err := rows.Scan(&o); err != nil {
				return n, err
			}
			objects = append(objects, o)
			n++
		}
		return n, rows.Err()
	}
	var n int64
	var err error
	switch r.Kind {
	case "suppress", "reclassify":
		var f fieldRule
		if err := json.Unmarshal(r.Definition, &f); err != nil {
			return 0, err
		}
		if r.Kind == "suppress" {
			n, err = collect(`UPDATE findings f SET status = 'dismissed', status_reason = 'rule', rule_id = $1 FROM objects o
				WHERE o.id = f.object_id AND f.class_id = $2 AND f.status IN ('open','confirmed') AND ($3 = '' OR f.field = $3) AND ($4 = '' OR lower(o.name) = $4) RETURNING f.object_id::text`,
				id.String(), r.Class, f.Field, f.Container)
			break
		}
		// Reclassify copies the evidence to the new class and closes the old
		// finding, so history shows what was changed and by which rule.
		tier := string(taxonomy.TierOf(f.ToClass))
		if strings.HasPrefix(f.ToClass, taxonomy.CustomPrefix) {
			if err := tx.QueryRow(ctx, "SELECT tier FROM custom_classes WHERE class_id = $1", f.ToClass).Scan(&tier); err != nil {
				return 0, err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO findings (tenant_id, id, source_id, object_id, field, class_id, tier, confidence, occurrences, distinct_count, distinct_exact, examined, data_state, signals, contrary, detectors, locations, rule_id, first_seen_at, last_seen_at, last_scan_id)
			SELECT f.tenant_id, new_id(), f.source_id, f.object_id, f.field, $1, $2, f.confidence, f.occurrences, f.distinct_count, f.distinct_exact, f.examined, f.data_state,
				f.signals || jsonb_build_array(jsonb_build_object('kind','review','detail','reclassified by a reviewed rule','weight',0)), f.contrary, f.detectors, f.locations, $3, f.first_seen_at, f.last_seen_at, f.last_scan_id
			FROM findings f JOIN objects o ON o.id = f.object_id WHERE f.class_id = $4 AND f.status IN ('open','confirmed') AND ($5 = '' OR f.field = $5) AND ($6 = '' OR lower(o.name) = $6)
			ON CONFLICT (tenant_id, object_id, field, class_id) DO UPDATE SET status = 'open', resolved_at = NULL, rule_id = EXCLUDED.rule_id`,
			f.ToClass, tier, id.String(), r.Class, f.Field, f.Container); err != nil {
			return 0, err
		}
		n, err = collect(`UPDATE findings f SET status = 'corrected', status_reason = 'rule', rule_id = $1 FROM objects o
			WHERE o.id = f.object_id AND f.class_id = $2 AND f.status IN ('open','confirmed') AND ($3 = '' OR f.field = $3) AND ($4 = '' OR lower(o.name) = $4) RETURNING f.object_id::text`,
			id.String(), r.Class, f.Field, f.Container)
	case "tier":
		var t tierRule
		if err := json.Unmarshal(r.Definition, &t); err != nil {
			return 0, err
		}
		// Only one tier rule per class is active; a newer one replaces it.
		if _, err := tx.Exec(ctx, "UPDATE classifier_rules SET status = 'retired', retired_at = now() WHERE kind = 'tier' AND class_id = $1 AND status = 'active' AND id <> $2", r.Class, id.String()); err != nil {
			return 0, err
		}
		n, err = collect("UPDATE findings SET tier = $1 WHERE class_id = $2 AND tier <> $1 AND status IN ('open','confirmed') RETURNING object_id::text", t.Tier, r.Class)
	}
	if err != nil {
		return n, err
	}
	return n, refresh(ctx, tx, objects)
}

func refresh(ctx context.Context, tx db.Tx, objects []string) error {
	slices.Sort(objects)
	for _, o := range slices.Compact(objects) {
		u, err := ids.ParseUUID(o)
		if err != nil {
			return err
		}
		if err := inventory.RefreshTier(ctx, tx, u); err != nil {
			return err
		}
	}
	return nil
}

// Retire withdraws a rule. Findings it closed reopen, so a wrong correction is
// reversible without a new scan.
func (s *Service) Retire(ctx context.Context, p *authn.Principal, id ids.UUID) (*Rule, error) {
	var out *Rule
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		r, err := getRule(ctx, tx, id)
		if err != nil {
			return err
		}
		if r.Status == "retired" {
			return fmt.Errorf("%w: the rule is already retired", ErrConflict)
		}
		if _, err := tx.Exec(ctx, "UPDATE classifier_rules SET status = 'retired', retired_at = now() WHERE id = $1", id.String()); err != nil {
			return err
		}
		var objects []string
		rows, err := tx.Query(ctx, `UPDATE findings SET status = 'open', status_reason = 'rule_retired', rule_id = NULL WHERE rule_id = $1 AND status IN ('dismissed','corrected') RETURNING object_id::text`, id.String())
		if err != nil {
			return err
		}
		for rows.Next() {
			var o string
			if err := rows.Scan(&o); err != nil {
				rows.Close()
				return err
			}
			objects = append(objects, o)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if r.Kind == "reclassify" {
			var f fieldRule
			if err := json.Unmarshal(r.Definition, &f); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE findings SET status = 'resolved', status_reason = 'rule_retired', resolved_at = now() WHERE rule_id = $1 AND class_id = $2 AND status = 'open'", id.String(), f.ToClass); err != nil {
				return err
			}
		}
		if r.Kind == "tier" {
			def := string(taxonomy.TierOf(r.Class))
			if err := tx.QueryRow(ctx, "SELECT COALESCE((SELECT tier FROM custom_classes WHERE class_id = $1), $2)", r.Class, def).Scan(&def); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, "UPDATE findings SET tier = $1 WHERE class_id = $2 AND tier <> $1 RETURNING object_id::text", def, r.Class)
			if err != nil {
				return err
			}
			for rows.Next() {
				var o string
				if err := rows.Scan(&o); err != nil {
					rows.Close()
					return err
				}
				objects = append(objects, o)
			}
			if err := rows.Err(); err != nil {
				return err
			}
		}
		if err := refresh(ctx, tx, objects); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "classifier.retire", Outcome: audit.Success,
			Target: audit.Target{Type: "classifier_rule", ID: r.ID}, Detail: map[string]any{"kind": r.Kind, "class": r.Class}}); err != nil {
			return err
		}
		if err := s.changed(ctx, tx, p.Tenant); err != nil {
			return err
		}
		out, err = getRule(ctx, tx, id)
		return err
	})
	return out, err
}

const ruleColumns = "id::text, kind, class_id, name, definition, status, version, impact, COALESCE(created_by::text,''), created_at, COALESCE(activated_by::text,''), activated_at"

func scanRule(row interface{ Scan(...any) error }) (*Rule, error) {
	var r Rule
	var id, by, act string
	var impact []byte
	if err := row.Scan(&id, &r.Kind, &r.Class, &r.Name, &r.Definition, &r.Status, &r.Version, &impact, &by, &r.CreatedAt, &act, &r.ActivatedAt); err != nil {
		return nil, err
	}
	u, err := ids.ParseUUID(id)
	if err != nil {
		return nil, err
	}
	r.ID = ids.Format("rul", u)
	for _, x := range []struct {
		raw string
		out *string
	}{{by, &r.CreatedBy}, {act, &r.ActivatedBy}} {
		if x.raw != "" {
			if u, err = ids.ParseUUID(x.raw); err != nil {
				return nil, err
			}
			*x.out = ids.Format("usr", u)
		}
	}
	if len(impact) > 0 {
		if err := json.Unmarshal(impact, &r.Impact); err != nil {
			return nil, err
		}
	}
	r.Summary = describe(r.Kind, r.Class, r.Definition)
	return &r, nil
}

func getRule(ctx context.Context, tx db.Tx, id ids.UUID) (*Rule, error) {
	r, err := scanRule(tx.QueryRow(ctx, "SELECT "+ruleColumns+" FROM classifier_rules WHERE id = $1", id.String()))
	if db.IsNoRows(err) {
		return nil, ErrNotFound
	}
	return r, err
}

// Rules lists rules, newest first.
func (s *Service) Rules(ctx context.Context, tenant ids.UUID, status string) ([]Rule, error) {
	out := []Rule{}
	err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+ruleColumns+" FROM classifier_rules WHERE ($1 = '' OR status = $1) ORDER BY id DESC LIMIT 1000", status)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanRule(rows)
			if err != nil {
				return err
			}
			out = append(out, *r)
		}
		return rows.Err()
	})
	return out, err
}

// TestInput tries a definition without storing anything.
type TestInput struct {
	Term     classify.TermDefinition `json:"term"`
	Positive []string                `json:"positive_examples" maxItems:"200"`
	Negative []string                `json:"negative_examples" maxItems:"200"`
	Samples  []string                `json:"samples" maxItems:"50"`
}

// TestResult shows how a definition would behave.
type TestResult struct {
	Context    []classify.ContextWeight `json:"context" doc:"Proposed context words with weights"`
	Samples    []SampleResult           `json:"samples"`
	Threshold  float64                  `json:"threshold"`
	Separation string                   `json:"separation" doc:"How well the examples are told apart"`
}

// SampleResult is the result for one passage.
type SampleResult struct {
	Confidence float64           `json:"confidence"`
	Reported   bool              `json:"reported"`
	Signals    []classify.Signal `json:"signals"`
	Contrary   []classify.Signal `json:"contrary"`
}

// Test evaluates a draft term definition on examples. Nothing is stored.
func Test(in TestInput) (*TestResult, error) {
	def := in.Term
	if len(def.Context) == 0 && len(in.Positive)+len(in.Negative) > 0 {
		def.Context = classify.LearnContext(def.Terms, in.Positive, in.Negative)
	}
	if def.Bias == 0 {
		def.Bias = classify.DefaultTermBias
	}
	d, err := classify.NewTermDetector("test", "0", "custom.test", def)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	best := func(text string) SampleResult {
		r := SampleResult{Signals: []classify.Signal{}, Contrary: []classify.Signal{}}
		d.Find(&classify.Input{Text: text}, func(m classify.Match) {
			if m.Confidence > r.Confidence {
				r = SampleResult{Confidence: m.Confidence, Signals: m.Signals, Contrary: append([]classify.Signal{}, m.Contrary...)}
			}
		})
		r.Reported = r.Confidence >= classify.DefaultFloor
		return r
	}
	out := &TestResult{Context: def.Context, Threshold: classify.DefaultFloor, Samples: []SampleResult{}}
	if out.Context == nil {
		out.Context = []classify.ContextWeight{}
	}
	hit, miss := 0, 0
	for _, x := range in.Positive {
		if best(x).Reported {
			hit++
		}
	}
	for _, x := range in.Negative {
		if !best(x).Reported {
			miss++
		}
	}
	if len(in.Positive)+len(in.Negative) > 0 {
		out.Separation = fmt.Sprintf("%d of %d sensitive and %d of %d harmless examples are handled as intended. These examples also shaped the weights, so check with passages of your own.", hit, len(in.Positive), miss, len(in.Negative))
	}
	for _, x := range in.Samples {
		out.Samples = append(out.Samples, best(x))
	}
	return out, nil
}

type body[T any] struct{ Body T }

// Register adds the classification operations to the API.
func (s *Service) Register(a *api.API) {
	const tag = "Classification"
	api.Register(a, api.Op{ID: "list-classes", Method: http.MethodGet, Path: "/api/v1/classes", Tag: tag, Permission: authz.InventoryRead, Scoped: true, Summary: "List data classes with your sensitivity tiers"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Class]], error) {
			cs, err := s.Classes(ctx, p.Tenant)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Class]]{api.PageOf(cs, 5000, func(Class) string { return "" })}, nil
		})
	type listIn struct {
		Status string `query:"status" enum:"draft,active,retired,"`
	}
	api.Register(a, api.Op{ID: "list-classifier-rules", Method: http.MethodGet, Path: "/api/v1/classifier-rules", Tag: tag, Permission: authz.InventoryRead, Summary: "List customer classification rules"},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*body[api.Page[Rule]], error) {
			rs, err := s.Rules(ctx, p.Tenant, in.Status)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Rule]]{api.PageOf(rs, 5000, func(Rule) string { return "" })}, nil
		})
	api.Register(a, api.Op{ID: "create-classifier-rule", Method: http.MethodPost, Path: "/api/v1/classifier-rules", Tag: tag, Permission: authz.ClassifiersManage, Status: http.StatusCreated, MaxBody: 16 << 20,
		Summary: "Draft a classification rule and see its impact"},
		func(ctx context.Context, p *authn.Principal, in *struct{ Body RuleInput }) (*body[Rule], error) {
			r, err := s.CreateRule(ctx, p, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Rule]{*r}, nil
		})
	api.Register(a, api.Op{ID: "test-classifier-rule", Method: http.MethodPost, Path: "/api/v1/classifier-rules/test", Tag: tag, Permission: authz.ClassifiersManage,
		Summary: "Try a term definition on example passages without storing them"},
		func(_ context.Context, _ *authn.Principal, in *struct{ Body TestInput }) (*body[TestResult], error) {
			r, err := Test(in.Body)
			if err != nil {
				return nil, err
			}
			return &body[TestResult]{*r}, nil
		})
	act := func(id, path, summary string, do func(context.Context, *authn.Principal, ids.UUID) (*Rule, error)) {
		api.Register(a, api.Op{ID: id, Method: http.MethodPost, Path: "/api/v1/classifier-rules/{id}/" + path, Tag: tag, Permission: authz.ClassifiersManage, Summary: summary},
			func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Rule], error) {
				u, err := ids.Parse("rul", in.ID)
				if err != nil {
					return nil, err
				}
				r, err := do(ctx, p, u)
				if err != nil {
					return nil, err
				}
				return &body[Rule]{*r}, nil
			})
	}
	act("activate-classifier-rule", "activate", "Activate a drafted rule", s.Activate)
	act("retire-classifier-rule", "retire", "Withdraw a rule and reopen what it closed", s.Retire)
}
