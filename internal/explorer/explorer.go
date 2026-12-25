// Package explorer answers questions about the inventory: what exists, what it
// contains, how well it was inspected and what needs attention.
package explorer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

// Errors mapped to API answers.
var (
	ErrNotFound = errors.New("explorer: not found or outside your scope")
	ErrConflict = errors.New("explorer: conflict")
	ErrInvalid  = errors.New("explorer: invalid input")
)

func init() {
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrConflict, http.StatusConflict, "conflict")
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
}

// Service answers inventory questions.
type Service struct {
	DB          *db.DB
	Classifiers *classifiers.Service
	Attention   []AttentionSource
}

// Object is one inventory entry in a list.
type Object struct {
	ID            string        `json:"id"`
	SourceID      string        `json:"source_id"`
	SourceName    string        `json:"source_name"`
	Kind          string        `json:"kind"`
	Name          string        `json:"name"`
	Path          string        `json:"path"`
	Namespace     string        `json:"namespace"`
	SizeBytes     int64         `json:"size_bytes"`
	Rows          *int64        `json:"rows,omitempty" doc:"Estimated by the source"`
	State         string        `json:"state"`
	StateNote     string        `json:"state_note,omitempty"`
	Inspection    string        `json:"inspection" doc:"complete, sampled, partial, masked, not_inspected, denied, unsupported, encrypted, corrupt, throttled, failed, empty or not_applicable"`
	Reason        string        `json:"reason,omitempty"`
	Stale         bool          `json:"stale" doc:"The object changed after the last inspection"`
	Tier          string        `json:"tier" doc:"Most sensitive class found, or empty"`
	Classes       []ClassHit    `json:"classes"`
	OwnerRef      string        `json:"provider_owner,omitempty"`
	Owner         *StewardBrief `json:"owner,omitempty"`
	Modified      *time.Time    `json:"modified,omitempty"`
	FirstSeen     time.Time     `json:"first_seen"`
	LastSeen      time.Time     `json:"last_seen"`
	MissingSince  *time.Time    `json:"missing_since,omitempty"`
	RemovedAt     *time.Time    `json:"removed_at,omitempty"`
	RemovedReason string        `json:"removed_reason,omitempty"`
}

// ClassHit is one class in an object.
type ClassHit struct {
	Class       string  `json:"class"`
	Tier        string  `json:"tier"`
	Confidence  float64 `json:"confidence"`
	Occurrences int64   `json:"occurrences"`
	Status      string  `json:"status"`
}

// StewardBrief names a person responsible for an object.
type StewardBrief struct {
	UserID string `json:"user_id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Via    string `json:"via" doc:"object or source"`
}

// ObjectDetail adds everything known about one object.
type ObjectDetail struct {
	Object
	Parent       *Ref               `json:"parent,omitempty"`
	Columns      []connector.Column `json:"columns"`
	Protection   map[string]string  `json:"protection"`
	Attributes   map[string]string  `json:"attributes"`
	Inspected    json.RawMessage    `json:"inspected" doc:"What the last inspection read, with method and limits"`
	InspectedAt  *time.Time         `json:"inspected_at,omitempty"`
	Findings     []Finding          `json:"findings"`
	Copies       []Ref              `json:"copies" doc:"Objects with identical content"`
	SimilarTo    []Similar          `json:"similar" doc:"Objects that share most of their text"`
	Children     int64              `json:"children"`
	ReadersKnown int64              `json:"direct_readers" doc:"Principals with a direct or inherited read grant recorded on this object"`
}

// Ref points to another object.
type Ref struct {
	ID         string `json:"id"`
	Path       string `json:"path"`
	SourceName string `json:"source_name"`
	SourceID   string `json:"source_id"`
	Tier       string `json:"tier"`
}

// Similar is a likely copy with changes.
type Similar struct {
	Ref
	Similarity float64 `json:"similarity" doc:"Estimated share of common text, 0 to 1"`
}

// Finding is one class in one field of one object.
type Finding struct {
	ID            string              `json:"id"`
	ObjectID      string              `json:"object_id"`
	ObjectPath    string              `json:"object_path"`
	SourceID      string              `json:"source_id"`
	SourceName    string              `json:"source_name"`
	Field         string              `json:"field"`
	Class         string              `json:"class"`
	Tier          string              `json:"tier"`
	Confidence    float64             `json:"confidence"`
	Occurrences   int64               `json:"occurrences"`
	Distinct      *int64              `json:"distinct,omitempty"`
	DistinctExact bool                `json:"distinct_exact"`
	Examined      int64               `json:"examined"`
	Inspection    string              `json:"inspection"`
	DataState     string              `json:"data_state" doc:"production, test, masked, tokenized, anonymized, unattributed or unknown"`
	Signals       []classify.Signal   `json:"signals"`
	Contrary      []classify.Signal   `json:"contrary"`
	Detectors     []string            `json:"detectors"`
	Locations     []classify.Location `json:"locations"`
	Status        string              `json:"status" enum:"open,confirmed,dismissed,corrected,resolved"`
	StatusReason  string              `json:"status_reason,omitempty"`
	RuleID        string              `json:"rule_id,omitempty"`
	FirstSeen     time.Time           `json:"first_seen"`
	LastSeen      time.Time           `json:"last_seen"`
	Explanation   string              `json:"explanation"`
	Reviews       []Review            `json:"reviews,omitempty"`
}

// Review is one human judgement.
type Review struct {
	ID      string    `json:"id"`
	By      string    `json:"by"`
	ByName  string    `json:"by_name"`
	Action  string    `json:"action"`
	ToClass string    `json:"to_class,omitempty"`
	ApplyTo string    `json:"apply_to"`
	Reason  string    `json:"reason"`
	At      time.Time `json:"at"`
	RuleID  string    `json:"rule_id,omitempty"`
}

// visible is the row filter for a permission; the arguments start at $1.
const visible = "($1 OR %[1]s.source_id = ANY($2::uuid[]) OR %[1]s.source_id IN (SELECT id FROM sources WHERE site_id = ANY($3::uuid[])))"

func scopeArgs(p *authn.Principal) []any {
	all, sources, sites := p.Access.Filter(authz.InventoryRead)
	return []any{all, sources, sites}
}

// ObjectFilter selects objects.
type ObjectFilter struct {
	Source     ids.UUID
	Parent     ids.UUID
	Kind       string
	Tier       string // exact tier or "sensitive" for confidential and above
	Class      string // class or class prefix
	Inspection string
	Unowned    bool
	Stale      bool
	Removed    bool
	Query      string
	After      ids.UUID
	Limit      int
}

const objectColumns = `o.id::text, o.source_id::text, s.name, o.kind, o.name, o.path, o.namespace, o.size_bytes, o.row_estimate, o.state, o.state_note, o.content_state, o.content_reason,
	COALESCE(o.content_at IS NOT NULL AND (o.content_revision <> o.revision OR o.source_modified > o.content_at), false), o.max_tier, o.owner_ref, o.source_modified,
	o.first_seen_at, o.last_seen_at, o.missing_since, o.removed_at, o.removed_reason,
	(SELECT COALESCE(jsonb_agg(jsonb_build_object('class', f.class_id, 'tier', f.tier, 'confidence', f.confidence, 'occurrences', f.occurrences, 'status', f.status) ORDER BY f.confidence DESC), '[]')
		FROM (SELECT DISTINCT ON (class_id) class_id, tier, confidence, occurrences, status FROM findings WHERE object_id = o.id AND status IN ('open','confirmed') ORDER BY class_id, confidence DESC LIMIT 20) f),
	(SELECT jsonb_build_object('user', w.user_id, 'name', u.display_name, 'status', w.status, 'via', w.target_type) FROM stewardships w JOIN users u ON u.id = w.user_id
		WHERE w.role = 'owner' AND (w.id = o.owner_steward OR w.status IN ('proposed','accepted') AND (w.target_type = 'object' AND w.target_id = o.id OR w.target_type = 'source' AND w.target_id = o.source_id))
		ORDER BY (w.status = 'accepted') DESC, (w.target_type = 'object') DESC LIMIT 1)`

func scanObject(row interface{ Scan(...any) error }) (*Object, error) {
	var o Object
	var id, src string
	var classes, owner []byte
	if err := row.Scan(&id, &src, &o.SourceName, &o.Kind, &o.Name, &o.Path, &o.Namespace, &o.SizeBytes, &o.Rows, &o.State, &o.StateNote, &o.Inspection, &o.Reason,
		&o.Stale, &o.Tier, &o.OwnerRef, &o.Modified, &o.FirstSeen, &o.LastSeen, &o.MissingSince, &o.RemovedAt, &o.RemovedReason, &classes, &owner); err != nil {
		return nil, err
	}
	var err error
	if o.ID, err = format("obj", id); err != nil {
		return nil, err
	}
	if o.SourceID, err = format("src", src); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(classes, &o.Classes); err != nil {
		return nil, err
	}
	if len(owner) > 0 {
		var w struct{ User, Name, Status, Via string }
		if err := json.Unmarshal(owner, &w); err != nil {
			return nil, err
		}
		uid, err := format("usr", w.User)
		if err != nil {
			return nil, err
		}
		o.Owner = &StewardBrief{UserID: uid, Name: w.Name, Status: w.Status, Via: w.Via}
	}
	return &o, nil
}

func format(prefix, uuid string) (string, error) {
	u, err := ids.ParseUUID(uuid)
	if err != nil {
		return "", err
	}
	return ids.Format(prefix, u), nil
}

// searchMost bounds the matches of a search that are listed by their
// identifiers. A text that more objects hold is common enough for the list to
// meet its next page soon.
const searchMost = 5000

// found returns the objects whose path holds the text, or nil when the index
// cannot narrow the list: no text, a short one, or one in very many paths.
func found(ctx context.Context, tx db.Tx, text string) ([]string, error) {
	text = strings.TrimSpace(text)
	if utf8.RuneCountInString(text) < 3 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, "SELECT x::text FROM datactl.search_objects($1, $2) x", text, searchMost+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	if len(out) > searchMost {
		out = nil
	}
	return out, rows.Err()
}

// Objects lists inventory entries, newest first.
func (s *Service) Objects(ctx context.Context, p *authn.Principal, f ObjectFilter) ([]Object, error) {
	var out []Object
	args := append(scopeArgs(p), nilText(f.Source), nilText(f.Parent), f.Kind, f.Tier, f.Class, f.Class+".", f.Inspection, f.Unowned, f.Stale, f.Removed, likePattern(f.Query), nilText(f.After), f.Limit)
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		matches, err := found(ctx, tx, f.Query)
		if err != nil {
			return err
		}
		sql := "SELECT " + objectColumns + " FROM objects o JOIN sources s ON s.id = o.source_id WHERE " + fmt.Sprintf(visible, "o") + `
			AND ($4::uuid IS NULL OR o.source_id = $4) AND ($5::uuid IS NULL OR o.parent_id = $5) AND ($6 = '' OR o.kind = $6)
			AND ($7 = '' OR o.max_tier = $7 OR $7 = 'sensitive' AND o.max_tier IN ('confidential','restricted'))
			AND ($8 = '' OR EXISTS (SELECT 1 FROM findings x WHERE x.object_id = o.id AND x.status IN ('open','confirmed') AND (x.class_id = $8 OR starts_with(x.class_id, $9))))
			AND ($10 = '' OR o.content_state = $10)
			AND (NOT $11 OR o.max_tier IN ('confidential','restricted') AND ` + inventory.Unowned("o") + `)
			AND (NOT $12 OR o.content_at IS NOT NULL AND (o.content_revision <> o.revision OR o.source_modified > o.content_at))
			AND ($13 OR o.removed_at IS NULL) AND ($14 = '' OR lower(o.path) LIKE $14)
			AND ($15::uuid IS NULL OR o.id < $15)
`
		with := args
		if matches != nil {
			// The condition on the path stays: it decides, and the list of
			// identifiers only says where to look.
			sql += " AND o.id = ANY($17::uuid[])"
			with = append(slices.Clone(args), matches)
		}
		rows, err := tx.Query(ctx, sql+" ORDER BY o.id DESC LIMIT $16", with...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			o, err := scanObject(rows)
			if err != nil {
				return err
			}
			out = append(out, *o)
		}
		return rows.Err()
	})
	return out, err
}

// Object returns everything known about one object.
func (s *Service) Object(ctx context.Context, p *authn.Principal, id ids.UUID) (*ObjectDetail, error) {
	var out *ObjectDetail
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		args := append(scopeArgs(p), id.String())
		o, err := scanObject(tx.QueryRow(ctx, "SELECT "+objectColumns+" FROM objects o JOIN sources s ON s.id = o.source_id WHERE "+fmt.Sprintf(visible, "o")+" AND o.id = $4", args...))
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		d := &ObjectDetail{Object: *o, Columns: []connector.Column{}, Findings: []Finding{}, Copies: []Ref{}, SimilarTo: []Similar{}}
		var cols, prot, attrs, detail []byte
		var parent *string
		if err := tx.QueryRow(ctx, `SELECT columns, protection, attributes, content_detail, content_at, parent_id::text,
			(SELECT count(*) FROM objects c WHERE c.parent_id = o.id AND c.removed_at IS NULL),
			(SELECT count(DISTINCT g.principal_id) FROM grants g WHERE g.object_id = o.id AND g.ended_at IS NULL AND g.effect = 'allow' AND 'read' = ANY(g.actions))
			FROM objects o WHERE o.id = $1`, id.String()).Scan(&cols, &prot, &attrs, &detail, &d.InspectedAt, &parent, &d.Children, &d.ReadersKnown); err != nil {
			return err
		}
		d.Inspected = detail
		for _, x := range []struct {
			raw []byte
			out any
		}{{cols, &d.Columns}, {prot, &d.Protection}, {attrs, &d.Attributes}} {
			if len(x.raw) > 0 && string(x.raw) != "null" {
				if err := json.Unmarshal(x.raw, x.out); err != nil {
					return err
				}
			}
		}
		if parent != nil {
			refs, err := refs(ctx, tx, p, "o.id = $4", *parent)
			if err != nil {
				return err
			}
			if len(refs) == 1 {
				d.Parent = &refs[0]
			}
		}
		if d.Findings, err = findings(ctx, tx, p, FindingFilter{Object: id, Limit: 500}); err != nil {
			return err
		}
		if d.Copies, err = refs(ctx, tx, p, `o.removed_at IS NULL AND o.id <> $4::uuid AND o.id IN (SELECT b.object_id FROM object_fingerprints a JOIN object_fingerprints b ON b.kind = 'exact' AND b.value = a.value WHERE a.kind = 'exact' AND a.object_id = $4::uuid)`, id.String()); err != nil {
			return err
		}
		if d.SimilarTo, err = similar(ctx, tx, p, id); err != nil {
			return err
		}
		out = d
		return nil
	})
	return out, err
}

func refs(ctx context.Context, tx db.Tx, p *authn.Principal, cond, arg string) ([]Ref, error) {
	rows, err := tx.Query(ctx, "SELECT o.id::text, o.path, s.name, s.id::text, o.max_tier FROM objects o JOIN sources s ON s.id = o.source_id WHERE "+fmt.Sprintf(visible, "o")+" AND "+cond+" ORDER BY o.path LIMIT 100", append(scopeArgs(p), arg)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ref{}
	for rows.Next() {
		var r Ref
		var id, src string
		if err := rows.Scan(&id, &r.Path, &r.SourceName, &src, &r.Tier); err != nil {
			return nil, err
		}
		if r.ID, err = format("obj", id); err != nil {
			return nil, err
		}
		if r.SourceID, err = format("src", src); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// similar finds objects that share similarity bands. With 16 bands of 4 hashes
// the shared share of bands b estimates the text overlap as b^(1/4).
func similar(ctx context.Context, tx db.Tx, p *authn.Principal, id ids.UUID) ([]Similar, error) {
	rows, err := tx.Query(ctx, `SELECT o.id::text, o.path, s.name, s.id::text, o.max_tier, power(m.n / 16.0, 0.25)
		FROM (SELECT b.object_id, count(*)::float8 AS n FROM object_fingerprints a JOIN object_fingerprints b ON b.kind = 'similar' AND b.value = a.value AND b.object_id <> a.object_id
			WHERE a.kind = 'similar' AND a.object_id = $4 GROUP BY b.object_id) m
		JOIN objects o ON o.id = m.object_id JOIN sources s ON s.id = o.source_id
		WHERE `+fmt.Sprintf(visible, "o")+` AND o.removed_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM object_fingerprints a JOIN object_fingerprints b ON b.kind = 'exact' AND b.value = a.value WHERE a.kind = 'exact' AND a.object_id = $4 AND b.object_id = o.id)
		ORDER BY m.n DESC, o.path LIMIT 50`, append(scopeArgs(p), id.String())...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Similar{}
	for rows.Next() {
		var r Similar
		var oid, src string
		if err := rows.Scan(&oid, &r.Path, &r.SourceName, &src, &r.Tier, &r.Similarity); err != nil {
			return nil, err
		}
		if r.ID, err = format("obj", oid); err != nil {
			return nil, err
		}
		if r.SourceID, err = format("src", src); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FindingFilter selects findings.
type FindingFilter struct {
	Object        ids.UUID
	Source        ids.UUID
	Class         string
	Tier          string
	Status        string // empty means open and confirmed
	MinConfidence float64
	After         ids.UUID
	Limit         int
}

const findingColumns = `f.id::text, f.object_id::text, o.path, f.source_id::text, s.name, f.field, f.class_id, f.tier, f.confidence::float8, f.occurrences, f.distinct_count, f.distinct_exact, f.examined, o.content_state, f.data_state,
	f.signals, f.contrary, f.detectors, f.locations, f.status, f.status_reason, COALESCE(f.rule_id::text, ''), f.first_seen_at, f.last_seen_at`

func findings(ctx context.Context, tx db.Tx, p *authn.Principal, f FindingFilter) ([]Finding, error) {
	args := append(scopeArgs(p), nilText(f.Object), nilText(f.Source), f.Class, f.Class+".", f.Tier, f.Status, f.MinConfidence, nilText(f.After), f.Limit)
	order := "f.id DESC"
	if !f.Object.IsNil() {
		order = "array_position(ARRAY['restricted','confidential','internal','public'], f.tier), f.confidence DESC, f.field"
	}
	rows, err := tx.Query(ctx, "SELECT "+findingColumns+" FROM findings f JOIN objects o ON o.id = f.object_id JOIN sources s ON s.id = f.source_id WHERE "+fmt.Sprintf(visible, "f")+`
		AND ($4::uuid IS NULL OR f.object_id = $4) AND ($5::uuid IS NULL OR f.source_id = $5)
		AND ($6 = '' OR f.class_id = $6 OR starts_with(f.class_id, $7)) AND ($8 = '' OR f.tier = $8)
		AND ($9 = '' AND (f.status IN ('open','confirmed') OR $4 IS NOT NULL) OR f.status = $9) AND f.confidence >= $10
		AND ($11::uuid IS NULL OR f.id < $11) AND ($4 IS NOT NULL OR o.removed_at IS NULL)
		ORDER BY `+order+" LIMIT $12", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Finding{}
	for rows.Next() {
		x, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

func scanFinding(row interface{ Scan(...any) error }) (*Finding, error) {
	var x Finding
	var id, obj, src, rule string
	var signals, contrary, dets, locs []byte
	if err := row.Scan(&id, &obj, &x.ObjectPath, &src, &x.SourceName, &x.Field, &x.Class, &x.Tier, &x.Confidence, &x.Occurrences, &x.Distinct, &x.DistinctExact, &x.Examined, &x.Inspection, &x.DataState,
		&signals, &contrary, &dets, &locs, &x.Status, &x.StatusReason, &rule, &x.FirstSeen, &x.LastSeen); err != nil {
		return nil, err
	}
	var err error
	for _, f := range []struct {
		prefix, raw string
		out         *string
	}{{"fnd", id, &x.ID}, {"obj", obj, &x.ObjectID}, {"src", src, &x.SourceID}, {"rul", rule, &x.RuleID}} {
		if f.raw == "" {
			continue
		}
		if *f.out, err = format(f.prefix, f.raw); err != nil {
			return nil, err
		}
	}
	for _, d := range []struct {
		raw []byte
		out any
	}{{signals, &x.Signals}, {contrary, &x.Contrary}, {dets, &x.Detectors}, {locs, &x.Locations}} {
		if err := json.Unmarshal(d.raw, d.out); err != nil {
			return nil, err
		}
	}
	x.Explanation = Explain(x)
	return &x, nil
}

// Explain states in one paragraph what was found and how sure it is, without
// quoting a value.
func Explain(f Finding) string {
	name := f.Class
	if c, ok := taxonomy.Lookup(f.Class); ok {
		name = c.Name
	}
	var b strings.Builder
	place := "this object"
	if f.Field != "" {
		place = "the field " + f.Field
	}
	fmt.Fprintf(&b, "%s in %s", name, place)
	switch {
	case f.Examined > 1 && f.Field != "":
		fmt.Fprintf(&b, ": %d matches in %d inspected values", f.Occurrences, f.Examined)
	case f.Occurrences > 1:
		fmt.Fprintf(&b, ": %d matches", f.Occurrences)
	}
	if f.Distinct != nil && *f.Distinct > 0 && *f.Distinct != f.Occurrences {
		about := "about "
		if f.DistinctExact {
			about = ""
		}
		fmt.Fprintf(&b, ", %s%d different", about, *f.Distinct)
	}
	b.WriteString(". ")
	switch {
	case f.Confidence >= 0.9:
		b.WriteString("The evidence is strong")
	case f.Confidence >= 0.7:
		b.WriteString("The evidence is good")
	default:
		b.WriteString("The evidence is limited, so a person should confirm it")
	}
	if len(f.Signals) > 0 {
		b.WriteString(": " + strings.ToLower(f.Signals[0].Detail[:1]) + f.Signals[0].Detail[1:])
	}
	b.WriteString(".")
	switch f.DataState {
	case "test":
		b.WriteString(" The values look like published test data.")
	case "masked":
		b.WriteString(" The values are partly masked.")
	case "tokenized":
		b.WriteString(" The values look like tokens that stand for the original.")
	case "unattributed":
		b.WriteString(" The text gives these contact points to an organisation, or ties them to nobody, so they do not raise the level of the object.")
	}
	switch f.Inspection {
	case "sampled":
		b.WriteString(" Only a sample was inspected, so there may be more.")
	case "partial":
		b.WriteString(" Part of the object could not be read, so there may be more.")
	case "masked":
		b.WriteString(" Some columns are masked at the source and were not looked at, so there may be more.")
	}
	return b.String()
}

// Findings lists findings, newest first.
func (s *Service) Findings(ctx context.Context, p *authn.Principal, f FindingFilter) ([]Finding, error) {
	var out []Finding
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = findings(ctx, tx, p, f)
		return err
	})
	return out, err
}

// Finding returns one finding with its reviews.
func (s *Service) Finding(ctx context.Context, p *authn.Principal, id ids.UUID) (*Finding, error) {
	var out *Finding
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = s.finding(ctx, tx, p, id)
		return err
	})
	return out, err
}

func (s *Service) finding(ctx context.Context, tx db.Tx, p *authn.Principal, id ids.UUID) (*Finding, error) {
	f, err := scanFinding(tx.QueryRow(ctx, "SELECT "+findingColumns+" FROM findings f JOIN objects o ON o.id = f.object_id JOIN sources s ON s.id = f.source_id WHERE "+fmt.Sprintf(visible, "f")+" AND f.id = $4",
		append(scopeArgs(p), id.String())...))
	if db.IsNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT r.id::text, r.actor_id::text, COALESCE(u.display_name,'former user'), r.action, r.to_class, r.apply_to, r.reason, r.at, COALESCE(r.rule_id::text,'')
		FROM finding_reviews r LEFT JOIN users u ON u.id = r.actor_id WHERE r.finding_id = $1 ORDER BY r.at, r.id`, id.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	f.Reviews = []Review{}
	for rows.Next() {
		var r Review
		var rid, by, rule string
		if err := rows.Scan(&rid, &by, &r.ByName, &r.Action, &r.ToClass, &r.ApplyTo, &r.Reason, &r.At, &rule); err != nil {
			return nil, err
		}
		if r.ID, err = format("rev", rid); err != nil {
			return nil, err
		}
		if r.By, err = format("usr", by); err != nil {
			return nil, err
		}
		if rule != "" {
			if r.RuleID, err = format("rul", rule); err != nil {
				return nil, err
			}
		}
		f.Reviews = append(f.Reviews, r)
	}
	return f, rows.Err()
}

// ReviewInput is a judgement on a finding.
type ReviewInput struct {
	Action  string `json:"action" enum:"confirm,dismiss,correct,appeal,reopen"`
	ToClass string `json:"to_class,omitempty" maxLength:"96" doc:"Required for correct"`
	ApplyTo string `json:"apply_to" enum:"finding,field_name,source_field" default:"finding" doc:"finding changes only this one; field_name drafts a rule for every field with this name; source_field limits the rule to objects with this name"`
	Reason  string `json:"reason" minLength:"3" maxLength:"500"`
}

// Review records a judgement. A judgement for more than one finding drafts a
// classification rule with its measured impact; a person with the classifier
// permission activates it.
func (s *Service) Review(ctx context.Context, p *authn.Principal, id ids.UUID, in ReviewInput) (*Finding, *classifiers.Rule, error) {
	var out *Finding
	var rule *classifiers.Rule
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		f, err := s.finding(ctx, tx, p, id)
		if err != nil {
			return err
		}
		obj, err := ids.Parse("obj", f.ObjectID)
		if err != nil {
			return err
		}
		src, err := ids.Parse("src", f.SourceID)
		if err != nil {
			return err
		}
		var site *string
		var objectName string
		if err := tx.QueryRow(ctx, "SELECT s.site_id::text, o.name FROM objects o JOIN sources s ON s.id = o.source_id WHERE o.id = $1", obj.String()).Scan(&site, &objectName); err != nil {
			return err
		}
		var siteID ids.UUID
		if site != nil {
			if siteID, err = ids.ParseUUID(*site); err != nil {
				return err
			}
		}
		if !p.Access.CanOn(authz.FindingsReview, src, siteID) {
			return ErrNotFound
		}
		status := map[string]string{"confirm": "confirmed", "dismiss": "dismissed", "correct": "corrected", "reopen": "open", "appeal": f.Status}[in.Action]
		if in.Action == "correct" {
			if in.ToClass == "" || in.ToClass == f.Class {
				return fmt.Errorf("%w: choose the right class", ErrInvalid)
			}
		} else {
			in.ToClass = ""
		}
		if in.Action == "reopen" && f.Status == "open" {
			return fmt.Errorf("%w: the finding is already open", ErrConflict)
		}
		if in.ApplyTo == "" || in.Action != "dismiss" && in.Action != "correct" {
			in.ApplyTo = "finding"
		}
		var ruleID *string
		if in.ApplyTo != "finding" {
			if f.Field == "" {
				return fmt.Errorf("%w: only findings in a named field can become a rule", ErrInvalid)
			}
			ri := classifiers.RuleInput{Kind: "suppress", Class: f.Class, Name: clip("From review: "+in.Reason, 200), Field: f.Field, ToClass: in.ToClass}
			if in.Action == "correct" {
				ri.Kind = "reclassify"
			}
			if in.ApplyTo == "source_field" {
				ri.Container = objectName
			}
			if rule, err = s.Classifiers.CreateRuleTx(ctx, tx, p, ri); err != nil {
				return err
			}
			u, err := ids.Parse("rul", rule.ID)
			if err != nil {
				return err
			}
			t := u.String()
			ruleID = &t
		}
		rid := ids.New()
		if _, err := tx.Exec(ctx, "INSERT INTO finding_reviews (tenant_id, id, finding_id, actor_id, action, to_class, apply_to, reason, rule_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
			p.Tenant.String(), rid.String(), id.String(), p.ID.String(), in.Action, in.ToClass, in.ApplyTo, in.Reason, ruleID); err != nil {
			return err
		}
		if in.Action == "correct" {
			if err := s.Classifiers.CopyFinding(ctx, tx, id, in.ToClass); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE findings SET status = $1, status_reason = 'review', resolved_at = NULL WHERE id = $2", status, id.String()); err != nil {
			return err
		}
		if err := inventory.RefreshTier(ctx, tx, obj); err != nil {
			return err
		}
		detail := map[string]any{"action": in.Action, "class": f.Class, "apply_to": in.ApplyTo}
		if in.ToClass != "" {
			detail["to_class"] = in.ToClass
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "finding.review", Outcome: audit.Success,
			Target: audit.Target{Type: "finding", ID: f.ID}, RequestID: api.RequestID(ctx), Detail: detail}); err != nil {
			return err
		}
		out, err = s.finding(ctx, tx, p, id)
		return err
	})
	return out, rule, err
}

func nilText(u ids.UUID) *string {
	if u.IsNil() {
		return nil
	}
	t := u.String()
	return &t
}

func likePattern(q string) string {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return ""
	}
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q) + "%"
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
