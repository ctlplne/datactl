// Package ai keeps the inventory of AI systems: which applications, agents,
// models, tool servers, stores and datasets run, how datactl knows, who
// answers for them, what they can reach and what changed. What a person
// declared, what was observed and what was inferred stay apart, and where two
// of them disagree both stay visible. Nothing here changes anything outside
// datactl, and discovery never calls a tool.
package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/secretref"
)

// Errors mapped to API answers.
var (
	ErrInvalid   = errors.New("ai: invalid request")
	ErrNotFound  = errors.New("ai: not found")
	ErrState     = errors.New("ai: not possible in this state")
	ErrChanged   = errors.New("ai: it changed after you looked at it; look again")
	ErrConflict  = errors.New("ai: conflict")
	ErrForbidden = errors.New("ai: you may not do this")
)

func init() {
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrState, http.StatusConflict, "wrong_state")
	api.MapError(ErrChanged, http.StatusConflict, "changed")
	api.MapError(ErrConflict, http.StatusConflict, "conflict")
	api.MapError(ErrForbidden, http.StatusForbidden, "forbidden")
}

func rawJSON(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return json.RawMessage(b)
}

// Kinds of entries.
var Kinds = []string{"application", "assistant", "agent", "model", "model_runtime", "model_gateway", "mcp_server", "mcp_tool", "mcp_resource", "mcp_prompt",
	"vector_store", "retrieval_index", "knowledge_source", "training_dataset", "evaluation_dataset", "framework", "model_file"}

// Statuses of the review of an entry.
var Statuses = []string{"discovered", "under_review", "approved", "restricted", "prohibited", "retired"}

var tiers = []string{"public", "internal", "confidential", "restricted"}

// Bases of a fact.
const (
	Declared = "declared"
	Observed = "observed"
	Inferred = "inferred"
)

// Service keeps the inventory.
type Service struct {
	DB   *db.DB
	Exec *scan.Executor // reads files sources
	Log  *slog.Logger
	// Secrets says where the credential of a discovery source may come from.
	Secrets secretref.Place
	// Engine finds secrets in what discovery reads, so that no value is kept.
	Engine func(ctx context.Context, tenant ids.UUID) (*classify.Engine, error)
	// Published reissues the gateway bundles after an approved definition changed.
	Published func(ctx context.Context, tx db.Tx, tenant ids.UUID) error
	// Reconsider has the case rules look again.
	Reconsider func(ctx context.Context, tx db.Tx, tenant ids.UUID) error
	Observe    netx.Observer
	// Timeout bounds one discovery run.
	Timeout time.Duration
	Now     func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

// emit records a change in the outbox of the transaction that made it.
func (s *Service) emit(ctx context.Context, tx db.Tx, tenant ids.UUID, topic, subject string, payload map[string]any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "INSERT INTO outbox (tenant_id, id, topic, subject, payload) VALUES ($1,$2,$3,$4,$5)", tenant.String(), ids.New().String(), topic, subject, raw)
	return err
}

// record writes the audit event and the outbox entry of one change.
func (s *Service) record(ctx context.Context, tx db.Tx, tenant ids.UUID, actor audit.Actor, action, targetType, targetID string, detail map[string]any) error {
	if err := s.emit(ctx, tx, tenant, action, targetID, detail); err != nil {
		return err
	}
	return audit.Append(ctx, tx, tenant, audit.Event{Actor: actor, Action: action, Outcome: audit.Success, Target: audit.Target{Type: targetType, ID: targetID}, Detail: detail})
}

func (s *Service) lockTenant(ctx context.Context, tx db.Tx, tenant ids.UUID) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('ai/' || $1, 0))", tenant.String())
	return err
}

func (s *Service) reconsider(ctx context.Context, tx db.Tx, tenant ids.UUID) error {
	if s.Reconsider == nil {
		return nil
	}
	return s.Reconsider(ctx, tx, tenant)
}

func (s *Service) publish(ctx context.Context, tx db.Tx, tenant ids.UUID) error {
	if s.Published == nil {
		return nil
	}
	return s.Published(ctx, tx, tenant)
}

// clean makes text from outside safe to keep and show: bounded, without
// control characters. It is still untrusted.
func clean(s string, max int) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
	if len(s) > max {
		n := max
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n]
	}
	return s
}

func fold(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, name)
}

// Asset is one entry of the inventory.
type Asset struct {
	ID            string     `json:"id"`
	Kind          string     `json:"kind"`
	Name          string     `json:"name" doc:"From outside unless a person declared it; show it as untrusted text"`
	Description   string     `json:"description,omitempty" doc:"Untrusted text"`
	Parent        string     `json:"parent_id,omitempty"`
	ServiceID     string     `json:"service_id,omitempty"`
	Purpose       string     `json:"purpose,omitempty"`
	Environment   string     `json:"environment" enum:"production,test,development,unknown"`
	Status        string     `json:"status" enum:"discovered,under_review,approved,restricted,prohibited,retired"`
	StatusNote    string     `json:"status_note,omitempty"`
	StatusBy      string     `json:"status_by,omitempty"`
	StatusAt      *time.Time `json:"status_at,omitempty"`
	ApprovedTiers []string   `json:"approved_tiers"`
	Destinations  []string   `json:"approved_destinations"`
	Digest        string     `json:"digest,omitempty" doc:"Of the definition or the model version as last observed"`
	Approved      string     `json:"approved_digest,omitempty"`
	Declared      bool       `json:"declared"`
	FirstSeen     *time.Time `json:"first_seen_at,omitempty" doc:"Absent for an entry that was declared and never observed"`
	LastSeen      *time.Time `json:"last_seen_at,omitempty"`
	LastUsed      *time.Time `json:"last_used_at,omitempty" doc:"Last use a gateway reported"`
	Gone          *time.Time `json:"gone_at,omitempty" doc:"A complete listing no longer had it"`
	OwnerID       string     `json:"owner_id,omitempty" doc:"The person who accepted to be the owner"`
	OwnerName     string     `json:"owner_name,omitempty"`
	DeputyID      string     `json:"deputy_id,omitempty"`
	DeputyName    string     `json:"deputy_name,omitempty"`
	OpenReviews   int        `json:"open_reviews"`
	Restricted    int        `json:"reach_restricted" doc:"Restricted objects it can read, when reach_at is set"`
	Confidential  int        `json:"reach_confidential"`
	ReachComplete bool       `json:"reach_complete" doc:"False: the numbers are a lower bound, or nobody knows"`
	ReachAt       *time.Time `json:"reach_at,omitempty"`
	Version       int        `json:"version"`
}

const assetColumns = `a.id::text, a.kind, a.name, a.description, COALESCE(a.parent_id::text,''), COALESCE(a.service_id::text,''), a.purpose, a.environment, a.status, a.status_note,
	COALESCE(a.status_by::text,''), a.status_at, a.approved_tiers, ARRAY(SELECT x::text FROM unnest(a.approved_destinations) x), a.digest, a.approved_digest, a.declared, a.first_seen_at, a.last_seen_at, a.used_at, a.gone_at,
	COALESCE((SELECT w.user_id::text || '|' || u.display_name FROM stewardships w JOIN users u ON u.id = w.user_id WHERE w.target_type = 'ai' AND w.target_id = a.id AND w.role = 'owner' AND w.status = 'accepted' AND u.status = 'active' LIMIT 1), ''),
	COALESCE((SELECT w.user_id::text || '|' || u.display_name FROM stewardships w JOIN users u ON u.id = w.user_id WHERE w.target_type = 'ai' AND w.target_id = a.id AND w.role = 'deputy' AND w.status = 'accepted' AND u.status = 'active' LIMIT 1), ''),
	(SELECT count(*) FROM ai_reviews r WHERE r.asset_id = a.id AND r.state = 'open'), a.reach_restricted, a.reach_confidential, a.reach_complete, a.reach_at, a.version`

func scanAssets(ctx context.Context, tx db.Tx, sql string, args ...any) ([]Asset, error) {
	rows, err := tx.Query(ctx, "SELECT "+assetColumns+" FROM ai_assets a "+sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Asset{}
	for rows.Next() {
		var a Asset
		var id, parent, service, by, owner, deputy string
		var dests []string
		if err := rows.Scan(&id, &a.Kind, &a.Name, &a.Description, &parent, &service, &a.Purpose, &a.Environment, &a.Status, &a.StatusNote, &by, &a.StatusAt, &a.ApprovedTiers, &dests,
			&a.Digest, &a.Approved, &a.Declared, &a.FirstSeen, &a.LastSeen, &a.LastUsed, &a.Gone, &owner, &deputy, &a.OpenReviews, &a.Restricted, &a.Confidential, &a.ReachComplete, &a.ReachAt, &a.Version); err != nil {
			return nil, err
		}
		for _, x := range []struct {
			to           *string
			prefix, from string
		}{{&a.ID, "ais", id}, {&a.Parent, "ais", parent}, {&a.ServiceID, "svc", service}, {&a.StatusBy, "usr", by}} {
			if x.from == "" {
				continue
			}
			u, err := ids.ParseUUID(x.from)
			if err != nil {
				return nil, err
			}
			*x.to = ids.Format(x.prefix, u)
		}
		for _, x := range []struct {
			id, name *string
			from     string
		}{{&a.OwnerID, &a.OwnerName, owner}, {&a.DeputyID, &a.DeputyName, deputy}} {
			if user, name, ok := strings.Cut(x.from, "|"); ok {
				u, err := ids.ParseUUID(user)
				if err != nil {
					return nil, err
				}
				*x.id, *x.name = ids.Format("usr", u), name
			}
		}
		if a.ApprovedTiers == nil {
			a.ApprovedTiers = []string{}
		}
		a.Destinations = []string{}
		for _, d := range dests {
			u, err := ids.ParseUUID(d)
			if err != nil {
				return nil, err
			}
			a.Destinations = append(a.Destinations, ids.Format("dst", u))
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Filter narrows the list.
type Filter struct {
	Kind, Status, Query string
	Parent              ids.UUID
	After               ids.UUID
	Limit               int
}

// List returns entries in the order they were recorded.
func (s *Service) List(ctx context.Context, p *authn.Principal, f Filter) ([]Asset, error) {
	var out []Asset
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = scanAssets(ctx, tx, `WHERE a.merged_into IS NULL AND ($1 = '' OR a.kind = $1) AND ($2 = '' OR a.status = $2) AND ($3 = '' OR position($3 IN a.name_key) > 0)
			AND ($4 = '' OR a.parent_id = $4::uuid) AND ($5 = '' OR a.id > $5::uuid) ORDER BY a.id LIMIT $6`, f.Kind, f.Status, fold(f.Query), text(f.Parent), text(f.After), f.Limit)
		return err
	})
	return out, err
}

func text(u ids.UUID) string {
	if u.IsNil() {
		return ""
	}
	return u.String()
}

func nullable(u ids.UUID) *string {
	if u.IsNil() {
		return nil
	}
	t := u.String()
	return &t
}

// Fact is one statement about an entry.
type Fact struct {
	Attribute string    `json:"attribute"`
	Value     string    `json:"value" doc:"Untrusted text"`
	Basis     string    `json:"basis" enum:"declared,observed,inferred"`
	Origin    string    `json:"origin" doc:"person, import, registry, gateway, access, or the discovery source"`
	FirstSeen time.Time `json:"first_seen_at"`
	LastSeen  time.Time `json:"last_seen_at"`
}

// Conflict is an attribute that should have one value and has several.
type Conflict struct {
	Attribute string   `json:"attribute"`
	Values    []string `json:"values"`
}

// single are attributes of which only one value can be true.
var single = []string{"version", "digest", "url", "provider", "account", "format", "family", "size_bytes", "purpose", "environment"}

// Link is a relation to another entry.
type Link struct {
	Kind      string    `json:"kind" enum:"uses,offers,serves,declares"`
	Direction string    `json:"direction" enum:"out,in"`
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	AssetKind string    `json:"asset_kind"`
	Basis     string    `json:"basis"`
	LastSeen  time.Time `json:"last_seen_at"`
	Uses      int64     `json:"uses,omitempty" doc:"Decisions in the last 30 days"`
}

// Detail is everything about one entry.
type Detail struct {
	Asset
	Facts      []Fact     `json:"facts"`
	Conflicts  []Conflict `json:"conflicts"`
	Identities []string   `json:"identities" doc:"The evidence by which observations are recognised as this entry"`
	Links      []Link     `json:"links"`
	Definition any        `json:"definition,omitempty" doc:"The current definition of a tool, resource or prompt. Every text in it is untrusted"`
	// DefinitionsDigest covers the current definitions of everything this entry
	// offers; approving has to name it.
	DefinitionsDigest string   `json:"definitions_digest,omitempty"`
	Limits            []string `json:"limits" doc:"What datactl cannot see about it"`
}

const shownFacts = 500

// Get returns one entry.
func (s *Service) Get(ctx context.Context, p *authn.Principal, id ids.UUID) (*Detail, error) {
	var out *Detail
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = s.detail(ctx, tx, id)
		return err
	})
	return out, err
}

func (s *Service) detail(ctx context.Context, tx db.Tx, id ids.UUID) (*Detail, error) {
	list, err := scanAssets(ctx, tx, "WHERE a.id = $1", id.String())
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, ErrNotFound
	}
	out := &Detail{Asset: list[0], Facts: []Fact{}, Conflicts: []Conflict{}, Identities: []string{}, Links: []Link{}, Limits: []string{}}
	rows, err := tx.Query(ctx, "SELECT attribute, value, basis, origin, first_seen_at, last_seen_at FROM ai_facts WHERE asset_id = $1 ORDER BY attribute, value, basis, origin LIMIT $2", id.String(), shownFacts)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var f Fact
		if err := rows.Scan(&f.Attribute, &f.Value, &f.Basis, &f.Origin, &f.FirstSeen, &f.LastSeen); err != nil {
			rows.Close()
			return nil, err
		}
		out.Facts = append(out.Facts, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The latest value of each origin counts: an earlier version that was
	// replaced is history, not a contradiction.
	latest := map[[2]string]Fact{}
	for _, f := range out.Facts {
		if slices.Contains(single, f.Attribute) {
			k := [2]string{f.Attribute, f.Basis + "/" + f.Origin}
			if old, ok := latest[k]; !ok || f.LastSeen.After(old.LastSeen) {
				latest[k] = f
			}
		}
	}
	values := map[string][]string{}
	for k, f := range latest {
		if !slices.Contains(values[k[0]], f.Value) {
			values[k[0]] = append(values[k[0]], f.Value)
		}
	}
	for a, v := range values {
		if len(v) > 1 {
			slices.Sort(v)
			out.Conflicts = append(out.Conflicts, Conflict{a, v})
		}
	}
	slices.SortFunc(out.Conflicts, func(a, b Conflict) int { return strings.Compare(a.Attribute, b.Attribute) })
	rows, err = tx.Query(ctx, "SELECT key FROM ai_identities WHERE asset_id = $1 ORDER BY key LIMIT 100", id.String())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			rows.Close()
			return nil, err
		}
		out.Identities = append(out.Identities, k)
	}
	rows.Close()
	rows, err = tx.Query(ctx, `SELECT l.kind, l.from_id = $1, o.id::text, o.name, o.kind, l.basis, l.last_seen_at, l.uses FROM ai_links l
		JOIN ai_assets o ON o.id = CASE WHEN l.from_id = $1 THEN l.to_id ELSE l.from_id END WHERE l.from_id = $1 OR l.to_id = $1 ORDER BY l.kind, o.name, o.id LIMIT 1000`, id.String())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var l Link
		var from bool
		var other string
		if err := rows.Scan(&l.Kind, &from, &other, &l.Name, &l.AssetKind, &l.Basis, &l.LastSeen, &l.Uses); err != nil {
			rows.Close()
			return nil, err
		}
		u, err := ids.ParseUUID(other)
		if err != nil {
			rows.Close()
			return nil, err
		}
		l.ID, l.Direction = ids.Format("ais", u), "in"
		if from {
			l.Direction = "out"
		}
		out.Links = append(out.Links, l)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if out.Digest != "" {
		var raw []byte
		err := tx.QueryRow(ctx, "SELECT definition FROM ai_definitions WHERE asset_id = $1 AND digest = $2", id.String(), out.Digest).Scan(&raw)
		if err != nil && !db.IsNoRows(err) {
			return nil, err
		}
		if raw != nil {
			out.Definition = json.RawMessage(raw)
		}
	}
	if out.DefinitionsDigest, err = definitionsDigest(ctx, tx, id); err != nil {
		return nil, err
	}
	switch out.Kind {
	case "mcp_server", "mcp_tool":
		out.Limits = append(out.Limits, "datactl sees the definitions a server offers, not what its tools do or what data they read, unless somebody declares the account the server uses.")
	case "model", "model_runtime", "model_gateway":
		out.Limits = append(out.Limits, "datactl sees what the service lists, not what the model was trained on or how it behaves.")
	case "model_file":
		out.Limits = append(out.Limits, "A file on a share shows that somebody stored a model, not that it runs.")
	}
	if out.LastUsed == nil {
		out.Limits = append(out.Limits, "No gateway has reported a use. Traffic that does not pass a gateway is invisible to datactl.")
	}
	return out, nil
}

func resolveID(s string) (ids.UUID, error) { return ids.Parse("ais", s) }

func checkTiers(t []string) error {
	for _, x := range t {
		if !slices.Contains(tiers, x) {
			return fmt.Errorf("%w: unknown tier %q", ErrInvalid, clean(x, 40))
		}
	}
	return nil
}
