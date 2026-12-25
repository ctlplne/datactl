// Package gatewayctl is the control plane side of enforcement: destinations,
// gateway routes, agents, task grants, policy rollout, signed bundles and the
// record of decisions.
package gatewayctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/secretref"
	"github.com/ctlplne/datactl/internal/tooldef"
)

// Errors mapped to API answers.
var (
	ErrInvalid  = errors.New("gateway: invalid input")
	ErrNotFound = errors.New("gateway: not found")
	ErrConflict = errors.New("gateway: conflict")
	ErrVersion  = errors.New("gateway: someone else changed this; reload and try again")
)

func init() {
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrConflict, http.StatusConflict, "conflict")
	api.MapError(ErrVersion, http.StatusConflict, "version_conflict")
	api.MapError(ErrOtherRecords, http.StatusConflict, "other_records")
}

// Service implements the control plane side.
type Service struct {
	DB     *db.DB
	Keys   *keys.Manager
	Loader *classifiers.Loader
	Bus    *Bus // wakes waiting gateways; optional
	// MailRetention is how long the metadata of held mail stays after its
	// decision; DefaultMailRetention when zero.
	MailRetention time.Duration
	// Messenger asks reviewers about held mail; nil asks nobody.
	Messenger MailMessenger
}

// Destination is a registered place data may go.
type Destination struct {
	bundle.Destination
	Notes     string    `json:"notes"`
	Version   int       `json:"version"`
	Routes    []string  `json:"routes" doc:"Gateway routes that lead here"`
	UpdatedAt time.Time `json:"updated_at"`
}

// DestinationInput creates or replaces a destination.
type DestinationInput struct {
	Name        string        `json:"name" minLength:"1" maxLength:"200"`
	Kind        string        `json:"kind" enum:"model,tool,partner,person,storage,device,application"`
	Trust       string        `json:"trust" enum:"approved,approved_external,unapproved" doc:"approved is inside your control; approved_external is an outside party you accepted"`
	Locality    string        `json:"locality" enum:"local,external"`
	Provider    string        `json:"provider" maxLength:"100"`
	Account     string        `json:"account" maxLength:"200"`
	AccountType string        `json:"account_type" enum:"business,personal,unknown"`
	Region      string        `json:"region" maxLength:"60"`
	Hosts       []bundle.Host `json:"hosts" maxItems:"50"`
	Notes       string        `json:"notes" maxLength:"1000"`
	Version     int           `json:"version,omitempty"`
}

func (in *DestinationInput) check() error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Trust == "approved" && in.Locality == "external" {
		return fmt.Errorf("%w: a destination outside your control can be approved_external, not approved", ErrInvalid)
	}
	for _, h := range in.Hosts {
		if h.Host == "" || strings.ContainsAny(h.Host, "/ ") || h.Port < 1 || h.Port > 65535 {
			return fmt.Errorf("%w: host %q needs a name and a port", ErrInvalid, h.Host)
		}
	}
	if in.Hosts == nil {
		in.Hosts = []bundle.Host{}
	}
	return nil
}

// SaveDestination creates a destination, or replaces it when id is set.
func (s *Service) SaveDestination(ctx context.Context, p *authn.Principal, id ids.UUID, in DestinationInput) (*Destination, error) {
	if err := in.check(); err != nil {
		return nil, err
	}
	hosts, err := json.Marshal(in.Hosts)
	if err != nil {
		return nil, err
	}
	var out *Destination
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		action := "destination.create"
		if id.IsNil() {
			id = ids.New()
			if _, err := tx.Exec(ctx, `INSERT INTO destinations (tenant_id, id, name, kind, trust, locality, provider, account, account_type, region, hosts, notes, created_by)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, p.Tenant.String(), id.String(), in.Name, in.Kind, in.Trust, in.Locality, in.Provider, in.Account, in.AccountType, in.Region, hosts, in.Notes, p.ID.String()); err != nil {
				return named(err, "a destination", in.Name)
			}
		} else {
			action = "destination.update"
			tag, err := tx.Exec(ctx, `UPDATE destinations SET name=$1, kind=$2, trust=$3, locality=$4, provider=$5, account=$6, account_type=$7, region=$8, hosts=$9, notes=$10, version=version+1, updated_at=now()
				WHERE id = $11 AND version = $12 AND retired_at IS NULL`, in.Name, in.Kind, in.Trust, in.Locality, in.Provider, in.Account, in.AccountType, in.Region, hosts, in.Notes, id.String(), in.Version)
			if err != nil {
				return named(err, "a destination", in.Name)
			}
			if tag.RowsAffected() == 0 {
				return ErrVersion
			}
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: action, Outcome: audit.Success, Target: audit.Target{Type: "destination", ID: ids.Format("dst", id)},
			Detail: map[string]any{"kind": in.Kind, "trust": in.Trust, "locality": in.Locality}}); err != nil {
			return err
		}
		if err := s.rebuildAll(ctx, tx, p.Tenant, action); err != nil {
			return err
		}
		ds, err := listDestinations(ctx, tx, id.String())
		if err == nil && len(ds) == 1 {
			out = &ds[0]
		}
		return err
	})
	return out, err
}

func named(err error, what, name string) error {
	if _, dup := db.IsUnique(err); dup {
		return fmt.Errorf("%w: %s named %q already exists", ErrConflict, what, name)
	}
	return err
}

func listDestinations(ctx context.Context, tx db.Tx, one string) ([]Destination, error) {
	rows, err := tx.Query(ctx, `SELECT d.id::text, d.name, d.kind, d.trust, d.locality, d.provider, d.account, d.account_type, d.region, d.hosts, d.notes, d.version, d.updated_at,
		ARRAY(SELECT r.name FROM gateway_routes r WHERE r.destination_id = d.id ORDER BY r.name)
		FROM destinations d WHERE d.retired_at IS NULL AND ($1 = '' OR d.id::text = $1) ORDER BY d.name LIMIT 5000`, one)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Destination{}
	for rows.Next() {
		var d Destination
		var id string
		var hosts []byte
		if err := rows.Scan(&id, &d.Name, &d.Kind, &d.Trust, &d.Locality, &d.Provider, &d.Account, &d.AccountType, &d.Region, &hosts, &d.Notes, &d.Version, &d.UpdatedAt, &d.Routes); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		d.ID = ids.Format("dst", u)
		if err := json.Unmarshal(hosts, &d.Hosts); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Route is a gateway route with its destination.
type Route struct {
	bundle.Route
	Destination string    `json:"destination_name"`
	Enabled     bool      `json:"enabled"`
	Version     int       `json:"version"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// RouteInput creates or replaces a route.
type RouteInput struct {
	Name          string               `json:"name" pattern:"^[a-z0-9][a-z0-9-]{0,62}$"`
	Kind          string               `json:"kind" enum:"model,mcp,file,app,icap,mail"`
	Protocol      string               `json:"protocol" enum:"openai,anthropic,ollama,mcp,http,decision,icap,smtp"`
	Upstream      string               `json:"upstream" maxLength:"2000"`
	DestinationID string               `json:"destination_id" maxLength:"40"`
	Credential    string               `json:"credential" maxLength:"500" doc:"env:DATACTL_SECRET_NAME or file:/path on the gateway host; empty when the upstream needs none"`
	Settings      bundle.RouteSettings `json:"settings"`
	Enabled       bool                 `json:"enabled"`
	Version       int                  `json:"version,omitempty"`
}

var protocols = map[string][]string{"model": {"openai", "anthropic", "ollama"}, "mcp": {"mcp"}, "file": {"http"}, "app": {"decision"}, "icap": {"icap"}, "mail": {"smtp"}}

// SaveRoute creates a route, or replaces it when id is set. The upstream host
// must belong to the destination, so an address change is always a reviewed
// change of the destination.
func (s *Service) SaveRoute(ctx context.Context, p *authn.Principal, id ids.UUID, in RouteInput) (*Route, error) {
	if !slices.Contains(protocols[in.Kind], in.Protocol) {
		return nil, fmt.Errorf("%w: a %s route uses %s", ErrInvalid, in.Kind, strings.Join(protocols[in.Kind], ", "))
	}
	u, err := url.Parse(in.Upstream)
	schemes := map[string][]string{"mail": {"smtp", "smtps"}, "icap": {"icap"}}[in.Kind]
	if schemes == nil {
		schemes = []string{"http", "https"}
	}
	if err != nil || u.Host == "" || !slices.Contains(schemes, u.Scheme) || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: the upstream of a %s route must be a %s address without credentials or query", ErrInvalid, in.Kind, strings.Join(schemes, " or "))
	}
	if in.Credential != "" && !strings.HasPrefix(in.Credential, "env:"+secretref.EnvPrefix) && !strings.HasPrefix(in.Credential, "file:/") {
		return nil, fmt.Errorf("%w: give the credential as env:%sNAME or file:/path; the gateway reads it on its own host, from the places set aside there", ErrInvalid, secretref.EnvPrefix)
	}
	if in.Kind == "mail" {
		cs := in.Settings.Channel
		if cs == nil {
			cs = &bundle.ChannelSettings{}
		}
		if p := cs.MailProblem(); p != "" {
			return nil, fmt.Errorf("%w: %s", ErrInvalid, p)
		}
	}
	dst, err := ids.Parse("dst", in.DestinationID)
	if err != nil {
		return nil, err
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443", "smtp": "25", "smtps": "465", "icap": "1344"}[u.Scheme]
	}
	settings, err := json.Marshal(in.Settings)
	if err != nil {
		return nil, err
	}
	var out *Route
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		ds, err := listDestinations(ctx, tx, dst.String())
		if err != nil {
			return err
		}
		if len(ds) == 0 {
			return fmt.Errorf("%w: the destination does not exist", ErrInvalid)
		}
		// The upstream of an ICAP route is the address the proxy talks to, which
		// is the gateway itself and no destination of data.
		if in.Kind != "icap" && !slices.ContainsFunc(ds[0].Hosts, func(h bundle.Host) bool {
			return strings.EqualFold(h.Host, u.Hostname()) && strconv.Itoa(h.Port) == port
		}) {
			return fmt.Errorf("%w: %s:%s is not a registered address of %s", ErrInvalid, u.Hostname(), port, ds[0].Name)
		}
		action := "route.create"
		if id.IsNil() {
			id = ids.New()
			if _, err := tx.Exec(ctx, `INSERT INTO gateway_routes (tenant_id, id, name, kind, protocol, upstream, destination_id, credential, settings, enabled)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, p.Tenant.String(), id.String(), in.Name, in.Kind, in.Protocol, strings.TrimRight(in.Upstream, "/"), dst.String(), in.Credential, settings, in.Enabled); err != nil {
				return named(err, "a route", in.Name)
			}
		} else {
			action = "route.update"
			tag, err := tx.Exec(ctx, `UPDATE gateway_routes SET name=$1, kind=$2, protocol=$3, upstream=$4, destination_id=$5, credential=$6, settings=$7, enabled=$8, version=version+1, updated_at=now() WHERE id=$9 AND version=$10`,
				in.Name, in.Kind, in.Protocol, strings.TrimRight(in.Upstream, "/"), dst.String(), in.Credential, settings, in.Enabled, id.String(), in.Version)
			if err != nil {
				return named(err, "a route", in.Name)
			}
			if tag.RowsAffected() == 0 {
				return ErrVersion
			}
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: action, Outcome: audit.Success, Target: audit.Target{Type: "route", ID: ids.Format("rte", id)},
			Detail: map[string]any{"name": in.Name, "kind": in.Kind, "destination": in.DestinationID, "enabled": in.Enabled}}); err != nil {
			return err
		}
		if err := s.rebuildAll(ctx, tx, p.Tenant, action); err != nil {
			return err
		}
		rs, err := listRoutes(ctx, tx, id.String())
		if err == nil && len(rs) == 1 {
			out = &rs[0]
		}
		return err
	})
	return out, err
}

func listRoutes(ctx context.Context, tx db.Tx, one string) ([]Route, error) {
	rows, err := tx.Query(ctx, `SELECT r.id::text, r.name, r.kind, r.protocol, r.upstream, r.destination_id::text, d.name, r.credential, r.settings, r.enabled, r.version, r.updated_at
		FROM gateway_routes r JOIN destinations d ON d.id = r.destination_id WHERE ($1 = '' OR r.id::text = $1) ORDER BY r.name LIMIT 5000`, one)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Route{}
	for rows.Next() {
		var r Route
		var id, dst string
		var settings []byte
		if err := rows.Scan(&id, &r.Name, &r.Kind, &r.Protocol, &r.Upstream, &dst, &r.Destination, &r.Credential, &settings, &r.Enabled, &r.Version, &r.UpdatedAt); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		r.ID = ids.Format("rte", u)
		if u, err = ids.ParseUUID(dst); err != nil {
			return nil, err
		}
		r.DestinationID = ids.Format("dst", u)
		if err := json.Unmarshal(settings, &r.Settings); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Agent is a registered AI agent or application.
type Agent struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Kind        string     `json:"kind" enum:"agent,application"`
	Status      string     `json:"status"`
	Purpose     string     `json:"purpose"`
	Description string     `json:"description"`
	Routes      []string   `json:"routes"`
	OwnerID     string     `json:"owner_id,omitempty"`
	OwnerName   string     `json:"owner_name,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	LastSeenAt  *time.Time `json:"last_seen_at,omitempty"`
	ReviewedAt  *time.Time `json:"reviewed_at,omitempty"`
}

// AgentInput registers an agent.
type AgentInput struct {
	Name        string   `json:"name" minLength:"1" maxLength:"200"`
	Kind        string   `json:"kind" enum:"agent,application"`
	Purpose     string   `json:"purpose" minLength:"1" maxLength:"100" doc:"Approved purpose, for example order_support"`
	Description string   `json:"description" maxLength:"1000"`
	Routes      []string `json:"routes" maxItems:"200" doc:"Gateway routes the agent may use"`
	OwnerID     string   `json:"owner_id" maxLength:"40" doc:"The person who answers for the agent"`
}

var purposePattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,99}$`)

// CreateAgent registers an agent and returns its token once.
func (s *Service) CreateAgent(ctx context.Context, p *authn.Principal, auth *authn.Service, in AgentInput) (*Agent, string, error) {
	if !purposePattern.MatchString(in.Purpose) {
		return nil, "", fmt.Errorf("%w: purposes are lower-case words joined by dots, dashes or underscores", ErrInvalid)
	}
	owner, err := ids.Parse("usr", in.OwnerID)
	if err != nil {
		return nil, "", fmt.Errorf("%w: every agent needs an accountable person", ErrInvalid)
	}
	svc, token, err := auth.CreateService(ctx, p, authn.ServiceInput{Kind: in.Kind, Name: in.Name, Owner: owner})
	if err != nil {
		return nil, "", err
	}
	id, err := ids.Parse("svc", svc.ID)
	if err != nil {
		return nil, "", err
	}
	if in.Routes == nil {
		in.Routes = []string{}
	}
	var out *Agent
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO agents (tenant_id, service_id, purpose, description, routes, reviewed_at) VALUES ($1,$2,$3,$4,$5,now())", p.Tenant.String(), id.String(), in.Purpose, in.Description, in.Routes); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "agent.register", Outcome: audit.Success, Target: audit.Target{Type: "agent", ID: svc.ID},
			Detail: map[string]any{"purpose": in.Purpose, "routes": in.Routes, "owner": in.OwnerID}}); err != nil {
			return err
		}
		if err := s.rebuildAll(ctx, tx, p.Tenant, "agent.register"); err != nil {
			return err
		}
		as, err := listAgents(ctx, tx, id.String())
		if err == nil && len(as) == 1 {
			out = &as[0]
		}
		return err
	})
	return out, token, err
}

// UpdateAgent changes purpose and routes. The change counts as a review.
func (s *Service) UpdateAgent(ctx context.Context, p *authn.Principal, id ids.UUID, purpose, description string, routes []string) (*Agent, error) {
	if !purposePattern.MatchString(purpose) {
		return nil, fmt.Errorf("%w: purpose %q", ErrInvalid, purpose)
	}
	var out *Agent
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE agents SET purpose=$1, description=$2, routes=$3, reviewed_at=now(), updated_at=now() WHERE service_id=$4", purpose, description, routes, id.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "agent.update", Outcome: audit.Success, Target: audit.Target{Type: "agent", ID: ids.Format("svc", id)}, Detail: map[string]any{"purpose": purpose, "routes": routes}}); err != nil {
			return err
		}
		if err := s.rebuildAll(ctx, tx, p.Tenant, "agent.update"); err != nil {
			return err
		}
		as, err := listAgents(ctx, tx, id.String())
		if err == nil && len(as) == 1 {
			out = &as[0]
		}
		return err
	})
	return out, err
}

func listAgents(ctx context.Context, tx db.Tx, one string) ([]Agent, error) {
	rows, err := tx.Query(ctx, `SELECT s.id::text, s.name, s.kind, s.status, a.purpose, a.description, a.routes, COALESCE(s.owner_user_id::text,''), COALESCE(u.display_name,''), s.created_at, s.last_seen_at, a.reviewed_at
		FROM agents a JOIN service_identities s ON s.id = a.service_id LEFT JOIN users u ON u.id = s.owner_user_id WHERE ($1 = '' OR s.id::text = $1) ORDER BY s.name LIMIT 10000`, one)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Agent{}
	for rows.Next() {
		var a Agent
		var id, owner string
		if err := rows.Scan(&id, &a.Name, &a.Kind, &a.Status, &a.Purpose, &a.Description, &a.Routes, &owner, &a.OwnerName, &a.CreatedAt, &a.LastSeenAt, &a.ReviewedAt); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		a.ID = ids.Format("svc", u)
		if owner != "" {
			if u, err = ids.ParseUUID(owner); err != nil {
				return nil, err
			}
			a.OwnerID = ids.Format("usr", u)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ServiceChanged reissues bundles after an agent, application or gateway was
// suspended, revoked or given a new token. Install it as the authentication
// service's change hook so that the new state commits with the change.
func (s *Service) ServiceChanged(ctx context.Context, tx db.Tx, tenant ids.UUID, kind string) error {
	if kind == "agent" || kind == "application" {
		return s.rebuildAll(ctx, tx, tenant, "identity.change")
	}
	return nil
}

// RulesChanged reissues bundles after a classification rule changed.
func (s *Service) RulesChanged(ctx context.Context, tx db.Tx, tenant ids.UUID) error {
	return s.rebuildAll(ctx, tx, tenant, "classifier.change")
}

// DefinitionsChanged reissues bundles after somebody approved, or withdrew
// the approval of, a tool definition.
func (s *Service) DefinitionsChanged(ctx context.Context, tx db.Tx, tenant ids.UUID) error {
	return s.rebuildAll(ctx, tx, tenant, "ai.approval")
}

// usable reports whether something that a key signed can still be in use, when
// it lives as long as life. A key that starts later counts, so that everybody
// knows it in time.
func usable(k keys.PublicKey, life time.Duration) bool {
	return k.RevokedAt == nil && (k.RetiredAt == nil || time.Since(*k.RetiredAt) < life)
}

// KeysChanged tells the gateways after a signing key was replaced or revoked.
// Whoever stole a key could have signed any task with it, so the tasks since it
// began to sign end with a revoked key. signedSince is nil when none was revoked.
func (s *Service) KeysChanged(ctx context.Context, tx db.Tx, tenant ids.UUID, purpose crypto.Purpose, signedSince *time.Time) error {
	if purpose != crypto.PurposeGrant && purpose != crypto.PurposeBundle {
		return nil
	}
	if purpose == crypto.PurposeGrant && signedSince != nil {
		if _, err := tx.Exec(ctx, "UPDATE task_grants SET revoked_at = now(), revoke_reason = 'The key that signed it was revoked.' WHERE revoked_at IS NULL AND expires_at > now() AND issued_at >= $1", *signedSince); err != nil {
			return err
		}
	}
	return s.rebuildAll(ctx, tx, tenant, "signing_key.change")
}

// Restored makes new bundles after a restore. The backup does not hold the old
// ones, and their numbers have jumped so that every gateway accepts these.
func (s *Service) Restored(ctx context.Context, tx db.Tx, tenant ids.UUID) error {
	return s.rebuildAll(ctx, tx, tenant, "restore")
}

// ensureGroup creates the default gateway group on first use.
func ensureGroup(ctx context.Context, tx db.Tx, tenant ids.UUID, name string) error {
	_, err := tx.Exec(ctx, "INSERT INTO gateway_groups (tenant_id, name) VALUES ($1,$2) ON CONFLICT DO NOTHING", tenant.String(), name)
	return err
}

// rebuildAll issues a new bundle for every gateway group.
func (s *Service) rebuildAll(ctx context.Context, tx db.Tx, tenant ids.UUID, cause string) error {
	if err := ensureGroup(ctx, tx, tenant, "default"); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, "SELECT name FROM gateway_groups ORDER BY name FOR UPDATE")
	if err != nil {
		return err
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return err
		}
		names = append(names, n)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, n := range names {
		if err := s.rebuild(ctx, tx, tenant, n, cause); err != nil {
			return err
		}
	}
	return nil
}

const keepBundles = 200

func (s *Service) rebuild(ctx context.Context, tx db.Tx, tenant ids.UUID, group, cause string) error {
	b := bundle.Bundle{Schema: bundle.Schema, Tenant: ids.Format("ten", tenant), Group: group, IssuedAt: time.Now().UTC().Truncate(time.Second)}
	b.NotAfter = b.IssuedAt.Add(bundle.Lifetime)
	var set, mode, onStale string
	var setID *string
	var rev *int64
	var canonical, digest *string
	if err := tx.QueryRow(ctx, `SELECT g.sequence + 1, g.mode, g.on_stale, extract(epoch FROM g.stale_after)::bigint, g.set_id::text, g.revision, r.canonical, r.digest, COALESCE(p.slug, '')
		FROM gateway_groups g LEFT JOIN policy_revisions r ON r.set_id = g.set_id AND r.revision = g.revision LEFT JOIN policy_sets p ON p.id = g.set_id WHERE g.name = $1`, group).
		Scan(&b.Sequence, &mode, &onStale, &b.StaleAfter, &setID, &rev, &canonical, &digest, &set); err != nil {
		return err
	}
	b.Mode, b.OnStale = decision.Mode(mode), onStale
	if canonical != nil {
		b.Policy, b.PolicySet, b.PolicyRevision, b.PolicyDigest = json.RawMessage(*canonical), set, *rev, *digest
	}
	ds, err := listDestinations(ctx, tx, "")
	if err != nil {
		return err
	}
	b.Destinations = make([]bundle.Destination, 0, len(ds))
	for _, d := range ds {
		b.Destinations = append(b.Destinations, d.Destination)
	}
	rs, err := listRoutes(ctx, tx, "")
	if err != nil {
		return err
	}
	b.Routes = []bundle.Route{}
	for _, r := range rs {
		if r.Enabled {
			b.Routes = append(b.Routes, r.Route)
		}
	}
	if b.ApprovedTools, err = approvedTools(ctx, tx, b.Routes); err != nil {
		return err
	}
	if b.Agents, err = bundleAgents(ctx, tx); err != nil {
		return err
	}
	// The key exists before the first grant does. An agent that gets a grant
	// uses it at once, and no gateway could learn a new key that fast.
	if _, err := s.Keys.Signer(ctx, tx, tenant, crypto.PurposeGrant); err != nil {
		return err
	}
	ks, err := keys.PublicKeys(ctx, tx, crypto.PurposeGrant)
	if err != nil {
		return err
	}
	b.GrantKeys = []string{}
	for _, k := range ks {
		// No task lives longer than a day, so a key that was replaced before
		// that has nothing left to vouch for.
		if usable(k, maxGrant+time.Hour) {
			b.GrantKeys = append(b.GrantKeys, k.Public)
		}
	}
	if b.RevokedGrants, err = revokedGrants(ctx, tx); err != nil {
		return err
	}
	rules, err := s.Loader.Export(ctx, tx, tenant)
	if err != nil {
		return err
	}
	b.Rules = *rules
	signer, err := s.Keys.Signer(ctx, tx, tenant, crypto.PurposeBundle)
	if err != nil {
		return err
	}
	signed, err := bundle.Sign(&b, signer)
	if err != nil {
		return err
	}
	sig, err := decode(signed.Signature)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "INSERT INTO gateway_bundles (tenant_id, group_name, sequence, digest, payload, key_id, signature, cause) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
		tenant.String(), group, b.Sequence, crypto.Digest([]byte(signed.Payload)), signed.Payload, signed.KeyID, sig, cause); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE gateway_groups SET sequence = $1 WHERE name = $2", b.Sequence, group); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM gateway_bundles WHERE group_name = $1 AND sequence <= $2", group, b.Sequence-keepBundles); err != nil {
		return err
	}
	// Waiting gateways wake when this transaction commits.
	_, err = tx.Exec(ctx, "SELECT pg_notify('datactl_bundle', $1)", tenant.String()+"/"+group)
	return err
}

// maxApproved bounds the approved tool definitions in one bundle. A tool that
// does not fit is not approved for a gateway, which restricts.
const maxApproved = 5000

// approvedTools lists, per MCP route, the digests of the tool definitions that
// somebody approved for the server the route leads to.
func approvedTools(ctx context.Context, tx db.Tx, routes []bundle.Route) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	n := 0
	for _, r := range routes {
		u := tooldef.URL(r.Upstream)
		if r.Kind != "mcp" || u == "" || n >= maxApproved {
			continue
		}
		rows, err := tx.Query(ctx, `SELECT a.name, a.approved_digest FROM ai_identities i JOIN ai_assets a ON a.parent_id = i.asset_id
			WHERE i.key = $1 AND a.kind = 'mcp_tool' AND a.approved_digest <> '' AND a.merged_into IS NULL ORDER BY a.id LIMIT $2`, "mcp:"+u, maxApproved-n)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var name, digest string
			if err := rows.Scan(&name, &digest); err != nil {
				rows.Close()
				return nil, err
			}
			if out[r.Name] == nil {
				out[r.Name] = map[string]string{}
			}
			out[r.Name][name] = digest
			n++
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func bundleAgents(ctx context.Context, tx db.Tx) ([]bundle.Agent, error) {
	rows, err := tx.Query(ctx, `SELECT s.id::text, s.name, s.kind, encode(s.token_hash, 'hex'), a.purpose, a.routes, COALESCE(s.owner_user_id::text,'')
		FROM agents a JOIN service_identities s ON s.id = a.service_id WHERE s.status = 'active' AND s.token_hash IS NOT NULL AND (s.expires_at IS NULL OR s.expires_at > now()) ORDER BY s.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []bundle.Agent{}
	for rows.Next() {
		var a bundle.Agent
		var id, owner string
		if err := rows.Scan(&id, &a.Name, &a.Kind, &a.TokenHash, &a.Purpose, &a.Routes, &owner); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		a.ID = ids.Format("svc", u)
		if owner != "" {
			if u, err = ids.ParseUUID(owner); err != nil {
				return nil, err
			}
			a.Owner = ids.Format("usr", u)
		}
		if a.Routes == nil {
			a.Routes = []string{}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func revokedGrants(ctx context.Context, tx db.Tx) ([]string, error) {
	rows, err := tx.Query(ctx, "SELECT id::text FROM task_grants WHERE revoked_at IS NOT NULL AND expires_at > now() ORDER BY id")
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
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		out = append(out, ids.Format("gnt", u))
	}
	return out, rows.Err()
}
