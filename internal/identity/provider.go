// Package identity connects datactl to the identity providers of a tenant:
// OpenID Connect and SAML sign-in, the mapping from provider groups to roles,
// and SCIM provisioning. See docs/architecture/decisions/0012-enterprise-identity.md.
package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/oidc"
	"github.com/ctlplne/datactl/internal/saml"
	"github.com/ctlplne/datactl/internal/secretref"
)

// Errors that the API maps to answers.
var (
	ErrInvalid  = errors.New("identity: invalid input")
	ErrNotFound = errors.New("identity: not found")
	ErrConflict = errors.New("identity: conflicts with the current state")
	ErrState    = errors.New("identity: not allowed in this state")
	ErrBusy     = errors.New("identity: this provider is busy; try again in a moment")
	// ErrCredential means that settings which decide where a secret is sent
	// changed and no new secret came with them.
	ErrCredential = errors.New("identity: credential_required")
	// ErrProvider means that the provider did not answer as it has to.
	ErrProvider = errors.New("identity: the provider could not be used")
)

// Service holds the identity features.
type Service struct {
	DB        *db.DB
	Keys      *keys.Manager
	Authn     *authn.Service
	PublicURL string // the address people reach the console at, for redirect and endpoint addresses
	Observe   netx.Observer
	Now       func() time.Time
	// Secrets says where a reference to a secret may lead. A tenant that does
	// not run the host can name files in its own directory and no variables.
	Secrets secretref.Place

	// NetworkTimeout bounds one call to a provider; MaxCalls bounds the calls
	// for one provider that run at once and SlotWait how long another waits for
	// a place; StartsPerMinute limits the starts of one address.
	NetworkTimeout  time.Duration
	MaxCalls        int
	SlotWait        time.Duration
	StartsPerMinute int
	// HostShield refuses addresses to an organisation that does not run the
	// host; netx.OfTheHost when nil. Only tests, whose providers listen on
	// loopback, set it.
	HostShield func(netip.Addr) bool
	// Held says whether the installation was restored and waits for an administrator.
	Held func() bool

	mu      sync.Mutex
	clients map[ids.UUID]cachedClient
	tests   map[ids.UUID]testResult
	slots   map[ids.UUID]chan struct{}
	starts  map[string]startCount
}

type cachedClient struct {
	version time.Time
	client  *oidc.Client
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// SecondFactor says when a provider's own authentication counts as a second
// factor. Nothing counts unless the tenant says so.
type SecondFactor struct {
	Mode     string   `json:"mode" enum:"none,claims" doc:"none: the provider's authentication never counts as a second factor. claims: it counts when the token or assertion shows one of the values below"`
	AMR      []string `json:"amr,omitempty" maxItems:"20" doc:"OpenID Connect: any of these authentication methods in the amr claim, for example mfa, otp, hwk"`
	ACR      []string `json:"acr,omitempty" maxItems:"20" doc:"OpenID Connect: any of these values as the acr claim"`
	Contexts []string `json:"contexts,omitempty" maxItems:"20" doc:"SAML: any of these AuthnContextClassRef values"`
}

// OIDCSettings configures an OpenID Connect provider.
type OIDCSettings struct {
	Issuer          string   `json:"issuer" maxLength:"500" doc:"The issuer exactly as the provider states it"`
	ClientID        string   `json:"client_id" maxLength:"300"`
	ClientSecretRef string   `json:"client_secret_ref,omitempty" maxLength:"500" doc:"env:NAME or file:/absolute/path, read on the host at the moment of use"`
	AuthMethod      string   `json:"auth_method,omitempty" enum:"client_secret_basic,client_secret_post,private_key_jwt," doc:"How the client proves itself; client_secret_basic when empty"`
	Scopes          []string `json:"scopes,omitempty" maxItems:"20"`
	Algorithms      []string `json:"algorithms,omitempty" maxItems:"10" doc:"Accepted signature algorithms; RS256, PS256, ES256 and EdDSA when empty"`
	Origins         []string `json:"origins,omitempty" maxItems:"5" doc:"Other origins (scheme://host[:port]) that the provider's endpoints may use"`
	GroupsClaim     string   `json:"groups_claim,omitempty" maxLength:"100" doc:"Claim that holds the groups; groups when empty"`
	MatchClaim      string   `json:"match_claim,omitempty" maxLength:"100" doc:"Claim compared with the SCIM external id of a provisioned person; sub when empty"`
	AllowHTTP       bool     `json:"allow_http,omitempty" doc:"Evaluation only: accept http instead of https"`
}

// SAMLSettings configures a SAML provider.
type SAMLSettings struct {
	IdPEntityID       string   `json:"idp_entity_id,omitempty" maxLength:"500"`
	SSOURL            string   `json:"sso_url,omitempty" maxLength:"500" doc:"The provider's redirect sign-in address"`
	MetadataURL       string   `json:"metadata_url,omitempty" maxLength:"500" doc:"Where the provider publishes its metadata; certificate rotation follows it"`
	Certificates      []string `json:"certificates,omitempty" maxItems:"10" doc:"The signing certificates that are pinned, PEM or base64"`
	AllowIdPInitiated bool     `json:"allow_idp_initiated,omitempty" doc:"Accept responses that answer no request of ours; off unless the tenant needs it"`
	EmailAttribute    string   `json:"email_attribute,omitempty" maxLength:"500"`
	NameAttribute     string   `json:"name_attribute,omitempty" maxLength:"500"`
	GroupsAttribute   string   `json:"groups_attribute,omitempty" maxLength:"500"`
	MatchAttribute    string   `json:"match_attribute,omitempty" maxLength:"500" doc:"Attribute compared with the SCIM external id; the name identifier when empty"`
	SPCertificate     string   `json:"sp_certificate,omitempty" doc:"Our signing certificate, which the provider needs"`
}

// Config is everything about a provider that is not secret.
type Config struct {
	OIDC         *OIDCSettings `json:"oidc,omitempty"`
	SAML         *SAMLSettings `json:"saml,omitempty"`
	SecondFactor SecondFactor  `json:"second_factor"`
	AllowPrivate bool          `json:"allow_private,omitempty" doc:"The provider may be on a loopback or private network; only a platform administrator can set it"`
	SCIMMatch    bool          `json:"scim_match,omitempty" doc:"People that provisioning created sign in here once, matched by the identifier in match_claim (OpenID Connect) or match_attribute (SAML) against their SCIM external id. Only one provider of a tenant can have this"`
}

// Domain is a mail domain that routes sign-in to a provider.
type Domain struct {
	Domain   string `json:"domain"`
	Verified bool   `json:"verified" doc:"Only a verified domain routes the sign-in page to the provider"`
}

// Provider is a provider as administrators see it.
type Provider struct {
	ID             string     `json:"id"`
	Kind           string     `json:"kind" enum:"oidc,saml"`
	Name           string     `json:"name"`
	Status         string     `json:"status" enum:"draft,active,disabled"`
	Domains        []Domain   `json:"domains"`
	Enforce        bool       `json:"enforce" doc:"People of the domains sign in only through the provider, except emergency accounts"`
	JIT            bool       `json:"just_in_time" doc:"Create an account at the first sign-in of a person who has none"`
	GroupsFrom     string     `json:"groups_from" enum:"claims,scim"`
	Config         Config     `json:"config"`
	Tested         bool       `json:"tested" doc:"A test sign-in succeeded with the current settings; a provider cannot be activated before"`
	TestedAt       *time.Time `json:"tested_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	ActivatedAt    *time.Time `json:"activated_at,omitempty"`
	RedirectURL    string     `json:"redirect_url" doc:"Register this address at the provider (OpenID Connect redirect URI, SAML assertion consumer service)"`
	MetadataURL    string     `json:"sp_metadata_url,omitempty"`
	JWKSURL        string     `json:"jwks_url,omitempty"`
	BackchannelURL string     `json:"backchannel_logout_url,omitempty"`
	Certificates   []CertView `json:"certificates,omitempty"`
	HasSecret      bool       `json:"has_secret"`
	People         int        `json:"people" doc:"People known to this provider"`
}

// CertView describes a pinned certificate.
type CertView struct {
	Fingerprint string    `json:"fingerprint"`
	Subject     string    `json:"subject"`
	NotAfter    time.Time `json:"not_after"`
}

type row struct {
	id                             ids.UUID
	kind, name, status, groupsFrom string
	enforce, jit                   bool
	cfg                            Config
	secret                         []byte
	updated, created               time.Time
	activated, tested              *time.Time
}

const loadSQL = `SELECT id::text, kind, name, status, enforce, jit_enabled, groups_from, config, secret, updated_at, created_at, activated_at, tested_at FROM identity_providers`

func scanRow(r interface{ Scan(...any) error }) (*row, error) {
	var x row
	var id string
	var cfg []byte
	if err := r.Scan(&id, &x.kind, &x.name, &x.status, &x.enforce, &x.jit, &x.groupsFrom, &cfg, &x.secret, &x.updated, &x.created, &x.activated, &x.tested); err != nil {
		return nil, err
	}
	var err error
	if x.id, err = ids.ParseUUID(id); err != nil {
		return nil, err
	}
	return &x, json.Unmarshal(cfg, &x.cfg)
}

func (s *Service) load(ctx context.Context, tx db.Tx, id ids.UUID) (*row, error) {
	x, err := scanRow(tx.QueryRow(ctx, loadSQL+" WHERE id = $1", id.String()))
	if db.IsNoRows(err) {
		return nil, ErrNotFound
	}
	return x, err
}

func (s *Service) base() string { return strings.TrimSuffix(s.PublicURL, "/") }

func (s *Service) view(ctx context.Context, tx db.Tx, x *row) (*Provider, error) {
	p := &Provider{ID: ids.Format("idp", x.id), Kind: x.kind, Name: x.name, Status: x.status, Enforce: x.enforce, JIT: x.jit, GroupsFrom: x.groupsFrom, Config: x.cfg,
		TestedAt: x.tested, CreatedAt: x.created, ActivatedAt: x.activated, HasSecret: len(x.secret) > 0, Domains: []Domain{}}
	p.Tested = x.tested != nil && !x.tested.Before(x.updated)
	root := s.base() + "/api/v1/sso/" + x.kind + "/" + p.ID
	if x.kind == "oidc" {
		p.RedirectURL, p.BackchannelURL = root+"/callback", root+"/backchannel-logout"
		if x.cfg.OIDC != nil && x.cfg.OIDC.AuthMethod == "private_key_jwt" {
			p.JWKSURL = root + "/jwks"
		}
	} else {
		p.RedirectURL, p.MetadataURL = root+"/acs", root+"/metadata"
		if x.cfg.SAML != nil {
			for _, c := range x.cfg.SAML.Certificates {
				if _, info, err := crypto.ParseCertificate([]byte(c)); err == nil {
					p.Certificates = append(p.Certificates, CertView{Fingerprint: info.Fingerprint, Subject: info.Subject, NotAfter: info.NotAfter})
				}
			}
		}
	}
	rows, err := tx.Query(ctx, "SELECT domain, verified_at IS NOT NULL FROM identity_domains WHERE provider_id = $1 ORDER BY domain", x.id.String())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var d Domain
		if err := rows.Scan(&d.Domain, &d.Verified); err != nil {
			rows.Close()
			return nil, err
		}
		p.Domains = append(p.Domains, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return p, tx.QueryRow(ctx, "SELECT count(*) FROM external_identities WHERE provider_id = $1", x.id.String()).Scan(&p.People)
}

// Providers lists the providers of the tenant.
func (s *Service) Providers(ctx context.Context, p *authn.Principal) ([]Provider, error) {
	out := []Provider{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, loadSQL+" ORDER BY created_at, id")
		if err != nil {
			return err
		}
		var list []*row
		for rows.Next() {
			x, err := scanRow(rows)
			if err != nil {
				rows.Close()
				return err
			}
			list = append(list, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, x := range list {
			v, err := s.view(ctx, tx, x)
			if err != nil {
				return err
			}
			out = append(out, *v)
		}
		return nil
	})
	return out, err
}

// Get returns one provider.
func (s *Service) Get(ctx context.Context, p *authn.Principal, id ids.UUID) (*Provider, error) {
	var out *Provider
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		x, err := s.load(ctx, tx, id)
		if err != nil {
			return err
		}
		out, err = s.view(ctx, tx, x)
		return err
	})
	return out, err
}

// Input creates or changes a provider. Fields that are absent keep their value
// on change.
type Input struct {
	Kind         string        `json:"kind,omitempty" enum:"oidc,saml," doc:"Needed to create; cannot change"`
	Name         string        `json:"name,omitempty" maxLength:"100"`
	Domains      []string      `json:"domains,omitempty" maxItems:"20" doc:"Mail domains whose people sign in through this provider"`
	Enforce      *bool         `json:"enforce,omitempty"`
	JIT          *bool         `json:"just_in_time,omitempty"`
	GroupsFrom   string        `json:"groups_from,omitempty" enum:"claims,scim,"`
	OIDC         *OIDCSettings `json:"oidc,omitempty"`
	SAML         *SAMLSettings `json:"saml,omitempty"`
	SecondFactor *SecondFactor `json:"second_factor,omitempty"`
	AllowPrivate *bool         `json:"allow_private,omitempty"`
	SCIMMatch    *bool         `json:"scim_match,omitempty"`
	ClientSecret string        `json:"client_secret,omitempty" maxLength:"1000" doc:"Stored sealed and never shown again; use client_secret_ref to keep it outside datactl"`
	MetadataXML  string        `json:"metadata_xml,omitempty" maxLength:"1048576" doc:"SAML: the provider's metadata document, instead of a metadata address"`
}

var domainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// schemeOK accepts https, and http only where the operator allowed it.
func schemeOK(scheme string, allowHTTP bool) bool {
	return scheme == "https" || scheme == "http" && allowHTTP
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, a...)...)
}

func cleanList(in []string, max int, what string) ([]string, error) {
	var out []string
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || len(v) > 500 || strings.ContainsAny(v, "\x00\r\n") {
			return nil, invalid("%s has an empty or unusable entry", what)
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if len(out) > max {
		return nil, invalid("%s has more than %d entries", what, max)
	}
	return out, nil
}

func (s *Service) validateOIDC(o *OIDCSettings, secretGiven bool) error {
	u, err := url.Parse(o.Issuer)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !schemeOK(u.Scheme, o.AllowHTTP) {
		return invalid("the issuer must be an https address without credentials, query or fragment")
	}
	if o.ClientID == "" {
		return invalid("the client id is required")
	}
	if o.AuthMethod == "" {
		o.AuthMethod = "client_secret_basic"
	}
	if o.AuthMethod != "private_key_jwt" && o.ClientSecretRef == "" && !secretGiven {
		return invalid("give a client secret or a reference to it, or use private_key_jwt")
	}
	if o.ClientSecretRef != "" && !secretref.Valid(o.ClientSecretRef) {
		return invalid("a secret reference looks like env:NAME or file:/absolute/path")
	}
	for _, v := range o.Origins {
		ou, err := url.Parse(v)
		if err != nil || ou.Host == "" || ou.Path != "" && ou.Path != "/" || !schemeOK(ou.Scheme, o.AllowHTTP) {
			return invalid("an extra origin looks like https://host[:port]")
		}
	}
	if o.GroupsClaim == "" {
		o.GroupsClaim = "groups"
	}
	if o.MatchClaim == "" {
		o.MatchClaim = "sub"
	}
	if len(o.Scopes) == 0 {
		o.Scopes = []string{"openid", "email", "profile"}
	}
	return nil
}

func (s *Service) validateSecondFactor(f *SecondFactor) error {
	if f.Mode == "" {
		f.Mode = "none"
	}
	var err error
	for _, l := range []*[]string{&f.AMR, &f.ACR, &f.Contexts} {
		if *l, err = cleanList(*l, 20, "the second factor list"); err != nil {
			return err
		}
	}
	if f.Mode == "claims" && len(f.AMR)+len(f.ACR)+len(f.Contexts) == 0 {
		return invalid("name at least one value that proves a second factor, or choose none")
	}
	return nil
}

// Create adds a provider in the draft state. Nothing signs in through it
// before it is tested and activated.
func (s *Service) Create(ctx context.Context, p *authn.Principal, in Input) (*Provider, error) {
	if in.Kind != "oidc" && in.Kind != "saml" {
		return nil, invalid("the kind is oidc or saml")
	}
	if strings.TrimSpace(in.Name) == "" || len(in.Name) > 100 {
		return nil, invalid("the name has between 1 and 100 characters")
	}
	x := &row{id: ids.New(), kind: in.Kind, name: strings.TrimSpace(in.Name), status: "draft", enforce: true, groupsFrom: "claims"}
	if in.Enforce != nil {
		x.enforce = *in.Enforce
	}
	if in.JIT != nil {
		x.jit = *in.JIT
	}
	if in.GroupsFrom != "" {
		x.groupsFrom = in.GroupsFrom
	}
	if err := s.apply(ctx, p, x, in); err != nil {
		return nil, err
	}
	var out *Provider
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := errors.Join(s.checkReference(ctx, tx, x), s.checkMatch(ctx, tx, x)); err != nil {
			return err
		}
		secret, err := s.sealSecrets(ctx, tx, p.Tenant, x, in)
		if err != nil {
			return err
		}
		cfg, _ := json.Marshal(x.cfg)
		if _, err := tx.Exec(ctx, `INSERT INTO identity_providers (tenant_id, id, kind, name, config, secret, enforce, jit_enabled, groups_from, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			p.Tenant.String(), x.id.String(), x.kind, x.name, cfg, secret, x.enforce, x.jit, x.groupsFrom, p.ID.String()); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: a provider with this name exists", ErrConflict)
			}
			return err
		}
		if err := s.setDomains(ctx, tx, p, x.id, in.Domains); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "identity_provider.create", Outcome: audit.Success,
			Target: audit.Target{Type: "identity_provider", ID: ids.Format("idp", x.id)}, Detail: map[string]any{"kind": x.kind, "domains": len(in.Domains)}}); err != nil {
			return err
		}
		x2, err := s.load(ctx, tx, x.id)
		if err != nil {
			return err
		}
		out, err = s.view(ctx, tx, x2)
		return err
	})
	return out, err
}

// apply validates the input and puts it into the row. It may fetch a SAML
// provider's metadata, so it must not be called inside a transaction.
func (s *Service) apply(ctx context.Context, p *authn.Principal, x *row, in Input) error {
	if in.Name != "" {
		x.name = strings.TrimSpace(in.Name)
	}
	if in.AllowPrivate != nil {
		if *in.AllowPrivate != x.cfg.AllowPrivate && !p.Access.Can(authz.PlatformSettings) {
			return fmt.Errorf("%w: only a platform administrator may allow a provider on a private network", authn.ErrForbidden)
		}
		x.cfg.AllowPrivate = *in.AllowPrivate
	}
	if in.SCIMMatch != nil {
		x.cfg.SCIMMatch = *in.SCIMMatch
	}
	if in.SecondFactor != nil {
		x.cfg.SecondFactor = *in.SecondFactor
	}
	if err := s.validateSecondFactor(&x.cfg.SecondFactor); err != nil {
		return err
	}
	switch x.kind {
	case "oidc":
		if in.SAML != nil || in.MetadataXML != "" {
			return invalid("SAML settings for an OpenID Connect provider")
		}
		if in.OIDC != nil {
			o := *in.OIDC
			if o.AllowHTTP && !p.Access.Can(authz.PlatformSettings) {
				return fmt.Errorf("%w: only a platform administrator may allow plain http", authn.ErrForbidden)
			}
			x.cfg.OIDC = &o
		}
		if x.cfg.OIDC == nil {
			return invalid("the OpenID Connect settings are required")
		}
		var err error
		if x.cfg.OIDC.Origins, err = cleanList(x.cfg.OIDC.Origins, 5, "the origins"); err != nil {
			return err
		}
		if x.cfg.OIDC.Scopes, err = cleanList(x.cfg.OIDC.Scopes, 20, "the scopes"); err != nil {
			return err
		}
		if x.cfg.OIDC.Algorithms, err = cleanList(x.cfg.OIDC.Algorithms, 10, "the algorithms"); err != nil {
			return err
		}
		return s.validateOIDC(x.cfg.OIDC, in.ClientSecret != "" || len(x.secret) > 0)
	default:
		if in.OIDC != nil || in.ClientSecret != "" {
			return invalid("OpenID Connect settings for a SAML provider")
		}
		if in.SAML != nil {
			v := *in.SAML
			if x.cfg.SAML != nil {
				v.SPCertificate = x.cfg.SAML.SPCertificate
			}
			x.cfg.SAML = &v
		}
		if x.cfg.SAML == nil {
			return invalid("the SAML settings are required")
		}
		return s.resolveSAML(ctx, x, in.MetadataXML, !p.PlatformTenant)
	}
}

// resolveSAML fills entity, sign-in address and certificates from metadata.
func (s *Service) resolveSAML(ctx context.Context, x *row, pasted string, guest bool) error {
	c := x.cfg.SAML
	var data []byte
	switch {
	case pasted != "":
		data = []byte(pasted)
	case c.MetadataURL != "":
		u, err := url.Parse(c.MetadataURL)
		if err != nil || u.Host == "" || u.User != nil || !schemeOK(u.Scheme, x.cfg.AllowPrivate) {
			return invalid("the metadata address must be an https address")
		}
		hc, err := s.httpClient(x.cfg, []string{c.MetadataURL}, guest)
		if err != nil {
			return err
		}
		if err := s.callout(ctx, x.id, func(ctx context.Context) (err error) {
			data, err = fetchMetadata(ctx, hc, c.MetadataURL)
			return err
		}); err != nil {
			return err
		}
	}
	if data != nil {
		md, err := saml.ParseMetadata(data, c.IdPEntityID, s.now())
		if err != nil {
			return invalid("the metadata is not usable: %v", err)
		}
		c.IdPEntityID, c.SSOURL = md.EntityID, md.SSOURL
		c.Certificates = md.PEMs
	}
	if c.IdPEntityID == "" || c.SSOURL == "" || len(c.Certificates) == 0 {
		return invalid("give metadata, or the entity id, the sign-in address and at least one certificate")
	}
	u, err := url.Parse(c.SSOURL)
	if err != nil || u.Host == "" || u.User != nil || !schemeOK(u.Scheme, x.cfg.AllowPrivate) {
		return invalid("the sign-in address must be an https address")
	}
	for _, cert := range c.Certificates {
		if _, _, err := crypto.ParseCertificate([]byte(cert)); err != nil {
			return invalid("a pinned certificate cannot be read")
		}
	}
	return nil
}

// checkReference refuses a secret reference that leads outside the places that
// the operator set aside for this tenant.
func (s *Service) checkReference(ctx context.Context, tx db.Tx, x *row) error {
	if x.cfg.OIDC == nil || x.cfg.OIDC.ClientSecretRef == "" {
		return nil
	}
	place, err := s.Secrets.ForTenant(ctx, tx)
	if err != nil {
		return err
	}
	if err := place.Check(x.cfg.OIDC.ClientSecretRef); err != nil {
		return invalid("the secret reference is refused: %v", err)
	}
	return nil
}

// checkMatch lets one provider at most recognise the people that provisioning
// created. Provisioning belongs to one directory. A second provider, for
// example that of a partner, could otherwise name the identifier of anybody in
// it and sign in as that person.
func (s *Service) checkMatch(ctx context.Context, tx db.Tx, x *row) error {
	if !x.cfg.SCIMMatch {
		return nil
	}
	var other string
	err := tx.QueryRow(ctx, "SELECT name FROM identity_providers WHERE id <> $1 AND COALESCE((config->>'scim_match')::boolean, false) LIMIT 1", x.id.String()).Scan(&other)
	if db.IsNoRows(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%w: %s already recognises the people that provisioning created, and only one provider can; turn scim_match off there first", ErrConflict, other)
}

// checkCredentialFollows keeps a stored secret from following a changed
// address. When the issuer, the other origins, plain http, the way the client
// proves itself or the network rule changed, the caller has to send the secret
// again, or name another reference; otherwise whoever may edit the settings
// could point the provider at a server of their own and have our secret sent to it.
func (s *Service) checkCredentialFollows(x *row, oldCfg []byte, in Input) error {
	var old Config
	if err := json.Unmarshal(oldCfg, &old); err != nil {
		return fmt.Errorf("identity: the stored settings cannot be read: %w", err)
	}
	if old.OIDC == nil || x.cfg.OIDC == nil {
		return nil
	}
	o, n := old.OIDC, x.cfg.OIDC
	moved := o.Issuer != n.Issuer || o.AllowHTTP != n.AllowHTTP || o.AuthMethod != n.AuthMethod || old.AllowPrivate != x.cfg.AllowPrivate || !slices.Equal(o.Origins, n.Origins)
	if !moved || in.ClientSecret != "" || n.AuthMethod == "private_key_jwt" && o.AuthMethod == "private_key_jwt" {
		return nil
	}
	if n.ClientSecretRef != "" && n.ClientSecretRef != o.ClientSecretRef {
		return nil
	}
	return fmt.Errorf("%w: the settings changed where the secret is sent; send the client secret again, or name another reference", ErrCredential)
}

// sealSecrets seals the client secret and generates our signing key when the
// provider needs one. A key that exists stays.
func (s *Service) sealSecrets(ctx context.Context, tx db.Tx, tenant ids.UUID, x *row, in Input) ([]byte, error) {
	sec := secretDoc{}
	if len(x.secret) > 0 {
		k, err := s.Keys.Data(ctx, tx, tenant, keys.Secrets)
		if err != nil {
			return nil, err
		}
		b, err := k.Open(x.secret, secretBinding(tenant, x.id))
		if err != nil {
			return nil, err
		}
		_ = json.Unmarshal(b, &sec)
	}
	if in.ClientSecret != "" {
		sec.ClientSecret = in.ClientSecret
	}
	needKey := x.kind == "saml" || x.cfg.OIDC != nil && x.cfg.OIDC.AuthMethod == "private_key_jwt"
	if needKey && sec.Key == "" {
		_, keyPEM, certPEM, err := crypto.GenerateSPKey("datactl "+x.name, 5)
		if err != nil {
			return nil, err
		}
		sec.Key = keyPEM
		if x.cfg.SAML != nil {
			x.cfg.SAML.SPCertificate = certPEM
		}
	}
	if sec == (secretDoc{}) {
		return nil, nil
	}
	k, err := s.Keys.Data(ctx, tx, tenant, keys.Secrets)
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(sec) //nolint:gosec // a field that carries a secret in, which is sealed and never shown
	return k.Seal(b, secretBinding(tenant, x.id))
}

type secretDoc struct {
	ClientSecret string `json:"client_secret,omitempty"`
	Key          string `json:"key,omitempty"`
}

func secretBinding(tenant, id ids.UUID) string {
	return "identity-provider/" + tenant.String() + "/" + id.String()
}

func (s *Service) openSecrets(ctx context.Context, tx db.Tx, tenant ids.UUID, x *row) (secretDoc, error) {
	var sec secretDoc
	if len(x.secret) == 0 {
		return sec, nil
	}
	k, err := s.Keys.Data(ctx, tx, tenant, keys.Secrets)
	if err != nil {
		return sec, err
	}
	b, err := k.Open(x.secret, secretBinding(tenant, x.id))
	if err != nil {
		return sec, err
	}
	return sec, json.Unmarshal(b, &sec)
}

// setDomains replaces the domains of a provider. A domain is verified at once
// when the caller is a platform administrator, who may vouch for it; otherwise
// it waits for one.
func (s *Service) setDomains(ctx context.Context, tx db.Tx, p *authn.Principal, id ids.UUID, domains []string) error {
	var want []string
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(d, "@")))
		if !domainRE.MatchString(d) {
			return invalid("%q is not a mail domain", d)
		}
		if !slices.Contains(want, d) {
			want = append(want, d)
		}
	}
	rows, err := tx.Query(ctx, "SELECT domain FROM identity_domains WHERE provider_id = $1", id.String())
	if err != nil {
		return err
	}
	var have []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return err
		}
		have = append(have, d)
	}
	rows.Close()
	for _, d := range have {
		if !slices.Contains(want, d) {
			if _, err := tx.Exec(ctx, "DELETE FROM identity_domains WHERE provider_id = $1 AND domain = $2", id.String(), d); err != nil {
				return err
			}
		}
	}
	for _, d := range want {
		if slices.Contains(have, d) {
			continue
		}
		by := ""
		var at *time.Time
		if p.Access.Can(authz.PlatformTenants) {
			now := s.now()
			at, by = &now, ids.Format("usr", p.ID)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO identity_domains (tenant_id, provider_id, domain, verified_at, verified_by) VALUES ($1,$2,$3,$4,$5)", p.Tenant.String(), id.String(), d, at, by); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: another tenant already holds the domain %s", ErrConflict, d)
			}
			return err
		}
	}
	return nil
}

// Update changes a provider. A change that affects how people sign in needs a
// new test before the provider can be activated again.
func (s *Service) Update(ctx context.Context, p *authn.Principal, id ids.UUID, in Input) (*Provider, error) {
	// The new settings are prepared outside any transaction, because a SAML
	// provider's metadata may have to be fetched.
	x, err := s.snapshot(ctx, p.Tenant, id)
	if err != nil {
		return nil, err
	}
	oldCfg, _ := json.Marshal(x.cfg)
	seen := x.updated
	if in.Kind != "" && in.Kind != x.kind {
		return nil, invalid("the kind cannot change")
	}
	if in.Enforce != nil {
		x.enforce = *in.Enforce
	}
	if in.JIT != nil {
		x.jit = *in.JIT
	}
	if in.GroupsFrom != "" {
		x.groupsFrom = in.GroupsFrom
	}
	if err := s.apply(ctx, p, x, in); err != nil {
		return nil, err
	}
	var out *Provider
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		cur, err := s.load(ctx, tx, id)
		if err != nil {
			return err
		}
		if !cur.updated.Equal(seen) {
			return errChanged
		}
		x.status, x.tested, x.secret = cur.status, cur.tested, cur.secret
		if err := errors.Join(s.checkReference(ctx, tx, x), s.checkMatch(ctx, tx, x)); err != nil {
			return err
		}
		if err := s.checkCredentialFollows(x, oldCfg, in); err != nil {
			return err
		}
		secret, err := s.sealSecrets(ctx, tx, p.Tenant, x, in)
		if err != nil {
			return err
		}
		cfg, _ := json.Marshal(x.cfg)
		// Only a change that decides how a person is recognised makes a new test necessary.
		touched := string(cfg) != string(oldCfg) || in.ClientSecret != "" || in.MetadataXML != "" || in.Domains != nil
		updated := x.updated
		if touched {
			updated = s.now()
		}
		if _, err := tx.Exec(ctx, `UPDATE identity_providers SET name=$1, config=$2, secret=$3, enforce=$4, jit_enabled=$5, groups_from=$6, updated_at=$7 WHERE id=$8`,
			x.name, cfg, secret, x.enforce, x.jit, x.groupsFrom, updated, id.String()); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: a provider with this name exists", ErrConflict)
			}
			return err
		}
		if in.Domains != nil {
			if err := s.setDomains(ctx, tx, p, id, in.Domains); err != nil {
				return err
			}
		}
		if x.status == "active" && touched {
			// Settings changed under an active provider: it is not tested any more.
			if _, err := tx.Exec(ctx, "UPDATE identity_providers SET status = 'draft' WHERE id = $1", id.String()); err != nil {
				return err
			}
			x.status = "draft"
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "identity_provider.update", Outcome: audit.Success,
			Target: audit.Target{Type: "identity_provider", ID: ids.Format("idp", id)}}); err != nil {
			return err
		}
		x2, err := s.load(ctx, tx, id)
		if err != nil {
			return err
		}
		out, err = s.view(ctx, tx, x2)
		return err
	})
	return out, err
}

// Activate makes a tested provider available for sign-in.
func (s *Service) Activate(ctx context.Context, p *authn.Principal, id ids.UUID) (*Provider, error) {
	return s.setStatus(ctx, p, id, "active")
}

// Disable stops sign-in through a provider, ends its sessions and removes the
// roles it granted. The people it knew stay in the directory.
func (s *Service) Disable(ctx context.Context, p *authn.Principal, id ids.UUID) (*Provider, error) {
	return s.setStatus(ctx, p, id, "disabled")
}

func (s *Service) setStatus(ctx context.Context, p *authn.Principal, id ids.UUID, to string) (*Provider, error) {
	var out *Provider
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		x, err := s.load(ctx, tx, id)
		if err != nil {
			return err
		}
		detail := map[string]any{"from": x.status, "to": to}
		switch to {
		case "active":
			if x.status == "active" {
				return fmt.Errorf("%w: the provider is active", ErrState)
			}
			if x.tested == nil || x.tested.Before(x.updated) {
				return fmt.Errorf("%w: run a test sign-in with the current settings first", ErrState)
			}
			if x.enforce {
				var n int
				if err := tx.QueryRow(ctx, `SELECT count(*) FROM users u WHERE u.emergency_access AND u.status = 'active' AND u.password_hash IS NOT NULL AND EXISTS (SELECT 1 FROM role_bindings b
					WHERE b.principal_type = 'user' AND b.principal_id = u.id AND b.role = 'tenant_admin' AND b.scope_type = 'tenant' AND (b.expires_at IS NULL OR b.expires_at > now()))`).Scan(&n); err != nil {
					return err
				}
				if n == 0 {
					return fmt.Errorf("%w: name an emergency account first (a tenant administrator with a password and an authenticator), or the people of this provider are locked out when it is down", ErrState)
				}
			}
			if _, err := tx.Exec(ctx, "UPDATE identity_providers SET status='active', activated_at=$1 WHERE id=$2", s.now(), id.String()); err != nil {
				return err
			}
		case "disabled":
			if x.status == "disabled" {
				return fmt.Errorf("%w: the provider is disabled", ErrState)
			}
			if _, err := tx.Exec(ctx, "UPDATE identity_providers SET status='disabled' WHERE id=$1", id.String()); err != nil {
				return err
			}
			n, err := s.Authn.RevokeProviderSessions(ctx, tx, id, ids.Nil, "", "provider_disabled")
			if err != nil {
				return err
			}
			detail["sessions_ended"] = n
			if _, err := tx.Exec(ctx, "DELETE FROM idp_role_grants WHERE origin = $1", id.String()); err != nil {
				return err
			}
			if err := s.Authn.RequireAdministrator(ctx, tx); err != nil {
				return err
			}
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "identity_provider." + map[string]string{"active": "activate", "disabled": "disable"}[to], Outcome: audit.Success,
			Target: audit.Target{Type: "identity_provider", ID: ids.Format("idp", id)}, Detail: detail}); err != nil {
			return err
		}
		x2, err := s.load(ctx, tx, id)
		if err != nil {
			return err
		}
		out, err = s.view(ctx, tx, x2)
		return err
	})
	return out, err
}

// Delete removes a provider that is not active. The identities it knew are
// kept, so that a provider that is set up again recognises the same people.
func (s *Service) Delete(ctx context.Context, p *authn.Principal, id ids.UUID) error {
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		x, err := s.load(ctx, tx, id)
		if err != nil {
			return err
		}
		if x.status == "active" {
			return fmt.Errorf("%w: disable the provider first", ErrState)
		}
		if _, err := tx.Exec(ctx, "DELETE FROM idp_role_grants WHERE origin = $1", id.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM identity_providers WHERE id = $1", id.String()); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "identity_provider.delete", Outcome: audit.Success, Target: audit.Target{Type: "identity_provider", ID: ids.Format("idp", id)}})
	})
}

// RotateInput says what to renew.
type RotateInput struct {
	What         string `json:"what" enum:"client_secret,signing_key,metadata" doc:"client_secret: store a new secret. signing_key: create a new key of ours. metadata: read the provider's metadata again and replace the pinned certificates"`
	ClientSecret string `json:"client_secret,omitempty" maxLength:"1000"`
	MetadataXML  string `json:"metadata_xml,omitempty" maxLength:"1048576"`
}

// Rotate renews a secret, our signing key or the pinned certificates.
func (s *Service) Rotate(ctx context.Context, p *authn.Principal, id ids.UUID, in RotateInput) (*Provider, error) {
	// The provider's metadata is fetched before the transaction begins.
	var fetched *row
	if in.What == "metadata" {
		x, err := s.snapshot(ctx, p.Tenant, id)
		if err != nil {
			return nil, err
		}
		if x.kind != "saml" || x.cfg.SAML == nil {
			return nil, invalid("only a SAML provider has metadata")
		}
		if err := s.resolveSAML(ctx, x, in.MetadataXML, !p.PlatformTenant); err != nil {
			return nil, err
		}
		fetched = x
	}
	var out *Provider
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		x, err := s.load(ctx, tx, id)
		if err != nil {
			return err
		}
		if fetched != nil {
			if !x.updated.Equal(fetched.updated) {
				return errChanged
			}
			x.cfg = fetched.cfg
		}
		sec, err := s.openSecrets(ctx, tx, p.Tenant, x)
		if err != nil {
			return err
		}
		switch in.What {
		case "client_secret":
			if x.kind != "oidc" || in.ClientSecret == "" {
				return invalid("give the new client secret of an OpenID Connect provider")
			}
			sec.ClientSecret = in.ClientSecret
		case "signing_key":
			_, keyPEM, certPEM, err := crypto.GenerateSPKey("datactl "+x.name, 5)
			if err != nil {
				return err
			}
			if x.kind == "oidc" && (x.cfg.OIDC == nil || x.cfg.OIDC.AuthMethod != "private_key_jwt") {
				return invalid("this provider does not use a signing key")
			}
			sec.Key = keyPEM
			if x.cfg.SAML != nil {
				x.cfg.SAML.SPCertificate = certPEM
			}
		case "metadata": // read and checked above
		default:
			return invalid("choose what to rotate")
		}
		k, err := s.Keys.Data(ctx, tx, p.Tenant, keys.Secrets)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(sec) //nolint:gosec // a field that carries a secret in, which is sealed and never shown
		sealed, err := k.Seal(b, secretBinding(p.Tenant, x.id))
		if err != nil {
			return err
		}
		cfg, _ := json.Marshal(x.cfg)
		if _, err := tx.Exec(ctx, "UPDATE identity_providers SET config=$1, secret=$2, updated_at=$3 WHERE id=$4", cfg, sealed, s.now(), id.String()); err != nil {
			return err
		}
		s.forget(id)
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "identity_provider.rotate", Outcome: audit.Success,
			Target: audit.Target{Type: "identity_provider", ID: ids.Format("idp", id)}, Detail: map[string]any{"what": in.What}}); err != nil {
			return err
		}
		x2, err := s.load(ctx, tx, id)
		if err != nil {
			return err
		}
		out, err = s.view(ctx, tx, x2)
		return err
	})
	return out, err
}

func (s *Service) forget(id ids.UUID) {
	s.mu.Lock()
	delete(s.clients, id)
	s.mu.Unlock()
}

// VerifyDomain lets a platform administrator confirm that a tenant controls a
// mail domain.
func (s *Service) VerifyDomain(ctx context.Context, p *authn.Principal, tenantSlug, domain string) error {
	domain = strings.ToLower(strings.TrimSpace(domain))
	var tenantText string
	var n int
	err := s.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT id::text FROM datactl.tenant_list() WHERE slug = $1", tenantSlug).Scan(&tenantText); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT datactl.identity_domain_verify($1, $2, $3)", tenantText, domain, ids.Format("usr", p.ID)).Scan(&n)
	})
	if db.IsNoRows(err) {
		return ErrNotFound
	}
	if err != nil {
		if _, dup := db.IsUnique(err); dup {
			return fmt.Errorf("%w: another tenant holds this domain", ErrConflict)
		}
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "identity_domain.verify", Outcome: audit.Success,
			Target: audit.Target{Type: "tenant", ID: tenantText}, Detail: map[string]any{"domain": domain}})
	})
}

// fetchMetadata reads a metadata document of at most 1 MiB. Redirects are not
// followed, so that the provider cannot send the server elsewhere.
func fetchMetadata(ctx context.Context, hc *http.Client, address string) ([]byte, error) {
	once := *hc
	once.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, invalid("the metadata address cannot be read")
	}
	resp, err := once.Do(req)
	if err != nil {
		return nil, invalid("the metadata could not be fetched")
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(b) > 1<<20 {
		return nil, invalid("the metadata address did not answer with a document of at most 1 MiB")
	}
	return b, nil
}

// snapshot reads a provider in a transaction of its own, so that what follows
// can use the network. The write that comes after checks that nobody changed
// the provider in between.
func (s *Service) snapshot(ctx context.Context, tenant, id ids.UUID) (*row, error) {
	var x *row
	err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) (err error) {
		x, err = s.load(ctx, tx, id)
		return err
	})
	return x, err
}

var errChanged = fmt.Errorf("%w: the provider was changed by somebody else in the meantime; read it again", ErrConflict)

// httpClient builds the client for a provider. It reaches the hosts of the
// given addresses and nothing else. For a guest, an organisation that does not
// run the host, no name leads to the host itself or to a cloud's metadata
// address, whatever the provider's settings say: the address is checked after
// the name was resolved, at the moment of connecting.
func (s *Service) httpClient(cfg Config, addrs []string, guest bool) (*http.Client, error) {
	var rules []netx.Rule
	for _, a := range addrs {
		u, err := url.Parse(a)
		if err != nil || u.Hostname() == "" {
			return nil, invalid("an address of the provider cannot be read")
		}
		port := 443
		if u.Scheme == "http" {
			port = 80
		}
		if u.Port() != "" {
			if port, err = strconv.Atoi(u.Port()); err != nil {
				return nil, invalid("an address of the provider has a bad port")
			}
		}
		rules = append(rules, netx.Rule{Host: u.Hostname(), Port: port, Purpose: "identity provider"})
	}
	pol := netx.NewPolicy(rules...)
	if guest {
		shield := s.HostShield
		if shield == nil {
			shield = netx.OfTheHost
		}
		pol.Shield(shield)
	}
	if s.Observe != nil {
		pol.Observe(s.Observe)
	}
	return &http.Client{Transport: pol.GuardedTransport(cfg.AllowPrivate), Timeout: 20 * time.Second}, nil
}

// oidcClient returns the client of an OpenID Connect provider, kept between
// requests so that its key set and its refresh limit are kept too.
func (s *Service) oidcClient(ctx context.Context, tx db.Tx, tenant ids.UUID, x *row) (*oidc.Client, error) {
	s.mu.Lock()
	if c, ok := s.clients[x.id]; ok && c.version.Equal(x.updated) {
		s.mu.Unlock()
		return c.client, nil
	}
	s.mu.Unlock()
	o := x.cfg.OIDC
	if o == nil {
		return nil, ErrState
	}
	sec, err := s.openSecrets(ctx, tx, tenant, x)
	if err != nil {
		return nil, err
	}
	cc := oidc.Config{Issuer: o.Issuer, ClientID: o.ClientID, AuthMethod: o.AuthMethod, RedirectURL: s.base() + "/api/v1/sso/oidc/" + ids.Format("idp", x.id) + "/callback",
		Scopes: o.Scopes, Algorithms: o.Algorithms, Origins: o.Origins, AllowHTTP: o.AllowHTTP}
	if o.AuthMethod == "private_key_jwt" {
		if cc.Key, err = crypto.ParseSPKey(sec.Key); err != nil {
			return nil, err
		}
	} else {
		cc.Secret = sec.ClientSecret
		if o.ClientSecretRef != "" {
			place, perr := s.Secrets.ForTenant(ctx, tx)
			if perr != nil {
				return nil, perr
			}
			if cc.Secret, err = place.Resolve(o.ClientSecretRef); err != nil {
				return nil, fmt.Errorf("%w: the client secret cannot be read on this host", ErrState)
			}
		}
	}
	addrs := append([]string{o.Issuer}, o.Origins...)
	var runsHost bool
	if err := tx.QueryRow(ctx, "SELECT is_platform FROM tenants WHERE id = datactl.current_tenant()").Scan(&runsHost); err != nil {
		return nil, err
	}
	hc, err := s.httpClient(x.cfg, addrs, !runsHost)
	if err != nil {
		return nil, err
	}
	c, err := oidc.New(cc, hc, s.Now)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.clients == nil {
		s.clients = map[ids.UUID]cachedClient{}
	}
	s.clients[x.id] = cachedClient{x.updated, c}
	s.mu.Unlock()
	return c, nil
}

// samlConfig builds the protocol settings of a SAML provider.
func (s *Service) samlConfig(ctx context.Context, tx db.Tx, tenant ids.UUID, x *row) (*saml.Config, error) {
	c := x.cfg.SAML
	if c == nil {
		return nil, ErrState
	}
	sec, err := s.openSecrets(ctx, tx, tenant, x)
	if err != nil {
		return nil, err
	}
	key, err := crypto.ParseSPKey(sec.Key)
	if err != nil {
		return nil, err
	}
	out := &saml.Config{SPEntityID: s.base() + "/api/v1/sso/saml/" + ids.Format("idp", x.id) + "/metadata", ACSURL: s.base() + "/api/v1/sso/saml/" + ids.Format("idp", x.id) + "/acs",
		Key: key, SPCert: c.SPCertificate, IdPEntityID: c.IdPEntityID, SSOURL: c.SSOURL, AllowIdPInitiated: c.AllowIdPInitiated, Now: s.Now}
	for _, pemText := range c.Certificates {
		k, _, err := crypto.ParseCertificate([]byte(pemText))
		if err != nil {
			return nil, err
		}
		out.Certs = append(out.Certs, k)
	}
	return out, nil
}
