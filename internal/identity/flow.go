package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/oidc"
	"github.com/ctlplne/datactl/internal/saml"
)

const attemptLifetime = 10 * time.Minute

// Offer is a provider that the sign-in page shows for an address.
type Offer struct {
	ID   string `json:"id"`
	Kind string `json:"kind" enum:"oidc,saml"`
	Name string `json:"name"`
}

// Offers returns the active providers whose verified domain matches the
// address. An address that nobody knows gets the same answer as one that is
// known without a provider: an empty list.
func (s *Service) Offers(ctx context.Context, email string) ([]Offer, error) {
	out := []Offer{}
	domain := authn.EmailDomain(email)
	if !domainRE.MatchString(domain) {
		return out, nil
	}
	err := s.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT provider_id::text, kind, name FROM datactl.find_identity_providers($1)", domain)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var o Offer
			var id string
			if err := rows.Scan(&id, &o.Kind, &o.Name); err != nil {
				return err
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			o.ID = ids.Format("idp", u)
			out = append(out, o)
		}
		return rows.Err()
	})
	return out, err
}

// usable reports whether a provider in this state may take part in a flow: an
// active one always, and any other only for an administrator's test. A disabled
// provider whose settings were changed has to be testable, or it could never be
// activated again.
func usable(status, purpose string) bool { return status == "active" || purpose == "test" }

func (s *Service) tenantOf(ctx context.Context, provider ids.UUID) (tenant ids.UUID, kind string, err error) {
	var t, status string
	err = s.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT tenant_id::text, kind, status FROM datactl.find_identity_provider($1)", provider.String()).Scan(&t, &kind, &status)
	})
	if db.IsNoRows(err) {
		return tenant, "", ErrNotFound
	}
	if err != nil {
		return tenant, "", err
	}
	tenant, err = ids.ParseUUID(t)
	return tenant, kind, err
}

// SafeNext keeps only a path inside the console. Browsers drop tab, carriage
// return and line feed from an address, so "/\t/host" would become "//host";
// anything with a control character or a backslash, anything whose second
// character starts another authority, and anything that does not parse as a
// plain path is replaced by "/".
func SafeNext(n string) string {
	if n == "" || len(n) > 500 || n[0] != '/' || len(n) > 1 && (n[1] == '/' || n[1] == '\\') {
		return "/"
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f || r == '\\' || r > 0x7e {
			return "/"
		}
	}
	u, err := url.Parse(n)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return "/"
	}
	return n
}

// StartInput begins a flow.
type StartInput struct {
	Provider  ids.UUID
	Purpose   string // login, test, step_up or link
	Next      string
	Principal *authn.Principal // for every purpose except login
	Hint      string
	Remote    string // the address of the visitor, for the limit on anonymous starts
}

// Started is the redirect and the sealed cookie that ties the flow to one browser.
type Started struct {
	Redirect string
	Binding  string
}

// pending is what a browser carries from the start of a sign-in to its end. The
// server keeps nothing for a visitor who has not signed in: the state, the
// nonce, the PKCE verifier and the request identifier travel in a cookie that
// only this server can open, and a flow that has ended is remembered only until
// its cookie would have expired, so that a response cannot be used twice.
type pending struct {
	ID       string `json:"i"`
	Tenant   string `json:"t"`
	Provider string `json:"p"`
	Purpose  string `json:"u"`
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v,omitempty"`
	Request  string `json:"r,omitempty"` // the SAML request identifier
	Next     string `json:"x"`
	User     string `json:"a,omitempty"`
	Session  string `json:"e,omitempty"`
	Created  int64  `json:"c"`
	Expires  int64  `json:"d"`
	Version  int64  `json:"g"` // the settings of the provider that the flow began with
}

func sealBinding(tenant, provider ids.UUID) string {
	return "sso-binding/" + tenant.String() + "/" + provider.String()
}

func (s *Service) seal(k crypto.Key, tenant, provider ids.UUID, p pending) (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	b, err := k.Seal(raw, sealBinding(tenant, provider))
	return base64.RawURLEncoding.EncodeToString(b), err
}

func (s *Service) open(k crypto.Key, tenant, provider ids.UUID, cookie string) (*pending, error) {
	b, err := base64.RawURLEncoding.DecodeString(cookie)
	if err != nil || len(b) == 0 || len(cookie) > 4000 {
		return nil, errCode("browser_mismatch")
	}
	raw, err := k.Open(b, sealBinding(tenant, provider))
	if err != nil {
		return nil, errCode("browser_mismatch")
	}
	var p pending
	if json.Unmarshal(raw, &p) != nil {
		return nil, errCode("browser_mismatch")
	}
	return &p, nil
}

// samlID is the identifier of the authentication request, a valid XML name.
func samlID() string { return "_" + strings.ReplaceAll(ids.New().String(), "-", "") }

// prepared is what a flow needs from the database, read in one short
// transaction so that nothing waits for the network while holding a connection.
type prepared struct {
	row    *row
	oidc   *oidc.Client
	saml   *saml.Config
	data   crypto.Key
	tenant ids.UUID
}

func (s *Service) prepare(ctx context.Context, tenant, provider ids.UUID) (*prepared, error) {
	out := &prepared{tenant: tenant}
	err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var err error
		if out.row, err = s.load(ctx, tx, provider); err != nil {
			return err
		}
		if out.data, err = s.Keys.Data(ctx, tx, tenant, keys.Secrets); err != nil {
			return err
		}
		if out.row.kind == "oidc" {
			out.oidc, err = s.oidcClient(ctx, tx, tenant, out.row)
		} else {
			out.saml, err = s.samlConfig(ctx, tx, tenant, out.row)
		}
		return err
	})
	return out, err
}

// Start begins sign-in, a test, a step-up or a link at a provider.
func (s *Service) Start(ctx context.Context, in StartInput) (*Started, error) {
	tenant, _, err := s.tenantOf(ctx, in.Provider)
	if err != nil {
		return nil, err
	}
	if in.Purpose != "login" && (in.Principal == nil || in.Principal.Tenant != tenant) {
		return nil, ErrNotFound
	}
	if in.Purpose == "login" && !s.allowStart(in.Remote) {
		return nil, ErrBusy
	}
	pr, err := s.prepare(ctx, tenant, in.Provider)
	if err != nil {
		return nil, err
	}
	x := pr.row
	if !usable(x.status, in.Purpose) {
		return nil, ErrNotFound // a provider that is not active does not exist for the browser
	}
	now := s.now()
	p := pending{ID: ids.New().String(), Tenant: tenant.String(), Provider: x.id.String(), Purpose: in.Purpose, State: crypto.NewToken("sst"), Nonce: crypto.NewToken("non"),
		Next: SafeNext(in.Next), Created: now.Unix(), Expires: now.Add(attemptLifetime).Unix(), Version: x.updated.UnixNano()}
	if in.Principal != nil && in.Purpose != "login" {
		p.User, p.Session = in.Principal.ID.String(), in.Principal.Session.String()
	}
	forced := in.Purpose == "step_up" || in.Purpose == "test"
	wantFactor := in.Purpose == "step_up" && x.cfg.SecondFactor.Mode == "claims"
	var redirect string
	switch x.kind {
	case "oidc":
		p.Verifier = oidc.NewVerifier()
		req := oidc.AuthRequest{State: p.State, Nonce: p.Nonce, Verifier: p.Verifier, Login: forced, LoginHint: in.Hint}
		if forced {
			zero := time.Duration(0)
			req.MaxAge = &zero
		}
		if wantFactor {
			req.ACR = x.cfg.SecondFactor.ACR
		}
		// Discovery is the one network call here, and it is cached after the first.
		if err := s.callout(ctx, x.id, func(ctx context.Context) (err error) { redirect, err = pr.oidc.AuthURL(ctx, req); return }); err != nil {
			if code, ok := codeOf(err); ok { // the provider's fault, or an address that is closed
				return nil, fmt.Errorf("%w: %s", ErrProvider, code)
			}
			return nil, err
		}
	default:
		p.Request = samlID()
		var contexts []string
		if wantFactor {
			contexts = x.cfg.SecondFactor.Contexts
		}
		r, err := pr.saml.AuthnRequest(p.Request, p.State, forced, contexts)
		if err != nil {
			return nil, err
		}
		redirect = r.URL
	}
	sealed, err := s.seal(pr.data, tenant, x.id, p)
	if err != nil {
		return nil, err
	}
	if in.Purpose != "login" { // a visitor's start is not recorded, so that nobody can fill the log
		if err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			return audit.Append(ctx, tx, tenant, audit.Event{Actor: actorOf(in.Principal), Action: "sso.start", Outcome: audit.Success,
				Target: audit.Target{Type: "identity_provider", ID: ids.Format("idp", x.id)}, Detail: map[string]any{"purpose": in.Purpose}})
		}); err != nil {
			return nil, err
		}
	}
	return &Started{Binding: sealed, Redirect: redirect}, nil
}

// allowStart limits how often one address may start sign-ins. It remembers a
// bounded number of addresses and forgets the oldest, so that many addresses
// cannot lock out everybody and one address cannot use all the provider's time.
func (s *Service) allowStart(remote string) bool {
	if remote == "" {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.starts == nil {
		s.starts = map[string]startCount{}
	}
	now := s.now()
	c := s.starts[remote]
	if now.Sub(c.since) > time.Minute {
		c = startCount{since: now}
	}
	c.n++
	if len(s.starts) >= 10000 {
		for k, v := range s.starts {
			if now.Sub(v.since) > time.Minute {
				delete(s.starts, k)
			}
		}
		if len(s.starts) >= 10000 {
			for k := range s.starts {
				delete(s.starts, k)
				break
			}
		}
	}
	s.starts[remote] = c
	return c.n <= s.startsPerMinute()
}

type startCount struct {
	since time.Time
	n     int
}

func (s *Service) startsPerMinute() int {
	if s.StartsPerMinute > 0 {
		return s.StartsPerMinute
	}
	return 30
}

// callout runs a call to a provider with a short timeout, and at most a few at
// a time for one provider. A provider that does not answer can hold only those
// few calls; everybody else is told to try again, and the database is not involved.
func (s *Service) callout(ctx context.Context, provider ids.UUID, fn func(ctx context.Context) error) error {
	s.mu.Lock()
	if s.slots == nil {
		s.slots = map[ids.UUID]chan struct{}{}
	}
	sem := s.slots[provider]
	if sem == nil {
		n := s.MaxCalls
		if n <= 0 {
			n = 8
		}
		sem = make(chan struct{}, n)
		s.slots[provider] = sem
	}
	s.mu.Unlock()
	wait := s.SlotWait
	if wait <= 0 {
		wait = 2 * time.Second
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case sem <- struct{}{}:
	case <-t.C:
		return ErrBusy
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-sem }()
	limit := s.NetworkTimeout
	if limit <= 0 {
		limit = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return fn(ctx)
}

func actorOf(p *authn.Principal) audit.Actor {
	if p == nil {
		return audit.Actor{Type: "anonymous", ID: "anonymous"}
	}
	return p.Actor()
}

// Identity is what a provider vouched for.
type Identity struct {
	Issuer, Subject string
	Email, Name     string
	EmailVerified   bool
	Groups          []string
	Match           string
	Session         string
	AuthTime        time.Time
	SecondFactor    bool
	Claims          map[string][]string // for a test: names and short values
}

// Callback is what a browser brings back.
type Callback struct {
	Provider ids.UUID
	Values   url.Values
	Binding  string
	Remote   string
	Agent    string
}

// Outcome of a callback. Either SignedIn or Error is set, except for tests and
// step-ups, which set neither and only redirect.
type Outcome struct {
	Redirect string
	SignedIn *authn.SignedIn
	Error    string // a stable code, safe to show
}

type attemptRow struct {
	id, provider         ids.UUID
	purpose, next, nonce string
	verifier, request    string
	session, user        ids.UUID
	created              time.Time
	row                  *row
}

// consume opens the cookie of the browser, checks it against the answer and
// remembers that the flow ended, so that the answer works once. It commits on
// its own: a failure after it leaves the flow used.
func (s *Service) consume(ctx context.Context, pr *prepared, cb Callback, state string) (*attemptRow, error) {
	if !crypto.ValidToken("sst", state) {
		return nil, errCode("state_invalid")
	}
	if cb.Binding == "" {
		return nil, errCode("browser_mismatch")
	}
	p, err := s.open(pr.data, pr.tenant, pr.row.id, cb.Binding)
	if err != nil {
		return nil, err
	}
	if !crypto.EqualHash(crypto.HashToken(p.State), crypto.HashToken(state)) || p.Provider != cb.Provider.String() || p.Tenant != pr.tenant.String() {
		return nil, errCode("state_invalid")
	}
	if s.now().Unix() >= p.Expires {
		return nil, errCode("state_invalid")
	}
	if p.Version != pr.row.updated.UnixNano() {
		return nil, errCode("provider_changed")
	}
	a := &attemptRow{purpose: p.Purpose, next: p.Next, nonce: p.Nonce, verifier: p.Verifier, request: p.Request, created: time.Unix(p.Created, 0), row: pr.row}
	if a.id, err = ids.ParseUUID(p.ID); err != nil {
		return nil, errCode("state_invalid")
	}
	a.provider = pr.row.id
	if p.User != "" {
		a.user, _ = ids.ParseUUID(p.User)
		a.session, _ = ids.ParseUUID(p.Session)
	}
	var used bool
	if err := s.DB.InTenant(ctx, pr.tenant, func(ctx context.Context, tx db.Tx) error {
		tag, err := tx.Exec(ctx, "INSERT INTO sso_seen (tenant_id, provider_id, key_hash, seen_until) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
			pr.tenant.String(), pr.row.id.String(), crypto.HashToken("attempt\x00"+p.State), time.Unix(p.Expires, 0).Add(time.Minute))
		used = err == nil && tag.RowsAffected() == 0
		return err
	}); err != nil {
		return nil, err
	}
	if used {
		return nil, errCode("state_invalid")
	}
	if !usable(a.row.status, a.purpose) {
		return nil, errCode("provider_unavailable")
	}
	return a, nil
}

type codeError string

func (c codeError) Error() string { return "identity: " + string(c) }
func errCode(c string) error      { return codeError(c) }

func codeOf(err error) (string, bool) {
	var c codeError
	if errors.As(err, &c) {
		return string(c), true
	}
	var o *oidc.Error
	if errors.As(err, &o) {
		return o.Code, true
	}
	var m *saml.Error
	if errors.As(err, &m) {
		return m.Code, true
	}
	return "", false
}

// CompleteOIDC handles the redirect back from an OpenID Connect provider.
func (s *Service) CompleteOIDC(ctx context.Context, cb Callback) (*Outcome, error) {
	tenant, kind, err := s.tenantOf(ctx, cb.Provider)
	if err != nil || kind != "oidc" {
		return &Outcome{Error: "provider_unknown", Redirect: errorRedirect(nil, "provider_unknown")}, nil //nolint:nilerr // an unknown provider is answered with a code, never with an error that says why
	}
	pr, err := s.prepare(ctx, tenant, cb.Provider)
	if err != nil {
		return nil, err
	}
	a, err := s.consume(ctx, pr, cb, cb.Values.Get("state"))
	if err != nil {
		return s.refusal(ctx, tenant, cb, nil, err)
	}
	if e := cb.Values.Get("error"); e != "" {
		return s.refusal(ctx, tenant, cb, a, errCode("provider_error"))
	}
	code := cb.Values.Get("code")
	if code == "" || len(code) > 2000 {
		return s.refusal(ctx, tenant, cb, a, errCode("code_missing"))
	}
	expect := oidc.Expect{Nonce: a.nonce}
	if a.purpose == "step_up" || a.purpose == "test" {
		zero := time.Duration(0)
		expect.MaxAge = &zero
	}
	var cl *oidc.Claims
	if err := s.callout(ctx, a.row.id, func(ctx context.Context) error {
		tok, err := pr.oidc.Exchange(ctx, code, a.verifier)
		if err != nil {
			return err
		}
		cl, err = pr.oidc.Verify(ctx, tok.IDToken, expect)
		return err
	}); err != nil {
		return s.refusal(ctx, tenant, cb, a, err)
	}
	cfg, sf := a.row.cfg.OIDC, a.row.cfg.SecondFactor
	id := &Identity{Issuer: cfg.Issuer, Subject: cl.Subject, Email: authn.NormalizeEmail(cl.String("email")), EmailVerified: cl.Bool("email_verified"), Name: cl.String("name"),
		Groups: clipList(cl.Strings(cfg.GroupsClaim)), Session: cl.Session, Claims: showClaims(cl.All)}
	if id.Name == "" {
		id.Name = cl.String("preferred_username")
	}
	if m := cl.Strings(cfg.MatchClaim); len(m) > 0 {
		id.Match = m[0]
	}
	id.AuthTime = cl.IssuedAt
	if cl.AuthTime != nil {
		id.AuthTime = *cl.AuthTime
	}
	id.SecondFactor = sf.Mode == "claims" && (anyOf(cl.Strings("amr"), sf.AMR) || slices.Contains(sf.ACR, cl.String("acr")) && cl.String("acr") != "")
	return s.finish(ctx, tenant, cb, a, id)
}

func anyOf(have, want []string) bool {
	for _, h := range have {
		if slices.Contains(want, h) {
			return true
		}
	}
	return false
}

func clipList(in []string) []string {
	var out []string
	for _, v := range in {
		if len(v) <= 256 && v != "" {
			out = append(out, v)
		}
		if len(out) >= 500 {
			break
		}
	}
	return out
}

// showClaims makes names and short values of claims for a test.
func showClaims(all map[string]any) map[string][]string {
	out := map[string][]string{}
	for k, v := range all {
		if len(out) >= 60 {
			break
		}
		var vals []string
		switch x := v.(type) {
		case string:
			vals = []string{x}
		case []any:
			for _, e := range x {
				if s, ok := e.(string); ok {
					vals = append(vals, s)
				}
			}
		case bool:
			vals = []string{strconv.FormatBool(x)}
		case float64: // times and counts, never in exponent form
			vals = []string{strconv.FormatFloat(x, 'f', -1, 64)}
		default:
			vals = []string{"(structured value)"}
		}
		for i := range vals {
			if len(vals[i]) > 200 {
				vals[i] = vals[i][:200] + "..."
			}
		}
		if len(vals) > 20 {
			vals = vals[:20]
		}
		out[k] = vals
	}
	return out
}

// CompleteSAML handles the response that a SAML provider posts.
func (s *Service) CompleteSAML(ctx context.Context, cb Callback) (*Outcome, error) {
	tenant, kind, err := s.tenantOf(ctx, cb.Provider)
	if err != nil || kind != "saml" {
		return &Outcome{Error: "provider_unknown", Redirect: errorRedirect(nil, "provider_unknown")}, nil //nolint:nilerr // an unknown provider is answered with a code, never with an error that says why
	}
	pr, err := s.prepare(ctx, tenant, cb.Provider)
	if err != nil {
		return nil, err
	}
	state := cb.Values.Get("RelayState")
	var a *attemptRow
	unsolicited := state == ""
	if !unsolicited {
		if a, err = s.consume(ctx, pr, cb, state); err != nil {
			return s.refusal(ctx, tenant, cb, nil, err)
		}
	} else {
		if pr.row.status != "active" || !pr.row.cfg.SAML.AllowIdPInitiated {
			return s.refusal(ctx, tenant, cb, nil, &saml.Error{Code: "unsolicited", Detail: "sign-in started at the provider is off"})
		}
		a = &attemptRow{provider: cb.Provider, purpose: "login", next: "/", row: pr.row}
	}
	row0 := a.row
	expect := saml.Expect{}
	if !unsolicited {
		expect.RequestID = a.request
		if a.purpose == "step_up" || a.purpose == "test" {
			expect.NotBefore = a.created
		}
	}
	res, err := pr.saml.Parse(cb.Values.Get("SAMLResponse"), expect) // local work only: no network
	if err != nil {
		return s.refusal(ctx, tenant, cb, a, err)
	}
	c := row0.cfg.SAML
	pick := func(names ...string) string {
		for _, n := range names {
			if n != "" && len(res.Attributes[n]) > 0 {
				return res.Attributes[n][0]
			}
		}
		return ""
	}
	id := &Identity{Issuer: res.Issuer, Subject: res.Subject, EmailVerified: true, Session: res.SessionIndex, AuthTime: res.AuthnInstant, Claims: map[string][]string{}}
	id.Email = authn.NormalizeEmail(pick(c.EmailAttribute, "email", "mail", "emailaddress", "urn:oid:0.9.2342.19200300.100.1.3", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"))
	if id.Email == "" && strings.Contains(res.Subject, "@") {
		id.Email = authn.NormalizeEmail(res.Subject)
	}
	id.Name = pick(c.NameAttribute, "displayName", "name", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name")
	for _, n := range []string{c.GroupsAttribute, "groups", "memberOf", "http://schemas.xmlsoap.org/claims/Group"} {
		if n != "" && len(res.Attributes[n]) > 0 {
			id.Groups = clipList(res.Attributes[n])
			break
		}
	}
	id.Match = res.Subject
	if c.MatchAttribute != "" {
		id.Match = pick(c.MatchAttribute)
	}
	id.SecondFactor = row0.cfg.SecondFactor.Mode == "claims" && anyOf(res.Contexts, row0.cfg.SecondFactor.Contexts)
	for k, v := range res.Attributes {
		id.Claims[k] = v
	}
	id.Claims["NameID"] = []string{res.Subject}
	id.Claims["AuthnContextClassRef"] = res.Contexts
	// An assertion works once. The identifier is kept until it could not be accepted any more.
	replay := false
	if err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		tag, err := tx.Exec(ctx, "INSERT INTO sso_seen (tenant_id, provider_id, key_hash, seen_until) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
			tenant.String(), cb.Provider.String(), crypto.HashToken("saml\x00"+res.AssertionID), res.Expires)
		replay = err == nil && tag.RowsAffected() == 0
		if err == nil {
			_, err = tx.Exec(ctx, "DELETE FROM sso_seen WHERE seen_until < $1", s.now())
		}
		return err
	}); err != nil {
		return nil, err
	}
	if replay {
		return s.refusal(ctx, tenant, cb, a, &saml.Error{Code: "assertion_replayed", Detail: "the assertion was used before"})
	}
	return s.finish(ctx, tenant, cb, a, id)
}

// refusal records a failed sign-in and returns the code for the console. Only
// failures that resolved to an attempt are written to the audit log, so that
// anyone without a valid flow cannot fill it.
func (s *Service) refusal(ctx context.Context, tenant ids.UUID, cb Callback, a *attemptRow, err error) (*Outcome, error) {
	code, ok := codeOf(err)
	if !ok && !errors.Is(err, ErrBusy) {
		return nil, err
	}
	if errors.Is(err, ErrBusy) {
		code = "provider_busy"
	}
	if a != nil {
		if aerr := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.Actor{Type: "anonymous", ID: "anonymous"}, Action: "sso.refused", Outcome: audit.Denied, Reason: code,
				Target: audit.Target{Type: "identity_provider", ID: ids.Format("idp", cb.Provider)}, Detail: map[string]any{"purpose": a.purpose}})
		}); aerr != nil {
			return nil, aerr
		}
	}
	return &Outcome{Error: code, Redirect: errorRedirect(a, code)}, nil
}

func errorRedirect(a *attemptRow, code string) string {
	if a != nil && (a.purpose == "test") {
		return "/settings/sign-in?sso_error=" + url.QueryEscape(code)
	}
	if a != nil && (a.purpose == "step_up" || a.purpose == "link") {
		next, sep := SafeNext(a.next), "?"
		if strings.Contains(next, "?") {
			sep = "&"
		}
		return next + sep + "sso_error=" + url.QueryEscape(code)
	}
	return "/signin?sso_error=" + url.QueryEscape(code)
}
