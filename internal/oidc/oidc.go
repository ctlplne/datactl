// Package oidc is an OpenID Connect relying party for the authorization code
// flow with PKCE. The provider is not trusted: the discovery document cannot
// point the server at another origin, every token is checked against the
// provider's own key set with an explicit list of algorithms, and every
// response is bounded.
package oidc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/netx"
)

// Limits on what a provider may send or make us do.
const (
	maxDocument   = 1 << 20
	maxJWKS       = 256 << 10
	maxKeys       = 50
	maxTokenBytes = 16 << 10
	minRefresh    = 30 * time.Second // fastest rate at which an unknown key id may trigger a key fetch
	discoveryTTL  = time.Hour
	skew          = time.Minute
	maxIDTokenAge = 10 * time.Minute
)

// DefaultAlgorithms are accepted unless the operator narrows them.
var DefaultAlgorithms = []string{"RS256", "PS256", "ES256", "EdDSA"}

// Error is a failure whose text is safe to show to the person who signs in.
// The reason is a stable code; Detail is for administrators and never holds
// token contents.
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string { return e.Code + ": " + e.Detail }

func fail(code, format string, a ...any) error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// Config describes one provider.
type Config struct {
	Issuer      string
	ClientID    string
	Secret      string // client secret, when the provider authenticates the client by secret
	Key         crypto.SPKey
	AuthMethod  string // client_secret_basic, client_secret_post or private_key_jwt
	RedirectURL string
	Scopes      []string
	Algorithms  []string
	// Origins other than the issuer's that the provider's endpoints may use,
	// as scheme://host[:port]. Some providers serve keys from another host.
	Origins []string
	// AllowHTTP permits plain http. Only for evaluation on a closed network.
	AllowHTTP bool
}

// Metadata is what discovery found, after validation.
type Metadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint,omitempty"`
	BackchannelSupported  bool   `json:"backchannel_logout_supported,omitempty"`
}

// Client talks to one provider.
type Client struct {
	cfg  Config
	http *http.Client
	now  func() time.Time

	mu        sync.Mutex
	meta      *Metadata
	metaAt    time.Time
	keys      map[string]crypto.VerifyKey // by kid; "" holds a key without one when it is the only key
	keysAt    time.Time
	keysTried time.Time
}

// New returns a client. The HTTP client must dial only through netx.
func New(cfg Config, hc *http.Client, now func() time.Time) (*Client, error) {
	if now == nil {
		now = time.Now
	}
	if cfg.ClientID == "" || cfg.RedirectURL == "" {
		return nil, errors.New("oidc: client id and redirect address are required")
	}
	if err := checkURL(cfg, cfg.Issuer, true); err != nil {
		return nil, err
	}
	if len(cfg.Algorithms) == 0 {
		cfg.Algorithms = DefaultAlgorithms
	}
	for _, a := range cfg.Algorithms {
		if !slices.Contains(DefaultAlgorithms, a) && !slices.Contains([]string{"RS384", "RS512", "PS384", "PS512", "ES384", "ES512"}, a) {
			return nil, fmt.Errorf("oidc: algorithm %q is not supported", a)
		}
	}
	if cfg.AuthMethod == "" {
		cfg.AuthMethod = "client_secret_basic"
	}
	switch cfg.AuthMethod {
	case "client_secret_basic", "client_secret_post":
		if cfg.Secret == "" {
			return nil, errors.New("oidc: the client secret is missing")
		}
	case "private_key_jwt":
		if !cfg.Key.Valid() {
			return nil, errors.New("oidc: the client key is missing")
		}
	default:
		return nil, fmt.Errorf("oidc: client authentication %q is not supported", cfg.AuthMethod)
	}
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if c.Timeout == 0 {
		c.Timeout = 15 * time.Second
	}
	return &Client{cfg: cfg, http: &c, now: now}, nil
}

func origin(u *url.URL) string { return strings.ToLower(u.Scheme + "://" + u.Host) }

// checkURL refuses addresses that are not https, carry credentials or fragments
// or lie outside the origins the operator allowed.
func checkURL(cfg Config, raw string, isIssuer bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.Hostname() == "" {
		return fail("endpoint_invalid", "%q is not a usable address", clip(raw))
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !cfg.AllowHTTP) {
		return fail("endpoint_insecure", "%q does not use https", clip(raw))
	}
	if isIssuer {
		if u.RawQuery != "" {
			return fail("endpoint_invalid", "the issuer must not have a query")
		}
		return nil
	}
	issuer, err := url.Parse(cfg.Issuer)
	if err != nil {
		return err
	}
	if origin(u) != origin(issuer) && !slices.ContainsFunc(cfg.Origins, func(o string) bool { return strings.EqualFold(strings.TrimSuffix(o, "/"), origin(u)) }) {
		return fail("endpoint_elsewhere", "%q is on a host that was not configured for this provider", u.Host)
	}
	return nil
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

func (c *Client) get(ctx context.Context, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	return c.do(req, limit)
}

func (c *Client) do(req *http.Request, limit int64) ([]byte, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, netx.ErrNotAllowed) {
			return nil, fail("destination_not_allowed", "the address is not one that this provider may use")
		}
		return nil, fail("provider_unreachable", "the provider did not answer")
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fail("provider_unreachable", "the answer could not be read")
	}
	if int64(len(b)) > limit {
		return nil, fail("response_too_large", "the provider sent more than %d bytes", limit)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &Error{Code: "provider_refused", Detail: fmt.Sprintf("the provider answered %d", resp.StatusCode)}
	}
	return b, nil
}

// Discover returns the validated provider metadata, from cache when fresh.
func (c *Client) Discover(ctx context.Context) (*Metadata, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.meta != nil && c.now().Sub(c.metaAt) < discoveryTTL {
		return c.meta, nil
	}
	b, err := c.get(ctx, strings.TrimSuffix(c.cfg.Issuer, "/")+"/.well-known/openid-configuration", maxDocument)
	if err != nil {
		return nil, err
	}
	var m Metadata
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fail("discovery_invalid", "the discovery document is not JSON")
	}
	if m.Issuer != c.cfg.Issuer {
		return nil, fail("issuer_mismatch", "the discovery document names another issuer")
	}
	for name, v := range map[string]string{"authorization_endpoint": m.AuthorizationEndpoint, "token_endpoint": m.TokenEndpoint, "jwks_uri": m.JWKSURI} {
		if v == "" {
			return nil, fail("discovery_invalid", "the discovery document has no %s", name)
		}
	}
	for _, v := range []string{m.AuthorizationEndpoint, m.TokenEndpoint, m.JWKSURI, m.EndSessionEndpoint} {
		if v == "" {
			continue
		}
		if err := checkURL(c.cfg, v, false); err != nil {
			return nil, err
		}
	}
	c.meta, c.metaAt = &m, c.now()
	return c.meta, nil
}

// AuthRequest is one redirect to the provider.
type AuthRequest struct {
	State, Nonce, Verifier string
	Login                  bool           // prompt=login: the person authenticates again
	MaxAge                 *time.Duration // zero forces a new authentication
	ACR                    []string
	LoginHint              string
}

// NewVerifier returns a PKCE verifier.
func NewVerifier() string {
	return strings.TrimPrefix(strings.ReplaceAll(crypto.NewToken("pkc"), "_", "-"), "dctl-pkc-")
}

func challenge(verifier string) string {
	return base64.RawURLEncoding.EncodeToString(crypto.HashBytes([]byte(verifier)))
}

// AuthURL builds the address to send the browser to.
func (c *Client) AuthURL(ctx context.Context, r AuthRequest) (string, error) {
	m, err := c.Discover(ctx)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(m.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	scopes := slices.Clone(c.cfg.Scopes)
	if !slices.Contains(scopes, "openid") {
		scopes = append([]string{"openid"}, scopes...)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", c.cfg.RedirectURL)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", r.State)
	q.Set("nonce", r.Nonce)
	q.Set("code_challenge", challenge(r.Verifier))
	q.Set("code_challenge_method", "S256")
	if r.Login {
		q.Set("prompt", "login")
	}
	if r.MaxAge != nil {
		q.Set("max_age", fmt.Sprint(int64(r.MaxAge.Seconds())))
	}
	if len(r.ACR) > 0 {
		q.Set("acr_values", strings.Join(r.ACR, " "))
	}
	if r.LoginHint != "" {
		q.Set("login_hint", r.LoginHint)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// EndSessionURL returns the provider's logout address, or "" when it has none.
func (c *Client) EndSessionURL(ctx context.Context, idTokenHint, postLogout string) string {
	m, err := c.Discover(ctx)
	if err != nil || m.EndSessionEndpoint == "" {
		return ""
	}
	u, err := url.Parse(m.EndSessionEndpoint)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("client_id", c.cfg.ClientID)
	if idTokenHint != "" {
		q.Set("id_token_hint", idTokenHint)
	}
	if postLogout != "" {
		q.Set("post_logout_redirect_uri", postLogout)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// Tokens is what the token endpoint returned that we keep for a moment.
type Tokens struct{ IDToken string }

// Exchange trades the code for tokens.
func (c *Client) Exchange(ctx context.Context, code, verifier string) (*Tokens, error) {
	m, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {c.cfg.RedirectURL}, "code_verifier": {verifier}, "client_id": {c.cfg.ClientID}}
	switch c.cfg.AuthMethod {
	case "client_secret_post":
		form.Set("client_secret", c.cfg.Secret)
	case "private_key_jwt":
		a, err := c.assertion(m.TokenEndpoint)
		if err != nil {
			return nil, err
		}
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", a)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	if c.cfg.AuthMethod == "client_secret_basic" {
		req.SetBasicAuth(url.QueryEscape(c.cfg.ClientID), url.QueryEscape(c.cfg.Secret))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	b, err := c.do(req, maxDocument)
	if err != nil {
		var e *Error
		if errors.As(err, &e) && e.Code == "provider_refused" {
			return nil, fail("code_refused", "the provider refused the authorization code")
		}
		return nil, err
	}
	var r struct {
		TokenType string `json:"token_type"`
		IDToken   string `json:"id_token"`
	}
	if err := json.Unmarshal(b, &r); err != nil || r.IDToken == "" || !strings.EqualFold(r.TokenType, "bearer") {
		return nil, fail("token_response_invalid", "the token response has no identity token")
	}
	return &Tokens{IDToken: r.IDToken}, nil
}

func (c *Client) assertion(audience string) (string, error) {
	now := c.now()
	h, _ := json.Marshal(map[string]string{"alg": c.cfg.Key.JWSAlgorithm(), "typ": "JWT", "kid": c.cfg.Key.Thumbprint()})
	p, _ := json.Marshal(map[string]any{"iss": c.cfg.ClientID, "sub": c.cfg.ClientID, "aud": audience, "jti": crypto.NewToken("jti"), "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()})
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	sig, err := c.cfg.Key.SignJWS([]byte(in))
	if err != nil {
		return "", err
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Expect says what the token must prove.
type Expect struct {
	Nonce  string
	MaxAge *time.Duration // when set, auth_time is required and must be recent enough
}

// Claims are the verified claims of an identity token.
type Claims struct {
	Subject string
	Session string // sid
	All     map[string]any
	// AuthTime is the moment the person authenticated, when the provider said.
	AuthTime *time.Time
	IssuedAt time.Time
}

// Strings reads a claim that is a string or a list of strings.
func (c *Claims) Strings(name string) []string {
	switch v := c.All[name].(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// String reads a string claim.
func (c *Claims) String(name string) string { s, _ := c.All[name].(string); return s }

// Bool reads a boolean claim; the string "true" counts because some providers send it.
func (c *Claims) Bool(name string) bool {
	switch v := c.All[name].(type) {
	case bool:
		return v
	case string:
		return v == "true"
	}
	return false
}

type header struct {
	Alg  string   `json:"alg"`
	Kid  string   `json:"kid"`
	Typ  string   `json:"typ"`
	Crit []string `json:"crit"`
	JKU  string   `json:"jku"`
	JWK  any      `json:"jwk"`
	X5U  string   `json:"x5u"`
	X5C  any      `json:"x5c"`
	ZIP  string   `json:"zip"`
	ENC  string   `json:"enc"`
}

// parse checks the shape and the signature and returns the payload.
func (c *Client) parse(ctx context.Context, raw string) (map[string]any, error) {
	if len(raw) > maxTokenBytes {
		return nil, fail("token_invalid", "the token is too large")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, fail("token_invalid", "the token is not a signed token")
	}
	var h header
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(hb, &h) != nil {
		return nil, fail("token_invalid", "the token header cannot be read")
	}
	// The key comes from the provider's key set, never from the token.
	if h.JKU != "" || h.JWK != nil || h.X5U != "" || h.X5C != nil || len(h.Crit) > 0 || h.ZIP != "" || h.ENC != "" {
		return nil, fail("token_invalid", "the token header asks for something that is not accepted")
	}
	if !slices.Contains(c.cfg.Algorithms, h.Alg) {
		return nil, fail("algorithm_refused", "the token is signed with %q, which is not accepted", clip(h.Alg))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fail("token_invalid", "the signature cannot be read")
	}
	key, err := c.key(ctx, h.Kid, false)
	if err != nil {
		return nil, err
	}
	signed := []byte(parts[0] + "." + parts[1])
	if key.VerifyJWS(h.Alg, signed, sig) != nil {
		// The provider may have replaced a key under the same id. One fresh look
		// at its key set, within the refresh limit, settles it.
		if key, err = c.key(ctx, h.Kid, true); err != nil || key.VerifyJWS(h.Alg, signed, sig) != nil {
			return nil, fail("signature_invalid", "the signature does not match the provider's key")
		}
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fail("token_invalid", "the payload cannot be read")
	}
	var all map[string]any
	dec := json.NewDecoder(bytes.NewReader(pb))
	if err := dec.Decode(&all); err != nil {
		return nil, fail("token_invalid", "the payload is not JSON")
	}
	return all, nil
}

func (c *Client) key(ctx context.Context, kid string, again bool) (crypto.VerifyKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	lookup := func() (crypto.VerifyKey, bool) {
		if k, ok := c.keys[kid]; ok {
			return k, true
		}
		if kid == "" && len(c.keys) == 1 {
			for _, k := range c.keys {
				return k, true
			}
		}
		return crypto.VerifyKey{}, false
	}
	if k, ok := lookup(); ok && !again && c.now().Sub(c.keysAt) < discoveryTTL {
		return k, nil
	}
	// A key that is not known, or a set that is old: fetch again, but never more
	// often than the limit, so that tokens with invented key ids cannot make
	// us hammer the provider.
	if c.keys == nil || c.now().Sub(c.keysTried) >= minRefresh {
		c.keysTried = c.now()
		c.mu.Unlock()
		m, err := c.Discover(ctx)
		var set map[string]crypto.VerifyKey
		if err == nil {
			set, err = c.fetchKeys(ctx, m.JWKSURI)
		}
		c.mu.Lock()
		if err != nil {
			if k, ok := lookup(); ok && c.keys != nil {
				return k, nil // an old key set still verifies; a rotation will be noticed at the next refresh
			}
			return crypto.VerifyKey{}, err
		}
		c.keys, c.keysAt = set, c.now()
	}
	if k, ok := lookup(); ok {
		return k, nil
	}
	return crypto.VerifyKey{}, fail("key_unknown", "the token was signed with a key that the provider does not publish")
}

func (c *Client) fetchKeys(ctx context.Context, uri string) (map[string]crypto.VerifyKey, error) {
	b, err := c.get(ctx, uri, maxJWKS)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(b, &set); err != nil || len(set.Keys) == 0 {
		return nil, fail("jwks_invalid", "the key set is empty or not JSON")
	}
	if len(set.Keys) > maxKeys {
		return nil, fail("jwks_invalid", "the key set has more than %d keys", maxKeys)
	}
	out := map[string]crypto.VerifyKey{}
	for _, raw := range set.Keys {
		k, err := crypto.ParseJWK(raw)
		if err != nil {
			continue // keys for encryption or of other types are ignored
		}
		out[k.KeyID()] = k
	}
	if len(out) == 0 {
		return nil, fail("jwks_invalid", "the key set holds no usable signature key")
	}
	return out, nil
}

func audiences(v any) []string {
	switch a := v.(type) {
	case string:
		return []string{a}
	case []any:
		var out []string
		for _, x := range a {
			s, ok := x.(string)
			if !ok {
				return nil
			}
			out = append(out, s)
		}
		return out
	}
	return nil
}

func number(v any) (time.Time, bool) {
	f, ok := v.(float64)
	if !ok || f < 0 || f > 1e11 {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

// Verify checks an identity token from the token endpoint.
func (c *Client) Verify(ctx context.Context, raw string, e Expect) (*Claims, error) {
	all, err := c.parse(ctx, raw)
	if err != nil {
		return nil, err
	}
	now := c.now()
	if iss, _ := all["iss"].(string); iss != c.cfg.Issuer {
		return nil, fail("issuer_mismatch", "the token was issued by someone else")
	}
	aud := audiences(all["aud"])
	if !slices.Contains(aud, c.cfg.ClientID) {
		return nil, fail("audience_mismatch", "the token is not for this client")
	}
	if azp, present := all["azp"]; present {
		if s, _ := azp.(string); s != c.cfg.ClientID {
			return nil, fail("azp_mismatch", "the token was issued to another client")
		}
	} else if len(aud) > 1 {
		return nil, fail("azp_mismatch", "a token for several audiences must name its authorized party")
	}
	exp, ok := number(all["exp"])
	if !ok || !exp.After(now.Add(-skew)) {
		return nil, fail("token_expired", "the token has expired")
	}
	iat, ok := number(all["iat"])
	if !ok || iat.After(now.Add(skew)) || now.Sub(iat) > maxIDTokenAge {
		return nil, fail("token_time", "the token was not issued just now")
	}
	if nbf, present := all["nbf"]; present {
		if t, ok := number(nbf); !ok || t.After(now.Add(skew)) {
			return nil, fail("token_time", "the token is not valid yet")
		}
	}
	if n, _ := all["nonce"].(string); e.Nonce == "" || n != e.Nonce {
		return nil, fail("nonce_mismatch", "the token does not belong to this sign-in")
	}
	sub, _ := all["sub"].(string)
	if sub == "" || len(sub) > 255 {
		return nil, fail("subject_invalid", "the token has no usable subject")
	}
	cl := &Claims{Subject: sub, All: all, IssuedAt: iat}
	cl.Session, _ = all["sid"].(string)
	if t, ok := number(all["auth_time"]); ok {
		if t.After(now.Add(skew)) {
			return nil, fail("token_time", "the authentication time lies in the future")
		}
		cl.AuthTime = &t
	}
	if e.MaxAge != nil {
		if cl.AuthTime == nil || now.Sub(*cl.AuthTime) > *e.MaxAge+skew {
			return nil, fail("not_fresh", "the person did not authenticate again as asked")
		}
	}
	return cl, nil
}

// LogoutClaims are the verified claims of a back-channel logout token.
type LogoutClaims struct {
	Subject, Session, ID string
	Expires              time.Time
}

const backchannelEvent = "http://schemas.openid.net/event/backchannel-logout"

// VerifyLogout checks a back-channel logout token.
func (c *Client) VerifyLogout(ctx context.Context, raw string) (*LogoutClaims, error) {
	all, err := c.parse(ctx, raw)
	if err != nil {
		return nil, err
	}
	now := c.now()
	if iss, _ := all["iss"].(string); iss != c.cfg.Issuer {
		return nil, fail("issuer_mismatch", "the token was issued by someone else")
	}
	if !slices.Contains(audiences(all["aud"]), c.cfg.ClientID) {
		return nil, fail("audience_mismatch", "the token is not for this client")
	}
	if _, present := all["nonce"]; present {
		return nil, fail("token_invalid", "a logout token must not carry a nonce")
	}
	if ev, ok := all["events"].(map[string]any); !ok || ev[backchannelEvent] == nil {
		return nil, fail("token_invalid", "the token is not a logout token")
	}
	iat, ok := number(all["iat"])
	if !ok || iat.After(now.Add(skew)) || now.Sub(iat) > maxIDTokenAge {
		return nil, fail("token_time", "the logout token is not recent")
	}
	exp, hasExp := number(all["exp"])
	if hasExp && !exp.After(now.Add(-skew)) {
		return nil, fail("token_expired", "the logout token has expired")
	}
	if !hasExp {
		exp = iat.Add(maxIDTokenAge)
	}
	jti, _ := all["jti"].(string)
	sub, _ := all["sub"].(string)
	sid, _ := all["sid"].(string)
	if jti == "" || sub == "" && sid == "" {
		return nil, fail("token_invalid", "the logout token names neither a person nor a session")
	}
	return &LogoutClaims{Subject: sub, Session: sid, ID: jti, Expires: exp}, nil
}
