package oidc_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/oidc"
	"github.com/ctlplne/datactl/lab/idp"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type rig struct {
	p   *idp.OIDC
	c   *oidc.Client
	clk *clock
}

func newRig(t *testing.T, mod func(*oidc.Config)) *rig {
	t.Helper()
	p := idp.NewOIDC("datactl-client", "client-secret-for-tests")
	t.Cleanup(p.Close)
	cfg := oidc.Config{Issuer: p.Issuer(), ClientID: "datactl-client", Secret: "client-secret-for-tests", RedirectURL: "https://datactl.example/cb", AllowHTTP: true}
	if mod != nil {
		mod(&cfg)
	}
	clk := &clock{t: time.Now()}
	c, err := oidc.New(cfg, &http.Client{}, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	return &rig{p, c, clk}
}

// login plays one sign-in and returns the verification result.
func (r *rig) login(t *testing.T, req oidc.AuthRequest, maxAge *time.Duration) (*oidc.Claims, error) {
	t.Helper()
	req.State, req.Nonce, req.Verifier = "state-1", "nonce-1", oidc.NewVerifier()
	u, err := r.c.AuthURL(context.Background(), req)
	if err != nil {
		return nil, err
	}
	cb, err := idp.Visit(u)
	if err != nil {
		t.Fatal(err)
	}
	if cb.Query().Get("state") != "state-1" {
		t.Fatalf("state did not come back: %s", cb)
	}
	tok, err := r.c.Exchange(context.Background(), cb.Query().Get("code"), req.Verifier)
	if err != nil {
		return nil, err
	}
	return r.c.Verify(context.Background(), tok.IDToken, oidc.Expect{Nonce: "nonce-1", MaxAge: maxAge})
}

func code(err error) string {
	var e *oidc.Error
	if errors.As(err, &e) {
		return e.Code
	}
	if err == nil {
		return ""
	}
	return "other: " + err.Error()
}

func TestHonestFlowAndRequest(t *testing.T) {
	r := newRig(t, nil)
	r.p.Person.Groups = []string{"datactl-admins"}
	u, err := r.c.AuthURL(context.Background(), oidc.AuthRequest{State: "s", Nonce: "n", Verifier: oidc.NewVerifier(), Login: true, MaxAge: new(time.Duration), ACR: []string{"mfa"}})
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.Parse(u)
	v := q.Query()
	for k, want := range map[string]string{"response_type": "code", "client_id": "datactl-client", "state": "s", "nonce": "n", "code_challenge_method": "S256", "prompt": "login", "max_age": "0", "acr_values": "mfa"} {
		if v.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, v.Get(k), want)
		}
	}
	if len(v.Get("code_challenge")) != 43 || strings.Contains(u, "client-secret") {
		t.Errorf("challenge %q or secret in the address", v.Get("code_challenge"))
	}
	cl, err := r.login(t, oidc.AuthRequest{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cl.Subject != "sub-1001" || cl.String("email") != "dana@halden.example" || !cl.Bool("email_verified") || len(cl.Strings("groups")) != 1 || cl.Session == "" {
		t.Errorf("claims %+v", cl)
	}
}

func TestIdentityTokenAttacks(t *testing.T) {
	past := func(d time.Duration) int64 { return time.Now().Add(-d).Unix() }
	future := func(d time.Duration) int64 { return time.Now().Add(d).Unix() }
	cases := []struct {
		name string
		tune func(*idp.OIDC)
		want string
	}{
		{"another issuer", func(p *idp.OIDC) { p.Tweak = func(c map[string]any) { c["iss"] = "https://evil.example" } }, "issuer_mismatch"},
		{"issuer with a trailing slash", func(p *idp.OIDC) { p.Tweak = func(c map[string]any) { c["iss"] = p.Issuer() + "/" } }, "issuer_mismatch"},
		{"another audience", func(p *idp.OIDC) { p.Tweak = func(c map[string]any) { c["aud"] = "someone-else" } }, "audience_mismatch"},
		{"audience list without us", func(p *idp.OIDC) { p.Tweak = func(c map[string]any) { c["aud"] = []string{"a", "b"} } }, "audience_mismatch"},
		{"two audiences without azp", func(p *idp.OIDC) { p.Tweak = func(c map[string]any) { c["aud"] = []string{"datactl-client", "other"} } }, "azp_mismatch"},
		{"azp of another client", func(p *idp.OIDC) {
			p.Tweak = func(c map[string]any) { c["aud"] = []string{"datactl-client", "other"}; c["azp"] = "other" }
		}, "azp_mismatch"},
		{"azp not a string", func(p *idp.OIDC) { p.Tweak = func(c map[string]any) { c["azp"] = 7 } }, "azp_mismatch"},
		{"expired", func(p *idp.OIDC) { p.Tweak = func(c map[string]any) { c["exp"] = past(time.Hour) } }, "token_expired"},
		{"no expiry", func(p *idp.OIDC) { p.Tweak = func(c map[string]any) { delete(c, "exp") } }, "token_expired"},
		{"issued in the future", func(p *idp.OIDC) { p.Tweak = func(c map[string]any) { c["iat"] = future(time.Hour) } }, "token_time"},
		{"issued long ago", func(p *idp.OIDC) {
			p.Tweak = func(c map[string]any) { c["iat"] = past(time.Hour); c["exp"] = future(time.Hour) }
		}, "token_time"},
		{"not yet valid", func(p *idp.OIDC) { p.Tweak = func(c map[string]any) { c["nbf"] = future(time.Hour) } }, "token_time"},
		{"another nonce", func(p *idp.OIDC) { p.Tweak = func(c map[string]any) { c["nonce"] = "replayed" } }, "nonce_mismatch"},
		{"no nonce", func(p *idp.OIDC) { p.Tweak = func(c map[string]any) { delete(c, "nonce") } }, "nonce_mismatch"},
		{"no subject", func(p *idp.OIDC) { p.Tweak = func(c map[string]any) { delete(c, "sub") } }, "subject_invalid"},
		{"subject that is a number", func(p *idp.OIDC) { p.Tweak = func(c map[string]any) { c["sub"] = 1001 } }, "subject_invalid"},
		{"algorithm none", func(p *idp.OIDC) { p.SignAs = "none" }, "algorithm_refused"},
		{"symmetric key confusion", func(p *idp.OIDC) { p.SignAs = "HS256" }, "algorithm_refused"},
		{"a key the provider never published", func(p *idp.OIDC) { p.SignAs = "foreign" }, "signature_invalid"},
		{"unknown key id", func(p *idp.OIDC) { p.Header = func(h map[string]any) { h["kid"] = "invented" } }, "key_unknown"},
		{"key set url in the header", func(p *idp.OIDC) { p.Header = func(h map[string]any) { h["jku"] = "https://evil.example/keys" } }, "token_invalid"},
		{"embedded key in the header", func(p *idp.OIDC) { p.Header = func(h map[string]any) { h["jwk"] = map[string]any{"kty": "RSA"} } }, "token_invalid"},
		{"critical header", func(p *idp.OIDC) { p.Header = func(h map[string]any) { h["crit"] = []string{"exp"} } }, "token_invalid"},
		{"algorithm in the header not the one signed", func(p *idp.OIDC) { p.Header = func(h map[string]any) { h["alg"] = "ES256" } }, "signature_invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, nil)
			tc.tune(r.p)
			if got := code(second(r.login(t, oidc.AuthRequest{}, nil))); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func second(_ *oidc.Claims, err error) error { return err }

func TestAlgorithmListIsEnforced(t *testing.T) {
	r := newRig(t, func(c *oidc.Config) { c.Algorithms = []string{"ES256"} })
	if got := code(second(r.login(t, oidc.AuthRequest{}, nil))); got != "algorithm_refused" {
		t.Fatalf("RS256 with an ES256-only configuration: %q", got)
	}
	r.p.SignAs = "ES256"
	if got := code(second(r.login(t, oidc.AuthRequest{}, nil))); got != "" {
		t.Fatalf("ES256 with an ES256 key: %q", got)
	}
	// An EC key must not verify an RSA algorithm, and the reverse.
	r.p.Header = func(h map[string]any) { h["kid"] = "rsa-1" }
	if got := code(second(r.login(t, oidc.AuthRequest{}, nil))); got != "signature_invalid" {
		t.Fatalf("ES256 token under the id of an RSA key: %q", got)
	}
}

func TestFreshnessIsEnforcedAgainstACarelessProvider(t *testing.T) {
	r := newRig(t, nil)
	r.p.IgnoreFreshness = true
	r.p.AuthTime = time.Now().Add(-time.Hour)
	zero := time.Duration(0)
	if got := code(second(r.login(t, oidc.AuthRequest{Login: true, MaxAge: &zero}, &zero))); got != "not_fresh" {
		t.Fatalf("an hour old authentication for max_age=0: %q", got)
	}
	r.p.Tweak = func(c map[string]any) { delete(c, "auth_time") }
	if got := code(second(r.login(t, oidc.AuthRequest{}, &zero))); got != "not_fresh" {
		t.Fatalf("no auth_time although max_age was asked: %q", got)
	}
	r.p.Tweak, r.p.IgnoreFreshness = nil, false
	if got := code(second(r.login(t, oidc.AuthRequest{Login: true, MaxAge: &zero}, &zero))); got != "" {
		t.Fatalf("an honest provider: %q", got)
	}
}

func TestDiscoveryCannotPointElsewhere(t *testing.T) {
	for name, tune := range map[string]func(map[string]any){
		"token endpoint": func(d map[string]any) { d["token_endpoint"] = "http://169.254.169.254/latest/api/token" },
		"key set":        func(d map[string]any) { d["jwks_uri"] = "http://127.0.0.1:1/keys" },
		"authorization":  func(d map[string]any) { d["authorization_endpoint"] = "https://evil.example/authorize" },
		"end session":    func(d map[string]any) { d["end_session_endpoint"] = "http://10.0.0.5/logout" },
		"credentials in url": func(d map[string]any) {
			d["token_endpoint"] = strings.Replace(d["issuer"].(string), "http://", "http://u:p@", 1) + "/token"
		},
		"no scheme":      func(d map[string]any) { d["token_endpoint"] = "//evil.example/token" },
		"file":           func(d map[string]any) { d["jwks_uri"] = "file:///etc/passwd" },
		"missing token":  func(d map[string]any) { delete(d, "token_endpoint") },
		"another issuer": func(d map[string]any) { d["issuer"] = "https://evil.example" },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			r.p.Discovery = tune
			_, err := r.c.Discover(context.Background())
			if err == nil {
				t.Fatal("discovery accepted a document that points elsewhere")
			}
			if c := code(err); c == "" || strings.HasPrefix(c, "other") {
				t.Fatalf("unclassified error: %v", err)
			}
		})
	}
	t.Run("an extra origin that the operator allowed", func(t *testing.T) {
		r := newRig(t, func(c *oidc.Config) { c.Origins = []string{"https://keys.example"} })
		r.p.Discovery = func(d map[string]any) { d["jwks_uri"] = "https://keys.example/jwks" }
		if _, err := r.c.Discover(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("http is refused without the evaluation switch", func(t *testing.T) {
		p := idp.NewOIDC("c", "s")
		defer p.Close()
		if _, err := oidc.New(oidc.Config{Issuer: p.Issuer(), ClientID: "c", Secret: "s", RedirectURL: "https://x/cb"}, &http.Client{}, nil); code(err) != "endpoint_insecure" {
			t.Fatalf("%v", err)
		}
	})
}

func TestTokenEndpointIsBounded(t *testing.T) {
	r := newRig(t, nil)
	r.p.TokenBody = func(string) []byte { return []byte(strings.Repeat("x", 2<<20)) }
	if got := code(second(r.login(t, oidc.AuthRequest{}, nil))); got != "response_too_large" {
		t.Fatalf("2 MiB token response: %q", got)
	}
	r = newRig(t, nil)
	r.p.TokenBody = func(string) []byte { return []byte(`{"token_type":"Bearer"}`) }
	if got := code(second(r.login(t, oidc.AuthRequest{}, nil))); got != "token_response_invalid" {
		t.Fatalf("no identity token: %q", got)
	}
	r = newRig(t, nil)
	r.p.TokenStatus = http.StatusFound // a redirect is never followed
	if got := code(second(r.login(t, oidc.AuthRequest{}, nil))); got != "code_refused" {
		t.Fatalf("redirect from the token endpoint: %q", got)
	}
	r = newRig(t, nil)
	r.p.JWKS = func([]byte) []byte { return []byte(strings.Repeat(" ", 300<<10)) }
	if got := code(second(r.login(t, oidc.AuthRequest{}, nil))); got != "response_too_large" {
		t.Fatalf("300 KiB key set: %q", got)
	}
	r = newRig(t, nil)
	r.p.JWKS = func([]byte) []byte { return []byte(`{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}`) }
	if got := code(second(r.login(t, oidc.AuthRequest{}, nil))); got != "jwks_invalid" {
		t.Fatalf("a key set with only a symmetric key: %q", got)
	}
}

func TestKeyRefreshIsBoundedAndFollowsRotation(t *testing.T) {
	r := newRig(t, nil)
	if _, err := r.login(t, oidc.AuthRequest{}, nil); err != nil {
		t.Fatal(err)
	}
	base := r.p.Hits["/jwks"]
	r.p.Header = func(h map[string]any) { h["kid"] = "invented" }
	for range 25 {
		if got := code(second(r.login(t, oidc.AuthRequest{}, nil))); got != "key_unknown" {
			t.Fatalf("%q", got)
		}
	}
	if n := r.p.Hits["/jwks"] - base; n > 1 {
		t.Fatalf("25 tokens with invented key ids caused %d key set fetches", n)
	}
	// A rotation under the same key id is noticed after the refresh limit.
	r.p.Header = nil
	r.p.Revoked["x"] = true
	old := r.p.RSA
	r.p.RSA = r.p.Foreign
	r.clk.add(time.Minute)
	if _, err := r.login(t, oidc.AuthRequest{}, nil); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	_ = old
}

func TestPrivateKeyClientAuthentication(t *testing.T) {
	key, _, _, err := crypto.GenerateSPKey("datactl", 1)
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(t, func(c *oidc.Config) { c.AuthMethod, c.Secret, c.Key = "private_key_jwt", "", key })
	if _, err := r.login(t, oidc.AuthRequest{}, nil); err != nil {
		t.Fatal(err)
	}
	f := r.p.Last["/token"]
	if f.Get("client_assertion") == "" || f.Get("client_secret") != "" || f.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Errorf("token request %v", f)
	}
}

func TestBackchannelLogoutTokens(t *testing.T) {
	cases := map[string]struct {
		tune func(c map[string]any)
		want string
	}{
		"honest":            {nil, ""},
		"with a nonce":      {func(c map[string]any) { c["nonce"] = "x" }, "token_invalid"},
		"without the event": {func(c map[string]any) { delete(c, "events") }, "token_invalid"},
		"another audience":  {func(c map[string]any) { c["aud"] = "other" }, "audience_mismatch"},
		"another issuer":    {func(c map[string]any) { c["iss"] = "https://evil.example" }, "issuer_mismatch"},
		"no subject or sid": {func(c map[string]any) { delete(c, "sub"); delete(c, "sid") }, "token_invalid"},
		"no jti":            {func(c map[string]any) { delete(c, "jti") }, "token_invalid"},
		"expired":           {func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, "token_expired"},
		"issued long ago":   {func(c map[string]any) { c["iat"] = time.Now().Add(-time.Hour).Unix() }, "token_time"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			_, err := r.c.VerifyLogout(context.Background(), r.p.LogoutToken(tc.tune))
			if got := code(err); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	r := newRig(t, nil)
	r.p.SignAs = "none"
	if got := code(second2(r.c.VerifyLogout(context.Background(), r.p.LogoutToken(nil)))); got != "algorithm_refused" {
		t.Fatalf("unsigned logout token: %q", got)
	}
}

func second2(_ *oidc.LogoutClaims, err error) error { return err }
