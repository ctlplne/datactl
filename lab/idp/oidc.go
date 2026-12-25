// Package idp holds identity providers for tests: an OpenID Connect provider
// and a SAML signer that can lie in every field. They share no code with the
// product, so a test asserts on what a hostile or careless provider can make
// the product accept.
package idp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Person is who signs in at the provider.
type Person struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Groups        []string
	AMR           []string
	ACR           string
	Extra         map[string]any
}

// OIDC is a provider that answers the authorization code flow. Every field of
// the identity token can be changed before it is signed.
type OIDC struct {
	Server       *httptest.Server
	ClientID     string
	ClientSecret string
	RSA          *rsa.PrivateKey
	EC           *ecdsa.PrivateKey
	Person       Person

	mu sync.Mutex
	// Tweak changes the claims before signing; Header changes the JOSE header.
	Tweak  func(claims map[string]any)
	Header func(h map[string]any)
	// SignAs picks the algorithm: RS256 (default), ES256, none, HS256 (with the
	// public key as the secret, the classic confusion attack) or "foreign" (a
	// key the provider never published).
	SignAs string
	// Discovery changes the discovery document before it is served.
	Discovery func(doc map[string]any)
	// TokenStatus, when set, makes the token endpoint answer with it.
	TokenStatus int
	// TokenBody, when set, replaces the token response.
	TokenBody func(idToken string) []byte
	// JWKS, when set, replaces the key set.
	JWKS func(def []byte) []byte
	// TokenHang, when set, makes the token endpoint wait until it is closed.
	TokenHang chan struct{}
	// LoginRequired makes the provider ignore max_age and prompt, as a careless one would.
	IgnoreFreshness bool
	AuthTime        time.Time // zero means now

	codes   map[string]code
	Hits    map[string]int
	Last    map[string]url.Values // last request per path
	Foreign *rsa.PrivateKey
	Revoked map[string]bool
}

type code struct {
	nonce, challenge, redirect, client string
	at                                 time.Time
	maxAge                             *int64
	login                              bool
}

var (
	keysOnce                 sync.Once
	sharedRSA, sharedForeign *rsa.PrivateKey
	sharedEC                 *ecdsa.PrivateKey
)

// NewOIDC starts a provider. Close the server when done.
func NewOIDC(clientID, clientSecret string) *OIDC {
	p := &OIDC{ClientID: clientID, ClientSecret: clientSecret, codes: map[string]code{}, Hits: map[string]int{}, Last: map[string]url.Values{}, Revoked: map[string]bool{}}
	keysOnce.Do(func() {
		sharedRSA, _ = rsa.GenerateKey(rand.Reader, 2048)
		sharedForeign, _ = rsa.GenerateKey(rand.Reader, 2048)
		sharedEC, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	})
	p.RSA, p.Foreign, p.EC = sharedRSA, sharedForeign, sharedEC
	p.Person = Person{Subject: "sub-1001", Email: "dana@halden.example", EmailVerified: true, Name: "Dana Okafor"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("/jwks", p.jwks)
	mux.HandleFunc("/authorize", p.authorize)
	mux.HandleFunc("/token", p.token)
	p.Server = httptest.NewServer(mux)
	return p
}

// Issuer is the provider's address.
func (p *OIDC) Issuer() string { return p.Server.URL }

// Close stops the provider.
func (p *OIDC) Close() { p.Server.Close() }

func (p *OIDC) hit(r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Hits[r.URL.Path]++
	_ = r.ParseForm()
	p.Last[r.URL.Path] = r.Form
}

func (p *OIDC) discovery(w http.ResponseWriter, r *http.Request) {
	p.hit(r)
	doc := map[string]any{"issuer": p.Issuer(), "authorization_endpoint": p.Issuer() + "/authorize", "token_endpoint": p.Issuer() + "/token", "jwks_uri": p.Issuer() + "/jwks",
		"end_session_endpoint": p.Issuer() + "/logout", "backchannel_logout_supported": true, "id_token_signing_alg_values_supported": []string{"RS256"}}
	if p.Discovery != nil {
		p.Discovery(doc)
	}
	_ = json.NewEncoder(w).Encode(doc)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (p *OIDC) jwks(w http.ResponseWriter, r *http.Request) {
	p.hit(r)
	set := map[string]any{"keys": []any{
		map[string]any{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "rsa-1", "n": b64(p.RSA.N.Bytes()), "e": b64(big.NewInt(int64(p.RSA.E)).Bytes())},
		map[string]any{"kty": "EC", "use": "sig", "alg": "ES256", "kid": "ec-1", "crv": "P-256", "x": b64(pad(p.EC.X.Bytes())), "y": b64(pad(p.EC.Y.Bytes()))},
	}}
	b, _ := json.Marshal(set)
	if p.JWKS != nil {
		b = p.JWKS(b)
	}
	_, _ = w.Write(b)
}

func pad(b []byte) []byte {
	if len(b) >= 32 {
		return b
	}
	return append(make([]byte, 32-len(b)), b...)
}

func (p *OIDC) authorize(w http.ResponseWriter, r *http.Request) {
	p.hit(r)
	q := r.URL.Query()
	redirect := q.Get("redirect_uri")
	c := code{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: redirect, client: q.Get("client_id"), at: time.Now(), login: q.Get("prompt") == "login"}
	if v := q.Get("max_age"); v != "" {
		var n int64
		_, _ = fmt.Sscan(v, &n)
		c.maxAge = &n
	}
	id := fmt.Sprintf("code-%d", time.Now().UnixNano())
	p.mu.Lock()
	p.codes[id] = c
	p.mu.Unlock()
	u, _ := url.Parse(redirect)
	v := u.Query()
	v.Set("code", id)
	v.Set("state", q.Get("state"))
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound) //nolint:gosec // a fake provider that sends the browser where the client asked
}

func (p *OIDC) token(w http.ResponseWriter, r *http.Request) {
	p.hit(r)
	if p.TokenHang != nil {
		select {
		case <-p.TokenHang:
		case <-r.Context().Done():
		}
		return
	}
	_ = r.ParseForm()
	user, pass, basic := r.BasicAuth()
	p.mu.Lock()
	c, ok := p.codes[r.Form.Get("code")]
	delete(p.codes, r.Form.Get("code"))
	p.mu.Unlock()
	secretOK := basic && user == url.QueryEscape(p.ClientID) && pass == url.QueryEscape(p.ClientSecret) || r.Form.Get("client_secret") == p.ClientSecret && p.ClientSecret != "" || r.Form.Get("client_assertion") != ""
	sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	if !ok || !secretOK || b64(sum[:]) != c.challenge || r.Form.Get("redirect_uri") != c.redirect {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	if p.TokenStatus != 0 {
		w.WriteHeader(p.TokenStatus)
		return
	}
	tok := p.IDToken(c.nonce, c.maxAge != nil || c.login)
	if p.TokenBody != nil {
		_, _ = w.Write(p.TokenBody(tok))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": tok, "expires_in": 300})
}

// Claims returns an honest set of claims for the person.
func (p *OIDC) Claims(nonce string, fresh bool) map[string]any {
	now := time.Now()
	auth := p.AuthTime
	if auth.IsZero() || fresh && !p.IgnoreFreshness {
		auth = now
	}
	c := map[string]any{"iss": p.Issuer(), "sub": p.Person.Subject, "aud": p.ClientID, "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "nonce": nonce,
		"auth_time": auth.Unix(), "email": p.Person.Email, "email_verified": p.Person.EmailVerified, "name": p.Person.Name, "sid": "sid-" + p.Person.Subject}
	if len(p.Person.Groups) > 0 {
		c["groups"] = p.Person.Groups
	}
	if len(p.Person.AMR) > 0 {
		c["amr"] = p.Person.AMR
	}
	if p.Person.ACR != "" {
		c["acr"] = p.Person.ACR
	}
	for k, v := range p.Person.Extra {
		c[k] = v
	}
	return c
}

// IDToken builds, tweaks and signs the identity token.
func (p *OIDC) IDToken(nonce string, fresh bool) string {
	c := p.Claims(nonce, fresh)
	if p.Tweak != nil {
		p.Tweak(c)
	}
	return p.Sign(c)
}

// Sign signs arbitrary claims the way SignAs says.
func (p *OIDC) Sign(claims map[string]any) string {
	h := map[string]any{"typ": "JWT"}
	alg := p.SignAs
	if alg == "" {
		alg = "RS256"
	}
	switch alg {
	case "RS256", "foreign":
		h["alg"], h["kid"] = "RS256", "rsa-1"
	case "ES256":
		h["alg"], h["kid"] = "ES256", "ec-1"
	case "none":
		h["alg"] = "none"
	case "HS256":
		h["alg"], h["kid"] = "HS256", "rsa-1"
	}
	if p.Header != nil {
		p.Header(h)
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(claims)
	in := b64(hb) + "." + b64(cb)
	sum := sha256.Sum256([]byte(in))
	var sig []byte
	switch alg {
	case "RS256":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, p.RSA, crypto.SHA256, sum[:])
	case "foreign":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, p.Foreign, crypto.SHA256, sum[:])
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, p.EC, sum[:])
		sig = append(pad(r.Bytes()), pad(s.Bytes())...)
	case "HS256":
		der, _ := x509.MarshalPKIXPublicKey(&p.RSA.PublicKey)
		m := hmac.New(sha256.New, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		m.Write([]byte(in))
		sig = m.Sum(nil)
	}
	return in + "." + b64(sig)
}

// LogoutToken builds a back-channel logout token.
func (p *OIDC) LogoutToken(tweak func(c map[string]any)) string {
	now := time.Now()
	c := map[string]any{"iss": p.Issuer(), "aud": p.ClientID, "iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": fmt.Sprintf("jti-%d", now.UnixNano()),
		"sub": p.Person.Subject, "sid": "sid-" + p.Person.Subject, "events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}}
	if tweak != nil {
		tweak(c)
	}
	return p.Sign(c)
}

// Visit plays the browser: it follows the provider's redirect to the client's
// address and returns it, so that the test can hand it to the product.
func Visit(authURL string) (callback *url.URL, err error) {
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 10 * time.Second}
	resp, err := hc.Get(authURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	loc := resp.Header.Get("Location")
	if loc == "" {
		return nil, fmt.Errorf("no redirect, status %d", resp.StatusCode)
	}
	return url.Parse(strings.TrimSpace(loc))
}

// Reset removes every lie and makes the person honest again.
func (p *OIDC) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Tweak, p.Header, p.SignAs, p.Discovery, p.TokenBody, p.JWKS, p.TokenStatus = nil, nil, "", nil, nil, nil, 0
	p.IgnoreFreshness, p.AuthTime = false, time.Time{}
	p.Person.EmailVerified = true
}
