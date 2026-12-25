// Package apitest runs the API against a real database for tests of every
// domain package.
package apitest

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
)

// Password satisfies the password policy.
const Password = "copper kettle 9 swims"

// Env is a running API.
type Env struct {
	dbtest.Env
	Server *httptest.Server
	Keys   *keys.Manager
	Authn  *authn.Service
	API    *api.API
	Log    *Log
	// KeysChanged is what the product does after a signing key changed. The
	// build function of New may set it.
	KeysChanged func(ctx context.Context, tx db.Tx, tenant ids.UUID, purpose crypto.Purpose, signedSince *time.Time) error
}

// New starts an API. The build function may add extensions.
func New(t testing.TB, build func(e *Env) []api.Extension) *Env {
	t.Helper()
	e := &Env{Env: dbtest.New(t), Log: &Log{}}
	root, _ := crypto.GenerateKey()
	km, err := keys.New(root)
	if err != nil {
		t.Fatal(err)
	}
	e.Keys = km
	e.Authn = authn.New(e.DB, km, authn.DefaultConfig(), nil)
	log := slog.New(slog.NewTextHandler(e.Log, nil))
	mux := http.NewServeMux()
	var ext []api.Extension
	if build != nil {
		ext = build(e)
	}
	e.API = api.New(mux, api.Deps{DB: e.DB, Keys: km, Authn: e.Authn, Log: log, Extensions: ext, KeysChanged: e.KeysChanged})
	e.Server = httptest.NewServer(api.WithRemote(nil, api.Middleware(log, false, mux)))
	t.Cleanup(e.Server.Close)
	return e
}

// Log keeps what a server logs. A test can read it while the server writes.
type Log struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *Log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// String returns everything that has been logged so far.
func (l *Log) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// tail returns the end of the log for failure messages.
func (l *Log) tail() string {
	s := l.String()
	return s[max(0, len(s)-2000):]
}

// Client is one signed-in browser or token.
type Client struct {
	t      testing.TB
	env    *Env
	http   *http.Client
	CSRF   string
	Token  string // bearer token instead of cookies
	Secret string // authenticator secret when enrolled
	Email  string
	Header http.Header // extra headers for the next requests
}

// Anonymous returns a client without a session.
func (e *Env) Anonymous(t testing.TB) *Client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &Client{t: t, env: e, http: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
}

// At returns the same person with the same session at another server that uses
// the same database.
func (c *Client) At(e *Env) *Client {
	d := *c
	d.env = e // both listen on loopback, where cookies do not care for the port
	return &d
}

// Bearer returns a client that sends a token.
func (e *Env) Bearer(t testing.TB, token string) *Client {
	return &Client{t: t, env: e, http: &http.Client{Timeout: 30 * time.Second}, Token: token}
}

// Do sends a request and decodes a JSON answer into out when it is not nil. It
// returns the status and the problem code for error answers.
func (c *Client) Do(method, path string, body, out any) (int, string) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, c.env.Server.URL+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if c.CSRF != "" {
		req.Header.Set("X-CSRF-Token", c.CSRF)
	}
	for k, v := range c.Header {
		req.Header[k] = v
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		c.t.Fatal(err)
	}
	if resp.StatusCode >= 400 {
		var p struct {
			Code string `json:"code"`
		}
		if err := json.Unmarshal(raw, &p); err != nil || p.Code == "" {
			c.t.Fatalf("%s %s: status %d without a problem code: %s", method, path, resp.StatusCode, raw)
		}
		if out != nil {
			_ = json.Unmarshal(raw, out)
		}
		return resp.StatusCode, p.Code
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			c.t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
	return resp.StatusCode, ""
}

// Must fails the test unless the status is below 400.
func (c *Client) Must(method, path string, body, out any) {
	c.t.Helper()
	if status, code := c.Do(method, path, body, out); status >= 400 {
		c.t.Fatalf("%s %s: status %d code %s\nserver log:\n%s", method, path, status, code, c.env.Log.tail())
	}
}

// Download fetches a file and returns it with the headers of the answer.
func (c *Client) Download(path string) (int, http.Header, []byte) {
	c.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, c.env.Server.URL+path, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatalf("GET %s ended early: %v", path, err)
	}
	return resp.StatusCode, resp.Header, b
}

type session struct {
	CSRF         string `json:"csrf"`
	SecondFactor string `json:"second_factor"`
}

// Admin claims the installation and returns its administrator, fully signed in
// with a fresh second factor.
func (e *Env) Admin(t testing.TB) *Client {
	t.Helper()
	code, err := e.Authn.OpenClaim(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c := e.Anonymous(t)
	c.Email = "mira@halden.example"
	var s session
	c.Must("POST", "/api/v1/installation/claim", map[string]any{"code": code, "company": "Halden Outfitters", "name": "Mira Voss", "email": c.Email, "password": Password}, &s)
	c.CSRF = s.CSRF
	c.Enroll()
	return c
}

// Enroll sets up an authenticator.
func (c *Client) Enroll() {
	c.t.Helper()
	var en authn.Enrollment
	c.Must("POST", "/api/v1/session/factor/enroll", map[string]any{}, &en)
	code, err := crypto.TOTPCode(en.Secret, time.Now())
	if err != nil {
		c.t.Fatal(err)
	}
	c.Must("POST", "/api/v1/session/factor/confirm", map[string]any{"code": code}, nil)
	c.Secret = en.Secret
}

// Join invites a person with roles and returns their signed-in client. Roles
// may carry a scope as "role@source:src_…" or "role@site:sit_…".
func (c *Client) Join(email string, roles ...authn.RoleGrant) *Client {
	c.t.Helper()
	var inv authn.Invited
	if roles == nil {
		roles = []authn.RoleGrant{}
	}
	c.Must("POST", "/api/v1/users", map[string]any{"email": email, "name": "Person " + email, "roles": roles}, &inv)
	n := c.env.Anonymous(c.t)
	n.Email = email
	var s session
	n.Must("POST", "/api/v1/invites/accept", map[string]any{"token": inv.Token, "password": Password}, &s)
	n.CSRF = s.CSRF
	if s.SecondFactor == "enrollment_required" {
		n.Enroll()
	}
	return n
}

// Role is shorthand for a tenant-wide role.
func Role(id string) authn.RoleGrant { return authn.RoleGrant{Role: id, ScopeType: "tenant"} }

// RoleOn is shorthand for a role on one source.
func RoleOn(id, source string) authn.RoleGrant {
	return authn.RoleGrant{Role: id, ScopeType: "source", ScopeID: source}
}

// Browse sends a request the way a browser does, without following redirects,
// and returns the answer. Cookies of the client are sent and kept. A form is
// sent as application/x-www-form-urlencoded.
func (c *Client) Browse(method, target string, form url.Values) (*Browsed, []byte) {
	c.t.Helper()
	var rd io.Reader
	if form != nil {
		rd = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(context.Background(), method, target, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range c.Header {
		req.Header[k] = v
	}
	hc := *c.http
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return &Browsed{StatusCode: resp.StatusCode, Header: resp.Header, cookies: resp.Cookies()}, b
}

// Browsed is what a browser sees of an answer: its status, headers and cookies.
type Browsed struct {
	StatusCode int
	Header     http.Header
	cookies    []*http.Cookie
}

// Cookies are the cookies that the answer set.
func (b *Browsed) Cookies() []*http.Cookie { return b.cookies }

// URL is the address of the test server.
func (e *Env) URL() string { return e.Server.URL }

// CookieValue returns what the client's jar would send to an address for a cookie.
func (c *Client) CookieValue(address, name string) string {
	u, err := url.Parse(address)
	if err != nil || c.http.Jar == nil {
		return ""
	}
	for _, k := range c.http.Jar.Cookies(u) {
		if k.Name == name {
			return k.Value
		}
	}
	return ""
}

// NextTOTP returns the code of the authenticator's next time step, which the
// server accepts and has not seen, unlike the step that enrolment used.
func (c *Client) NextTOTP() string {
	code, err := crypto.TOTPCode(c.Secret, time.Now().Add(30*time.Second))
	if err != nil {
		c.t.Fatal(err)
	}
	return code
}
