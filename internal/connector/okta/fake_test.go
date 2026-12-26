package okta

// A stand-in for the Okta management API and its authorization server, written
// from the pages named in doc.go. It verifies the signed assertion, checks the
// scope of every request, pages with the Link header and records every request.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

const (
	scanClient = "0oaSCAN"
	chgClient  = "0oaCHANGE"
)

type FUser struct{ ID, Status, Login string }

type FGroup struct {
	ID, Type string
	Members  []string
}

type FApp struct {
	ID, Status, SignOn string
	Users, Groups      []string // users are assigned directly
}

type FRule struct {
	Status string
	Groups []string
}

type Seen struct{ Method, Path, Query, Auth, Body string }

type Fake struct {
	mu       sync.Mutex
	Users    []*FUser
	Groups   []*FGroup
	Apps     []*FApp
	Rules    []FRule
	Log      []map[string]any
	Scopes   map[string][]string // by client
	PageSize int
	Refuse   func(path string) int
	Hook     func(w http.ResponseWriter, r *http.Request) bool
	Ignore   bool
	Limit    int // answer this many requests with 429
	// ListsLeavers makes the listing without a filter include deactivated
	// people, which Okta's description says it does not; RejectFilter refuses
	// the filter.
	ListsLeavers, RejectFilter bool
	Drop                       func(path string) string
	Dropped                    func()
	Requests                   []Seen
	Server                     *httptest.Server
	keyPEM                     string
}

func NewFake(t testing.TB) *Fake {
	all := strings.Fields(scopes + " okta.logs.read")
	f := &Fake{PageSize: 2, Scopes: map[string][]string{scanClient: all, chgClient: {"okta.apps.manage", "okta.groups.manage", "okta.apps.read", "okta.groups.read", "okta.users.read"}}}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	f.Server = httptest.NewServer(http.HandlerFunc(f.answer))
	t.Cleanup(f.Server.Close)
	oldPlain, oldNow := plainAllowed, now
	plainAllowed = func(u *url.URL) bool { return u.Hostname() == "127.0.0.1" }
	now = func() time.Time { return time.Date(2026, 3, 20, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { plainAllowed, now = oldPlain, oldNow })
	return f
}

func (f *Fake) Settings(extra map[string]string) map[string]string {
	m := map[string]string{"url": f.Server.URL, "client_id": scanClient, "key_id": "k1"}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

var changeSettings = map[string]string{"change_user": chgClient, "change_key_id": "k2"}

func (f *Fake) Secrets() map[string]string {
	return map[string]string{"private_key": f.keyPEM, "change_private_key": f.keyPEM}
}

func (f *Fake) Config(t testing.TB, extra map[string]string) connector.Config {
	cfg := connector.Config{Settings: f.Settings(extra), Net: netx.NewPolicy(), Budget: connector.Budget{RequestsPerSecond: 100000},
		Secrets: func(_ context.Context, key string) (string, error) { return f.Secrets()[key], nil }}
	rules, err := New().Endpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Net.Set(rules)
	return cfg
}

func (f *Fake) Group(id string) *FGroup {
	for _, g := range f.Groups {
		if g.ID == id {
			return g
		}
	}
	return nil
}

func (f *Fake) App(id string) *FApp {
	for _, a := range f.Apps {
		if a.ID == id {
			return a
		}
	}
	return nil
}

type js = map[string]any

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *Fake) listing(w http.ResponseWriter, r *http.Request, items []js) {
	q := r.URL.Query()
	from, _ := strconv.Atoi(q.Get("after"))
	from = min(from, len(items))
	end := min(from+f.PageSize, len(items))
	if end < len(items) {
		q.Set("after", strconv.Itoa(end))
		w.Header().Add("Link", "<"+f.Server.URL+r.URL.Path+"?"+q.Encode()+`>; rel="next"`)
	}
	reply(w, 200, append([]js{}, items[from:end]...))
}

func (f *Fake) answer(w http.ResponseWriter, r *http.Request) {
	rec := httptest.NewRecorder()
	f.serve(rec, r)
	body := rec.Body.Bytes()
	f.mu.Lock()
	if f.Drop != nil {
		if field := f.Drop(r.URL.Path); field != "" {
			var v any
			if json.Unmarshal(body, &v) == nil && drop(v, strings.Split(field, ".")) {
				body, _ = json.Marshal(v)
				f.Dropped()
			}
		}
	}
	f.mu.Unlock()
	for k, vs := range rec.Header() {
		w.Header()[k] = vs
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(body)
}

func drop(v any, path []string) bool {
	found := false
	switch x := v.(type) {
	case []any:
		if path[0] == "*" {
			for _, e := range x {
				found = drop(e, path[1:]) || found
			}
		}
	case map[string]any:
		child, ok := x[path[0]]
		if !ok {
			return false
		}
		if len(path) == 1 {
			delete(x, path[0])
			return true
		}
		return drop(child, path[1:])
	}
	return found
}

func (f *Fake) userJSON(id string) js {
	for _, u := range f.Users {
		if u.ID == id {
			return js{"id": u.ID, "status": u.Status, "profile": js{"login": u.Login, "email": u.Login, "firstName": "Person", "lastName": u.ID}}
		}
	}
	return js{"id": id, "status": "ACTIVE", "profile": js{"login": id}}
}

var scopeFor = []struct{ prefix, scope string }{{"/api/v1/users", "okta.users.read"}, {"/api/v1/groups", "okta.groups.read"}, {"/api/v1/apps", "okta.apps.read"},
	{"/api/v1/api-tokens", "okta.apiTokens.read"}, {"/api/v1/iam", "okta.roles.read"}, {"/api/v1/logs", "okta.logs.read"}}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	f.Requests = append(f.Requests, Seen{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), string(body)})
	if r.URL.Path == "/oauth2/v1/token" {
		form, _ := url.ParseQuery(string(body))
		parts := strings.Split(form.Get("client_assertion"), ".")
		var c struct {
			Iss, Sub, Aud, Jti string
			Iat, Exp           int64
		}
		if len(parts) == 3 {
			b, _ := base64.RawURLEncoding.DecodeString(parts[1])
			_ = json.Unmarshal(b, &c)
		}
		granted := f.Scopes[c.Iss]
		if form.Get("grant_type") != "client_credentials" || c.Iss != c.Sub || c.Aud != f.Server.URL+"/oauth2/v1/token" || c.Exp-c.Iat > 3600 || granted == nil {
			reply(w, 401, js{"error": "invalid_client"})
			return
		}
		for _, s := range strings.Fields(form.Get("scope")) {
			if !slices.Contains(granted, s) {
				reply(w, 400, js{"error": "invalid_scope"})
				return
			}
		}
		reply(w, 200, js{"token_type": "Bearer", "expires_in": 3600, "access_token": "okta-" + c.Iss, "scope": form.Get("scope")})
		return
	}
	client, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer okta-")
	if !ok {
		reply(w, 401, js{})
		return
	}
	if f.Limit > 0 {
		f.Limit--
		w.Header().Set("X-Rate-Limit-Reset", strconv.FormatInt(now().Add(20*time.Second).Unix(), 10))
		reply(w, 429, js{})
		return
	}
	if f.Hook != nil && f.Hook(w, r) {
		return
	}
	if f.Refuse != nil {
		if status := f.Refuse(r.URL.Path); status != 0 {
			reply(w, status, js{})
			return
		}
	}
	for _, s := range scopeFor {
		if strings.HasPrefix(r.URL.Path, s.prefix) {
			need := s.scope
			if r.Method != http.MethodGet {
				need = strings.TrimSuffix(need, "read") + "manage"
			}
			if !slices.Contains(f.Scopes[client], need) {
				reply(w, 403, js{})
				return
			}
			break
		}
	}
	seg := strings.Split(strings.Trim(r.URL.Path, "/"), "/")[2:]
	at := func(i int) string {
		if i < len(seg) {
			return seg[i]
		}
		return ""
	}
	switch at(0) {
	case "users":
		if at(2) == "factors" {
			reply(w, 200, []js{{"factorType": "push", "status": "ACTIVE"}, {"factorType": "sms", "status": "PENDING"}})
			return
		}
		filter := r.URL.Query().Get("filter")
		if filter != "" && (f.RejectFilter || filter != `status eq "DEPROVISIONED"`) {
			reply(w, 400, js{"errorCode": "E0000031"})
			return
		}
		var out []js
		for _, u := range f.Users {
			left := u.Status == "DEPROVISIONED"
			if filter != "" && left || filter == "" && (!left || f.ListsLeavers) {
				out = append(out, f.userJSON(u.ID))
			}
		}
		f.listing(w, r, out)
	case "groups":
		switch {
		case at(1) == "":
			var out []js
			for _, g := range f.Groups {
				out = append(out, js{"id": g.ID, "type": g.Type, "profile": js{"name": "Group " + g.ID}})
			}
			f.listing(w, r, out)
		case at(1) == "rules":
			var out []js
			for i, rule := range f.Rules {
				out = append(out, js{"id": strconv.Itoa(i), "status": rule.Status, "actions": js{"assignUserToGroups": js{"groupIds": rule.Groups}}})
			}
			f.listing(w, r, out)
		default:
			g := f.Group(at(1))
			if g == nil {
				reply(w, 404, js{})
				return
			}
			switch r.Method {
			case http.MethodDelete:
				if !f.Ignore {
					g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return m == at(3) })
				}
				w.WriteHeader(http.StatusNoContent)
			case http.MethodPut:
				if !f.Ignore {
					g.Members = append(g.Members, at(3))
				}
				w.WriteHeader(http.StatusNoContent)
			default:
				var out []js
				for _, m := range g.Members {
					out = append(out, f.userJSON(m))
				}
				f.listing(w, r, out)
			}
		}
	case "apps":
		if at(1) == "" {
			var out []js
			all := r.URL.Query().Get("includeNonDeleted") == "true"
			for _, a := range f.Apps {
				if a.Status != "ACTIVE" && !all {
					continue
				}
				out = append(out, js{"id": a.ID, "label": "App " + a.ID, "status": a.Status, "signOnMode": a.SignOn})
			}
			f.listing(w, r, out)
			return
		}
		a := f.App(at(1))
		if a == nil {
			reply(w, 404, js{})
			return
		}
		assigned := func(u string) (js, bool) {
			if slices.Contains(a.Users, u) {
				return js{"id": u, "scope": "USER", "status": "ACTIVE"}, true
			}
			for _, g := range a.Groups {
				if x := f.Group(g); x != nil && slices.Contains(x.Members, u) {
					return js{"id": u, "scope": "GROUP", "status": "ACTIVE"}, true
				}
			}
			return nil, false
		}
		switch {
		case at(2) == "groups":
			var out []js
			for _, g := range a.Groups {
				out = append(out, js{"id": g})
			}
			f.listing(w, r, out)
		case at(2) == "users" && at(3) == "":
			var out []js
			for _, u := range f.Users {
				if x, ok := assigned(u.ID); ok {
					out = append(out, x)
				}
			}
			f.listing(w, r, out)
		case at(2) == "users" && r.Method == http.MethodDelete:
			if !f.Ignore {
				a.Users = slices.DeleteFunc(a.Users, func(u string) bool { return u == at(3) })
			}
			w.WriteHeader(http.StatusNoContent)
		case at(2) == "users":
			if x, ok := assigned(at(3)); ok {
				reply(w, 200, x)
				return
			}
			reply(w, 404, js{})
		}
	case "api-tokens":
		f.listing(w, r, []js{{"id": "tok1", "name": "import job", "userId": "u1", "expiresAt": "2027-01-01T00:00:00Z"}})
	case "iam":
		reply(w, 200, js{"value": []js{{"id": "u1"}}})
	case "logs":
		from, _ := time.Parse(time.RFC3339Nano, r.URL.Query().Get("since"))
		var out []js
		for _, e := range f.Log {
			at, _ := time.Parse(time.RFC3339, e["published"].(string))
			if !at.Before(from) {
				out = append(out, e)
			}
		}
		done, _ := strconv.Atoi(r.URL.Query().Get("after"))
		rest := out[min(done, len(out)):]
		rest = rest[:min(len(rest), f.PageSize)]
		q := r.URL.Query()
		q.Set("after", strconv.Itoa(done+len(rest)))
		// The log always names a next page to poll.
		w.Header().Add("Link", "<"+f.Server.URL+r.URL.Path+"?"+q.Encode()+`>; rel="next"`)
		reply(w, 200, append([]js{}, rest...))
	default:
		reply(w, 404, js{})
	}
}
