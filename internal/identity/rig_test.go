package identity_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/identity"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/notify"
	"github.com/ctlplne/datactl/lab/idp"
)

const clientSecret = "client-secret-for-tests"

type rig struct {
	t     *testing.T
	env   *apitest.Env
	svc   *identity.Service
	admin *apitest.Client
	skew  atomic.Int64 // how far the clock of the identity service runs ahead
}

func newRig(t *testing.T) *rig {
	t.Helper()
	var svc *identity.Service
	env := apitest.New(t, func(e *apitest.Env) []api.Extension {
		svc = &identity.Service{DB: e.DB, Keys: e.Keys, Authn: e.Authn}
		inbox := &notify.Service{DB: e.DB, Keys: e.Keys}
		e.Authn.OnEmergencySignIn(func(ctx context.Context, tx db.Tx, tenant, admin ids.UUID, subject, text string) error {
			_, err := inbox.Enqueue(ctx, tx, tenant, notify.Message{Recipient: admin, Key: "emergency/" + ids.New().String(), Subject: subject, Text: text, Severity: "high"})
			return err
		})
		return []api.Extension{svc, inbox}
	})
	svc.PublicURL = env.Server.URL
	r := &rig{t: t, env: env, svc: svc}
	svc.Now = func() time.Time { return time.Now().Add(time.Duration(r.skew.Load())) }
	r.admin = env.Admin(t)
	return r
}

type view struct {
	ID          string `json:"id"`
	Status      string `json:"status"`
	Tested      bool   `json:"tested"`
	RedirectURL string `json:"redirect_url"`
	People      int    `json:"people"`
	Domains     []struct {
		Domain   string `json:"domain"`
		Verified bool   `json:"verified"`
	} `json:"domains"`
}

// oidcProvider adds a draft provider for a fake OpenID Connect provider.
func (r *rig) oidcProvider(p *idp.OIDC, extra map[string]any) view {
	r.t.Helper()
	body := map[string]any{"kind": "oidc", "name": "Halden sign-in", "domains": []string{"halden.example"}, "allow_private": true,
		"oidc": map[string]any{"issuer": p.Issuer(), "client_id": p.ClientID, "allow_http": true}, "client_secret": clientSecret}
	for k, v := range extra {
		body[k] = v
	}
	var v view
	r.admin.Must("POST", "/api/v1/identity-providers", body, &v)
	return v
}

// activate tests a provider through a real round trip and switches it on.
func (r *rig) activate(v view) {
	r.t.Helper()
	r.testRoundTrip(v)
	var out view
	r.admin.Must("POST", "/api/v1/identity-providers/"+v.ID+"/activate", map[string]any{}, &out)
	if out.Status != "active" {
		r.t.Fatalf("status %s", out.Status)
	}
}

func (r *rig) testRoundTrip(v view) map[string]any {
	r.t.Helper()
	var st struct {
		RedirectURL string `json:"redirect_url"`
	}
	r.admin.Must("POST", "/api/v1/identity-providers/"+v.ID+"/test", map[string]any{}, &st)
	loc := r.follow(r.admin, st.RedirectURL)
	if !strings.HasPrefix(loc, "/settings/sign-in?test=") {
		r.t.Fatalf("the test did not end at the settings page: %s", loc)
	}
	u, _ := url.Parse(loc)
	var res map[string]any
	r.admin.Must("GET", "/api/v1/sso-tests/"+u.Query().Get("test"), nil, &res)
	return res
}

// follow plays the browser from the provider's address until the console is reached; it returns the final location.
func (r *rig) follow(b *apitest.Client, target string) string {
	r.t.Helper()
	for range 6 {
		resp, _ := b.Browse("GET", target, nil)
		loc := resp.Header.Get("Location")
		if resp.StatusCode < 300 || resp.StatusCode > 399 || loc == "" {
			r.t.Fatalf("expected a redirect from %s, got %d", target, resp.StatusCode)
		}
		if strings.HasPrefix(loc, "/") {
			return loc
		}
		target = loc
	}
	r.t.Fatal("too many redirects")
	return ""
}

// signIn runs a whole sign-in in a new browser and returns it with the final location.
func (r *rig) signIn(providerID string) (*apitest.Client, string) {
	r.t.Helper()
	b := r.env.Anonymous(r.t)
	return b, r.signInWith(b, providerID)
}

func (r *rig) signInWith(b *apitest.Client, providerID string) string {
	r.t.Helper()
	var st struct {
		RedirectURL string `json:"redirect_url"`
	}
	b.Must("POST", "/api/v1/sso/start", map[string]any{"provider": providerID}, &st)
	loc := r.follow(b, st.RedirectURL)
	if !strings.Contains(loc, "sso_error") {
		var s struct {
			CSRF string `json:"csrf"`
		}
		b.Must("GET", "/api/v1/session", nil, &s)
		b.CSRF = s.CSRF
	}
	return loc
}

type session struct {
	User struct {
		ID, Email string
	}
	Roles        []string `json:"roles"`
	Permissions  []string `json:"permissions"`
	SecondFactor string   `json:"second_factor"`
	StepUpFresh  bool     `json:"step_up_fresh"`
}

func (r *rig) session(b *apitest.Client) (session, int, string) {
	r.t.Helper()
	var s session
	status, code := b.Do("GET", "/api/v1/session", nil, &s)
	return s, status, code
}

// userID finds a person by address through the API.
func (r *rig) userID(email string) string {
	r.t.Helper()
	var page struct {
		Items []struct{ ID, Email, Status, Source string } `json:"items"`
	}
	r.admin.Must("GET", "/api/v1/users?q="+url.QueryEscape(email), nil, &page)
	for _, u := range page.Items {
		if strings.EqualFold(u.Email, email) {
			return u.ID
		}
	}
	return ""
}

// otherTenant creates a second tenant with its own administrator and returns that administrator signed in.
func (r *rig) otherTenant(slug, adminEmail string, extraUsers ...string) *apitest.Client {
	r.t.Helper()
	tenant := r.env.NewTenant(r.t, slug)
	hash, err := crypto.HashPassword(context.Background(), apitest.Password)
	if err != nil {
		r.t.Fatal(err)
	}
	admin := ids.New()
	err = r.env.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO users (tenant_id, id, email, display_name, password_hash, password_changed_at) VALUES ($1,$2,$3,'Rival Admin',$4,now())", tenant.String(), admin.String(), adminEmail, hash); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO role_bindings (tenant_id, id, principal_type, principal_id, role, granted_by, reason) VALUES ($1,$2,'user',$3,'tenant_admin',$3,'test')", tenant.String(), ids.New().String(), admin.String()); err != nil {
			return err
		}
		for _, e := range extraUsers {
			if _, err := tx.Exec(ctx, "INSERT INTO users (tenant_id, id, email, display_name, password_hash, password_changed_at) VALUES ($1,$2,$3,'Rival Person',$4,now())", tenant.String(), ids.New().String(), e, hash); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		r.t.Fatal(err)
	}
	c := r.env.Anonymous(r.t)
	c.Email = adminEmail
	var s struct {
		CSRF string `json:"csrf"`
	}
	c.Must("POST", "/api/v1/session", map[string]any{"email": adminEmail, "password": apitest.Password}, &s)
	c.CSRF = s.CSRF
	c.Enroll()
	return c
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// cookieNamed returns the value of a cookie set by a response.
func cookieNamed(resp *apitest.Browsed, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}
