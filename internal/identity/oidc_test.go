package identity_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/lab/idp"
)

func TestOIDCSignInEndToEnd(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	p.Person.Groups = []string{"datactl-analysts", "everyone"}
	v := r.oidcProvider(p, nil)
	if !strings.HasSuffix(v.RedirectURL, "/api/v1/sso/oidc/"+v.ID+"/callback") {
		t.Fatalf("redirect address %s", v.RedirectURL)
	}
	// Nothing signs in through a draft, and a draft cannot be activated untested.
	if _, code := r.admin.Do("POST", "/api/v1/identity-providers/"+v.ID+"/activate", map[string]any{}, nil); code != "state" {
		t.Fatalf("activation without a test: %q", code)
	}
	anon := r.env.Anonymous(t)
	if status, code := anon.Do("POST", "/api/v1/sso/start", map[string]any{"provider": v.ID}, nil); status != 404 {
		t.Fatalf("a draft offered to a browser: %d %s", status, code)
	}
	// The test round trip shows what arrived, signs nobody in, and is readable once.
	var st struct {
		RedirectURL string `json:"redirect_url"`
	}
	r.admin.Must("POST", "/api/v1/identity-providers/"+v.ID+"/test", map[string]any{}, &st)
	loc := r.follow(r.admin, st.RedirectURL)
	var res struct {
		Subject, Email string
		Claims         map[string][]string
		Groups         []string
		Resolves       string
		Problems       []string
	}
	u, _ := url.Parse(loc)
	r.admin.Must("GET", "/api/v1/sso-tests/"+u.Query().Get("test"), nil, &res)
	if res.Subject != "sub-1001" || res.Email != "dana@halden.example" || len(res.Claims["groups"]) != 2 || res.Resolves != "nobody" || len(res.Problems) == 0 {
		t.Fatalf("test result %+v", res)
	}
	if status, _ := r.admin.Do("GET", "/api/v1/sso-tests/"+u.Query().Get("test"), nil, nil); status != 404 {
		t.Fatalf("a test result was readable twice: %d", status)
	}
	if r.userID("dana@halden.example") != "" {
		t.Fatal("the test created a person")
	}
	// Mapping: what would it do to the people who exist, before it is saved?
	var prev struct {
		People  int  `json:"people_checked"`
		Locked  bool `json:"would_lock_out"`
		Changed int  `json:"people_changed"`
	}
	r.admin.Must("POST", "/api/v1/identity-mappings/"+v.ID+"/preview", map[string]any{"mappings": []map[string]string{{"group": "datactl-analysts", "role": "security_analyst"}}}, &prev)
	if prev.Changed != 0 {
		t.Fatalf("nobody is known yet: %+v", prev)
	}
	if _, code := r.admin.Do("PUT", "/api/v1/identity-mappings/"+v.ID, map[string]any{"mappings": []map[string]string{{"group": "g", "role": "platform_admin"}}}, nil); code != "platform_scope" {
		t.Fatalf("a platform role from a provider: %q", code)
	}
	r.admin.Must("PUT", "/api/v1/identity-mappings/"+v.ID, map[string]any{"mappings": []map[string]string{{"group": "datactl-analysts", "role": "security_analyst"}}}, nil)
	r.admin.Must("PATCH", "/api/v1/identity-providers/"+v.ID, map[string]any{"just_in_time": true}, nil)
	// Activation needs an emergency account because the provider enforces sign-in.
	if _, code := r.admin.Do("POST", "/api/v1/identity-providers/"+v.ID+"/activate", map[string]any{}, nil); code != "state" {
		t.Fatalf("activation without an emergency account: %q", code)
	}
	r.admin.Must("PUT", "/api/v1/users/"+r.userID("mira@halden.example")+"/emergency-access", map[string]any{"enabled": true}, nil)
	r.activate(v)
	if r.userID("dana@halden.example") != "" {
		t.Fatal("the test of an active provider created a person")
	}

	// A first sign-in creates the person, with the roles that her groups mean.
	b, loc := r.signIn(v.ID)
	if loc != "/" {
		t.Fatalf("sign-in ended at %s", loc)
	}
	s, status, _ := r.session(b)
	if status != 200 || s.User.Email != "dana@halden.example" || len(s.Roles) != 1 || s.Roles[0] != "security_analyst" {
		t.Fatalf("session %d %+v", status, s)
	}
	// The provider said nothing about a second factor, so a privileged role has to enrol one here.
	if s.SecondFactor != "enrollment_required" || len(s.Permissions) != 0 {
		t.Fatalf("second factor state %q with %d permissions", s.SecondFactor, len(s.Permissions))
	}
	if _, code := b.Do("GET", "/api/v1/users", nil, nil); code != "second_factor_enrollment_required" {
		t.Fatalf("a privileged role without a second factor reached the people list: %q", code)
	}
	b.Enroll()
	var users struct {
		Items []struct{ Email, Source, Status string }
	}
	b.Must("GET", "/api/v1/users?q=dana", nil, &users)
	if len(users.Items) != 1 || users.Items[0].Source != "oidc" || users.Items[0].Status != "active" {
		t.Fatalf("%+v", users)
	}
	// The same person signs in again and is the same person.
	b2, _ := r.signIn(v.ID)
	if s2, status, _ := r.session(b2); status != 200 || s2.User.ID != s.User.ID {
		t.Fatalf("a second sign-in made another person: %+v", s2)
	}
	// The group changed at the provider; the next sign-in takes the role away.
	p.Person.Groups = []string{"everyone"}
	b3, _ := r.signIn(v.ID)
	if s3, _, _ := r.session(b3); len(s3.Roles) != 0 {
		t.Fatalf("a group left but the roles stayed: %+v", s3.Roles)
	}
	// Nothing about the sign-in sits in the server log.
	log := r.env.Log.String()
	for _, secret := range []string{clientSecret, "dctl_ses_"} {
		if strings.Contains(log, secret) {
			t.Errorf("the server log holds %q", secret[:6])
		}
	}
}

// TestOIDCLiesAtTheBoundary lets the provider lie in every field and checks, through the browser's
// view, that nobody is signed in and that the person sees only a code.
func TestOIDCLiesAtTheBoundary(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	v := r.oidcProvider(p, map[string]any{"just_in_time": true})
	r.admin.Must("PUT", "/api/v1/users/"+r.userID("mira@halden.example")+"/emergency-access", map[string]any{"enabled": true}, nil)
	r.activate(v)
	past := func() int64 { return time.Now().Add(-time.Hour).Unix() }
	lies := map[string]struct {
		tune func()
		want string
	}{
		"issuer":   {func() { p.Tweak = func(c map[string]any) { c["iss"] = "https://evil.example" } }, "issuer_mismatch"},
		"audience": {func() { p.Tweak = func(c map[string]any) { c["aud"] = "another" } }, "audience_mismatch"},
		"authorized party": {func() {
			p.Tweak = func(c map[string]any) { c["aud"] = []string{"datactl-client", "x"}; c["azp"] = "x" }
		}, "azp_mismatch"},
		"expiry":                   {func() { p.Tweak = func(c map[string]any) { c["exp"] = past() } }, "token_expired"},
		"nonce":                    {func() { p.Tweak = func(c map[string]any) { c["nonce"] = "someone elses" } }, "nonce_mismatch"},
		"algorithm none":           {func() { p.SignAs = "none" }, "algorithm_refused"},
		"symmetric algorithm":      {func() { p.SignAs = "HS256" }, "algorithm_refused"},
		"foreign key":              {func() { p.SignAs = "foreign" }, "signature_invalid"},
		"key set in header":        {func() { p.Header = func(h map[string]any) { h["jku"] = "https://evil.example/k" } }, "token_invalid"},
		"issuer in discovery":      {func() { p.Discovery = func(d map[string]any) { d["issuer"] = "https://evil.example" } }, "issuer_mismatch"},
		"token endpoint elsewhere": {func() { p.Discovery = func(d map[string]any) { d["token_endpoint"] = "http://169.254.169.254/token" } }, "endpoint_elsewhere"},
		"unverified address":       {func() { p.Person.EmailVerified = false }, "not_provisioned"},
		"no address":               {func() { p.Tweak = func(c map[string]any) { delete(c, "email") } }, "not_provisioned"},
	}
	for name, lie := range lies {
		t.Run(name, func(t *testing.T) {
			p.Reset()
			lie.tune()
			b := r.env.Anonymous(t)
			var st struct {
				RedirectURL string `json:"redirect_url"`
			}
			if lie.want == "endpoint_elsewhere" || name == "issuer in discovery" {
				// A hostile discovery document is refused the first time it is read, which is when a new provider is tested.
				w := r.oidcProvider(p, map[string]any{"name": "hostile " + name, "domains": []string{strings.ReplaceAll(name, " ", "-") + ".example"}})
				if status, _ := r.admin.Do("POST", "/api/v1/identity-providers/"+w.ID+"/test", map[string]any{}, &st); status < 400 {
					t.Fatalf("a test started with a hostile discovery document: %d", status)
				}
				return
			}
			b.Must("POST", "/api/v1/sso/start", map[string]any{"provider": v.ID}, &st)
			loc, resp := followResp(r, b, st.RedirectURL)
			if !strings.HasPrefix(loc, "/signin?sso_error="+lie.want) {
				t.Fatalf("ended at %s, want error %s", loc, lie.want)
			}
			if c := cookieNamed(resp, "datactl_local"); c != nil && c.Value != "" {
				t.Fatal("a session cookie was set after a lie")
			}
			if _, status, _ := r.session(b); status != 401 {
				t.Fatalf("the browser has a session: %d", status)
			}
		})
	}
	if id := r.userID("dana@halden.example"); id != "" {
		t.Fatalf("a lie created a person %s", id)
	}
}

func followResp(r *rig, b *apitest.Client, target string) (string, *apitest.Browsed) {
	var last *apitest.Browsed
	for range 6 {
		resp, _ := b.Browse("GET", target, nil)
		last = resp
		loc := resp.Header.Get("Location")
		if resp.StatusCode < 300 || resp.StatusCode > 399 || loc == "" {
			r.t.Fatalf("expected a redirect from %s, got %d", target, resp.StatusCode)
		}
		if strings.HasPrefix(loc, "/") {
			return loc, last
		}
		target = loc
	}
	r.t.Fatal("too many redirects")
	return "", nil
}
