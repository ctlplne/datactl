package identity_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/lab/idp"
)

// active makes a provider that is tested, mapped and active, with an emergency account named.
func (r *rig) active(p *idp.OIDC, extra map[string]any) view {
	r.t.Helper()
	body := map[string]any{"just_in_time": true}
	for k, v := range extra {
		body[k] = v
	}
	v := r.oidcProvider(p, body)
	r.admin.Must("PUT", "/api/v1/users/"+r.userID("mira@halden.example")+"/emergency-access", map[string]any{"enabled": true}, nil)
	r.activate(v)
	return v
}

// ownerErr runs a statement as the schema owner and returns what the database said.
func (r *rig) ownerErr(q string, args ...any) error {
	r.t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, r.env.OwnerDSN)
	if err != nil {
		r.t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "SELECT set_config('datactl.maintenance', 'on', false)"); err != nil {
		r.t.Fatal(err)
	}
	_, err = conn.Exec(ctx, q, args...)
	return err
}

// ownerExec runs a statement as the schema owner, the way an operator with database access could.
func (r *rig) ownerExec(q string, args ...any) {
	r.t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, r.env.OwnerDSN)
	if err != nil {
		r.t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "SELECT set_config('datactl.maintenance', 'on', false)"); err != nil {
		r.t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, q, args...); err != nil {
		r.t.Fatal(err)
	}
}

// halfway plays the browser up to the provider's redirect and returns the address of the callback.
func (r *rig) halfway(b *apitest.Client, providerID string) string {
	r.t.Helper()
	var st struct {
		RedirectURL string `json:"redirect_url"`
	}
	b.Must("POST", "/api/v1/sso/start", map[string]any{"provider": providerID}, &st)
	resp, _ := b.Browse("GET", st.RedirectURL, nil)
	return resp.Header.Get("Location")
}

func (r *rig) callbackError(b *apitest.Client, callback string) string {
	r.t.Helper()
	resp, _ := b.Browse("GET", callback, nil)
	loc := resp.Header.Get("Location")
	if c := cookieNamed(resp, "datactl_local"); c != nil && c.Value != "" {
		r.t.Fatalf("a session was started by a callback that should fail: %s", loc)
	}
	return loc
}

func TestStateIsBoundToTheBrowserAndWorksOnce(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	v := r.active(p, nil)

	// Login CSRF: an attacker starts a flow and hands the callback to a victim browser.
	attacker, victim := r.env.Anonymous(t), r.env.Anonymous(t)
	cb := r.halfway(attacker, v.ID)
	if loc := r.callbackError(victim, cb); loc != "/signin?sso_error=browser_mismatch" {
		t.Fatalf("a callback from another browser: %s", loc)
	}
	// Whoever saw the state cannot burn the attempt of the browser that holds the cookie.
	if resp, _ := attacker.Browse("GET", cb, nil); resp.Header.Get("Location") != "/" {
		t.Fatalf("the owner of the attempt after a stranger tried: %s", resp.Header.Get("Location"))
	}
	// A successful callback works once.
	b := r.env.Anonymous(t)
	cb = r.halfway(b, v.ID)
	if resp, _ := b.Browse("GET", cb, nil); resp.Header.Get("Location") != "/" {
		t.Fatalf("the honest callback: %s", resp.Header.Get("Location"))
	}
	// The cookie was cleared by the answer, so the same browser has nothing to prove who it is.
	if loc := r.callbackError(b, cb); loc != "/signin?sso_error=browser_mismatch" {
		t.Fatalf("a replayed callback: %s", loc)
	}
	// Somebody who kept the cookie and the address and tries again is refused by the record of used flows.
	thief := r.env.Anonymous(t)
	cb = r.halfway(thief, v.ID)
	held := thief.CookieValue(r.env.URL(), "datactl_sso")
	if held == "" {
		t.Fatal("no sign-in cookie")
	}
	if resp, _ := thief.Browse("GET", cb, nil); resp.Header.Get("Location") != "/" {
		t.Fatalf("the honest callback: %s", resp.Header.Get("Location"))
	}
	again := r.env.Anonymous(t)
	again.Header = http.Header{"Cookie": {"datactl_sso=" + held}}
	if loc := r.callbackError(again, cb); loc != "/signin?sso_error=state_invalid" {
		t.Fatalf("a callback replayed with the cookie in hand: %s", loc)
	}
	// Invented, truncated and foreign states.
	b2 := r.env.Anonymous(t)
	cb = r.halfway(b2, v.ID)
	u, _ := url.Parse(cb)
	for name, mutate := range map[string]func(q url.Values){
		"another state": func(q url.Values) {
			q.Set("state", "dctl_sst_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
		},
		"no state":  func(q url.Values) { q.Del("state") },
		"cut state": func(q url.Values) { q.Set("state", q.Get("state")[:20]) },
		"no code":   func(q url.Values) { q.Del("code") },
	} {
		q := u.Query()
		mutate(q)
		x := *u
		x.RawQuery = q.Encode()
		bb := r.env.Anonymous(t)
		_ = r.halfway(bb, v.ID)
		if loc := r.callbackError(bb, x.String()); !strings.HasPrefix(loc, "/signin?sso_error=") {
			t.Errorf("%s: %s", name, loc)
		}
	}
	// A state that belongs to another provider's address.
	w := r.oidcProvider(p, map[string]any{"name": "second", "domains": []string{"second.example"}})
	other := strings.Replace(cb, "/oidc/"+v.ID+"/", "/oidc/"+w.ID+"/", 1)
	if loc := r.callbackError(b2, other); !strings.HasPrefix(loc, "/signin?sso_error=") {
		t.Errorf("a state at the address of another provider: %s", loc)
	}
	// An attempt that waited too long.
	b3 := r.env.Anonymous(t)
	cb = r.halfway(b3, v.ID)
	r.skew.Store(int64(time.Hour))
	loc3 := r.callbackError(b3, cb)
	r.skew.Store(0)
	if loc3 != "/signin?sso_error=state_invalid" {
		t.Fatalf("an expired attempt: %s", loc3)
	}
	// A provider that reports an error after a valid start is a refusal that is recorded.
	b4 := r.env.Anonymous(t)
	cb = r.halfway(b4, v.ID)
	u4, _ := url.Parse(cb)
	q4 := u4.Query()
	q4.Del("code")
	q4.Set("error", "access_denied")
	u4.RawQuery = q4.Encode()
	if loc := r.callbackError(b4, u4.String()); loc != "/signin?sso_error=provider_error" {
		t.Fatalf("an error from the provider: %s", loc)
	}
	// Refusals are in the audit log, and nothing reveals which part failed to the browser beyond a code.
	var recs struct {
		Items []struct {
			Action, Reason string
		}
	}
	r.admin.Must("GET", "/api/v1/audit/events?action=sso.refused", nil, &recs)
	if len(recs.Items) == 0 {
		t.Fatal("refused sign-ins are not recorded")
	}
}

func TestSecondFactorFromTheProviderIsConfiguredNeverAssumed(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	p.Person.Groups = []string{"analysts"}
	v := r.active(p, nil)
	r.admin.Must("PUT", "/api/v1/identity-mappings/"+v.ID, map[string]any{"mappings": []map[string]string{{"group": "analysts", "role": "security_analyst"}}}, nil)

	// The provider says it used a second factor, but the tenant has not said that this counts.
	p.Person.AMR = []string{"pwd", "mfa"}
	b, _ := r.signIn(v.ID)
	if s, _, _ := r.session(b); s.SecondFactor != "enrollment_required" {
		t.Fatalf("an unconfigured amr claim counted: %q", s.SecondFactor)
	}
	// Now it counts, for the values that were named and no others.
	r.admin.Must("PATCH", "/api/v1/identity-providers/"+v.ID, map[string]any{"second_factor": map[string]any{"mode": "claims", "amr": []string{"mfa", "hwk"}}}, nil)
	r.activate(v)
	b, _ = r.signIn(v.ID)
	if s, _, _ := r.session(b); s.SecondFactor != "verified" || !s.StepUpFresh {
		t.Fatalf("a configured amr claim did not count: %+v", s)
	}
	p.Person.AMR = []string{"pwd"}
	b, _ = r.signIn(v.ID)
	if s, _, _ := r.session(b); s.SecondFactor != "enrollment_required" {
		t.Fatalf("a password alone counted: %q", s.SecondFactor)
	}
	// An acr value works the same way.
	p.Person.AMR, p.Person.ACR = nil, "urn:mfa"
	r.admin.Must("PATCH", "/api/v1/identity-providers/"+v.ID, map[string]any{"second_factor": map[string]any{"mode": "claims", "acr": []string{"urn:mfa"}}}, nil)
	r.activate(v)
	if b, _ = r.signIn(v.ID); true {
		if s, _, _ := r.session(b); s.SecondFactor != "verified" {
			t.Fatalf("an acr value did not count: %q", s.SecondFactor)
		}
	}

	// Step-up: the second factor was proven long ago, so the sensitive action asks again, at the provider.
	p.Person.AMR, p.Person.ACR = []string{"mfa"}, ""
	r.admin.Must("PATCH", "/api/v1/identity-providers/"+v.ID, map[string]any{"second_factor": map[string]any{"mode": "claims", "amr": []string{"mfa"}}}, nil)
	r.activate(v)
	p.AuthTime = time.Now().Add(-time.Hour)
	b, _ = r.signIn(v.ID)
	s, _, _ := r.session(b)
	if s.SecondFactor != "verified" || s.StepUpFresh {
		t.Fatalf("an old second factor is fresh: %+v", s)
	}
	step := func() string {
		var st struct {
			RedirectURL string `json:"redirect_url"`
		}
		b.Must("POST", "/api/v1/session/step-up/sso", map[string]any{"next": "/people"}, &st)
		if !strings.Contains(st.RedirectURL, "max_age=0") || !strings.Contains(st.RedirectURL, "prompt=login") {
			t.Fatalf("the step-up did not force a new authentication: %s", st.RedirectURL)
		}
		return r.follow(b, st.RedirectURL)
	}
	// A careless provider that ignores max_age does not give a fresh second factor.
	p.IgnoreFreshness = true
	if loc := step(); loc != "/people?sso_error=not_fresh" {
		t.Fatalf("stale authentication accepted for step-up: %s", loc)
	}
	if s, _, _ := r.session(b); s.StepUpFresh {
		t.Fatal("step-up succeeded with a stale authentication")
	}
	// An honest provider authenticates again.
	p.IgnoreFreshness = false
	b, _ = r.signIn(v.ID)
	if loc := step(); loc != "/people" {
		t.Fatalf("step-up ended at %s", loc)
	}
	if s, _, _ := r.session(b); !s.StepUpFresh {
		t.Fatal("the step-up did not count")
	}
	// A provider that proves no second factor cannot give one.
	p.Person.AMR = []string{"pwd"}
	b, _ = r.signIn(v.ID)
	if loc := step(); loc != "/people?sso_error=second_factor_not_proven" {
		t.Fatalf("step-up without proof: %s", loc)
	}
	// The way back keeps what the page had in its address.
	var page struct {
		RedirectURL string `json:"redirect_url"`
	}
	b.Must("POST", "/api/v1/session/step-up/sso", map[string]any{"next": "/people?tab=roles"}, &page)
	if loc := r.follow(b, page.RedirectURL); loc != "/people?tab=roles&sso_error=second_factor_not_proven" {
		t.Fatalf("a refused step-up from a page with a query: %s", loc)
	}
	// Somebody else's identity cannot step up this session.
	p.Person.AMR = []string{"mfa"}
	p.Person.Subject, p.Person.Email = "sub-2002", "eli@halden.example"
	var st struct {
		RedirectURL string `json:"redirect_url"`
	}
	b.Must("POST", "/api/v1/session/step-up/sso", map[string]any{}, &st)
	if loc := r.follow(b, st.RedirectURL); loc != "/?sso_error=identity_mismatch" && loc != "/signin?sso_error=identity_mismatch" {
		t.Fatalf("step-up with another identity: %s", loc)
	}
	// An ordinary password session cannot use provider step-up.
	if _, code := r.admin.Do("POST", "/api/v1/session/step-up/sso", map[string]any{}, nil); code != "state" {
		t.Fatalf("a password session asked for provider step-up: %q", code)
	}
}

func TestEnforcementAndEmergencyAccess(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	second := r.admin.Join("ana@halden.example", apitest.Role("tenant_admin"))
	local := r.admin.Join("eli@halden.example", apitest.Role("viewer"))
	elsewhere := r.admin.Join("ola@other.example", apitest.Role("viewer"))
	_ = second
	v := r.active(p, nil)

	signInPassword := func(email string) (int, string) {
		c := r.env.Anonymous(t)
		return c.Do("POST", "/api/v1/session", map[string]any{"email": email, "password": apitest.Password}, nil)
	}
	// A local account in a domain that the provider covers is refused, with the right password.
	if status, code := signInPassword("eli@halden.example"); status != 403 || code != "single_sign_on_required" {
		t.Fatalf("password sign-in in an enforced domain: %d %s", status, code)
	}
	_ = local
	// Another domain is not affected.
	if status, _ := signInPassword("ola@other.example"); status != 200 {
		t.Fatalf("password sign-in outside the domain: %d", status)
	}
	_ = elsewhere
	// An invitation cannot be turned into a password session either.
	var inv struct{ Token string }
	r.admin.Must("POST", "/api/v1/users", map[string]any{"email": "new@halden.example", "name": "New Person", "roles": []any{}}, &inv)
	if status, code := r.env.Anonymous(t).Do("POST", "/api/v1/invites/accept", map[string]any{"token": inv.Token, "password": apitest.Password}, nil); status != 403 || code != "single_sign_on_required" {
		t.Fatalf("accepting an invitation in an enforced domain: %d %s", status, code)
	}
	// The emergency account signs in with a password, the use is audited and every other administrator is told.
	mira := r.env.Anonymous(t)
	if status, _ := mira.Do("POST", "/api/v1/session", map[string]any{"email": "mira@halden.example", "password": apitest.Password}, nil); status != 200 {
		t.Fatalf("emergency sign-in: %d", status)
	}
	var recs struct {
		Items []struct{ Action, Reason string }
	}
	r.admin.Must("GET", "/api/v1/audit/events?action=session.emergency_access", nil, &recs)
	if len(recs.Items) != 1 {
		t.Fatalf("emergency use in the audit log: %+v", recs)
	}
	var inbox struct {
		Page struct {
			Items []struct{ Subject string }
		}
	}
	second.Must("GET", "/api/v1/notify/inbox", nil, &inbox)
	found := false
	for _, m := range inbox.Page.Items {
		found = found || strings.Contains(m.Subject, "emergency account signed in")
	}
	if !found {
		t.Fatalf("the other administrator was not told: %+v", inbox)
	}
	// Only a person with a password and an authenticator can be named, and the provider cannot be activated without one.
	if _, code := r.admin.Do("PUT", "/api/v1/users/"+r.userID("eli@halden.example")+"/emergency-access", map[string]any{"enabled": true}, nil); code != "conflict" {
		t.Fatalf("an account without an authenticator was named: %q", code)
	}
	// Disabling the provider gives everybody their password back.
	r.admin.Must("POST", "/api/v1/identity-providers/"+v.ID+"/disable", map[string]any{}, nil)
	if status, _ := signInPassword("eli@halden.example"); status != 200 {
		t.Fatalf("password sign-in after the provider was disabled: %d", status)
	}
}

func TestBackchannelLogoutAndDisabling(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	p.Person.Groups = []string{"analysts"}
	v := r.active(p, nil)
	r.admin.Must("PUT", "/api/v1/identity-mappings/"+v.ID, map[string]any{"mappings": []map[string]string{{"group": "analysts", "role": "viewer"}}}, nil)
	logout := func(token string) (int, string) {
		resp, body := r.env.Anonymous(t).Browse("POST", r.env.URL()+"/api/v1/sso/oidc/"+v.ID+"/backchannel-logout", url.Values{"logout_token": {token}})
		return resp.StatusCode, string(body)
	}
	b, _ := r.signIn(v.ID)
	if _, status, _ := r.session(b); status != 200 {
		t.Fatalf("session: %d", status)
	}
	for name, token := range map[string]string{
		"wrong audience": p.LogoutToken(func(c map[string]any) { c["aud"] = "other" }),
		"with a nonce":   p.LogoutToken(func(c map[string]any) { c["nonce"] = "x" }),
		"not a token":    "abc",
	} {
		if status, _ := logout(token); status != 400 {
			t.Errorf("%s: %d", name, status)
		}
		if _, status, _ := r.session(b); status != 200 {
			t.Fatalf("%s ended the session", name)
		}
	}
	p.SignAs = "none"
	if status, _ := logout(p.LogoutToken(nil)); status != 400 {
		t.Errorf("unsigned logout token: %d", status)
	}
	p.SignAs = ""
	// A token for another person ends nothing here.
	if status, _ := logout(p.LogoutToken(func(c map[string]any) { c["sid"] = "sid-somebody-else"; c["sub"] = "sub-somebody-else" })); status != 200 {
		t.Errorf("a valid token for another session: %d", status)
	}
	if _, status, _ := r.session(b); status != 200 {
		t.Fatal("a logout for another session ended this one")
	}
	good := p.LogoutToken(nil)
	if status, _ := logout(good); status != 200 {
		t.Fatalf("a valid logout token: %d", status)
	}
	if _, status, _ := r.session(b); status != 401 {
		t.Fatalf("the session survived back-channel logout: %d", status)
	}
	if status, _ := logout(good); status != 400 {
		t.Errorf("a replayed logout token: %d", status)
	}
	// Disabling ends the sessions it started and takes its roles away, and the person stays.
	b, _ = r.signIn(v.ID)
	if s, _, _ := r.session(b); len(s.Roles) != 1 {
		t.Fatalf("roles before disabling: %+v", s.Roles)
	}
	r.admin.Must("POST", "/api/v1/identity-providers/"+v.ID+"/disable", map[string]any{}, nil)
	if _, status, _ := r.session(b); status != 401 {
		t.Fatalf("a session of a disabled provider: %d", status)
	}
	if r.userID("dana@halden.example") == "" {
		t.Fatal("the person vanished with the provider")
	}
	if status, _ := r.env.Anonymous(t).Do("POST", "/api/v1/sso/start", map[string]any{"provider": v.ID}, nil); status != 404 {
		t.Fatalf("a disabled provider still starts sign-in: %d", status)
	}
	var offers struct{ Providers []struct{ ID string } }
	r.env.Anonymous(t).Must("GET", "/api/v1/sso/offers?email=dana@halden.example", nil, &offers)
	if len(offers.Providers) != 0 {
		t.Fatal("a disabled provider is offered")
	}
	// Changed while disabled, it can still be tested and switched on again.
	r.admin.Must("PATCH", "/api/v1/identity-providers/"+v.ID, map[string]any{"second_factor": map[string]any{"mode": "claims", "amr": []string{"mfa"}}}, nil)
	r.activate(v)
}

func TestIdentityIsIssuerAndSubjectNeverTheAddress(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	eli := r.admin.Join("eli@halden.example", apitest.Role("viewer"))
	v := r.active(p, map[string]any{"enforce": false})

	// A provider that claims the address of an existing local account does not get it.
	p.Person.Subject, p.Person.Email = "sub-eli", "eli@halden.example"
	if loc := r.signInWith(r.env.Anonymous(t), v.ID); loc != "/signin?sso_error=account_exists" {
		t.Fatalf("an existing address: %s", loc)
	}
	p.Person.Subject, p.Person.Email = "sub-mira", "MIRA@halden.example"
	if loc := r.signInWith(r.env.Anonymous(t), v.ID); loc != "/signin?sso_error=account_exists" {
		t.Fatalf("the administrator's address in another case: %s", loc)
	}
	// An unverified address is no basis for anything.
	p.Person.Subject, p.Person.Email, p.Person.EmailVerified = "sub-new", "newbie@halden.example", false
	if loc := r.signInWith(r.env.Anonymous(t), v.ID); loc != "/signin?sso_error=not_provisioned" {
		t.Fatalf("an unverified address: %s", loc)
	}
	// An address outside the domains of the provider does not create a person either.
	p.Person.EmailVerified, p.Person.Email = true, "newbie@elsewhere.example"
	if loc := r.signInWith(r.env.Anonymous(t), v.ID); loc != "/signin?sso_error=domain_not_covered" {
		t.Fatalf("a foreign domain: %s", loc)
	}
	// The administrator's explicit act allows the next sign-in to take over the local account.
	p.Person.Subject, p.Person.Email = "sub-eli", "eli@halden.example"
	r.admin.Must("POST", "/api/v1/users/"+r.userID("eli@halden.example")+"/identity-offers", map[string]any{"provider": v.ID}, nil)
	b, loc := r.signIn(v.ID)
	s, _, _ := r.session(b)
	if loc != "/" || s.User.Email != "eli@halden.example" {
		t.Fatalf("linked sign-in: %s %+v", loc, s)
	}
	// The subject is now the identity; a changed address does not change who it is.
	p.Person.Email = "eli.renamed@halden.example"
	b, _ = r.signIn(v.ID)
	if s2, _, _ := r.session(b); s2.User.ID != s.User.ID {
		t.Fatalf("a changed address made another person: %+v", s2)
	}
	// Another subject with the old address is not Eli.
	p.Person.Subject, p.Person.Email = "sub-impostor", "eli@halden.example"
	if loc := r.signInWith(r.env.Anonymous(t), v.ID); loc != "/signin?sso_error=account_exists" {
		t.Fatalf("a new subject with an old address: %s", loc)
	}
	// Proof by the person: signed in locally, she signs in at the provider and the identity is hers, whatever address it carries.
	fay := r.admin.Join("fay@halden.example", apitest.Role("viewer"))
	fay.Enroll()
	p.Person.Subject, p.Person.Email = "sub-fay", "someone.else@other.example"
	var st struct {
		RedirectURL string `json:"redirect_url"`
	}
	fay.Must("POST", "/api/v1/me/identity-links", map[string]any{"provider": v.ID}, &st)
	if loc := r.follow(fay, st.RedirectURL); loc != "/" {
		t.Fatalf("link ended at %s", loc)
	}
	b, _ = r.signIn(v.ID)
	if s3, _, _ := r.session(b); s3.User.Email != "fay@halden.example" {
		t.Fatalf("the linked identity signs in as %+v", s3)
	}
	// An identity that belongs to somebody cannot be linked to somebody else.
	eli.Enroll()
	eli.Must("POST", "/api/v1/me/identity-links", map[string]any{"provider": v.ID}, &st)
	if loc := r.follow(eli, st.RedirectURL); loc != "/?sso_error=identity_in_use" {
		t.Fatalf("stealing a linked identity: %s", loc)
	}
	// A person who is not signed in cannot start a link.
	if status, _ := r.env.Anonymous(t).Do("POST", "/api/v1/me/identity-links", map[string]any{"provider": v.ID}, nil); status != 401 {
		t.Fatalf("anonymous link: %d", status)
	}
}

func TestSignInPageOffersProvidersWithoutRevealingPeople(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	r.admin.Join("eli@halden.example")
	v := r.active(p, nil)
	offer := func(email string) string {
		resp, body := r.env.Anonymous(t).Browse("GET", r.env.URL()+"/api/v1/sso/offers?email="+url.QueryEscape(email), nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", email, resp.StatusCode)
		}
		return string(body)
	}
	known, unknown, nobody, other := offer("eli@halden.example"), offer("nobody-at-all@halden.example"), offer("x@unrelated.example"), offer("not an address")
	if known != unknown {
		t.Fatalf("the answer differs for a person who exists:\n%s\n%s", known, unknown)
	}
	if !strings.Contains(known, v.ID) || strings.Contains(nobody, "idp_") || strings.Contains(other, "idp_") {
		t.Fatalf("offers: %s | %s | %s", known, nobody, other)
	}
	if strings.Contains(known, p.Issuer()) || strings.Contains(known, "datactl-client") {
		t.Fatalf("the offer leaks settings: %s", known)
	}
}
