package identity_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/identity"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/lab/idp"
)

// A provider that never answers must not use up the connections of the database.
func TestAProviderThatNeverAnswersDoesNotStarveTheServer(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	// The limits are set before the first call, which is when the places for a provider are made.
	r.svc.NetworkTimeout, r.svc.SlotWait, r.svc.MaxCalls = 3*time.Second, 400*time.Millisecond, 4
	r.svc.StartsPerMinute = 1000 // every browser here has the same address
	v := r.active(p, nil)
	const n = 30 // three times the connections of the pool
	p.TokenHang = make(chan struct{})
	callbacks := make([]string, n)
	browsers := make([]*apitest.Client, n)
	for i := range n {
		browsers[i] = r.env.Anonymous(t)
		callbacks[i] = r.halfway(browsers[i], v.ID)
	}
	var wg sync.WaitGroup
	results := make([]string, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, _ := browsers[i].Browse("GET", callbacks[i], nil)
			results[i] = resp.Header.Get("Location")
		}()
	}
	// While they wait, ordinary requests are answered quickly.
	time.Sleep(700 * time.Millisecond)
	for range 5 {
		start := time.Now()
		if _, status, _ := r.session(r.admin); status != 200 || time.Since(start) > 2*time.Second {
			t.Fatalf("an ordinary request took %s and answered %d while a provider hung", time.Since(start), status)
		}
	}
	wg.Wait()
	busy, unreachable := 0, 0
	for _, loc := range results {
		switch loc {
		case "/signin?sso_error=provider_busy":
			busy++
		case "/signin?sso_error=provider_unreachable":
			unreachable++
		default:
			t.Fatalf("a callback ended at %s", loc)
		}
	}
	if unreachable == 0 || busy == 0 || unreachable > 4 {
		t.Fatalf("%d waited and gave up, %d were turned away", unreachable, busy)
	}
	// The provider answers again, and a new sign-in works.
	close(p.TokenHang)
	p.TokenHang = nil
	if _, loc := r.signIn(v.ID); loc != "/" {
		t.Fatalf("a sign-in after the provider recovered: %s", loc)
	}
}

// A stranger cannot fill anything up: starts are not remembered, and one address is limited.
func TestStartedSignInsAreNotRemembered(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	v := r.active(p, nil)
	pid, _ := ids.Parse("idp", v.ID)
	before := map[string]int{}
	for _, table := range []string{"sso_seen", "external_identities", "users WHERE source = 'oidc'"} {
		before[table] = r.ownerCount("SELECT count(*) FROM datactl." + table)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	failed := 0
	for w := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 10000 / 16 {
				if _, err := r.svc.Start(t.Context(), identity.StartInput{Provider: pid, Purpose: "login", Remote: fmt.Sprintf("10.%d.%d.%d", w, i/250, i%250)}); err != nil {
					mu.Lock()
					failed++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if failed != 0 {
		t.Fatalf("%d of the starts from different addresses failed", failed)
	}
	for _, table := range []string{"sso_seen", "external_identities", "users WHERE source = 'oidc'"} {
		if n := r.ownerCount("SELECT count(*) FROM datactl." + table); n != before[table] {
			t.Fatalf("%d rows in %s after 10000 starts, %d before", n, table, before[table])
		}
	}
	// Everybody else can still sign in.
	if _, loc := r.signIn(v.ID); loc != "/" {
		t.Fatalf("a sign-in after 10000 starts: %s", loc)
	}
	// One address is held back and the others are not.
	denied := 0
	for range 60 {
		if _, err := r.svc.Start(t.Context(), identity.StartInput{Provider: pid, Purpose: "login", Remote: "203.0.113.9"}); err != nil {
			denied++
		}
	}
	if denied == 0 || denied == 60 {
		t.Fatalf("one address was denied %d of 60 times", denied)
	}
	if _, err := r.svc.Start(t.Context(), identity.StartInput{Provider: pid, Purpose: "login", Remote: "203.0.113.10"}); err != nil {
		t.Fatalf("another address was refused too: %v", err)
	}
}

func TestSecretReferencesStayInTheirPlaceAndNeverFollowAnAddress(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	body := func(ref string) map[string]any {
		return map[string]any{"kind": "oidc", "name": "Refs " + ref, "domains": []string{}, "allow_private": true, "client_secret_ref": "",
			"oidc": map[string]any{"issuer": p.Issuer(), "client_id": "c", "allow_http": true, "client_secret_ref": ref}}
	}
	delete(body("x"), "client_secret_ref")
	for _, ref := range []string{"file:/etc/passwd", "env:HOME", "env:PATH", "file:../secret", "nonsense"} {
		b := body(ref)
		delete(b, "client_secret_ref")
		if status, code := r.admin.Do("POST", "/api/v1/identity-providers", b, nil); status != 400 || code != "invalid_request" {
			t.Errorf("%s: %d %s", ref, status, code)
		}
	}
	good := body("env:DATACTL_SECRET_TEST_IDP")
	delete(good, "client_secret_ref")
	var v view
	r.admin.Must("POST", "/api/v1/identity-providers", good, &v)

	// Another organisation names files in its own directory only.
	rival := r.otherTenant("rival", "rita@rival.example")
	for _, ref := range []string{"env:DATACTL_SECRET_X", "file:/etc/passwd", "file:/etc/datactl/secrets/other/x"} {
		b := map[string]any{"kind": "oidc", "name": "R " + ref, "oidc": map[string]any{"issuer": "https://idp.rival.example", "client_id": "c", "client_secret_ref": ref}}
		if status, _ := rival.Do("POST", "/api/v1/identity-providers", b, nil); status != 400 {
			t.Errorf("the other organisation named %s: %d", ref, status)
		}
	}
	// Only the right to manage settings may name a reference.
	viewer := r.admin.Join("vee@halden.example", apitest.Role("viewer"))
	if status, _ := viewer.Do("POST", "/api/v1/identity-providers", good, nil); status != 403 {
		t.Errorf("a viewer created a provider: %d", status)
	}

	// A stored secret does not follow a changed address.
	w := r.oidcProvider(p, map[string]any{"name": "With secret", "domains": []string{"with.example"}})
	patch := func(oidc map[string]any, extra map[string]any) (int, string) {
		b := map[string]any{"oidc": oidc}
		for k, v := range extra {
			b[k] = v
		}
		return r.admin.Do("PATCH", "/api/v1/identity-providers/"+w.ID, b, nil)
	}
	base := func() map[string]any {
		return map[string]any{"issuer": p.Issuer(), "client_id": p.ClientID, "allow_http": true}
	}
	o := base()
	o["issuer"] = "https://elsewhere.example"
	if status, code := patch(o, nil); status != 409 || code != "credential_required" {
		t.Fatalf("a changed issuer: %d %s", status, code)
	}
	o = base()
	o["origins"] = []string{"https://keys.example"}
	if status, code := patch(o, nil); status != 409 || code != "credential_required" {
		t.Fatalf("a changed origin list: %d %s", status, code)
	}
	o = base()
	o["allow_http"] = false
	o["issuer"] = strings.Replace(p.Issuer(), "http://", "https://", 1)
	if status, code := patch(o, nil); status != 409 || code != "credential_required" {
		t.Fatalf("plain http switched off with a new issuer: %d %s", status, code)
	}
	o = base()
	o["auth_method"] = "client_secret_post"
	if status, code := patch(o, nil); status != 409 || code != "credential_required" {
		t.Fatalf("a changed authentication method: %d %s", status, code)
	}
	if status, code := patch(base(), map[string]any{"allow_private": false}); status != 409 || code != "credential_required" {
		t.Fatalf("a changed network rule: %d %s", status, code)
	}
	// With a new secret the same change is accepted, and a change that moves nothing needs none.
	o = base()
	o["issuer"] = "https://elsewhere.example"
	if status, code := patch(o, map[string]any{"client_secret": "a new secret"}); status != 200 {
		t.Fatalf("a changed issuer with a new secret: %d %s", status, code)
	}
	if status, code := r.admin.Do("PATCH", "/api/v1/identity-providers/"+w.ID, map[string]any{"name": "Renamed", "second_factor": map[string]any{"mode": "none"}}, nil); status != 200 {
		t.Fatalf("a change that moves nothing: %d %s", status, code)
	}
}

func TestAHeldInstallationLetsOnlyPlatformAdministratorsSignInAndProvisionsNothing(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	v := r.active(p, nil)
	c := r.scimCredential(r.admin, true)
	pat := c.do("POST", "/Users", map[string]any{"userName": "pat@halden.example", "externalId": "pat-1", "displayName": "Pat"})
	if pat.status != 201 {
		t.Fatalf("%d", pat.status)
	}
	r.admin.Must("POST", "/api/v1/users/"+r.userID("mira@halden.example")+"/identity-offers", map[string]any{"provider": v.ID}, nil)
	held := true
	r.svc.Held = func() bool { return held }
	// Dana is not a platform administrator.
	if loc := r.signInWith(r.env.Anonymous(t), v.ID); loc != "/signin?sso_error=installation_held" {
		t.Fatalf("an ordinary person signed in to a held installation: %s", loc)
	}
	if r.userID("dana@halden.example") != "" {
		t.Fatal("a held installation created a person")
	}
	// A platform administrator signs in through the provider.
	p.Person.Subject, p.Person.Email = "sub-mira", "mira@halden.example"
	b := r.env.Anonymous(t)
	if loc := r.signInWith(b, v.ID); loc != "/" {
		t.Fatalf("a platform administrator was refused: %s", loc)
	}
	// Provisioning answers 503 and changes nothing.
	for _, call := range [][3]any{{"POST", "/Users", map[string]any{"userName": "new@halden.example"}}, {"PATCH", "/Users/" + pat.str("id"), patch(map[string]any{"op": "replace", "path": "active", "value": false})},
		{"DELETE", "/Users/" + pat.str("id"), nil}, {"GET", "/Users", nil}, {"POST", "/Groups", map[string]any{"displayName": "G"}}} {
		rep := c.do(call[0].(string), call[1].(string), call[2])
		if rep.status != 503 {
			t.Errorf("%s %s while held: %d", call[0], call[1], rep.status)
		}
	}
	held = false
	if rep := c.do("GET", "/Users/"+pat.str("id"), nil); rep.status != 200 || rep.body["active"] != true {
		t.Fatalf("the person changed while held: %v", rep.body)
	}
	if rep := c.do("GET", "/Users?filter="+url.QueryEscape(`userName eq "new@halden.example"`), nil); rep.body["totalResults"].(float64) != 0 {
		t.Fatal("a person was created while held")
	}
}

func TestTheWayBackStaysOpenWhenTheProviderIsGone(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	ana := r.admin.Join("ana@halden.example", apitest.Role("tenant_admin"))
	r.admin.Join("eli@halden.example", apitest.Role("viewer")) // a local account in the provider's domain
	v := r.active(p, nil)
	anaID := r.userID("ana@halden.example")
	miraID := r.userID("mira@halden.example")
	// Only an administrator with a password and an authenticator can be named.
	r.admin.Must("POST", "/api/v1/users", map[string]any{"email": "vee@other.example", "name": "Vee", "roles": []any{apitest.Role("viewer")}}, nil)
	viewer := r.admin.Join("vic@other.example", apitest.Role("viewer"))
	viewer.Enroll()
	if _, code := r.admin.Do("PUT", "/api/v1/users/"+r.userID("vic@other.example")+"/emergency-access", map[string]any{"enabled": true}, nil); code != "conflict" {
		t.Fatalf("a viewer was named as the way back: %q", code)
	}
	r.admin.Must("PUT", "/api/v1/users/"+anaID+"/emergency-access", map[string]any{"enabled": true}, nil)
	// Neither releasing nor closing the last of them is possible while the provider is enforced.
	r.admin.Must("PUT", "/api/v1/users/"+miraID+"/emergency-access", map[string]any{"enabled": false}, nil)
	if _, code := r.admin.Do("PUT", "/api/v1/users/"+anaID+"/emergency-access", map[string]any{"enabled": false}, nil); code != "last_administrator" {
		t.Fatalf("the last way back was released: %q", code)
	}
	if _, code := r.admin.Do("POST", "/api/v1/users/"+anaID+"/status", map[string]any{"status": "suspended", "reason": "test"}, nil); code != "last_administrator" {
		t.Fatalf("the last way back was suspended: %q", code)
	}
	// The provider disappears while somebody is signing in. Nobody gets a session from that.
	half := r.env.Anonymous(t)
	callback := r.halfway(half, v.ID)
	p.Close()
	if loc := r.callbackError(half, callback); loc != "/signin?sso_error=provider_unreachable" {
		t.Fatalf("a sign-in that the provider could not finish: %s", loc)
	}
	if _, status, _ := r.session(half); status != 401 {
		t.Fatalf("a session without a provider: %d", status)
	}
	// The outage opens no other door: passwords of the domain stay refused, the released administrator's too.
	for _, email := range []string{"eli@halden.example", "mira@halden.example"} {
		if status, code := r.env.Anonymous(t).Do("POST", "/api/v1/session", map[string]any{"email": email, "password": apitest.Password}, nil); status != 403 || code != "single_sign_on_required" {
			t.Fatalf("%s with a password while the provider is down: %d %s", email, status, code)
		}
	}
	back := r.env.Anonymous(t)
	var s struct{ CSRF string }
	if status, code := back.Do("POST", "/api/v1/session", map[string]any{"email": "ana@halden.example", "password": apitest.Password}, &s); status != 200 {
		t.Fatalf("the way back is closed: %d %s", status, code)
	}
	// The administrator who got in can turn the provider off, and then everybody has passwords again.
	back.CSRF = s.CSRF
	back.Must("POST", "/api/v1/session/factor", map[string]any{"code": ana.NextTOTP()}, nil)
	back.Must("POST", "/api/v1/identity-providers/"+v.ID+"/disable", map[string]any{}, nil)
	// An administrator who lost every credential comes back through the host command, as an emergency account.
	token, _, err := r.env.Authn.RecoverAdministrator(t.Context(), "halden-outfitters", "ana@halden.example")
	if err != nil {
		t.Fatal(err)
	}
	if status, code := r.env.Anonymous(t).Do("POST", "/api/v1/invites/accept", map[string]any{"token": token, "password": apitest.Password}, nil); status != 200 {
		t.Fatalf("a recovered emergency administrator: %d %s", status, code)
	}
	if status, code := r.env.Anonymous(t).Do("POST", "/api/v1/invites/accept", map[string]any{"token": token, "password": apitest.Password}, nil); status < 400 {
		t.Fatalf("the recovery invitation worked twice: %d %s", status, code)
	}
}

// A metadata address that stops answering must not hold database connections
// while an administrator changes or rotates the provider.
func TestAMetadataAddressThatNeverAnswersHoldsNoDatabaseConnection(t *testing.T) {
	r := newRig(t)
	s := idp.NewSAML("https://idp.example/entity")
	var hang atomic.Bool
	release := make(chan struct{})
	md := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if hang.Load() {
			select {
			case <-release:
			case <-req.Context().Done():
			}
			return
		}
		_, _ = w.Write(s.Metadata("http://idp.test.invalid/sso"))
	}))
	defer md.Close()
	defer close(release)
	r.svc.NetworkTimeout, r.svc.SlotWait, r.svc.MaxCalls = 3*time.Second, 400*time.Millisecond, 3
	var v view
	r.admin.Must("POST", "/api/v1/identity-providers", map[string]any{"kind": "saml", "name": "By address", "allow_private": true,
		"saml": map[string]any{"idp_entity_id": s.EntityID, "metadata_url": md.URL}}, &v)
	hang.Store(true)

	const n = 24 // more than twice the connections of the pool
	codes := make([]string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%2 == 0 {
				_, codes[i] = r.admin.Do("POST", "/api/v1/identity-providers/"+v.ID+"/rotate", map[string]any{"what": "metadata"}, nil)
			} else {
				_, codes[i] = r.admin.Do("PATCH", "/api/v1/identity-providers/"+v.ID, map[string]any{"name": "Renamed"}, nil)
			}
		}()
	}
	time.Sleep(700 * time.Millisecond)
	for range 5 {
		start := time.Now()
		if _, status, _ := r.session(r.admin); status != 200 || time.Since(start) > 2*time.Second {
			t.Fatalf("an ordinary request took %s and answered %d while the metadata address hung", time.Since(start), status)
		}
	}
	wg.Wait()
	for _, code := range codes {
		if code != "busy" && code != "invalid_request" {
			t.Fatalf("a change against a hanging address answered %q", code)
		}
	}
}

// The metadata address is entered by a tenant too, and is held to the same rule.
func TestAGuestsMetadataAddressCannotReachTheHost(t *testing.T) {
	r := newRig(t)
	s := idp.NewSAML("https://idp.example/entity")
	var asked atomic.Int64
	md := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		_, _ = w.Write(s.Metadata("http://idp.test.invalid/sso"))
	}))
	defer md.Close()
	rival := r.otherTenant("rival", "rita@rival.example")
	var v view
	rival.Must("POST", "/api/v1/identity-providers", map[string]any{"kind": "saml", "name": "Guest SAML", "saml": map[string]any{"idp_entity_id": s.EntityID},
		"metadata_xml": string(s.Metadata("https://idp.rival.example/sso"))}, &v)
	// The worst case: somebody opened the private network for this provider directly in the database.
	r.ownerExec(`UPDATE datactl.identity_providers SET config = jsonb_set(jsonb_set(config, '{allow_private}', 'true'), '{saml,metadata_url}', to_jsonb($1::text)) WHERE name = 'Guest SAML'`, md.URL)
	if status, code := rival.Do("POST", "/api/v1/identity-providers/"+v.ID+"/rotate", map[string]any{"what": "metadata"}, nil); status != http.StatusBadRequest || code != "invalid_request" {
		t.Fatalf("a guest's metadata address on loopback: %d %s", status, code)
	}
	if asked.Load() != 0 {
		t.Fatalf("the server on loopback was asked %d times", asked.Load())
	}
}

// TestAnotherProviderCannotNameAPersonOfTheDirectory: provisioning belongs to
// one directory. The provider of a partner says whatever it likes in its
// tokens, also the identifier of somebody in that directory.
func TestAnotherProviderCannotNameAPersonOfTheDirectory(t *testing.T) {
	r := newRig(t)
	ours, theirs := idp.NewOIDC("datactl-client", clientSecret), idp.NewOIDC("datactl-client", clientSecret)
	defer ours.Close()
	defer theirs.Close()
	ours.Person.Subject, ours.Person.Email = "idp-user-77", "gil@halden.example"
	theirs.Person.Subject, theirs.Person.Email = "idp-user-77", "gil@partner.example"
	v := r.oidcProvider(ours, map[string]any{"scim_match": true})
	partner := map[string]any{"name": "Partner", "domains": []string{"partner.example"}}
	w := r.oidcProvider(theirs, partner)
	r.admin.Must("PUT", "/api/v1/users/"+r.userID("mira@halden.example")+"/emergency-access", map[string]any{"enabled": true}, nil)
	// The setting cannot be turned on for both, neither later nor from the start.
	if status, code := r.admin.Do("PATCH", "/api/v1/identity-providers/"+w.ID, map[string]any{"scim_match": true}, nil); status != http.StatusConflict {
		t.Fatalf("two providers recognise the same directory: %d %s", status, code)
	}
	if status, code := r.admin.Do("POST", "/api/v1/identity-providers", map[string]any{"kind": "oidc", "name": "Third", "allow_private": true, "scim_match": true,
		"oidc": map[string]any{"issuer": theirs.Issuer(), "client_id": theirs.ClientID, "allow_http": true}, "client_secret": clientSecret}, nil); status != http.StatusConflict {
		t.Fatalf("a new provider recognises the directory too: %d %s", status, code)
	}
	r.activate(v)
	r.activate(w)
	c := r.scimCredential(r.admin, true)
	uid := c.do("POST", "/Users", map[string]any{"userName": "gil@halden.example", "externalId": "idp-user-77", "displayName": "Gil Haas", "active": true}).str("id")
	if _, loc := r.signIn(w.ID); loc != "/signin?sso_error=not_provisioned" {
		t.Fatalf("the partner's provider signed somebody in with an identifier of ours: %s", loc)
	}
	b, loc := r.signIn(v.ID)
	if s, _, _ := r.session(b); loc != "/" || s.User.ID != uid {
		t.Fatalf("the directory's own provider: %s %+v", loc, s)
	}
	// The provider can be replaced: first off here, then on there.
	r.admin.Must("PATCH", "/api/v1/identity-providers/"+v.ID, map[string]any{"scim_match": false}, nil)
	r.admin.Must("PATCH", "/api/v1/identity-providers/"+w.ID, map[string]any{"scim_match": true}, nil)
}
