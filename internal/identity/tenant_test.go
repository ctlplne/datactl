package identity_test

import (
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/lab/idp"
)

// TestTenantsNeverSeeEachOther gives two tenants the same domain, the same
// addresses, the same provider subjects and the same SCIM external ids, and
// then looks for anything that crosses.
func TestTenantsNeverSeeEachOther(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	p.Person.Groups = []string{"analysts"}
	v := r.active(p, nil)
	r.admin.Must("PUT", "/api/v1/identity-mappings/"+v.ID, map[string]any{"mappings": []map[string]string{{"group": "analysts", "role": "viewer"}}}, nil)
	a := r.scimCredential(r.admin, true)
	aUser := a.do("POST", "/Users", map[string]any{"userName": "pat@halden.example", "externalId": "ext-1", "displayName": "Pat A"})
	aGroup := a.do("POST", "/Groups", map[string]any{"displayName": "Staff", "members": []map[string]any{{"value": aUser.str("id")}}})
	danaA, _ := r.signIn(v.ID)
	sa, _, _ := r.session(danaA)

	// Tenant B has a person with Dana's address, and claims Halden's domain too.
	rival := r.otherTenant("rival", "rita@rival.example", "dana@halden.example")
	var bp view
	rival.Must("POST", "/api/v1/identity-providers", map[string]any{"kind": "oidc", "name": "Rival sign-in", "domains": []string{"halden.example", "rival.example"}, "just_in_time": true,
		"oidc": map[string]any{"issuer": "https://idp.rival.example", "client_id": p.ClientID}, "client_secret": clientSecret}, &bp)
	// B's administrator is not a platform administrator: the claim waits, and the private network is closed to B.
	for _, d := range bp.Domains {
		if d.Verified {
			t.Fatalf("a tenant verified its own domain claim: %s", d.Domain)
		}
	}
	if _, code := rival.Do("PATCH", "/api/v1/identity-providers/"+bp.ID, map[string]any{"allow_private": true}, nil); code != "forbidden" {
		t.Fatalf("a tenant administrator opened the private network: %q", code)
	}
	if _, code := rival.Do("PATCH", "/api/v1/identity-providers/"+bp.ID, map[string]any{"oidc": map[string]any{"issuer": "https://idp.rival.example", "client_id": "x", "allow_http": true}}, nil); code != "forbidden" {
		t.Fatalf("a tenant administrator allowed plain http: %q", code)
	}
	// The sign-in page still offers only Halden's provider for Halden's domain.
	var offers struct{ Providers []struct{ ID, Name string } }
	r.env.Anonymous(t).Must("GET", "/api/v1/sso/offers?email=dana@halden.example", nil, &offers)
	if len(offers.Providers) != 1 || offers.Providers[0].ID != v.ID {
		t.Fatalf("offers for a contested domain: %+v", offers)
	}
	// A platform administrator cannot give B a domain that A holds, and may confirm one that is free.
	if _, code := r.admin.Do("POST", "/api/v1/platform/identity-domains/verify", map[string]any{"tenant": "rival", "domain": "halden.example"}, nil); code != "conflict" {
		t.Fatalf("a held domain was given to another tenant: %q", code)
	}
	r.admin.Must("POST", "/api/v1/platform/identity-domains/verify", map[string]any{"tenant": "rival", "domain": "rival.example"}, nil)
	if _, code := rival.Do("POST", "/api/v1/platform/identity-domains/verify", map[string]any{"tenant": "rival", "domain": "halden.example"}, nil); code != "forbidden" {
		t.Fatalf("a tenant administrator verified a domain: %q", code)
	}

	// B cannot see or change A's providers, mappings, credentials or tests.
	type call struct {
		method, path string
		body         any
	}
	for _, c := range []call{{"GET", "/api/v1/identity-providers/" + v.ID, nil}, {"PATCH", "/api/v1/identity-providers/" + v.ID, map[string]any{"name": "mine"}},
		{"POST", "/api/v1/identity-providers/" + v.ID + "/test", map[string]any{}}, {"POST", "/api/v1/identity-providers/" + v.ID + "/activate", map[string]any{}},
		{"POST", "/api/v1/identity-providers/" + v.ID + "/disable", map[string]any{}}, {"DELETE", "/api/v1/identity-providers/" + v.ID, nil},
		{"GET", "/api/v1/identity-mappings/" + v.ID, nil}, {"PUT", "/api/v1/identity-mappings/" + v.ID, map[string]any{"mappings": []any{}}},
		{"POST", "/api/v1/identity-mappings/" + v.ID + "/preview", map[string]any{"mappings": []any{}}},
		{"POST", "/api/v1/identity-providers/" + v.ID + "/rotate", map[string]any{"what": "client_secret", "client_secret": "x"}},
		{"POST", "/api/v1/users/" + r.userID("mira@halden.example") + "/identity-offers", map[string]any{"provider": bp.ID}}} {
		if status, _ := rival.Do(c.method, c.path, c.body, nil); status != 404 {
			t.Errorf("%s %s from another tenant: %d", c.method, c.path, status)
		}
	}
	// A's provider is intact.
	var still view
	r.admin.Must("GET", "/api/v1/identity-providers/"+v.ID, nil, &still)
	if still.Status != "active" {
		t.Fatalf("A's provider is %s", still.Status)
	}
	var list struct{ Items []struct{ ID, Name string } }
	rival.Must("GET", "/api/v1/identity-providers", nil, &list)
	if len(list.Items) != 1 || list.Items[0].ID != bp.ID {
		t.Fatalf("B sees %+v", list)
	}
	// Roles of A's mapping are not B's.
	var m struct{ Mappings []any }
	rival.Must("PUT", "/api/v1/identity-mappings/"+bp.ID, map[string]any{"mappings": []map[string]string{}}, &m)

	// SCIM: the same address and external id in B make B's own people.
	b := r.scimCredential(rival, true)
	if rep := b.do("GET", "/Users?filter="+url.QueryEscape(`userName eq "pat@halden.example"`), nil); rep.body["totalResults"].(float64) != 0 {
		t.Fatalf("B finds A's person: %v", rep.body)
	}
	bUser := b.do("POST", "/Users", map[string]any{"userName": "pat@halden.example", "externalId": "ext-1", "displayName": "Pat B"})
	if bUser.status != 201 || bUser.str("id") == aUser.str("id") {
		t.Fatalf("B's person: %d %v", bUser.status, bUser.body)
	}
	if rep := b.do("GET", "/Users/"+aUser.str("id"), nil); rep.status != 404 {
		t.Fatalf("B reads A's person: %d", rep.status)
	}
	if rep := b.do("PATCH", "/Users/"+aUser.str("id"), patch(map[string]any{"op": "replace", "path": "active", "value": false})); rep.status != 404 {
		t.Fatalf("B changes A's person: %d", rep.status)
	}
	if rep := b.do("DELETE", "/Users/"+aUser.str("id"), nil); rep.status != 404 {
		t.Fatalf("B deletes A's person: %d", rep.status)
	}
	if rep := b.do("GET", "/Groups/"+aGroup.str("id"), nil); rep.status != 404 {
		t.Fatalf("B reads A's group: %d", rep.status)
	}
	if rep := b.do("POST", "/Groups", map[string]any{"displayName": "Staff", "members": []map[string]any{{"value": aUser.str("id")}}}); rep.status != 400 {
		t.Fatalf("B put A's person in a group: %d %v", rep.status, rep.body)
	}
	if rep := b.do("POST", "/Groups", map[string]any{"displayName": "Staff", "members": []map[string]any{{"value": bUser.str("id")}}}); rep.status != 201 {
		t.Fatalf("B's own group: %d", rep.status)
	}
	if rep := a.do("GET", "/Users/"+aUser.str("id"), nil); rep.status != 200 || rep.str("displayName") != "Pat A" || rep.body["active"] != true {
		t.Fatalf("A's person changed: %v", rep.body)
	}
	if rep := a.do("GET", "/Groups/"+aGroup.str("id"), nil); len(rep.body["members"].([]any)) != 1 {
		t.Fatalf("A's group changed: %v", rep.body)
	}
	// A's credential does not work as B's, and B's token does not read A's data.
	var credsB struct{ Items []struct{ ID string } }
	rival.Must("GET", "/api/v1/scim-credentials", nil, &credsB)
	var credsA struct{ Items []struct{ ID string } }
	r.admin.Must("GET", "/api/v1/scim-credentials", nil, &credsA)
	if len(credsB.Items) != 1 || len(credsA.Items) != 1 || credsA.Items[0].ID == credsB.Items[0].ID {
		t.Fatalf("credentials %+v %+v", credsA, credsB)
	}
	if status, _ := rival.Do("DELETE", "/api/v1/scim-credentials/"+credsA.Items[0].ID, nil, nil); status != 404 {
		t.Fatalf("B revoked A's credential: %d", status)
	}
	if rep := a.do("GET", "/Users", nil); rep.status != 200 {
		t.Fatal("A's credential stopped working")
	}

	// Sign-in at B with the same subject as Dana at A: B's provider is made reachable by its operator, and B's own Dana is not A's.
	r.ownerExec(`UPDATE datactl.identity_providers SET config = jsonb_set(jsonb_set(jsonb_set(config, '{allow_private}', 'true'), '{oidc,allow_http}', 'true'), '{oidc,issuer}', to_jsonb($1::text)), updated_at = now() WHERE name = 'Rival sign-in'`, p.Issuer())
	rival.Must("PUT", "/api/v1/users/"+userIn(t, rival, "rita@rival.example")+"/emergency-access", map[string]any{"enabled": true}, nil)
	// Even with the network rule forced open in the database, an organisation that does not run the
	// host reaches nothing on the host's loopback: the address is refused when the connection is made.
	before := p.Hits["/.well-known/openid-configuration"]
	if status, code := rival.Do("POST", "/api/v1/identity-providers/"+bp.ID+"/test", map[string]any{}, nil); status != http.StatusBadGateway || code != "provider_unavailable" {
		t.Fatalf("a guest reached the loopback of the host: %d %s", status, code)
	}
	if after := p.Hits["/.well-known/openid-configuration"]; after != before {
		t.Fatalf("the provider on loopback was asked %d times by a guest", after-before)
	}
	// The rest of this test needs the rival's sign-in to work against the same test provider.
	r.svc.HostShield = func(netip.Addr) bool { return false }
	r.ownerExec("UPDATE datactl.identity_providers SET updated_at = now() WHERE name = 'Rival sign-in'") // a new version gets a new client
	r.testRoundTripAs(rival, bp)
	rival.Must("POST", "/api/v1/identity-providers/"+bp.ID+"/activate", map[string]any{}, nil)
	br := r.env.Anonymous(t)
	if loc := r.signInWith(br, bp.ID); loc != "/signin?sso_error=account_exists" {
		t.Fatalf("B's sign-in with A's subject and an address that B already has: %s", loc)
	}
	// A's Dana is the same person as before and has what she had.
	danaA2, _ := r.signIn(v.ID)
	sa2, _, _ := r.session(danaA2)
	if sa2.User.ID != sa.User.ID || len(sa2.Roles) != 1 {
		t.Fatalf("A's person after B's sign-in: %+v vs %+v", sa2, sa)
	}
	// State of A cannot be completed at B's provider, and the reverse.
	x := r.env.Anonymous(t)
	cb := r.halfway(x, v.ID)
	other := strings.Replace(cb, "/oidc/"+v.ID+"/", "/oidc/"+bp.ID+"/", 1)
	if loc := r.callbackError(x, other); !strings.HasPrefix(loc, "/signin?sso_error=") {
		t.Fatalf("A's state at B's provider: %s", loc)
	}
	// The log of neither holds the other's data; the audit of B has nothing of A's providers.
	var recs struct {
		Items []struct{ Action, Target_ any }
	}
	rival.Must("GET", "/api/v1/audit/events?action=identity_provider.", nil, &recs)
	for _, rec := range recs.Items {
		if strings.Contains(mustJSON(t, rec), v.ID) {
			t.Fatalf("B's audit log names A's provider: %v", rec)
		}
	}
}

func userIn(t *testing.T, c *apitest.Client, email string) string {
	t.Helper()
	var page struct {
		Items []struct{ ID, Email string }
	}
	c.Must("GET", "/api/v1/users?q="+url.QueryEscape(email), nil, &page)
	for _, u := range page.Items {
		if strings.EqualFold(u.Email, email) {
			return u.ID
		}
	}
	t.Fatalf("no person %s", email)
	return ""
}

// testRoundTripAs runs the test sign-in of a provider as another tenant's administrator.
func (r *rig) testRoundTripAs(admin *apitest.Client, v view) {
	r.t.Helper()
	var st struct {
		RedirectURL string `json:"redirect_url"`
	}
	admin.Must("POST", "/api/v1/identity-providers/"+v.ID+"/test", map[string]any{}, &st)
	if loc := r.follow(admin, st.RedirectURL); !strings.HasPrefix(loc, "/settings/sign-in?test=") {
		r.t.Fatalf("the test ended at %s", loc)
	}
}
