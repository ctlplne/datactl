package identity_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/lab/idp"
)

type scimClient struct {
	t     *testing.T
	base  string
	token string
}

type scimReply struct {
	status int
	header http.Header
	body   map[string]any
}

func (c *scimClient) do(method, path string, body any, hdr ...string) scimReply {
	c.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, c.base+"/api/v1/scim/v2"+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if rd != nil {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	out := scimReply{status: resp.StatusCode, header: resp.Header, body: map[string]any{}}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.body); err != nil {
			c.t.Fatalf("%s %s: not JSON: %s", method, path, raw)
		}
		if ct := resp.Header.Get("Content-Type"); resp.StatusCode != http.StatusNoContent && !strings.HasPrefix(ct, "application/scim+json") && (resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.HasPrefix(ct, "application/problem+json")) {
			c.t.Fatalf("%s %s answered %d with %q: %s", method, path, resp.StatusCode, ct, raw)
		}
	}
	return out
}

func (s scimReply) str(k string) string { v, _ := s.body[k].(string); return v }

func (r *rig) scimCredential(admin interface {
	Must(string, string, any, any)
}, canReactivate bool) *scimClient {
	r.t.Helper()
	var c struct {
		Value string `json:"value"`
		URL   string `json:"base_url"`
	}
	admin.Must("POST", "/api/v1/scim-credentials", map[string]any{"name": "Entra", "days": 90, "can_reactivate": canReactivate}, &c)
	if !strings.HasSuffix(c.URL, "/api/v1/scim/v2") || !strings.HasPrefix(c.Value, "dctl_scm_") {
		r.t.Fatalf("credential %+v", c)
	}
	return &scimClient{t: r.t, base: r.env.URL(), token: c.Value}
}

func (r *rig) ownerCount(q string, args ...any) int {
	r.t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, r.env.OwnerDSN)
	if err != nil {
		r.t.Fatal(err)
	}
	defer conn.Close(ctx)
	_, _ = conn.Exec(ctx, "SELECT set_config('datactl.maintenance', 'on', false)")
	var n int
	if err := conn.QueryRow(ctx, q, args...).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

const patchOp = "urn:ietf:params:scim:api:messages:2.0:PatchOp"

func patch(ops ...map[string]any) map[string]any {
	return map[string]any{"schemas": []string{patchOp}, "Operations": ops}
}

func resources(rep scimReply) []any { l, _ := rep.body["Resources"].([]any); return l }

// TestEntraProvisioningSequence replays the requests that Microsoft documents for the provisioning service:
// look up, create, retry, read, change attributes, deactivate, reactivate, groups, delete.
func TestEntraProvisioningSequence(t *testing.T) {
	r := newRig(t)
	c := r.scimCredential(r.admin, true)
	name := "Test_User_dfeef4c5@halden.example"

	if rep := c.do("GET", "/Users?filter="+url.QueryEscape(`userName eq "`+name+`"`), nil); rep.status != 200 || rep.body["totalResults"].(float64) != 0 {
		t.Fatalf("lookup of a person who does not exist: %d %v", rep.status, rep.body)
	}
	user := map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"},
		"externalId": "0a21f0f2-8d2a-4f83-a259-43b1b3a4f9c7", "userName": name, "active": true,
		"emails":      []map[string]any{{"primary": true, "type": "work", "value": name}},
		"meta":        map[string]any{"resourceType": "User"},
		"name":        map[string]any{"formatted": "Test User", "familyName": "User", "givenName": "Test"},
		"displayName": "Test User", "roles": []any{},
		"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": map[string]any{"department": "Engineering"}}
	rep := c.do("POST", "/Users", user)
	if rep.status != 201 || rep.header.Get("ETag") == "" || rep.header.Get("Location") == "" || rep.body["active"] != true {
		t.Fatalf("create: %d %v", rep.status, rep.body)
	}
	id := rep.str("id")
	// The service did not hear the answer and sends the same create again.
	if again := c.do("POST", "/Users", user); again.status != 200 || again.str("id") != id {
		t.Fatalf("a retried create made another person or failed: %d %v", again.status, again.body)
	}
	// The same address with another external id is somebody else's.
	clash := map[string]any{}
	for k, v := range user {
		clash[k] = v
	}
	clash["externalId"] = "another"
	if rep := c.do("POST", "/Users", clash); rep.status != 409 || rep.str("scimType") != "uniqueness" {
		t.Fatalf("a clash: %d %v", rep.status, rep.body)
	}
	if rep := c.do("GET", "/Users/"+id, nil); rep.status != 200 || rep.str("userName") != name || rep.str("externalId") != "0a21f0f2-8d2a-4f83-a259-43b1b3a4f9c7" {
		t.Fatalf("read: %d %v", rep.status, rep.body)
	}
	// Entra changes attributes with capitalised operations and string values.
	rep = c.do("PATCH", "/Users/"+id, patch(
		map[string]any{"op": "Replace", "path": "displayName", "value": "Test Person"},
		map[string]any{"op": "Replace", "path": `emails[type eq "work"].value`, "value": "tester@halden.example"},
		map[string]any{"op": "Replace", "path": "name.givenName", "value": "Tess"},
		map[string]any{"op": "Add", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", "value": "Research"}))
	if rep.status != 200 || rep.str("displayName") != "Test Person" || rep.str("userName") != "tester@halden.example" {
		t.Fatalf("attributes: %d %v", rep.status, rep.body)
	}
	etag1 := rep.header.Get("ETag")
	// Deactivation: "False" as a string.
	rep = c.do("PATCH", "/Users/"+id, patch(map[string]any{"op": "Replace", "path": "active", "value": "False"}), "X-Request-Id", "req-deactivate-1")
	if rep.status != 200 || rep.body["active"] != false {
		t.Fatalf("deactivate: %d %v", rep.status, rep.body)
	}
	if rep.header.Get("ETag") == etag1 {
		t.Fatal("the version did not change")
	}
	// A stale precondition is refused.
	if rep := c.do("PATCH", "/Users/"+id, patch(map[string]any{"op": "Replace", "path": "active", "value": "True"}), "If-Match", etag1); rep.status != 412 {
		t.Fatalf("a stale If-Match: %d", rep.status)
	}
	// Reactivation, then a replay of the older deactivation message, and then the older reactivation after a new deactivation.
	react := patch(map[string]any{"op": "Replace", "path": "active", "value": "True"})
	if rep := c.do("PATCH", "/Users/"+id, react, "X-Request-Id", "req-activate-2"); rep.body["active"] != true {
		t.Fatalf("reactivate: %v", rep.body)
	}
	if rep := c.do("PATCH", "/Users/"+id, patch(map[string]any{"op": "Replace", "path": "active", "value": "False"}), "X-Request-Id", "req-deactivate-3"); rep.body["active"] != false {
		t.Fatalf("deactivate again: %v", rep.body)
	}
	// The network delivers the older reactivation once more: it must not undo the deactivation.
	if rep := c.do("PATCH", "/Users/"+id, react, "X-Request-Id", "req-activate-2"); rep.status != 200 || rep.body["active"] != false {
		t.Fatalf("a replayed older message reopened the person: %d %v", rep.status, rep.body)
	}
	// A message that carries an older date cannot reopen a person who was closed after it.
	if rep := c.do("PATCH", "/Users/"+id, react, "Date", "Mon, 02 Jan 2006 15:04:05 GMT"); rep.body["active"] != false {
		t.Fatalf("an old message reopened the person: %v", rep.body)
	}
	// Groups, as the provisioning service sends them.
	if rep := c.do("GET", "/Groups?excludedAttributes=members&filter="+url.QueryEscape(`displayName eq "Engineering"`), nil); rep.body["totalResults"].(float64) != 0 {
		t.Fatalf("group lookup: %v", rep.body)
	}
	c.do("PATCH", "/Users/"+id, react)
	g := c.do("POST", "/Groups", map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, "externalId": "grp-eng", "displayName": "Engineering",
		"members": []map[string]any{{"value": id}}})
	if g.status != 201 || len(g.body["members"].([]any)) != 1 {
		t.Fatalf("create group: %d %v", g.status, g.body)
	}
	gid := g.str("id")
	if again := c.do("POST", "/Groups", map[string]any{"externalId": "grp-eng", "displayName": "Engineering"}); again.status != 200 || again.str("id") != gid {
		t.Fatalf("a retried group create: %d", again.status)
	}
	if rep := c.do("PATCH", "/Groups/"+gid, patch(map[string]any{"op": "Remove", "path": "members", "value": []map[string]any{{"value": id}}})); len(rep.body["members"].([]any)) != 0 {
		t.Fatalf("remove by value: %v", rep.body)
	}
	if rep := c.do("PATCH", "/Groups/"+gid, patch(map[string]any{"op": "Add", "path": "members", "value": []map[string]any{{"value": id}}})); len(rep.body["members"].([]any)) != 1 {
		t.Fatalf("add: %v", rep.body)
	}
	if rep := c.do("PATCH", "/Groups/"+gid, patch(map[string]any{"op": "Remove", "path": `members[value eq "` + id + `"]`})); len(rep.body["members"].([]any)) != 0 {
		t.Fatalf("remove by path: %v", rep.body)
	}
	if rep := c.do("PATCH", "/Groups/"+gid, patch(map[string]any{"op": "Replace", "path": "displayName", "value": "Engineering team"})); rep.str("displayName") != "Engineering team" {
		t.Fatalf("rename: %v", rep.body)
	}
	if rep := c.do("DELETE", "/Groups/"+gid, nil); rep.status != 204 {
		t.Fatalf("delete group: %d", rep.status)
	}
	if rep := c.do("GET", "/Groups/"+gid, nil); rep.status != 404 {
		t.Fatalf("a deleted group: %d", rep.status)
	}
	// Delete closes the person and keeps the record.
	if rep := c.do("DELETE", "/Users/"+id, nil); rep.status != 204 {
		t.Fatalf("delete: %d", rep.status)
	}
	if rep := c.do("GET", "/Users/"+id, nil); rep.status != 200 || rep.body["active"] != false {
		t.Fatalf("read after delete: %d %v", rep.status, rep.body)
	}
	// The ordinary discovery documents answer.
	for _, p := range []string{"/ServiceProviderConfig", "/ResourceTypes", "/Schemas"} {
		if rep := c.do("GET", p, nil); rep.status != 200 {
			t.Errorf("%s: %d", p, rep.status)
		}
	}
}

// TestOktaProvisioningSequence replays the requests of the Okta provisioning agent: a connection test, lookups
// with paging, creation, full replacement with active, a path-less patch, group push and membership changes.
func TestOktaProvisioningSequence(t *testing.T) {
	r := newRig(t)
	c := r.scimCredential(r.admin, true)
	if rep := c.do("GET", "/Users?count=1&startIndex=1", nil); rep.status != 200 || rep.body["startIndex"].(float64) != 1 {
		t.Fatalf("connection test: %d %v", rep.status, rep.body)
	}
	var ids []string
	for i := range 5 {
		email := fmt.Sprintf("okta%d@halden.example", i)
		if rep := c.do("GET", "/Users?startIndex=1&count=100&filter="+url.QueryEscape(`userName eq "`+email+`"`), nil); rep.body["totalResults"].(float64) != 0 {
			t.Fatalf("lookup: %v", rep.body)
		}
		rep := c.do("POST", "/Users", map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": email, "name": map[string]any{"givenName": "Okta", "familyName": fmt.Sprint(i)},
			"emails": []map[string]any{{"primary": true, "value": email, "type": "work"}}, "displayName": fmt.Sprintf("Okta %d", i), "locale": "en-US", "externalId": fmt.Sprintf("00u%d", i), "groups": []any{}, "active": true})
		if rep.status != 201 {
			t.Fatalf("create: %d %v", rep.status, rep.body)
		}
		ids = append(ids, rep.str("id"))
	}
	// Paging and the lookup by external id.
	rep := c.do("GET", "/Users?count=2&startIndex=2", nil)
	if rep.body["totalResults"].(float64) != 5 || rep.body["itemsPerPage"].(float64) != 2 || rep.body["startIndex"].(float64) != 2 || len(resources(rep)) != 2 {
		t.Fatalf("paging: %v", rep.body)
	}
	if rep := c.do("GET", "/Users?filter="+url.QueryEscape(`externalId eq "00u3"`), nil); rep.body["totalResults"].(float64) != 1 {
		t.Fatalf("external id filter: %v", rep.body)
	}
	if rep := c.do("GET", "/Users?filter="+url.QueryEscape(`USERNAME EQ "OKTA3@HALDEN.EXAMPLE"`), nil); rep.body["totalResults"].(float64) != 1 {
		t.Fatalf("a filter in another case: %v", rep.body)
	}
	if rep := c.do("GET", "/Users?count=1000", nil); len(resources(rep)) != 5 || rep.body["itemsPerPage"].(float64) != 5 {
		t.Fatalf("a large count: %v", rep.body)
	}
	id := ids[0]
	full := func(active bool) map[string]any {
		return map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "id": id, "userName": "okta0@halden.example", "name": map[string]any{"givenName": "Okta", "familyName": "0"},
			"emails": []map[string]any{{"primary": true, "value": "okta0@halden.example", "type": "work"}}, "displayName": "Okta Zero", "externalId": "00u0", "active": active}
	}
	if rep := c.do("PUT", "/Users/"+id, full(false)); rep.status != 200 || rep.body["active"] != false || rep.str("displayName") != "Okta Zero" {
		t.Fatalf("deactivate by PUT: %d %v", rep.status, rep.body)
	}
	if rep := c.do("PUT", "/Users/"+id, full(true)); rep.body["active"] != true {
		t.Fatalf("reactivate by PUT: %v", rep.body)
	}
	if rep := c.do("PATCH", "/Users/"+id, patch(map[string]any{"op": "replace", "value": map[string]any{"active": false}})); rep.body["active"] != false {
		t.Fatalf("path-less patch: %v", rep.body)
	}
	if rep := c.do("PATCH", "/Users/"+id, patch(map[string]any{"op": "replace", "path": "active", "value": true})); rep.body["active"] != true {
		t.Fatalf("patch with a boolean: %v", rep.body)
	}
	// Group push.
	g := c.do("POST", "/Groups", map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, "displayName": "Everyone",
		"members": []map[string]any{{"value": ids[0], "display": "okta0@halden.example"}, {"value": ids[1]}}})
	if g.status != 201 || len(g.body["members"].([]any)) != 2 {
		t.Fatalf("push group: %d %v", g.status, g.body)
	}
	gid := g.str("id")
	if rep := c.do("GET", "/Groups?filter="+url.QueryEscape(`displayName eq "Everyone"`), nil); rep.body["totalResults"].(float64) != 1 {
		t.Fatalf("group lookup: %v", rep.body)
	}
	if rep := c.do("PATCH", "/Groups/"+gid, patch(map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": ids[2], "display": "x"}}})); len(rep.body["members"].([]any)) != 3 {
		t.Fatalf("add members: %v", rep.body)
	}
	if rep := c.do("PATCH", "/Groups/"+gid, patch(map[string]any{"op": "remove", "path": "members", "value": []map[string]any{{"value": ids[1]}}})); len(rep.body["members"].([]any)) != 2 {
		t.Fatalf("remove members: %v", rep.body)
	}
	if rep := c.do("PUT", "/Groups/"+gid, map[string]any{"displayName": "Everyone", "members": []map[string]any{{"value": ids[4]}}}); len(rep.body["members"].([]any)) != 1 {
		t.Fatalf("replace group: %v", rep.body)
	}
	if rep := c.do("GET", "/Users/"+ids[4], nil); len(rep.body["groups"].([]any)) != 1 {
		t.Fatalf("groups of a person: %v", rep.body)
	}
}

func TestProvisioningCredentialIsNarrow(t *testing.T) {
	r := newRig(t)
	c := r.scimCredential(r.admin, true)
	// It reaches no other part of the API, with or without the right header.
	for _, path := range []string{"/api/v1/users", "/api/v1/session", "/api/v1/identity-providers", "/api/v1/me/tokens", "/api/v1/audit/events"} {
		status, _ := r.env.Bearer(t, c.token).Do("GET", path, nil, nil)
		if status != 401 {
			t.Errorf("%s with a provisioning credential: %d", path, status)
		}
	}
	// No other kind of credential is accepted for provisioning.
	var tok struct{ Value string }
	r.admin.Must("POST", "/api/v1/me/tokens", map[string]any{"name": "t", "permissions": []string{"users.read"}, "days": 2}, &tok)
	for name, token := range map[string]string{"no credential": "", "an API token": tok.Value, "garbage": "dctl_scm_garbage", "another kind": "dctl_ses_aaaa"} {
		bad := &scimClient{t: t, base: c.base, token: token}
		if rep := bad.do("GET", "/Users", nil); rep.status != 401 || rep.header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s: %d", name, rep.status)
		}
	}
	// The administrator's account is not visible or changeable through it.
	miraID := r.userID("mira@halden.example")
	if rep := c.do("GET", "/Users/"+miraID, nil); rep.status != 404 {
		t.Fatalf("a local account was readable: %d", rep.status)
	}
	if rep := c.do("PATCH", "/Users/"+miraID, patch(map[string]any{"op": "replace", "path": "active", "value": false})); rep.status != 404 {
		t.Fatalf("a local account was changeable: %d", rep.status)
	}
	if rep := c.do("DELETE", "/Users/"+miraID, nil); rep.status != 404 {
		t.Fatalf("a local account was deletable: %d", rep.status)
	}
	if rep := c.do("GET", "/Users?filter="+url.QueryEscape(`userName eq "mira@halden.example"`), nil); rep.body["totalResults"].(float64) != 0 {
		t.Fatalf("a local account was listed: %v", rep.body)
	}
	if rep := c.do("POST", "/Users", map[string]any{"userName": "Mira@Halden.example", "active": true}); rep.status != 409 {
		t.Fatalf("provisioning took over a local address: %d %v", rep.status, rep.body)
	}
	if s, status, _ := r.session(r.admin); status != 200 || s.User.Email != "mira@halden.example" {
		t.Fatal("the administrator was affected")
	}
	// Bad requests are answered in SCIM, and a filter is never evaluated as anything but a comparison.
	for name, path := range map[string]string{
		"an operator that is not supported": "/Users?filter=" + url.QueryEscape(`userName co "a"`),
		"a conjunction":                     "/Users?filter=" + url.QueryEscape(`userName eq "a" and active eq "true"`),
		"an injection":                      "/Users?filter=" + url.QueryEscape(`userName eq "a" or 1=1`),
		"an attribute that is not allowed":  "/Users?filter=" + url.QueryEscape(`password eq "a"`),
		"a negative index":                  "/Users?startIndex=-3",
	} {
		rep := c.do("GET", path, nil)
		if rep.status != 400 && rep.status != 422 {
			t.Errorf("%s: %d %v", name, rep.status, rep.body)
		}
	}
	if rep := c.do("GET", "/Users?filter="+url.QueryEscape(`userName eq "x' OR '1'='1"`), nil); rep.status != 200 || rep.body["totalResults"].(float64) != 0 {
		t.Errorf("a quote in a value: %d %v", rep.status, rep.body)
	}
	for name, body := range map[string]any{"not JSON": "{", "no userName": map[string]any{"active": true}, "not an address": map[string]any{"userName": "not an address"},
		"an address with a newline": map[string]any{"userName": "a@b.example\nBcc: x@y.example"}} {
		if rep := c.do("POST", "/Users", body); rep.status != 400 {
			t.Errorf("%s: %d %v", name, rep.status, rep.body)
		}
	}
	if rep := c.do("POST", "/Users", strings.Repeat("x", 2<<20)); rep.status < 400 || rep.status == 500 {
		t.Errorf("an oversized body: %d", rep.status)
	}
	// Revoking the credential ends it at once.
	var list struct{ Items []struct{ ID string } }
	r.admin.Must("GET", "/api/v1/scim-credentials", nil, &list)
	r.admin.Must("DELETE", "/api/v1/scim-credentials/"+list.Items[0].ID, nil, nil)
	if rep := c.do("GET", "/Users", nil); rep.status != 401 {
		t.Fatalf("a revoked credential: %d", rep.status)
	}
}

// TestDeprovisioningEndsEverythingAtOnce signs a provisioned person in, gives her a token, closes her
// through provisioning and looks at what the API says and at what the other parts are told.
func TestDeprovisioningEndsEverythingAtOnce(t *testing.T) {
	r := newRig(t)
	var left atomic.Int64 // how often the other parts heard that somebody left
	r.env.Authn.OnAccessEnded(func(_ context.Context, _ db.Tx, _, _ ids.UUID, departed bool) (map[string]any, error) {
		if departed {
			left.Add(1)
		}
		return nil, nil
	})
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	p.Person.Subject, p.Person.Email, p.Person.AMR = "idp-user-77", "gil@halden.example", []string{"mfa"}
	p.Person.Groups = []string{"Engineering"}
	v := r.oidcProvider(p, map[string]any{"scim_match": true, "second_factor": map[string]any{"mode": "claims", "amr": []string{"mfa"}}})
	r.admin.Must("PUT", "/api/v1/users/"+r.userID("mira@halden.example")+"/emergency-access", map[string]any{"enabled": true}, nil)
	r.activate(v)
	c := r.scimCredential(r.admin, true)
	// Roles come from provisioning's groups through the same kind of mapping.
	r.admin.Must("PUT", "/api/v1/identity-mappings/scim", map[string]any{"mappings": []map[string]string{{"group": "Engineering", "role": "viewer"}}}, nil)

	// Without provisioning, the person is not known.
	if loc := r.signInWith(r.env.Anonymous(t), v.ID); loc != "/signin?sso_error=not_provisioned" {
		t.Fatalf("an unknown person: %s", loc)
	}
	u := c.do("POST", "/Users", map[string]any{"userName": "gil@halden.example", "externalId": "idp-user-77", "displayName": "Gil Haas", "active": true})
	uid := u.str("id")
	// Provisioned but not yet in a group: signed in, with no roles.
	b, loc := r.signIn(v.ID)
	if loc != "/" {
		t.Fatalf("provisioned sign-in: %s", loc)
	}
	if s, _, _ := r.session(b); len(s.Roles) != 0 || s.User.ID != uid {
		t.Fatalf("%+v want person %s", s, uid)
	}
	g := c.do("POST", "/Groups", map[string]any{"displayName": "Engineering", "members": []map[string]any{{"value": uid}}})
	if s, _, _ := r.session(b); len(s.Roles) != 1 || s.Roles[0] != "viewer" {
		t.Fatalf("the group did not give the role at once: %+v", s.Roles)
	}
	var tok struct{ Value string }
	b.Must("POST", "/api/v1/me/tokens", map[string]any{"name": "gil", "permissions": []string{"sources.read"}, "days": 5}, &tok)
	if status, _ := r.env.Bearer(t, tok.Value).Do("GET", "/api/v1/users?limit=1", nil, nil); status == 401 {
		t.Fatal("the token does not work before deprovisioning")
	}
	// The person is removed from the group: the role goes with the next request.
	c.do("PATCH", "/Groups/"+g.str("id"), patch(map[string]any{"op": "remove", "path": "members", "value": []map[string]any{{"value": uid}}}))
	if s, _, _ := r.session(b); len(s.Roles) != 0 {
		t.Fatalf("the role stayed after the group did: %+v", s.Roles)
	}
	c.do("PATCH", "/Groups/"+g.str("id"), patch(map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": uid}}}))

	// Deprovisioning.
	if rep := c.do("PATCH", "/Users/"+uid, patch(map[string]any{"op": "Replace", "path": "active", "value": "False"})); rep.body["active"] != false {
		t.Fatalf("deactivate: %v", rep.body)
	}
	if _, status, _ := r.session(b); status != 401 {
		t.Fatalf("the session survived deprovisioning: %d", status)
	}
	if status, _ := r.env.Bearer(t, tok.Value).Do("GET", "/api/v1/me/tokens", nil, nil); status != 401 {
		t.Fatalf("the token survived deprovisioning: %d", status)
	}
	if n := left.Load(); n != 1 {
		t.Fatalf("what acts for the person was ended %d times", n)
	}
	var page struct {
		Items []struct {
			ID, Status string
			Roles      []any
		}
	}
	r.admin.Must("GET", "/api/v1/users?q=gil", nil, &page)
	if len(page.Items) != 1 || page.Items[0].Status != "departed" || len(page.Items[0].Roles) != 0 {
		t.Fatalf("%+v", page)
	}
	if n := r.ownerCount("SELECT count(*) FROM datactl.idp_role_grants WHERE user_id = $1::uuid", mustUUID(t, uid)); n != 0 {
		t.Fatalf("%d provisioned roles remain", n)
	}
	// Signing in again fails, and a repeated deactivation changes nothing and starts nothing again.
	if loc := r.signInWith(r.env.Anonymous(t), v.ID); loc != "/signin?sso_error=account_inactive" {
		t.Fatalf("a closed person signs in: %s", loc)
	}
	c.do("PATCH", "/Users/"+uid, patch(map[string]any{"op": "Replace", "path": "active", "value": "False"}))
	if n := left.Load(); n != 1 {
		t.Fatalf("a repeated deactivation ended it %d times", n)
	}
	// An administrator who closed a person here is not overruled by provisioning.
	// Reopening works for what provisioning closed and gives back nothing it took.
	if rep := c.do("PATCH", "/Users/"+uid, patch(map[string]any{"op": "Replace", "path": "active", "value": "True"})); rep.body["active"] != true {
		t.Fatalf("reactivate: %v", rep.body)
	}
	b, loc = r.signIn(v.ID)
	if s, _, _ := r.session(b); loc != "/" || len(s.Roles) != 0 {
		t.Fatalf("reactivation gave back what departure took: %s %+v", loc, s)
	}
	// The provider lists her in the group again, and only then does the role return.
	c.do("PATCH", "/Groups/"+g.str("id"), patch(map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": uid}}}))
	if s, _, _ := r.session(b); len(s.Roles) != 1 {
		t.Fatalf("the group did not give the role back: %+v", s.Roles)
	}
	// A credential that may not reopen people cannot.
	closed := r.scimCredential(r.admin, false)
	closed.do("PATCH", "/Users/"+uid, patch(map[string]any{"op": "Replace", "path": "active", "value": "False"}))
	if rep := closed.do("PATCH", "/Users/"+uid, patch(map[string]any{"op": "Replace", "path": "active", "value": "True"})); rep.status != 403 {
		t.Fatalf("a credential without the right reopened a person: %d", rep.status)
	}
}

func mustUUID(t *testing.T, usr string) string {
	t.Helper()
	// usr_ identifiers carry the UUID in base32; the owner query takes the UUID, so convert through the API's own parser.
	return idsParse(t, usr)
}

func idsParse(t *testing.T, usr string) string {
	t.Helper()
	u, err := ids.Parse("usr", usr)
	if err != nil {
		t.Fatal(err)
	}
	return u.String()
}
