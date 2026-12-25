package identity_test

import (
	"compress/flate"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/lab/idp"
)

type samlRig struct {
	*rig
	s  *idp.SAML
	v  view
	sp string
}

func newSAMLRig(t *testing.T, extra map[string]any) *samlRig {
	t.Helper()
	r := newRig(t)
	s := idp.NewSAML("https://idp.example/entity")
	body := map[string]any{"kind": "saml", "name": "Halden SAML", "domains": []string{"halden.example"}, "allow_private": true, "just_in_time": true,
		"saml": map[string]any{"idp_entity_id": s.EntityID}, "metadata_xml": string(s.Metadata("http://idp.test.invalid/sso"))}
	for k, v := range extra {
		body[k] = v
	}
	var v view
	r.admin.Must("POST", "/api/v1/identity-providers", body, &v)
	return &samlRig{rig: r, s: s, v: v, sp: strings.Replace(v.RedirectURL, "/acs", "/metadata", 1)}
}

var idRE = regexp.MustCompile(`ID="(_[0-9a-f]+)"`)

// request starts a sign-in and returns the id of the request and the relay state.
func (r *samlRig) request(b *apitest.Client, purpose string) (id, relay string) {
	r.t.Helper()
	var st struct {
		RedirectURL string `json:"redirect_url"`
	}
	if purpose == "test" {
		r.admin.Must("POST", "/api/v1/identity-providers/"+r.v.ID+"/test", map[string]any{}, &st)
	} else {
		b.Must("POST", "/api/v1/sso/start", map[string]any{"provider": r.v.ID}, &st)
	}
	u, err := url.Parse(st.RedirectURL)
	if err != nil || u.Host != "idp.test.invalid" {
		r.t.Fatalf("the request goes to %s", st.RedirectURL)
	}
	q := u.Query()
	if q.Get("Signature") == "" || q.Get("SigAlg") == "" {
		r.t.Fatal("the request is not signed")
	}
	raw, _ := base64.StdEncoding.DecodeString(q.Get("SAMLRequest"))
	xml, _ := io.ReadAll(flate.NewReader(strings.NewReader(string(raw))))
	m := idRE.FindStringSubmatch(string(xml))
	if m == nil {
		r.t.Fatalf("no request id in %s", xml)
	}
	return m[1], q.Get("RelayState")
}

func (r *samlRig) params(id string) idp.Params {
	p := idp.Params{Audience: r.sp, Recipient: r.v.RedirectURL, InResponseTo: id, NameID: "saml-subject-1",
		Attributes: map[string][]string{"email": {"dana@halden.example"}, "displayName": {"Dana Okafor"}, "groups": {"analysts"}}}
	p.IDs(r.s)
	return p
}

func (r *samlRig) signed(p idp.Params) string {
	_, aid := p.IDs(r.s)
	return r.s.Response(p, r.s.SignElement(r.s.Assertion(p), aid))
}

// post delivers a response the way the provider's page does and returns the location.
func (r *samlRig) post(b *apitest.Client, doc, relay string) string {
	r.t.Helper()
	resp, _ := b.Browse("POST", r.v.RedirectURL, url.Values{"SAMLResponse": {idp.Post(doc)}, "RelayState": {relay}})
	if resp.StatusCode != http.StatusFound {
		r.t.Fatalf("the response endpoint answered %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

func TestSAMLSignInEndToEnd(t *testing.T) {
	r := newSAMLRig(t, nil)
	if !strings.HasSuffix(r.v.RedirectURL, "/acs") {
		t.Fatal(r.v.RedirectURL)
	}
	// Our metadata is public and lists the endpoint and the certificate.
	resp, md := r.env.Anonymous(t).Browse("GET", r.sp, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(md), r.v.RedirectURL) || !strings.Contains(string(md), "X509Certificate") || !strings.Contains(resp.Header.Get("Content-Type"), "metadata") {
		t.Fatalf("metadata %d %s", resp.StatusCode, md)
	}
	// Test round trip: it shows the attributes and signs nobody in.
	id, relay := r.request(r.admin, "test")
	loc := r.post(r.admin, r.signed(r.params(id)), relay)
	u, _ := url.Parse(loc)
	var res struct {
		Subject  string
		Claims   map[string][]string
		Resolves string
	}
	r.admin.Must("GET", "/api/v1/sso-tests/"+u.Query().Get("test"), nil, &res)
	if res.Subject != "saml-subject-1" || res.Claims["groups"][0] != "analysts" || res.Resolves != "just_in_time" {
		t.Fatalf("test result %+v", res)
	}
	if r.userID("dana@halden.example") != "" {
		t.Fatal("the test created a person")
	}
	r.admin.Must("PUT", "/api/v1/users/"+r.userID("mira@halden.example")+"/emergency-access", map[string]any{"enabled": true}, nil)
	r.admin.Must("PUT", "/api/v1/identity-mappings/"+r.v.ID, map[string]any{"mappings": []map[string]string{{"group": "analysts", "role": "viewer"}}}, nil)
	r.admin.Must("POST", "/api/v1/identity-providers/"+r.v.ID+"/activate", map[string]any{}, nil)

	// Sign-in.
	b := r.env.Anonymous(t)
	id, relay = r.request(b, "login")
	if loc := r.post(b, r.signed(r.params(id)), relay); loc != "/" {
		t.Fatalf("sign-in ended at %s", loc)
	}
	var s session
	b.Must("GET", "/api/v1/session", nil, &s)
	if s.User.Email != "dana@halden.example" || len(s.Roles) != 1 || s.Roles[0] != "viewer" {
		t.Fatalf("%+v", s)
	}
	// The same response again, in the same browser: used up.
	if loc := r.post(b, r.signed(r.params(id)), relay); loc != "/signin?sso_error=browser_mismatch" {
		t.Fatalf("a replayed response: %s", loc)
	}
	// The same person comes back.
	b2 := r.env.Anonymous(t)
	id, relay = r.request(b2, "login")
	if loc := r.post(b2, r.signed(r.params(id)), relay); loc != "/" {
		t.Fatalf("second sign-in: %s", loc)
	}
	var s2 session
	b2.Must("GET", "/api/v1/session", nil, &s2)
	if s2.User.ID != s.User.ID {
		t.Fatal("the same subject made another person")
	}
}

func TestSAMLResponsesAreRefusedAtTheBoundary(t *testing.T) {
	r := newSAMLRig(t, nil)
	r.admin.Must("PUT", "/api/v1/users/"+r.userID("mira@halden.example")+"/emergency-access", map[string]any{"enabled": true}, nil)
	id, relay := r.request(r.admin, "test")
	r.post(r.admin, r.signed(r.params(id)), relay)
	r.admin.Must("POST", "/api/v1/identity-providers/"+r.v.ID+"/activate", map[string]any{}, nil)
	stranger := idp.NewSAML("https://idp.example/entity")

	attacks := map[string]struct {
		doc  func(p idp.Params, id string) string
		want string
	}{
		"audience":        {func(p idp.Params, id string) string { p.Audience = "https://other.example/sp"; return r.signed(p) }, "audience"},
		"recipient":       {func(p idp.Params, id string) string { p.Recipient = "https://evil.example/acs"; return r.signed(p) }, "confirmation"},
		"another request": {func(p idp.Params, id string) string { p.InResponseTo = "_other"; return r.signed(p) }, "in_response_to"},
		"expired": {func(p idp.Params, id string) string {
			p.NotBefore, p.NotOnOrAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
			return r.signed(p)
		}, "time"},
		"issuer":   {func(p idp.Params, id string) string { p.Issuer = "https://evil.example"; return r.signed(p) }, "issuer_mismatch"},
		"unsigned": {func(p idp.Params, id string) string { return r.s.Response(p, r.s.Assertion(p)) }, "signature_missing"},
		"another key": {func(p idp.Params, id string) string {
			_, aid := p.IDs(stranger)
			return stranger.Response(p, stranger.SignElement(stranger.Assertion(p), aid))
		}, "signature_invalid"},
		"changed after signing": {func(p idp.Params, id string) string {
			return strings.Replace(r.signed(p), "saml-subject-1", "admin", 1)
		}, "digest_mismatch"},
		"a second assertion": {func(p idp.Params, id string) string {
			e := p
			e.NameID, e.AssertionID = "admin@halden.example", "_evil"
			return strings.Replace(r.signed(p), "</samlp:Response>", r.s.Assertion(e)+"</samlp:Response>", 1)
		}, "assertion_count"},
		"comment in the subject": {func(p idp.Params, id string) string {
			p.NameID, p.NameIDText = "", "dana<!---->@halden.example"
			return r.signed(p)
		}, "xml_forbidden"},
		"document type": {func(p idp.Params, id string) string {
			return `<!DOCTYPE r [<!ENTITY x "y">]>` + r.signed(p)
		}, "xml_forbidden"},
		"failure status": {func(p idp.Params, id string) string {
			p.Status = "urn:oasis:names:tc:SAML:2.0:status:Requester"
			return r.signed(p)
		}, "idp_status"},
	}
	for name, a := range attacks {
		t.Run(name, func(t *testing.T) {
			b := r.env.Anonymous(t)
			id, relay := r.request(b, "login")
			loc := r.post(b, a.doc(r.params(id), id), relay)
			if loc != "/signin?sso_error="+a.want {
				t.Fatalf("ended at %s, want %s", loc, a.want)
			}
			if _, status, _ := r.session(b); status != 401 {
				t.Fatal("a session exists after an attack")
			}
		})
	}
	if r.userID("dana@halden.example") != "" || r.userID("admin@halden.example") != "" {
		t.Fatal("an attack created a person")
	}
	// A response without a relay state is a sign-in that the provider started; it is off.
	b := r.env.Anonymous(t)
	p := r.params("")
	p.InResponseTo = ""
	if loc := r.post(b, r.signed(p), ""); loc != "/signin?sso_error=unsolicited" {
		t.Fatalf("sign-in started at the provider while it is off: %s", loc)
	}
	// A response for a request that never was made, with a state that belongs to nobody.
	if loc := r.post(b, r.signed(r.params("_invented")), "dctl_sst_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); loc != "/signin?sso_error=state_invalid" {
		t.Fatalf("an invented state: %s", loc)
	}
}

func TestSAMLProviderInitiatedSignInIsOffByDefaultAndUsedOnce(t *testing.T) {
	r := newSAMLRig(t, nil)
	r.admin.Must("PUT", "/api/v1/users/"+r.userID("mira@halden.example")+"/emergency-access", map[string]any{"enabled": true}, nil)
	id, relay := r.request(r.admin, "test")
	r.post(r.admin, r.signed(r.params(id)), relay)
	// Switching it on is a change of the provider's settings, so it is tested and activated again.
	r.admin.Must("PATCH", "/api/v1/identity-providers/"+r.v.ID, map[string]any{"saml": map[string]any{"idp_entity_id": r.s.EntityID, "allow_idp_initiated": true}, "metadata_xml": string(r.s.Metadata("http://idp.test.invalid/sso"))}, nil)
	id, relay = r.request(r.admin, "test")
	r.post(r.admin, r.signed(r.params(id)), relay)
	r.admin.Must("POST", "/api/v1/identity-providers/"+r.v.ID+"/activate", map[string]any{}, nil)

	p := r.params("")
	p.InResponseTo = ""
	doc := r.signed(p)
	b := r.env.Anonymous(t)
	if loc := r.post(b, doc, ""); loc != "/" {
		t.Fatalf("provider-initiated sign-in: %s", loc)
	}
	if _, status, _ := r.session(b); status != 200 {
		t.Fatalf("no session: %d", status)
	}
	// The same assertion in another browser is a replay.
	b2 := r.env.Anonymous(t)
	if loc := r.post(b2, doc, ""); loc != "/signin?sso_error=assertion_replayed" {
		t.Fatalf("a replayed assertion: %s", loc)
	}
	// A response that answers one of our requests must still name it.
	q := r.params("_made-up")
	if loc := r.post(r.env.Anonymous(t), r.signed(q), ""); loc != "/signin?sso_error=in_response_to" {
		t.Fatalf("a made-up request id: %s", loc)
	}
	_ = apitest.Password
}
