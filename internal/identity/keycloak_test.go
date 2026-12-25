//go:build connectors

package identity_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api/apitest"
)

// The image is pinned by digest: quay.io/keycloak/keycloak:26.8.4.
const keycloakImage = "quay.io/keycloak/keycloak@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165"

type keycloak struct {
	t     *testing.T
	base  string
	admin string
	hc    *http.Client
}

// startKeycloak runs the container with a name that starts with datactl-idp-, a memory limit and a random
// loopback port, and removes exactly that container when the test ends. A missing Docker fails the test.
func startKeycloak(t *testing.T) *keycloak {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("this test needs Docker: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	name := "datactl-idp-" + hex.EncodeToString(suffix)
	out, err := exec.Command("docker", "run", "-d", "--name", name, "--memory", "1500m", "-p", fmt.Sprintf("127.0.0.1:%d:8080", port),
		"-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD=admin-password-for-tests", keycloakImage, "start-dev").CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	k := &keycloak{t: t, base: fmt.Sprintf("http://127.0.0.1:%d", port), hc: &http.Client{Timeout: 20 * time.Second}}
	deadline := time.Now().Add(9 * time.Minute)
	for {
		resp, err := k.hc.Get(k.base + "/realms/master")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			logs, _ := exec.Command("docker", "logs", "--tail", "30", name).CombinedOutput()
			t.Fatalf("Keycloak did not start: %s", logs)
		}
		time.Sleep(2 * time.Second)
	}
	k.login()
	return k
}

func (k *keycloak) login() {
	resp, err := k.hc.PostForm(k.base+"/realms/master/protocol/openid-connect/token", url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {"admin"}, "password": {"admin-password-for-tests"}})
	if err != nil {
		k.t.Fatal(err)
	}
	defer resp.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil || tok.AccessToken == "" {
		k.t.Fatalf("administrator token: %v", err)
	}
	k.admin = tok.AccessToken
}

func (k *keycloak) api(method, path string, body any, ct string) (int, []byte, http.Header) {
	k.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequestWithContext(context.Background(), method, k.base+path, rd)
	req.Header.Set("Authorization", "Bearer "+k.admin)
	if ct == "" {
		ct = "application/json"
	}
	req.Header.Set("Content-Type", ct)
	resp, err := k.hc.Do(req)
	if err != nil {
		k.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp.Header
}

func (k *keycloak) must(method, path string, body any, ct string) []byte {
	k.t.Helper()
	status, b, _ := k.api(method, path, body, ct)
	if status >= 300 {
		k.t.Fatalf("%s %s: %d %s", method, path, status, b)
	}
	return b
}

// realm creates a realm with one person who belongs to the group analysts.
func (k *keycloak) realm() {
	k.must("POST", "/admin/realms", map[string]any{"realm": "datactl", "enabled": true, "sslRequired": "none",
		"groups": []map[string]any{{"name": "analysts"}},
		"users": []map[string]any{{"username": "dana", "enabled": true, "email": "dana@halden.example", "emailVerified": true, "firstName": "Dana", "lastName": "Okafor",
			"groups": []string{"/analysts"}, "credentials": []map[string]any{{"type": "password", "value": "keycloak test password 7", "temporary": false}}}}}, "")
}

var formAction = regexp.MustCompile(`action="([^"]+)"`)
var hidden = regexp.MustCompile(`<input[^>]+type="hidden"[^>]+>`)
var attrRE = regexp.MustCompile(`(name|value)="([^"]*)"`)

// authenticate plays the person at Keycloak's login page and returns the next page.
func (k *keycloak) authenticate(jar *http.Client, target string) (*apitest.Browsed, string) {
	k.t.Helper()
	noFollow := *jar
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	get := func(u string) (*apitest.Browsed, string) {
		resp, err := noFollow.Get(u)
		if err != nil {
			k.t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return &apitest.Browsed{StatusCode: resp.StatusCode, Header: resp.Header}, string(b)
	}
	resp, page := get(target)
	for i := 0; i < 5 && resp.StatusCode >= 300 && resp.StatusCode < 400 && strings.HasPrefix(resp.Header.Get("Location"), k.base); i++ {
		resp, page = get(resp.Header.Get("Location"))
	}
	m := formAction.FindStringSubmatch(page)
	if m == nil || !strings.Contains(page, "kc-form-login") {
		k.t.Fatalf("no login form (status %d): %.300s", resp.StatusCode, page)
	}
	pr, err := noFollow.PostForm(html.UnescapeString(m[1]), url.Values{"username": {"dana"}, "password": {"keycloak test password 7"}})
	if err != nil {
		k.t.Fatal(err)
	}
	defer pr.Body.Close()
	b, _ := io.ReadAll(pr.Body)
	return &apitest.Browsed{StatusCode: pr.StatusCode, Header: pr.Header}, string(b)
}

func TestKeycloakOpenIDConnect(t *testing.T) {
	r := newRig(t)
	k := startKeycloak(t)
	k.realm()
	redirect := r.env.URL()
	k.must("POST", "/admin/realms/datactl/clients", map[string]any{"clientId": "datactl", "protocol": "openid-connect", "publicClient": false, "secret": "keycloak-client-secret",
		"standardFlowEnabled": true, "redirectUris": []string{redirect + "/*"}, "attributes": map[string]string{"pkce.code.challenge.method": "S256"},
		"protocolMappers": []map[string]any{{"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
			"config": map[string]string{"claim.name": "groups", "full.path": "false", "id.token.claim": "true", "access.token.claim": "false", "userinfo.token.claim": "false"}}}}, "")
	v := r.oidcProviderRaw(map[string]any{"name": "Keycloak", "just_in_time": true, "second_factor": map[string]any{"mode": "claims", "acr": []string{"1"}},
		"oidc": map[string]any{"issuer": k.base + "/realms/datactl", "client_id": "datactl", "allow_http": true}, "client_secret": "keycloak-client-secret"})
	r.admin.Must("PUT", "/api/v1/users/"+r.userID("mira@halden.example")+"/emergency-access", map[string]any{"enabled": true}, nil)
	r.admin.Must("PUT", "/api/v1/identity-mappings/"+v.ID, map[string]any{"mappings": []map[string]string{{"group": "analysts", "role": "security_analyst"}}}, nil)

	// The test round trip against the real provider.
	kc := &http.Client{Jar: mustJar(), Timeout: 20 * time.Second}
	var st struct {
		RedirectURL string `json:"redirect_url"`
	}
	r.admin.Must("POST", "/api/v1/identity-providers/"+v.ID+"/test", map[string]any{}, &st)
	pr, _ := k.authenticate(kc, st.RedirectURL)
	if pr.StatusCode != http.StatusFound {
		t.Fatalf("login answered %d", pr.StatusCode)
	}
	resp, _ := r.admin.Browse("GET", pr.Header.Get("Location"), nil)
	loc := resp.Header.Get("Location")
	u, _ := url.Parse(loc)
	var res struct {
		Subject  string
		Email    string
		Groups   []string
		Resolves string
		Problems []string
	}
	r.admin.Must("GET", "/api/v1/sso-tests/"+u.Query().Get("test"), nil, &res)
	if res.Email != "dana@halden.example" || len(res.Groups) != 1 || res.Groups[0] != "analysts" || res.Resolves != "just_in_time" {
		t.Fatalf("test result %+v (%s)", res, loc)
	}
	r.admin.Must("POST", "/api/v1/identity-providers/"+v.ID+"/activate", map[string]any{}, nil)

	// A real sign-in.
	b := r.env.Anonymous(t)
	b.Must("POST", "/api/v1/sso/start", map[string]any{"provider": v.ID}, &st)
	pr, _ = k.authenticate(&http.Client{Jar: mustJar(), Timeout: 20 * time.Second}, st.RedirectURL)
	resp, _ = b.Browse("GET", pr.Header.Get("Location"), nil)
	if resp.Header.Get("Location") != "/" {
		t.Fatalf("sign-in ended at %s", resp.Header.Get("Location"))
	}
	var s session
	b.Must("GET", "/api/v1/session", nil, &s)
	var sb struct{ CSRF string }
	b.Must("GET", "/api/v1/session", nil, &sb)
	b.CSRF = sb.CSRF
	if s.User.Email != "dana@halden.example" || len(s.Roles) != 1 || s.Roles[0] != "security_analyst" {
		t.Fatalf("%+v", s)
	}

	// Step-up: Keycloak must show the login page again although the person has a Keycloak session.
	b.Must("POST", "/api/v1/session/step-up/sso", map[string]any{"next": "/people"}, &st)
	if !strings.Contains(st.RedirectURL, "prompt=login") || !strings.Contains(st.RedirectURL, "max_age=0") {
		t.Fatalf("%s", st.RedirectURL)
	}
	pr, _ = k.authenticate(kc, st.RedirectURL)
	resp, _ = b.Browse("GET", pr.Header.Get("Location"), nil)
	if got := resp.Header.Get("Location"); got != "/people" {
		t.Fatalf("step-up with Keycloak ended at %s", got)
	}
	if s2, _, _ := r.session(b); !s2.StepUpFresh {
		t.Fatal("the step-up did not count")
	}
}

func TestKeycloakSAML(t *testing.T) {
	r := newRig(t)
	k := startKeycloak(t)
	k.realm()
	md := k.must("GET", "/realms/datactl/protocol/saml/descriptor", nil, "")
	v := r.oidcProviderRaw(map[string]any{"kind": "saml", "name": "Keycloak SAML", "just_in_time": true, "metadata_xml": string(md), "saml": map[string]any{}})
	// Our metadata becomes a client of Keycloak, as an administrator would import it.
	spMeta := r.fetch(strings.Replace(v.RedirectURL, "/acs", "/metadata", 1))
	var client map[string]any
	if err := json.Unmarshal(k.must("POST", "/admin/realms/datactl/client-description-converter", string(spMeta), "application/xml"), &client); err != nil {
		t.Fatal(err)
	}
	attrs, _ := client["attributes"].(map[string]any)
	if attrs == nil {
		attrs = map[string]any{}
	}
	attrs["saml.authnstatement"], attrs["saml.server.signature"], attrs["saml.assertion.signature"], attrs["saml.client.signature"] = "true", "true", "true", "true"
	client["attributes"], client["redirectUris"], client["enabled"] = attrs, []string{v.RedirectURL}, true
	client["protocolMappers"] = []map[string]any{
		{"name": "email", "protocol": "saml", "protocolMapper": "saml-user-property-mapper", "config": map[string]string{"user.attribute": "email", "attribute.name": "email", "attribute.nameformat": "Basic"}},
		{"name": "groups", "protocol": "saml", "protocolMapper": "saml-group-membership-mapper", "config": map[string]string{"attribute.name": "groups", "single": "false", "full.path": "false", "attribute.nameformat": "Basic"}},
	}
	k.must("POST", "/admin/realms/datactl/clients", client, "")
	r.admin.Must("PUT", "/api/v1/users/"+r.userID("mira@halden.example")+"/emergency-access", map[string]any{"enabled": true}, nil)
	r.admin.Must("PUT", "/api/v1/identity-mappings/"+v.ID, map[string]any{"mappings": []map[string]string{{"group": "analysts", "role": "security_analyst"}}}, nil)

	deliver := func(b interface {
		Browse(string, string, url.Values) (*apitest.Browsed, []byte)
	}, target string) string {
		pr, page := k.authenticate(&http.Client{Jar: mustJar(), Timeout: 20 * time.Second}, target)
		form := url.Values{}
		for _, in := range hidden.FindAllString(page, -1) {
			var n, val string
			for _, m := range attrRE.FindAllStringSubmatch(in, -1) {
				if m[1] == "name" {
					n = m[2]
				} else {
					val = html.UnescapeString(m[2])
				}
			}
			form.Set(n, val)
		}
		action := formAction.FindAllStringSubmatch(page, -1)
		if form.Get("SAMLResponse") == "" || len(action) == 0 {
			t.Fatalf("Keycloak sent no SAML response (status %d): %.400s", pr.StatusCode, page)
		}
		resp, _ := b.Browse("POST", html.UnescapeString(action[len(action)-1][1]), form)
		return resp.Header.Get("Location")
	}
	var st struct {
		RedirectURL string `json:"redirect_url"`
	}
	r.admin.Must("POST", "/api/v1/identity-providers/"+v.ID+"/test", map[string]any{}, &st)
	loc := deliver(r.admin, st.RedirectURL)
	u, _ := url.Parse(loc)
	var res struct {
		Subject  string
		Claims   map[string][]string
		Resolves string
	}
	r.admin.Must("GET", "/api/v1/sso-tests/"+u.Query().Get("test"), nil, &res)
	if res.Claims["email"][0] != "dana@halden.example" || res.Claims["groups"][0] != "analysts" || res.Resolves != "just_in_time" {
		t.Fatalf("test result %+v (%s)", res, loc)
	}
	r.admin.Must("POST", "/api/v1/identity-providers/"+v.ID+"/activate", map[string]any{}, nil)
	b := r.env.Anonymous(t)
	b.Must("POST", "/api/v1/sso/start", map[string]any{"provider": v.ID}, &st)
	if loc := deliver(b, st.RedirectURL); loc != "/" {
		t.Fatalf("SAML sign-in with Keycloak ended at %s", loc)
	}
	var s session
	b.Must("GET", "/api/v1/session", nil, &s)
	if s.User.Email != "dana@halden.example" || len(s.Roles) != 1 {
		t.Fatalf("%+v", s)
	}
}

func mustJar() *cookiejar.Jar { j, _ := cookiejar.New(nil); return j }

// oidcProviderRaw creates a provider from a complete body that already names its kind or defaults to OpenID Connect.
func (r *rig) oidcProviderRaw(body map[string]any) view {
	r.t.Helper()
	if _, ok := body["kind"]; !ok {
		body["kind"] = "oidc"
	}
	body["domains"], body["allow_private"] = []string{"halden.example"}, true
	var v view
	r.admin.Must("POST", "/api/v1/identity-providers", body, &v)
	return v
}

// fetch reads a public address.
func (r *rig) fetch(target string) []byte {
	r.t.Helper()
	resp, b := r.env.Anonymous(r.t).Browse("GET", target, nil)
	if resp.StatusCode != http.StatusOK {
		r.t.Fatalf("%s: %d", target, resp.StatusCode)
	}
	return b
}
