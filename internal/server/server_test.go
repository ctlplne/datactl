package server

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db/dbtest"
)

// testWriter shows the server log when a test fails.
type testWriter struct{ t *testing.T }

func (w testWriter) Write(b []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(b)))
	return len(b), nil
}

func newApp(t *testing.T, change func(*Config)) *App {
	t.Helper()
	e := dbtest.New(t)
	cfg := Defaults()
	cfg.DataDir = t.TempDir()
	cfg.Database.URL = e.AppDSN
	cfg.Gateway.Listen = ""
	if change != nil {
		change(&cfg)
	}
	if _, err := cfg.Check(); err != nil {
		t.Fatal(err)
	}
	root, _ := crypto.GenerateKey()
	a, err := New(context.Background(), cfg, root, slog.New(slog.NewTextHandler(testWriter{t}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a
}

var update = flag.Bool("update", false, "rewrite api/openapi.json")

// A site created with names sealed by its workers must be representable by
// clients generated from the response schema, including after a fresh list.
func TestOpenAPISiteNameModesRoundTrip(t *testing.T) {
	schemas := newApp(t, nil).API().OpenAPI().Components.Schemas.Map()
	for _, name := range []string{"SiteInput", "Site"} {
		mode := schemas[name].Properties["detail"]
		for _, want := range []string{"full", "opaque_names"} {
			if !slices.Contains(mode.Enum, any(want)) {
				t.Errorf("%s.detail omits %s", name, want)
			}
		}
	}
}

// TestPublishedOpenAPIIsCurrent keeps the published contract equal to what the
// complete server offers.
func TestPublishedOpenAPIIsCurrent(t *testing.T) {
	doc := newApp(t, nil).API().OpenAPI()
	doc.Info.Version = "v1"
	got, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	const path = "../../api/openapi.json"
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil { //nolint:gosec // a published document
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil || string(want) != string(got) {
		t.Fatalf("api/openapi.json is out of date; run go test ./internal/server -run OpenAPI -update (%v)", err)
	}
}

// TestAccessOfEveryOperation fails when an operation becomes public or loses
// its permission by accident.
func TestAccessOfEveryOperation(t *testing.T) {
	a := newApp(t, nil)
	var public, seen []string
	for _, r := range a.API().Routes() {
		if r.Access == "public" {
			public = append(public, r.ID)
		}
		if r.Access == "" {
			t.Errorf("%s does not say who may call it", r.ID)
		}
		if slices.Contains(seen, r.ID) {
			t.Errorf("duplicate operation id %s", r.ID)
		}
		seen = append(seen, r.ID)
		// The router itself must refuse an anonymous caller, whatever the
		// registry says.
		if r.Access == "public" {
			continue
		}
		path := r.Path
		for strings.Contains(path, "{") {
			i, j := strings.Index(path, "{"), strings.Index(path, "}")
			path = path[:i] + "x" + path[j+1:]
		}
		req, err := http.NewRequest(r.Method, "http://datactl.test"+path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := &recorder{header: http.Header{}}
		a.Handler().ServeHTTP(rec, req)
		if rec.status != http.StatusUnauthorized {
			t.Errorf("%s answers an anonymous caller with %d", r.ID, rec.status)
		}
	}
	slices.Sort(public)
	// confirm-notify-receipt is signed with the channel's shared secret instead of a sign-in.
	// The single sign-on operations are what a browser or a provider calls before any session exists.
	want := []string{"accept-invite", "claim-installation", "confirm-notify-receipt", "get-installation", "list-sso-offers", "sign-in", "sso-oidc-backchannel-logout", "sso-oidc-callback",
		"sso-oidc-jwks", "sso-saml-acs", "sso-saml-metadata", "start-sso"}
	if !slices.Equal(public, want) {
		t.Fatalf("public operations are %v, want %v", public, want)
	}
}

type recorder struct {
	header http.Header
	status int
}

func (r *recorder) Header() http.Header { return r.header }
func (r *recorder) WriteHeader(s int)   { r.status = s }
func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return len(b), nil
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestSetupDeliveryStaysOnHost(t *testing.T) {
	a := newApp(t, nil)
	// Replacing an old file must also replace its permissions.
	if err := os.WriteFile(a.codeFile(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(a.codeFile(), 0o640); err != nil {
		t.Fatal(err)
	}
	capture, err := os.CreateTemp(t.TempDir(), "startup")
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Close()
	func() {
		out, stderr := os.Stdout, os.Stderr
		os.Stdout, os.Stderr = capture, capture
		defer func() { os.Stdout, os.Stderr = out, stderr }()
		if err := a.announceClaim(t.Context()); err != nil {
			t.Fatal(err)
		}
	}()
	code, err := os.ReadFile(a.codeFile())
	if err != nil || len(code) == 0 {
		t.Fatal("no setup code on the host")
	}
	if info, err := os.Stat(a.codeFile()); err != nil || info.Mode().Perm() != 0o600 {
		t.Error("setup code is not private")
	}
	output, err := os.ReadFile(capture.Name())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(output), strings.TrimSpace(string(code))) {
		t.Error("a setup code reached the server output")
	}
}

// TestSingleHostStart runs the whole server: the setup code reaches the host,
// claiming it brings up the built-in gateway, and stopping is clean.
func TestSingleHostStart(t *testing.T) {
	console, gw, measured := freeAddr(t), freeAddr(t), freeAddr(t)
	a := newApp(t, func(c *Config) { c.Listen, c.Gateway.Listen, c.Metrics.Listen = console, gw, measured })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	eventually := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(60 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("timed out waiting until %s", what)
			}
		}
	}
	status := func(url string) int {
		resp, err := http.Get(url) //nolint:gosec // a local test address
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	eventually("the server is ready", func() bool { return status("http://"+console+"/readyz") == http.StatusNoContent })
	// The metrics are on a listener of their own, and not on the console.
	eventually("the metrics are served", func() bool {
		resp, err := http.Get("http://" + measured + "/metrics") //nolint:gosec // a local test address
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode == http.StatusOK && strings.Contains(string(b), "datactl_database_up 1\n")
	})
	if resp, err := http.Get("http://" + console + "/metrics"); err == nil { //nolint:gosec // a local test address
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.Contains(string(b), "datactl_database_up") {
			t.Error("the console serves the metrics")
		}
	}
	file := filepath.Join(a.cfg.DataDir, "setup-code")
	st, err := os.Stat(file)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("setup code file: %v %v", st, err)
	}
	code, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if s := status("http://" + gw + "/healthz"); s != 0 {
		t.Fatalf("a gateway answered before anyone claimed the installation: %d", s)
	}
	claim := func() int {
		b, _ := json.Marshal(map[string]string{"code": strings.TrimSpace(string(code)), "company": "Halden Outfitters", "name": "Mira Voss", "email": "mira@halden.example", "password": "copper kettle 9 swims"})
		resp, err := http.Post("http://"+console+"/api/v1/installation/claim", "application/json", strings.NewReader(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if s := claim(); s >= 300 {
		t.Fatalf("claim: %d", s)
	}
	if s := claim(); s < 400 {
		t.Fatal("the setup code worked twice")
	}
	eventually("the built-in gateway runs", func() bool { return status("http://"+gw+"/healthz") == http.StatusNoContent })
	// It refuses everything until somebody deploys a policy, and says so.
	eventually("the gateway has its first bundle", func() bool {
		resp, err := http.Get("http://" + gw + "/readyz") //nolint:gosec // a local test address
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode == http.StatusServiceUnavailable && strings.Contains(string(b), "no policy is deployed")
	})
	if _, err := os.Stat(file); err == nil {
		t.Error("the used setup code is still on disk")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the server did not stop")
	}
}

func TestConfigRefusesUnsafeSettings(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := Load(write("typo.yaml", "listne: 127.0.0.1:1\n")); err == nil {
		t.Error("a misspelled setting was ignored")
	}
	for name, c := range map[string]func(*Config){
		"plain HTTP on every address": func(c *Config) { c.Listen = "0.0.0.0:8470" },
		"half a TLS setting":          func(c *Config) { c.TLS.CertFile = "cert.pem" },
		"a proxy that is no network":  func(c *Config) { c.TrustedProxies = []string{"proxy"} },
		"migrating without an owner":  func(c *Config) { c.Database.Migrate = true },
	} {
		cfg := Defaults()
		c(&cfg)
		if _, err := cfg.Check(); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	cfg := Defaults()
	cfg.Listen, cfg.PublicURL = "0.0.0.0:8470", "https://datactl.example.com"
	if w, err := cfg.Check(); err != nil || len(w) == 0 {
		t.Errorf("an HTTPS proxy: %v %v", w, err)
	}

	key := filepath.Join(dir, "keys", "root.key")
	if _, _, err := RootKey(key, false); err == nil {
		t.Error("a missing root key was replaced silently")
	}
	first, created, err := RootKey(key, true)
	if err != nil || !created {
		t.Fatalf("%v %v", created, err)
	}
	again, created, err := RootKey(key, true)
	if err != nil || created {
		t.Fatalf("the second start made another key: %v %v", created, err)
	}
	if again.ID() != first.ID() {
		t.Error("the second start uses another key")
	}
	if err := os.Chmod(key, 0o644); err != nil { //nolint:gosec // the mistake under test
		t.Fatal(err)
	}
	if _, _, err := RootKey(key, false); err == nil {
		t.Error("a root key that others can read was accepted")
	}
}

// TestEverySourceCanBeLeft fails for a connector that does not say what to
// remove at the source when datactl goes.
func TestEverySourceCanBeLeft(t *testing.T) {
	RegisterConnectors()
	for _, d := range connector.Descriptors() {
		c, _ := connector.Lookup(d.Kind)
		if _, ok := c.(connector.Leaver); !ok {
			t.Errorf("%s: implement connector.Leaver", d.Kind)
		}
	}
}

// TestTheProductEndsWhatActsForAPerson: the parts that act or speak for a
// person are connected to the end of their access in the assembled product.
func TestTheProductEndsWhatActsForAPerson(t *testing.T) {
	e := dbtest.New(t)
	root, _ := crypto.GenerateKey()
	_, app := serverOn(t, e.AppDSN, root)
	admin := app.Admin(t)
	dev := admin.Join("dev@halden.example", apitest.Role("ai_developer"))
	devID := userOf(t, admin, "dev@halden.example")
	var orders, agent, grant struct{ ID string }
	admin.Must("POST", "/api/v1/destinations", map[string]any{"name": "orders", "kind": "tool", "trust": "approved", "locality": "local", "provider": "", "account": "", "account_type": "business", "region": "",
		"hosts": []any{map[string]any{"host": "orders.halden.example", "port": 443}}, "notes": ""}, &orders)
	admin.Must("POST", "/api/v1/agents", map[string]any{"name": "Support assistant", "kind": "agent", "purpose": "order_support", "description": "", "routes": []string{}, "owner_id": devID}, &agent)
	dev.Must("POST", "/api/v1/grants", map[string]any{"agent_id": agent.ID, "purpose": "order_support", "resource_type": "order", "resource_id": "HO-1001", "case_ref": "",
		"actions": []string{"tool.call"}, "destinations": []string{orders.ID}, "minutes": 30}, &grant)
	admin.Must("POST", "/api/v1/users/"+devID+"/status", map[string]any{"status": "departed", "reason": "Left the company."}, nil)
	var page struct {
		Items []struct {
			ID           string
			RevokedAt    *time.Time `json:"revoked_at"`
			RevokeReason string     `json:"revoke_reason"`
		}
	}
	admin.Must("GET", "/api/v1/grants", nil, &page)
	if len(page.Items) != 1 || page.Items[0].RevokedAt == nil || page.Items[0].RevokeReason != "The person left." {
		t.Errorf("the task goes on: %+v", page.Items)
	}
	var log struct {
		Items []struct {
			Detail map[string]any
		}
	}
	admin.Must("GET", "/api/v1/audit/events?action=user.status", nil, &log)
	if len(log.Items) != 1 || log.Items[0].Detail["grants_revoked"] != float64(1) {
		t.Errorf("the record does not say what ended: %+v", log.Items)
	}
}

func TestMetricsOnAnAddressThatOthersReachNeedAToken(t *testing.T) {
	a := newApp(t, func(c *Config) { c.Metrics.Listen = "0.0.0.0:0" })
	if _, err := a.metricsServer(); err == nil || !strings.Contains(err.Error(), "token_file") {
		t.Fatalf("metrics open to other hosts without a token: %v", err)
	}
	short := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(short, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.cfg.Metrics.TokenFile = short
	if _, err := a.metricsServer(); err == nil {
		t.Fatal("a token of five characters was accepted")
	}
}
