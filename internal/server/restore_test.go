package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/backup"
	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/testpg"
)

// serverOn assembles the product on a database and returns clients for it.
func serverOn(t *testing.T, app string, root crypto.Key) (*App, *apitest.Env) {
	t.Helper()
	cfg := Defaults()
	cfg.DataDir, cfg.Database.URL, cfg.Gateway.Listen = t.TempDir(), app, ""
	if _, err := cfg.Check(); err != nil {
		t.Fatal(err)
	}
	log := &apitest.Log{}
	a, err := New(context.Background(), cfg, root, slog.New(slog.NewTextHandler(io.MultiWriter(testWriter{t}, log), nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	s := httptest.NewServer(a.Handler())
	t.Cleanup(s.Close)
	return a, &apitest.Env{Server: s, Authn: a.Authn(), Log: log}
}

type sessionAnswer struct {
	CSRF         string `json:"csrf"`
	SecondFactor string `json:"second_factor"`
}

// signIn signs a person in, with the code after the one that enrolled them.
func signIn(t *testing.T, e *apitest.Env, email, secret string) *apitest.Client {
	t.Helper()
	c := e.Anonymous(t)
	var s sessionAnswer
	c.Must("POST", "/api/v1/session", map[string]any{"email": email, "password": apitest.Password}, &s)
	c.CSRF = s.CSRF
	if s.SecondFactor == "required" {
		code, err := crypto.TOTPCode(secret, time.Now().Add(30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		c.Must("POST", "/api/v1/session/factor", map[string]any{"code": code}, nil)
	}
	return c
}

// TestARestoredInstallationWaits restores a backup and walks through what must
// not happen before an administrator has looked: people who were suspended
// since, gateways that would get an older policy, work that would act.
func TestARestoredInstallationWaits(t *testing.T) {
	ctx := context.Background()
	e := dbtest.New(t)
	root, text := crypto.GenerateKey()
	_, first := serverOn(t, e.AppDSN, root)
	admin := first.Admin(t)
	// A paused stream still queues events. The restored installation must
	// keep them distinct from the new restore and sign-in audit records.
	admin.Must("POST", "/api/v1/export-streams", map[string]any{
		"name": "recovery", "address": "https://127.0.0.1:1/events",
		"format": "https", "classes": []string{"audit"}, "paused": true,
	}, nil)
	sam := admin.Join("sam@halden.example", apitest.Role("security_analyst"))
	sam.Must("GET", "/api/v1/sources", nil, nil)
	var svc struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	admin.Must("POST", "/api/v1/services", map[string]any{"kind": "gateway", "name": "edge"}, &svc)
	var b bundle.Signed
	first.Bearer(t, svc.Token).Must("GET", "/api/v1/gateway/bundle?after=0", nil, &b)
	var token struct {
		Value string `json:"value"`
	}
	admin.Must("POST", "/api/v1/me/tokens", map[string]any{"name": "nightly", "permissions": []string{"sources.read"}, "days": 30}, &token)
	// A provisioning credential and an offer to link an account, which the backup cannot know to be still wanted.
	var scim struct {
		Value string `json:"value"`
	}
	admin.Must("POST", "/api/v1/scim-credentials", map[string]any{"name": "Entra", "days": 30}, &scim)
	var idp struct {
		ID string `json:"id"`
	}
	admin.Must("POST", "/api/v1/identity-providers", map[string]any{"kind": "oidc", "name": "Restore test", "oidc": map[string]any{"issuer": "https://idp.halden.example", "client_id": "c"}, "client_secret": "s"}, &idp)
	admin.Must("POST", "/api/v1/users/"+userOf(t, admin, "sam@halden.example")+"/identity-offers", map[string]any{"provider": idp.ID}, nil)
	sam.Must("POST", "/api/v1/cases", map[string]any{"kind": "other", "severity": "high", "title": "Somebody has to look at this", "summary": "", "source_id": "", "assignee_id": ""}, nil)

	recovery := crypto.NewRecoveryKey()
	dir := t.TempDir()
	made, err := backup.Create(ctx, backup.Options{Database: e.OwnerDSN, Root: root, RootText: text, Recipients: []crypto.RecipientKey{recovery.Recipient()}, Store: backup.Dir{Path: dir}})
	if err != nil {
		t.Fatal(err)
	}
	// After the backup Sam is suspended, for a reason.
	var people struct {
		Items []struct{ ID, Email string }
	}
	admin.Must("GET", "/api/v1/users", nil, &people)
	for _, p := range people.Items {
		if p.Email == "sam@halden.example" {
			admin.Must("POST", "/api/v1/users/"+p.ID+"/status", map[string]any{"status": "suspended", "reason": "The laptop was stolen."}, nil)
		}
	}
	if status, _ := sam.Do("GET", "/api/v1/sources", nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("a suspended person still works: %d", status)
	}

	target := testpg.NewDatabase(t)
	signer, err := backup.SignerOf(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Restore(ctx, backup.RestoreOptions{Database: target, Key: recovery, Signers: []crypto.PublicKey{signer.Public()},
		Open: func() (io.ReadCloser, error) { return os.Open(filepath.Join(dir, made.Name)) }}); err != nil {
		t.Fatal(err)
	}
	app, second := serverOn(t, testpg.AsUser(t, target, db.AppRole), root)
	found, err := Rehearse(ctx, app.cfg, root)
	if err != nil || len(found) != 3 || !strings.Contains(found[1], "1 platform administrators can sign in to 1 tenants") {
		t.Errorf("the rehearsal: %q %v", found, err)
	}

	// Sam is active again, because the backup does not know better. It does
	// not help: only platform administrators can work.
	again := signIn(t, second, "sam@halden.example", sam.Secret)
	if status, code := again.Do("GET", "/api/v1/sources", nil, nil); status != http.StatusServiceUnavailable || code != "held" {
		t.Errorf("a suspended person after the restore: %d %s", status, code)
	}
	if status, _ := second.Bearer(t, token.Value).Do("GET", "/api/v1/sources", nil, nil); status != http.StatusUnauthorized {
		t.Errorf("an API token from before the restore: %d", status)
	}
	if status, _ := scimGet(second.URL(), scim.Value); status != http.StatusServiceUnavailable {
		t.Errorf("provisioning while held: %d", status)
	}
	gateway := second.Bearer(t, svc.Token)
	if status, code := gateway.Do("GET", "/api/v1/gateway/bundle?after=57", nil, nil); status != http.StatusServiceUnavailable || code != "held" {
		t.Errorf("a gateway gets a policy from a held installation: %d %s", status, code)
	}
	gateway.Must("POST", "/api/v1/gateway/heartbeat", map[string]any{"copy": ids.Format("cpy", ids.New()), "sequence": 57, "version": "v1", "address": "http://127.0.0.1:1", "report": map[string]any{}, "spool_depth": 0}, nil)

	conn, err := pgx.Connect(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	one := func(sql string) (s string) {
		t.Helper()
		if err := conn.QueryRow(ctx, sql).Scan(&s); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return s
	}
	run, stop := context.WithCancel(ctx)
	defer stop()
	go app.runner.Run(run)
	if n := one("SELECT count(*)::text FROM datactl.jobs WHERE state = 'queued' AND queue = 'default'"); n == "0" {
		if _, err := conn.Exec(ctx, "INSERT INTO datactl.jobs (tenant_id, id, kind) SELECT id, datactl.new_id(), 'cases.evaluate' FROM datactl.tenants"); err != nil {
			t.Fatal(err)
		}
	}
	waiting := one("SELECT string_agg(id::text, ',') FROM datactl.jobs WHERE state = 'queued' AND queue = 'default'")
	before := one("SELECT max(answer_by)::text FROM datactl.cases WHERE closed_at IS NULL")

	boss := signIn(t, second, "mira@halden.example", admin.Secret)
	var r backup.Review
	boss.Must("GET", "/api/v1/installation/restore", nil, &r)
	if !r.Held || !r.NewerPolicy || len(r.Tenants) != 1 || r.Tenants[0].People != 2 || r.Ended.Tokens != 1 || r.Ended.Credentials != 1 || r.Ended.Offers != 1 || !r.RestoredFrom.Equal(made.Manifest.SnapshotAt) {
		t.Errorf("the review: %+v", r)
	}
	var home struct {
		Attention []struct{ Kind, Link string } `json:"attention"`
	}
	boss.Must("GET", "/api/v1/overview", nil, &home)
	if len(home.Attention) == 0 || home.Attention[0].Kind != "restore" {
		t.Errorf("the first thing on the home page: %+v", home.Attention)
	}
	if status, code := boss.Do("POST", "/api/v1/installation/release", map[string]any{"note": "Looks fine."}, nil); status != http.StatusConflict || code != "newer_policy" {
		t.Errorf("an older policy would have replaced a newer one: %d %s", status, code)
	}
	if n := one("SELECT count(*)::text FROM datactl.jobs WHERE state <> 'queued' AND id::text = ANY(string_to_array('" + waiting + "', ','))"); n != "0" {
		t.Errorf("%s jobs ran while the installation was held", n)
	}
	if n := one("SELECT (count(*) - count(DISTINCT seq))::text FROM datactl.outbox"); n != "0" {
		t.Errorf("restore reused %s event numbers before release", n)
	}
	boss.Must("POST", "/api/v1/installation/release", map[string]any{"note": "Sam stays suspended.", "accept_older_policy": true}, &r)
	if n := one(`SELECT count(*)::text FROM datactl.outbox WHERE payload->>'action' IN ('installation.restore','installation.release')`); n != "2" {
		t.Errorf("wanted one restore and one release in the paused queue, got %s events", n)
	}
	if n := one(`SELECT count(*)::text FROM datactl.export_streams WHERE state='paused' AND pos_seq=0 AND pos_xid='0'`); n != "1" {
		t.Error("the paused export must stay paused and ready for replay")
	}
	if r.Held {
		t.Error("the hold did not end")
	}
	if status, code := boss.Do("POST", "/api/v1/installation/release", map[string]any{}, nil); status != http.StatusConflict || code != "wrong_state" {
		t.Errorf("a second release: %d %s", status, code)
	}
	gateway.Must("GET", "/api/v1/gateway/bundle?after=57", nil, &b)
	if !strings.Contains(b.Payload, `"sequence":100`) {
		t.Errorf("the gateway would refuse this bundle: %.200s", b.Payload)
	}
	if after := one("SELECT max(answer_by)::text FROM datactl.cases WHERE closed_at IS NULL"); after <= before {
		t.Errorf("deadlines did not move: %s, then %s", before, after)
	}
	again.Must("GET", "/api/v1/sources", nil, nil)
	if status, _ := scimGet(second.URL(), scim.Value); status != http.StatusUnauthorized {
		t.Errorf("a provisioning credential from before the restore: %d", status)
	}
	if n := one("SELECT count(*)::text FROM datactl.identity_link_offers"); n != "0" {
		t.Errorf("%s offers to link accounts survived", n)
	}
	for end := time.Now().Add(60 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if one("SELECT count(*)::text FROM datactl.jobs WHERE state = 'queued' AND id::text = ANY(string_to_array('"+waiting+"', ','))") == "0" {
			break
		}
		if time.Now().After(end) {
			t.Fatal("work does not go on after the release")
		}
	}
	if s := one("SELECT string_agg(action, ' ' ORDER BY seq) FROM datactl.audit_events WHERE action LIKE 'installation.%'"); !strings.HasSuffix(s, "installation.restore installation.release") {
		t.Errorf("the audit trail says %q", s)
	}
}

func userOf(t *testing.T, c *apitest.Client, email string) string {
	t.Helper()
	var page struct {
		Items []struct{ ID, Email string }
	}
	c.Must("GET", "/api/v1/users?q="+email, nil, &page)
	for _, u := range page.Items {
		if u.Email == email {
			return u.ID
		}
	}
	t.Fatalf("no person %s", email)
	return ""
}

func scimGet(base, token string) (int, error) {
	req, err := http.NewRequest(http.MethodGet, base+"/api/v1/scim/v2/Users", nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}
