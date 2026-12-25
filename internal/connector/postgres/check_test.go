package postgres

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/netx"
)

func joined(ss []string) string { return strings.Join(ss, "\n") }

func TestEndpointsAreExactlyTheConfiguredHosts(t *testing.T) {
	d := New()
	cfg := connector.Config{Settings: map[string]string{"hosts": "a.example, b.example:6432,[2001:db8::1]:5433", "database": "x", "user": "u"}}
	rules, err := d.Endpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"a.example": 5432, "b.example": 6432, "2001:db8::1": 5433}
	if len(rules) != len(want) {
		t.Fatalf("rules %+v", rules)
	}
	for _, r := range rules {
		if want[r.Host] != r.Port {
			t.Errorf("rule %+v", r)
		}
	}
	for name, bad := range map[string]map[string]string{
		"socket":   {"hosts": "/var/run/postgresql", "database": "x", "user": "u"},
		"nohost":   {"database": "x", "user": "u"},
		"nodb":     {"hosts": "h", "user": "u"},
		"sslmode":  {"hosts": "h", "database": "x", "user": "u", "sslmode": "sometimes"},
		"badport":  {"hosts": "h:99999", "database": "x", "user": "u"},
		"injected": {"hosts": "h/../x", "database": "x", "user": "u"},
	} {
		if _, err := d.Endpoints(connector.Config{Settings: bad}); err == nil {
			t.Errorf("%s: invalid settings were accepted", name)
		}
	}
	if desc := d.Descriptor(); desc.Kind != "postgres" || !desc.Supports("discover") || !desc.Supports("permissions") || desc.Supports("labels") {
		t.Fatalf("descriptor %+v", desc)
	}
}

func TestRegisterOnce(t *testing.T) {
	Register()
	if c, ok := connector.Lookup(Kind); !ok || c.Descriptor().Kind != Kind {
		t.Fatal("connector was not registered")
	}
}

func TestSslmodeDefaultsToVerifyFullAndWeakerModesWarn(t *testing.T) {
	e := newEnv(t)
	cfg := e.config(map[string]string{"hosts": e.addr, "database": e.db, "user": "postgres"})
	s := e.openCfg(cfg)
	if s.st.sslmode != "verify-full" || s.st.sslWarning() != "" {
		t.Fatalf("default sslmode %q", s.st.sslmode)
	}
	cc, err := s.connConfig(e.db)
	if err != nil || cc.TLSConfig == nil || cc.TLSConfig.InsecureSkipVerify || cc.TLSConfig.ServerName != strings.Split(e.addr, ":")[0] || len(cc.Fallbacks) != 0 {
		t.Fatalf("verify-full must verify the host name and refuse plaintext: %+v %v", cc.TLSConfig, err)
	}
	// The server under test has no TLS: the default must fail instead of falling back.
	rep, err := s.Check(context.Background())
	if err == nil || rep.Reachable {
		t.Fatalf("verify-full against a server without TLS must fail: %+v %v", rep, err)
	}
	for _, mode := range []string{"verify-ca", "require", "prefer", "allow", "disable"} {
		w := e.open("postgres", "sslmode", mode)
		if w.st.sslWarning() == "" {
			t.Errorf("sslmode=%s must warn", mode)
		}
	}
	rep, err = e.open("postgres", "sslmode", "disable").Check(context.Background())
	if err != nil || !strings.Contains(joined(rep.Warnings), "sslmode=disable") || rep.Properties["tls"] != "off" || !strings.Contains(joined(rep.Warnings), "not encrypted") {
		t.Fatalf("weak mode warnings: %+v %v", rep, err)
	}
}

// TestOnlyTheSettingsDecideWhomToTrust: the driver knows a variable and a file
// in the home directory of the process that name an authority.
func TestOnlyTheSettingsDecideWhomToTrust(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	file := filepath.Join(home, ".postgresql", "root.crt")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("PGSSLROOTCERT", file)
	settings := func(mode, ca string) connector.Config {
		return connector.Config{Settings: map[string]string{"hosts": "db.example", "database": "x", "user": "u", "sslmode": mode, "sslrootcert": ca}, Net: netx.NewPolicy(), ReadFile: connectortest.ReadFile}
	}
	for _, mode := range []string{"verify-full", "verify-ca", "require"} {
		s, err := New().Open(context.Background(), settings(mode, ""))
		if err != nil {
			t.Fatal(err)
		}
		cc, err := s.(*session).connConfig("x")
		if err != nil || cc.TLSConfig.RootCAs != nil || mode == "require" && cc.TLSConfig.VerifyPeerCertificate != nil {
			t.Errorf("%s trusts an authority that no setting names: %v", mode, err)
		}
		if s, err = New().Open(context.Background(), settings(mode, file)); err != nil {
			t.Fatal(err)
		}
		cc, err = s.(*session).connConfig("x")
		if err != nil || cc.TLSConfig.RootCAs == nil || mode != "verify-full" && cc.TLSConfig.VerifyPeerCertificate == nil {
			t.Errorf("%s does not use the authority of the settings: %v", mode, err)
		}
	}
	if _, err := New().Open(context.Background(), settings("verify-full", filepath.Join(home, "missing.pem"))); err == nil || !strings.Contains(err.Error(), "missing.pem") {
		t.Errorf("a missing authority: %v", err)
	}
}

func TestCheckDistinguishesUnreachableDeniedAndEmpty(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	// An empty database is reachable and says so.
	empty := e.createRole("empty", "")
	rep, err := e.open(empty).Check(ctx)
	if err != nil || !rep.Reachable || rep.Properties["database_state"] != "empty: the database has no user tables or views" || len(rep.Missing) > 0 && strings.Contains(joined(rep.Missing), "USAGE") {
		t.Fatalf("empty database: %+v %v", rep, err)
	}
	if rep.Identity != empty || !strings.HasPrefix(rep.Product, "PostgreSQL ") || rep.ReadProof == "" || !strings.Contains(rep.ReadProof, "pg_catalog.pg_class") {
		t.Fatalf("identity/product/proof: %+v", rep)
	}

	// A schema the role cannot enter is a Missing entry, not an empty database.
	e.exec(`CREATE SCHEMA closed; CREATE TABLE closed.t (a int); CREATE SCHEMA open_s; CREATE TABLE open_s.t (a int); CREATE TABLE open_s.hidden (a int); INSERT INTO open_s.t VALUES (1)`)
	scan := e.createRole("scan", "")
	e.exec(`GRANT USAGE ON SCHEMA open_s TO ` + scan + `; GRANT SELECT ON open_s.t TO ` + scan + `; GRANT SELECT ON closed.t TO ` + scan)
	rep, err = e.open(scan).Check(ctx)
	if err != nil || !rep.Reachable {
		t.Fatal(rep, err)
	}
	if m := joined(rep.Missing); !strings.Contains(m, "USAGE on schema closed") || !strings.Contains(m, "SELECT on 2 of 3 relations") {
		t.Fatalf("missing: %q", m)
	}
	if rep.Properties["database_state"] != "ok" || rep.Properties["relations_readable"] != "1" {
		t.Fatalf("properties %v", rep.Properties)
	}
	if rep.ReadProof != `SELECT 1 FROM "open_s"."t" LIMIT 1 returned a row` {
		t.Fatalf("read proof %q", rep.ReadProof)
	}
	if len(rep.Excess) != 0 {
		t.Fatalf("a read-only role has no excess: %v", rep.Excess)
	}

	// A refused identity: reachable, but unusable.
	nologin := e.role("nologin")
	e.exec(`CREATE ROLE ` + nologin + ` NOLOGIN`)
	rep, err = e.open(nologin).Check(ctx)
	if !errors.Is(err, connector.ErrDenied) || !rep.Reachable || len(rep.Missing) == 0 {
		t.Fatalf("refused login: %+v %v", rep, err)
	}

	// An unreachable server.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	cfg := e.config(map[string]string{"hosts": addr, "database": e.db, "user": "postgres", "sslmode": "disable"})
	rep, err = e.openCfg(cfg).Check(ctx)
	if err == nil || rep.Reachable || errors.Is(err, connector.ErrDenied) || !strings.Contains(joined(rep.Missing), "could not be reached") {
		t.Fatalf("unreachable: %+v %v", rep, err)
	}

	// The egress policy is honoured: a destination that is not allowed is never dialled.
	cfg = e.config(e.settings("postgres"))
	cfg.Net = netx.NewPolicy(netx.Rule{Host: "somewhere.else", Port: 5432})
	var attempts []netx.Attempt
	var mu sync.Mutex
	cfg.Net.Observe(func(a netx.Attempt) { mu.Lock(); attempts = append(attempts, a); mu.Unlock() })
	_, err = e.openCfg(cfg).Check(ctx)
	if !errors.Is(err, netx.ErrNotAllowed) {
		t.Fatalf("expected the policy to refuse: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(attempts) == 0 || attempts[0].Allowed {
		t.Fatalf("attempts %+v", attempts)
	}
}

func TestCheckReportsExcessPrivileges(t *testing.T) {
	e := newEnv(t)
	loud := e.createRole("loud", "CREATEDB CREATEROLE REPLICATION BYPASSRLS")
	e.exec(`CREATE TABLE orders (id int, note text); CREATE TABLE other (id int);
		GRANT SELECT, INSERT, UPDATE ON orders TO ` + loud + `; GRANT TRUNCATE ON other TO ` + loud + `;
		GRANT CREATE ON SCHEMA public TO ` + loud + `; GRANT CREATE ON DATABASE ` + e.db + ` TO ` + loud + `;
		GRANT pg_write_all_data TO ` + loud + `; GRANT pg_read_all_data TO ` + loud)
	rep, err := e.open(loud).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	x := joined(rep.Excess)
	for _, want := range []string{"BYPASSRLS", "CREATEROLE", "CREATEDB", "REPLICATION", "INSERT, UPDATE, DELETE on public.orders", "TRUNCATE on public.other", "CREATE on schema public",
		"CREATE on database " + e.db, "member of role pg_write_all_data"} {
		if !strings.Contains(x, want) {
			t.Errorf("excess lacks %q:\n%s", want, x)
		}
	}
	if strings.Contains(x, "pg_read_all_data") {
		t.Errorf("pg_read_all_data is what the connector needs, not excess:\n%s", x)
	}
	rep, err = e.open("postgres").Check(context.Background())
	if err != nil || !strings.HasPrefix(rep.Excess[0], "superuser") {
		t.Fatalf("superuser: %+v %v", rep.Excess, err)
	}
}

func TestSessionSettingsAndConnectionLimit(t *testing.T) {
	e := newEnv(t)
	e.exec(`CREATE TABLE big (id int, pad text); INSERT INTO big SELECT g, repeat('x', 50) FROM generate_series(1, 30000) g`)
	cfg := e.config(e.settings("postgres", "application_name", "datactl-conn"))
	cfg.Budget = connector.Budget{MaxConcurrency: 2, StatementTimeout: 7 * time.Second}
	s := e.openCfg(cfg)
	pc, err := s.acquire(context.Background(), e.db)
	if err != nil {
		t.Fatal(err)
	}
	for param, want := range map[string]string{"default_transaction_read_only": "on", "statement_timeout": "7s", "lock_timeout": "5s", "search_path": "pg_catalog",
		"application_name": "datactl-conn", "row_security": "on", "idle_in_transaction_session_timeout": "5min", "TimeZone": "UTC"} {
		var got string
		if err := pc.conn.QueryRow(context.Background(), "SHOW "+param).Scan(&got); err != nil || got != want {
			t.Errorf("%s = %q (%v), want %q", param, got, err, want)
		}
	}
	s.release(pc)

	ref := refOf(t, s, "table:public/big")
	var wg sync.WaitGroup
	stop, stopped := make(chan struct{}), make(chan struct{})
	maxSeen := 0
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			var n int
			if err := e.super.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity WHERE application_name = 'datactl-conn' AND pid <> pg_backend_pid()`).Scan(&n); err == nil {
				maxSeen = max(maxSeen, n)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.ReadTable(context.Background(), ref, connector.ReadPlan{Mode: "full"}, func(connector.Row) error { time.Sleep(10 * time.Microsecond); return nil })
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	close(stop)
	<-stopped
	if maxSeen == 0 || maxSeen > 2 {
		t.Fatalf("connections seen at once: %d, want 1..2", maxSeen)
	}
}

func TestRateLimitSpacesStatements(t *testing.T) {
	e := newEnv(t)
	cfg := e.config(e.settings("postgres"))
	cfg.Budget.RequestsPerSecond = 20
	s := e.openCfg(cfg)
	start := time.Now()
	for range 6 {
		if err := s.throttle(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 240*time.Millisecond {
		t.Fatalf("6 statements at 20/s took %v", d)
	}
}

func TestActivityWithoutExtensionIsReportedAsUnavailable(t *testing.T) {
	e := newEnv(t)
	since := time.Now().Add(-time.Hour)
	through, err := e.open("postgres").ReadActivity(context.Background(), since, func(connector.Activity) error { return nil })
	if !errors.Is(err, ErrActivityUnavailable) || !strings.Contains(err.Error(), "pg_stat_statements") || !through.Equal(since) {
		t.Fatalf("through=%v err=%v", through, err)
	}
}

func TestEstimateCountsCatalogObjects(t *testing.T) {
	e := newEnv(t)
	e.exec(`CREATE TABLE a (i int); CREATE TABLE b (i int); CREATE VIEW v AS SELECT 1 AS x; CREATE SEQUENCE sq; INSERT INTO a SELECT g FROM generate_series(1, 20000) g`)
	e.execFresh(`VACUUM a`)
	est, err := e.open("postgres").Estimate(context.Background(), connector.Scope{})
	if err != nil || est.Objects != 3 || !est.ObjectsKnown || est.Bytes < 8192 || !est.BytesKnown {
		t.Fatalf("%+v %v", est, err)
	}
}
