//go:build connectors

package mysql

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gomysql "github.com/go-sql-driver/mysql"

	"github.com/ctlplne/datactl/internal/connector"
)

func joined(rep connector.CheckReport) string {
	return strings.Join(rep.Missing, "\n") + "\n" + strings.Join(rep.Excess, "\n") + "\n" + strings.Join(rep.Warnings, "\n")
}

func TestCheckReportsAnAccountThatIsJustRight(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("ok")
		e.exec("CREATE TABLE " + db + ".people (id INT PRIMARY KEY, name VARCHAR(40))")
		e.exec("INSERT INTO " + db + ".people VALUES (1, 'Ada')")
		u, pw := e.scanUser(db)
		e.grantAccessReads(u)
		e.exec("GRANT SHOW DATABASES ON *.* TO '" + u + "'@'%'")
		s := e.open(u, pw, "databases", db)
		rep, err := s.Check(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !rep.Reachable || len(rep.Excess) != 0 || len(rep.Missing) != 0 {
			t.Fatalf("an account with exactly the documented grants must have nothing missing or excess: %s", joined(rep))
		}
		if !strings.HasPrefix(rep.Identity, u+"@%") || !strings.Contains(rep.Product, e.kind()) || rep.Product == "" {
			t.Errorf("identity %q product %q", rep.Identity, rep.Product)
		}
		if !strings.Contains(rep.ReadProof, "SELECT 1 FROM `"+db+"`.`people` LIMIT 1 returned a row") {
			t.Errorf("read proof %q", rep.ReadProof)
		}
		p := rep.Properties
		if !strings.HasPrefix(p["tls"], "on TLS") || p["session_read_only"] == "" || p["database_state"] != "ok" || p["tables_visible"] != "1" || p["server_read_only"] != "false" {
			t.Errorf("properties %v", p)
		}
		if !strings.Contains(p["replica"], "no:") && !strings.Contains(p["replica"], "unknown") {
			t.Errorf("replica %q", p["replica"])
		}
		// require encrypts without verifying, and says so.
		if len(rep.Warnings) == 0 || !strings.Contains(rep.Warnings[0], "does not verify the server certificate") {
			t.Errorf("warnings %v", rep.Warnings)
		}
	})
}

func TestCheckNamesEveryPrivilegeBeyondReading(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("excess")
		e.exec("CREATE TABLE " + db + ".t (id INT PRIMARY KEY)")
		e.exec("INSERT INTO " + db + ".t VALUES (1)")
		role := e.prefix + "_wrole"
		if e.maria() {
			e.exec("CREATE ROLE " + quoteIdent(role))
			e.users = append(e.users, quoteIdent(role))
		} else {
			e.exec("CREATE ROLE '" + role + "'@'%'")
			e.users = append(e.users, "'"+role+"'@'%'")
		}
		e.exec("GRANT DELETE ON " + quoteIdent(db) + ".* TO " + map[bool]string{true: quoteIdent(role), false: "'" + role + "'@'%'"}[e.maria()])
		u, pw := e.user("greedy",
			"GRANT SELECT, SHOW VIEW ON "+quoteIdent(db)+".* TO %u",
			"GRANT INSERT, UPDATE ON "+quoteIdent(db)+".* TO %u",
			"GRANT CREATE TEMPORARY TABLES, LOCK TABLES ON "+quoteIdent(db)+".* TO %u WITH GRANT OPTION",
			"GRANT FILE, PROCESS, SUPER ON *.* TO %u",
			"GRANT ALTER ON "+quoteIdent(db)+".t TO %u",
		)
		if e.maria() {
			e.exec("GRANT " + quoteIdent(role) + " TO '" + u + "'@'%'")
			e.exec("SET DEFAULT ROLE " + quoteIdent(role) + " FOR '" + u + "'@'%'")
		} else {
			e.exec("GRANT '" + role + "'@'%' TO '" + u + "'@'%'")
			e.exec("SET DEFAULT ROLE ALL TO '" + u + "'@'%'")
		}
		rep, err := e.open(u, pw, "databases", db).Check(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		all := strings.Join(rep.Excess, "\n")
		for _, want := range []string{"FILE on *.*", "SUPER on *.*", "PROCESS on *.*", "INSERT", "UPDATE", "DELETE", "CREATE TEMPORARY TABLES", "LOCK TABLES",
			"WITH GRANT OPTION on `" + db + "`.*", "ALTER on `" + db + "`.`t`"} {
			if !strings.Contains(all, want) {
				t.Errorf("Excess does not mention %q:\n%s", want, all)
			}
		}
		if !strings.Contains(all, "`"+db+"`.*: the account can add rows") {
			t.Errorf("the write privileges are not tied to the database they hold on:\n%s", all)
		}
		if strings.Contains(all, "SELECT on `"+db) || strings.Contains(all, "SHOW VIEW on") {
			t.Errorf("reading is not excess:\n%s", all)
		}
		for _, leak := range []string{"IDENTIFIED", "PASSWORD", pw} {
			if strings.Contains(joined(rep), leak) {
				t.Errorf("the report contains %q", leak)
			}
		}
	})
}

func TestCheckSaysWhenNothingCanBeRead(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("locked")
		e.exec("CREATE TABLE " + db + ".t (id INT PRIMARY KEY)")
		u, pw := e.user("nosel", "GRANT INSERT ON "+quoteIdent(db)+".t TO %u")
		rep, err := e.open(u, pw, "databases", db).Check(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(joined(rep), "SELECT: the account holds no SELECT privilege") || !strings.Contains(rep.Properties["database_state"], "none can be read") {
			t.Errorf("report: %s / %v", joined(rep), rep.Properties)
		}
		if !strings.Contains(rep.ReadProof, "no readable table") {
			t.Errorf("proof %q", rep.ReadProof)
		}
		// An empty database is not the same as one the account cannot read.
		empty := e.db("empty")
		u2, pw2 := e.scanUser(empty)
		rep2, _ := e.open(u2, pw2, "databases", empty).Check(context.Background())
		if !strings.HasPrefix(rep2.Properties["database_state"], "empty") {
			t.Errorf("empty database: %v", rep2.Properties)
		}
		// A configured database that cannot be seen at all.
		rep3, _ := e.open(u2, pw2, "databases", "nosuchdb"+e.prefix).Check(context.Background())
		if !strings.Contains(joined(rep3), "not visible to this account") || !strings.HasPrefix(rep3.Properties["database_state"], "no configured database") {
			t.Errorf("absent database: %s / %v", joined(rep3), rep3.Properties)
		}
	})
}

func TestCheckNamesTheMissingAccessToThePrivilegeTables(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("perm")
		e.exec("CREATE TABLE " + db + ".t (id INT PRIMARY KEY)")
		u, pw := e.scanUser(db)
		rep, _ := e.open(u, pw, "databases", db).Check(context.Background())
		for _, want := range []string{"mysql.db", "mysql.tables_priv", "mysql.columns_priv", "mysql.procs_priv", "mysql.user"} {
			if !strings.Contains(joined(rep), want) {
				t.Errorf("a missing grant on %s is not reported:\n%s", want, joined(rep))
			}
		}
		// Granting exactly what the page lists clears the finding.
		e.grantAccessReads(u)
		rep, _ = e.open(u, pw, "databases", db).Check(context.Background())
		if strings.Contains(joined(rep), "permissions:") {
			t.Errorf("still reported after granting: %s", joined(rep))
		}
		// And ReadAccess refuses with a typed, named error while it is missing.
		u2, pw2 := e.scanUser(db)
		err := e.open(u2, pw2, "databases", db).ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil })
		if !errors.Is(err, connector.ErrDenied) || KindOf(err) != ErrPermission || !strings.Contains(err.Error(), "mysql.") {
			t.Errorf("ReadAccess without grants: %v", err)
		}
	})
}

// serverCerts returns the certificate chain a server presents, by connecting with a
// handshake that only records it.
func serverCerts(t *testing.T, e *env) []*x509.Certificate {
	t.Helper()
	var chain []*x509.Certificate
	cfg := gomysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr = e.f.srv.User, e.f.srv.Password, "tcp", e.f.srv.Addr()
	cfg.TLS = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, VerifyConnection: func(cs tls.ConnectionState) error {
		chain = cs.PeerCertificates
		return nil
	}}
	c, err := gomysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(c)
	defer db.Close()
	if err := db.PingContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(chain) == 0 {
		t.Fatal("the server presented no certificate")
	}
	return chain
}

func TestTLSModesAgainstARealServer(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		if e.f.tls == tlsDisable {
			t.Fatalf("the %s test server has no TLS, which this test needs", e.kind())
		}
		db := e.db("tls")
		e.exec("CREATE TABLE " + db + ".t (id INT PRIMARY KEY)")
		u, pw := e.scanUser(db)
		chain := serverCerts(t, e)
		caFile := filepath.Join(t.TempDir(), "server.pem")
		var buf []byte
		for _, c := range chain {
			buf = append(buf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
		if err := os.WriteFile(caFile, buf, 0o600); err != nil {
			t.Fatal(err)
		}
		check := func(extra ...string) (connector.CheckReport, error) {
			return e.open(u, pw, append([]string{"databases", db}, extra...)...).Check(context.Background())
		}
		// verify-full with the system roots: the server certificate is self-signed.
		rep, err := check("tls_mode", "verify-full")
		if KindOf(err) != ErrTLS || rep.Reachable || strings.Contains(err.Error(), "x509") {
			t.Errorf("verify-full against an untrusted server must fail with a typed TLS error: %v", err)
		}
		// verify-full with the server's own certificate as the authority still checks the
		// host name, and the auto-generated certificates name neither 127.0.0.1 nor localhost.
		if _, err := check("tls_mode", "verify-full", "tls_ca", caFile); err == nil {
			t.Error("verify-full accepted a certificate that does not carry the host name")
		} else if KindOf(err) != ErrTLS {
			t.Errorf("verify-full with a name mismatch: %v", err)
		}
		// verify-ca with that authority succeeds and warns about the name.
		rep, err = check("tls_mode", "verify-ca", "tls_ca", caFile)
		if err != nil || !strings.HasPrefix(rep.Properties["tls"], "on TLS") || !strings.Contains(joined(rep), "host name") {
			t.Errorf("verify-ca: %v %v %v", err, rep.Properties["tls"], rep.Warnings)
		}
		// verify-ca with another authority fails.
		other := newPKI(t)
		otherFile := writeFile(t, "other.pem", other.caPEM)
		if _, err := check("tls_mode", "verify-ca", "tls_ca", otherFile); KindOf(err) != ErrTLS {
			t.Errorf("verify-ca with the wrong authority: %v", err)
		}
		// disable works against a server that allows plain text, and warns loudly.
		rep, err = check("tls_mode", "disable")
		if err != nil || rep.Properties["tls"] != "off" || !strings.Contains(joined(rep), "clear text") {
			t.Errorf("disable: %v %v %v", err, rep.Properties["tls"], rep.Warnings)
		}
		// A server that does not offer TLS is refused, never talked to in plain text.
		px := newProxy(t, e.f.srv.Addr())
		px.hideTLS()
		cfg := e.config(pw, e.settings(u, "databases", db, "hosts", px.addr))
		rep, err = e.openCfg(cfg).Check(context.Background())
		if KindOf(err) != ErrTLS || !strings.Contains(err.Error(), "does not support TLS") || rep.Reachable {
			t.Errorf("a server without TLS with tls_mode require: %v", err)
		}
	})
}

func TestAccountsThatRequireTLSAndServersThatRefusePlainText(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("req")
		e.exec("CREATE TABLE " + db + ".t (id INT PRIMARY KEY)")
		u, pw := e.scanUser(db)
		e.exec("ALTER USER '" + u + "'@'%' REQUIRE SSL")
		if _, err := e.open(u, pw, "databases", db, "tls_mode", "disable").Check(context.Background()); KindOf(err) != ErrAuth || !errors.Is(err, connector.ErrDenied) {
			t.Errorf("an account that requires TLS, connecting without: %v", err)
		}
		if _, err := e.open(u, pw, "databases", db).Check(context.Background()); err != nil {
			t.Errorf("with TLS: %v", err)
		}
		if !e.maria() {
			e.exec("SET GLOBAL require_secure_transport = ON")
			t.Cleanup(func() { _ = e.tryExec("SET GLOBAL require_secure_transport = OFF") })
			u2, pw2 := e.scanUser(db)
			if _, err := e.open(u2, pw2, "databases", db, "tls_mode", "disable").Check(context.Background()); KindOf(err) != ErrTLS {
				t.Errorf("a server that requires secure transport: %v", err)
			}
		}
	})
}

func TestReplicaPreference(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("repl")
		e.exec("CREATE TABLE " + db + ".t (id INT PRIMARY KEY)")
		u, pw := e.scanUser(db)
		dead := "127.0.0.1:1"
		hosts := dead + "," + e.f.srv.Addr()
		try := func(pref string) (connector.CheckReport, error) {
			cfg := e.config(pw, e.settings(u, "databases", db, "hosts", hosts, "replica_preference", pref))
			return e.openCfg(cfg).Check(context.Background())
		}
		// A writable server: any works past a dead host, prefer-replica falls back,
		// replica and nothing else refuses.
		for _, pref := range []string{"any", "primary", "prefer-replica"} {
			rep, err := try(pref)
			if err != nil || rep.Properties["connected_host"] != e.f.srv.Addr() {
				t.Errorf("%s: %v %v", pref, err, rep.Properties["connected_host"])
			}
		}
		if _, err := try("replica"); KindOf(err) != ErrUnsuitable {
			t.Errorf("replica against a writable server: %v", err)
		}
		// The same server turned read-only is a replica.
		e.exec("SET GLOBAL read_only = ON")
		t.Cleanup(func() { _ = e.tryExec("SET GLOBAL read_only = OFF") })
		for _, pref := range []string{"any", "replica", "prefer-replica"} {
			rep, err := try(pref)
			if err != nil || !strings.HasPrefix(rep.Properties["replica"], "read-only server") && !strings.HasPrefix(rep.Properties["replica"], "unknown") {
				t.Errorf("%s on a read-only server: %v %v", pref, err, rep.Properties["replica"])
			}
		}
		if _, err := try("primary"); KindOf(err) != ErrUnsuitable {
			t.Errorf("primary against a read-only server: %v", err)
		}
		// Reads still work on a read-only server, and writes would not.
		s := e.open(u, pw, "databases", db)
		if rep, err := s.Check(context.Background()); err != nil || rep.Properties["server_read_only"] != "true" {
			t.Errorf("check on a read-only server: %v %v", err, rep.Properties)
		}
		_ = time.Second
	})
}
