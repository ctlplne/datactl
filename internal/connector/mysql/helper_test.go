//go:build connectors

package mysql

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	gomysql "github.com/go-sql-driver/mysql"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/connector/connectortest/servers"
	"github.com/ctlplne/datactl/internal/netx"
)

func TestMain(m *testing.M) { os.Exit(servers.Main(m)) }

var seq atomic.Int64

// family is one real server a test runs against.
type serverFam struct {
	kind string
	srv  *servers.Server
	root *sql.DB
	tls  string // tls_mode the tests use by default: require when the server offers TLS
}

var kinds = []string{KindMySQL, KindMariaDB}

// eachFamily runs a test against MySQL and MariaDB.
func eachFamily(t *testing.T, fn func(t *testing.T, e *env)) {
	t.Helper()
	for _, k := range kinds {
		t.Run(k, func(t *testing.T) { fn(t, newEnv(t, k)) })
	}
}

func startFamily(t testing.TB, kind string) *serverFam {
	t.Helper()
	srv := servers.Shared(t, servers.Spec{Kind: kind})
	cfg := gomysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr = srv.User, srv.Password, "tcp", srv.Addr()
	cfg.InterpolateParams = true
	cfg.MultiStatements = false
	cfg.Params = map[string]string{"sql_mode": "'NO_ENGINE_SUBSTITUTION'"}
	cfg.Timeout = 30 * time.Second
	c, err := gomysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	root := sql.OpenDB(c)
	root.SetMaxOpenConns(8)
	var have string
	if err := root.QueryRowContext(context.Background(), "SELECT @@version").Scan(&have); err != nil {
		t.Fatalf("the %s server at %s did not accept its root login: %v", kind, srv.Addr(), err)
	}
	f := &serverFam{kind: kind, srv: srv, root: root, tls: tlsRequire}
	var cipher, val string
	_ = root.QueryRowContext(context.Background(), "SHOW SESSION STATUS LIKE 'Ssl_cipher'").Scan(&cipher, &val)
	var haveSSL string
	if err := root.QueryRowContext(context.Background(), "SHOW VARIABLES LIKE 'have_ssl'").Scan(&cipher, &haveSSL); err == nil && !strings.EqualFold(haveSSL, "YES") {
		f.tls = tlsDisable
	}
	return f
}

var families = map[string]*serverFam{}

func familyFor(t testing.TB, kind string) *serverFam {
	t.Helper()
	if f, ok := families[kind]; ok {
		return f
	}
	f := startFamily(t, kind)
	families[kind] = f
	return f
}

// env is one test's view of a server: unique names and a root connection.
type env struct {
	t      testing.TB
	f      *serverFam
	prefix string
	users  []string
	dbs    []string
	used   map[string]int
	keep   map[string]bool // databases the cleanup must leave alone
}

func newEnv(t testing.TB, kind string) *env {
	t.Helper()
	f := familyFor(t, kind)
	e := &env{t: t, f: f, prefix: fmt.Sprintf("t%dn%d", os.Getpid()%10000, seq.Add(1))}
	t.Cleanup(e.cleanup)
	e.baseline()
	return e
}

func (e *env) cleanup() {
	ctx := context.Background()
	if e.keep != nil {
		e.dbs = slices.DeleteFunc(e.dbs, func(d string) bool { return e.keep[d] })
	}
	for _, u := range e.users {
		_, _ = e.f.root.ExecContext(ctx, "DROP USER IF EXISTS "+u)
		if e.f.kind == KindMariaDB {
			_, _ = e.f.root.ExecContext(ctx, "DROP ROLE IF EXISTS "+u)
		}
	}
	for _, d := range e.dbs {
		_, _ = e.f.root.ExecContext(ctx, "DROP DATABASE IF EXISTS "+quoteIdent(d))
	}
}

// baseline puts the server settings the tests change back to the server's
// defaults and fails if one cannot be restored, so that one test cannot change
// what the next one sees.
func (e *env) baseline() {
	e.t.Helper()
	ctx := context.Background()
	for _, q := range []string{"SET GLOBAL read_only = OFF", "SET GLOBAL local_infile = 0", "SET GLOBAL general_log = 0"} {
		_, _ = e.f.root.ExecContext(ctx, q)
	}
	if e.maria() {
		return
	}
	for _, q := range []string{"SET GLOBAL mandatory_roles = ''", "SET GLOBAL activate_all_roles_on_login = OFF", "SET GLOBAL require_secure_transport = OFF", "SET GLOBAL partial_revokes = OFF"} {
		_, _ = e.f.root.ExecContext(ctx, q)
	}
	var pr, all int
	var mandatory string
	if err := e.f.root.QueryRowContext(ctx, "SELECT @@global.partial_revokes, @@global.activate_all_roles_on_login, @@global.mandatory_roles").Scan(&pr, &all, &mandatory); err != nil {
		e.t.Fatal(err)
	}
	if pr != 0 || all != 0 || mandatory != "" {
		e.t.Fatalf("an earlier test left the server changed: partial_revokes=%d activate_all_roles_on_login=%d mandatory_roles=%q", pr, all, mandatory)
	}
}

func (e *env) kind() string { return e.f.kind }
func (e *env) maria() bool  { return e.f.kind == KindMariaDB }

func (e *env) exec(q string, args ...any) {
	e.t.Helper()
	if _, err := e.f.root.ExecContext(context.Background(), q, args...); err != nil {
		e.t.Fatalf("setup %.120q: %v", q, err)
	}
}

// tryExec runs a statement that may legitimately fail on one of the products.
func (e *env) tryExec(q string) error {
	_, err := e.f.root.ExecContext(context.Background(), q)
	return err
}

func (e *env) query1(q string, args ...any) string {
	e.t.Helper()
	var s sql.NullString
	if err := e.f.root.QueryRowContext(context.Background(), q, args...).Scan(&s); err != nil {
		e.t.Fatalf("query %.120q: %v", q, err)
	}
	if !s.Valid {
		return "<null>"
	}
	return s.String
}

// db creates a database with a unique name and returns it.
func (e *env) db(name string) string {
	n := e.prefix + "x" + name
	e.dbs = append(e.dbs, n)
	e.exec("CREATE DATABASE " + quoteIdent(n))
	return n
}

// dbNamed registers a database the test creates itself, for cleanup.
func (e *env) dbNamed(name string) string {
	e.dbs = append(e.dbs, name)
	return name
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// user creates an account with a random password and returns the name and
// the password. Statements run as root; grant is a list of GRANT statements
// with %u replaced by the quoted account.
func (e *env) user(name string, grants ...string) (user, password string) {
	e.t.Helper()
	user = e.prefix + "_" + name
	if e.used == nil {
		e.used = map[string]int{}
	}
	if e.used[name]++; e.used[name] > 1 {
		user += strconv.Itoa(e.used[name])
	}
	password = randHex(10)
	acct := "'" + user + "'@'%'"
	e.users = append(e.users, acct)
	e.exec("CREATE USER " + acct + " IDENTIFIED BY '" + password + "'")
	for _, g := range grants {
		e.exec(strings.ReplaceAll(g, "%u", acct))
	}
	return user, password
}

// settings returns connector settings for an account.
func (e *env) settings(user string, extra ...string) map[string]string {
	m := map[string]string{"hosts": e.f.srv.Addr(), "databases": "*", "user": user, "tls_mode": e.f.tls}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i]] = extra[i+1]
	}
	return m
}

func (e *env) config(password string, settings map[string]string) connector.Config {
	cfg := connector.Config{SourceID: "src_test", Settings: settings, Net: netx.NewPolicy(), ReadFile: connectortest.ReadFile,
		Secrets: func(context.Context, string) (string, error) { return password, nil }}
	rules, err := New(e.f.kind).Endpoints(cfg)
	if err != nil {
		e.t.Fatalf("endpoints: %v", err)
	}
	cfg.Net.Set(rules)
	return cfg
}

// open returns a session as an account.
func (e *env) open(user, password string, extra ...string) *session {
	e.t.Helper()
	return e.openCfg(e.config(password, e.settings(user, extra...)))
}

func (e *env) openCfg(cfg connector.Config) *session {
	e.t.Helper()
	sess, err := New(e.f.kind).Open(context.Background(), cfg)
	if err != nil {
		e.t.Fatalf("open: %v", err)
	}
	e.t.Cleanup(func() { sess.Close() })
	return sess.(*session)
}

// scanUser creates the usual least-privileged scanning account for databases.
func (e *env) scanUser(dbs ...string) (string, string) {
	grants := []string{}
	for _, d := range dbs {
		grants = append(grants, "GRANT SELECT, SHOW VIEW ON "+quoteIdent(d)+".* TO %u")
	}
	return e.user("scan", grants...)
}

func (e *env) discover(s connector.Session, scope connector.Scope) []connector.Object {
	e.t.Helper()
	return discoverAll(e.t, s, scope)
}

func discoverAll(t testing.TB, s connector.Session, scope connector.Scope) []connector.Object {
	t.Helper()
	var out []connector.Object
	err := s.Discover(context.Background(), scope, "", func(o connector.Object) error { out = append(out, o); return nil }, func(string) error { return nil })
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	return out
}

func byPath(objs []connector.Object) map[string]connector.Object {
	m := map[string]connector.Object{}
	for _, o := range objs {
		m[o.Kind+":"+o.Ref.Path] = o
	}
	return m
}

func mustGet(t testing.TB, objs map[string]connector.Object, key string) connector.Object {
	t.Helper()
	o, ok := objs[key]
	if !ok {
		keys := make([]string, 0, len(objs))
		for k := range objs {
			keys = append(keys, k)
		}
		t.Fatalf("object %q was not discovered; have %d objects: %.800v", key, len(objs), keys)
	}
	return o
}

func accessAll(t testing.TB, s connector.Session, scope connector.Scope) []connector.AccessFact {
	t.Helper()
	var out []connector.AccessFact
	if err := s.(connector.AccessReader).ReadAccess(context.Background(), scope, func(f connector.AccessFact) error { out = append(out, f); return nil }); err != nil {
		t.Fatalf("read access: %v", err)
	}
	return out
}

func readAll(t testing.TB, s connector.Session, ref connector.Ref, plan connector.ReadPlan) ([][]*string, connector.ReadStats, error) {
	t.Helper()
	var rows [][]*string
	stats, err := s.(connector.TableReader).ReadTable(context.Background(), ref, plan, func(r connector.Row) error { rows = append(rows, r.Values); return nil })
	return rows, stats, err
}

func str(p *string) string {
	if p == nil {
		return "<NULL>"
	}
	return *p
}

// ids runs a query that returns one integer per row through root.
func (e *env) ids(q string, args ...any) []int64 {
	e.t.Helper()
	rows, err := e.f.root.QueryContext(context.Background(), q, args...)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

// status reads global status counters through root.
func (e *env) status(names ...string) map[string]int64 {
	e.t.Helper()
	out := map[string]int64{}
	rows, err := e.f.root.QueryContext(context.Background(), "SHOW GLOBAL STATUS")
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			e.t.Fatal(err)
		}
		if want[k] || (len(names) == 0) {
			var n int64
			fmt.Sscanf(v, "%d", &n)
			out[k] = n
		}
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

// grantAccessReads lets an account read the access model.
func (e *env) grantAccessReads(user string) {
	e.t.Helper()
	acct := "'" + user + "'@'%'"
	for _, g := range accessGrantStatements(famOf(e.f.kind), acct) {
		e.exec(g)
	}
	if e.maria() {
		// Roles of other accounts and I_S.ROUTINES need no further grant here.
		return
	}
}

func famOf(kind string) family {
	if kind == KindMariaDB {
		return famMariaDB
	}
	return famMySQL
}

func nowMs() int64 { return time.Now().UnixMilli() }
