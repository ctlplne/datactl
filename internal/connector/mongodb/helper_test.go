//go:build connectors

package mongodb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/event"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/connector/connectortest/servers"
	"github.com/ctlplne/datactl/internal/netx"
)

func TestMain(m *testing.M) { os.Exit(servers.Main(m)) }

var seq atomic.Int64

// The tests share one server per process, started with the test commands that
// let a test make the server fail in ways a real fault does (failCommand).
var sharedSpec = servers.Spec{Kind: "mongodb", Memory: "2g", Args: []string{"--setParameter", "enableTestCommands=1"}}

// env is one test's view of the shared server: its own databases and accounts,
// all removed when the test ends.
type env struct {
	t       testing.TB
	srv     *servers.Server
	root    *mongo.Client
	prefix  string
	mu      sync.Mutex
	dbs     []string
	users   [][2]string // database, user
	roles   [][2]string
	counter int
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func connectRoot(t testing.TB, srv *servers.Server) *mongo.Client {
	t.Helper()
	o := options.Client().SetHosts([]string{srv.Addr()}).SetDirect(true).
		SetAuth(options.Credential{Username: srv.User, Password: srv.Password, AuthSource: "admin"}).SetServerSelectionTimeout(20 * time.Second)
	c, err := mongo.Connect(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Disconnect(context.Background()) })
	return c
}

func newEnv(t testing.TB) *env {
	t.Helper()
	srv := servers.Shared(t, sharedSpec)
	e := &env{t: t, srv: srv, root: connectRoot(t, srv), prefix: fmt.Sprintf("t%d_%s", seq.Add(1), randHex(3))}
	t.Cleanup(e.cleanup)
	return e
}

func (e *env) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.root.Database("admin").RunCommand(ctx, bson.D{{Key: "configureFailPoint", Value: "failCommand"}, {Key: "mode", Value: "off"}}).Err()
	for _, u := range e.users {
		_ = e.root.Database(u[0]).RunCommand(ctx, bson.D{{Key: "dropUser", Value: u[1]}}).Err()
	}
	for _, r := range e.roles {
		_ = e.root.Database(r[0]).RunCommand(ctx, bson.D{{Key: "dropRole", Value: r[1]}}).Err()
	}
	for _, d := range e.dbs {
		_ = e.root.Database(d).Drop(ctx)
	}
}

// db returns the name of a database of this test and removes it at the end.
func (e *env) db(name string) string {
	n := e.prefix + "_" + name
	e.mu.Lock()
	e.dbs = append(e.dbs, n)
	e.mu.Unlock()
	return n
}

// run runs a command as root and fails the test on an error.
func (e *env) run(db string, cmd bson.D) bson.Raw {
	e.t.Helper()
	raw, err := e.root.Database(db).RunCommand(context.Background(), cmd).Raw()
	if err != nil {
		e.t.Fatalf("%s: %v", cmd[0].Key, err)
	}
	return raw
}

func (e *env) insert(db, coll string, docs ...any) {
	e.t.Helper()
	if len(docs) == 0 {
		if err := e.root.Database(db).CreateCollection(context.Background(), coll); err != nil {
			e.t.Fatal(err)
		}
		return
	}
	for start := 0; start < len(docs); start += 5000 {
		if _, err := e.root.Database(db).Collection(coll).InsertMany(context.Background(), docs[start:min(start+5000, len(docs))]); err != nil {
			e.t.Fatal(err)
		}
	}
}

// scanRole creates the least-privilege role of the operator page, limited to
// the named databases (or every database when none is named), and a user that
// holds it. It returns the user name and password.
func (e *env) scanUser(dbs ...string) (string, string) {
	e.t.Helper()
	n := e.nextName()
	role := e.prefix + "_scan" + n
	var privs bson.A
	acts := bson.A{"find", "listCollections", "collStats"}
	if len(dbs) == 0 {
		privs = append(privs, bson.D{{Key: "resource", Value: bson.D{{Key: "db", Value: ""}, {Key: "collection", Value: ""}}}, {Key: "actions", Value: acts}})
	}
	for _, d := range dbs {
		privs = append(privs, bson.D{{Key: "resource", Value: bson.D{{Key: "db", Value: d}, {Key: "collection", Value: ""}}}, {Key: "actions", Value: acts}})
	}
	privs = append(privs,
		bson.D{{Key: "resource", Value: bson.D{{Key: "db", Value: ""}, {Key: "collection", Value: ""}}}, {Key: "actions", Value: bson.A{"viewRole"}}},
		bson.D{{Key: "resource", Value: bson.D{{Key: "cluster", Value: true}}}, {Key: "actions", Value: bson.A{"listDatabases", "serverStatus", "viewUser"}}})
	e.run("admin", bson.D{{Key: "createRole", Value: role}, {Key: "privileges", Value: privs}, {Key: "roles", Value: bson.A{}}})
	e.mu.Lock()
	e.roles = append(e.roles, [2]string{"admin", role})
	e.mu.Unlock()
	return e.user("admin", e.prefix+"_scanner"+n, bson.A{bson.D{{Key: "role", Value: role}, {Key: "db", Value: "admin"}}})
}

func (e *env) nextName() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.counter++
	return strconv.Itoa(e.counter)
}

func (e *env) user(db, name string, roles bson.A) (string, string) {
	e.t.Helper()
	pw := randHex(10)
	e.run(db, bson.D{{Key: "createUser", Value: name}, {Key: "pwd", Value: pw}, {Key: "roles", Value: roles}})
	e.mu.Lock()
	e.users = append(e.users, [2]string{db, name})
	e.mu.Unlock()
	return name, pw
}

// settings returns the configuration of a scan against the shared server.
func (e *env) settings(user string, extra ...string) map[string]string {
	m := map[string]string{"hosts": e.srv.Addr(), "user": user, "tls_mode": "disable", "databases": "*", "read_preference": "primary"}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i]] = extra[i+1]
	}
	return m
}

// open opens a session for a configuration with the egress policy of its
// endpoints, as the worker does.
func open(t testing.TB, settings map[string]string, password string, budget ...connector.Budget) connector.Session {
	t.Helper()
	s, _ := openObserved(t, settings, password, budget...)
	return s
}

func openObserved(t testing.TB, settings map[string]string, password string, budget ...connector.Budget) (connector.Session, *netLog) {
	t.Helper()
	cfg := connector.Config{SourceID: "src_test", Settings: settings, ReadFile: connectortest.ReadFile,
		Secrets: func(context.Context, string) (string, error) { return password, nil }}
	if len(budget) > 0 {
		cfg.Budget = budget[0]
	}
	rules, err := New().Endpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Net = netx.NewPolicy(rules...)
	log := &netLog{}
	cfg.Net.Observe(log.add)
	s, err := New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, log
}

// netLog records every connection attempt of a session.
type netLog struct {
	mu       sync.Mutex
	attempts []netx.Attempt
}

func (l *netLog) add(a netx.Attempt) { l.mu.Lock(); l.attempts = append(l.attempts, a); l.mu.Unlock() }
func (l *netLog) refused() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, a := range l.attempts {
		if !a.Allowed {
			out = append(out, a.Address)
		}
	}
	return out
}
func (l *netLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, a := range l.attempts {
		out = append(out, a.Address)
	}
	return out
}

// discoverAll returns every object of a scope, in the order emitted.
func discoverAll(t testing.TB, s connector.Session, scope connector.Scope) []connector.Object {
	t.Helper()
	var out []connector.Object
	if err := s.Discover(context.Background(), scope, "", func(o connector.Object) error { out = append(out, o); return nil }, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func find(objs []connector.Object, path string) *connector.Object {
	for i := range objs {
		if objs[i].Ref.Path == path {
			return &objs[i]
		}
	}
	return nil
}

func mustFind(t testing.TB, objs []connector.Object, path string) connector.Object {
	t.Helper()
	if o := find(objs, path); o != nil {
		return *o
	}
	var have []string
	for _, x := range objs {
		have = append(have, x.Ref.Path)
	}
	t.Fatalf("object %s was not discovered; have %v", path, have)
	return connector.Object{}
}

// readAll reads a collection with a plan and returns the rows keyed by the
// column names.
func readAll(t testing.TB, s connector.Session, o connector.Object, plan connector.ReadPlan) ([]map[string]string, connector.ReadStats) {
	t.Helper()
	rows, stats, err := tryRead(s, o, plan)
	if err != nil {
		t.Fatal(err)
	}
	return rows, stats
}

func tryRead(s connector.Session, o connector.Object, plan connector.ReadPlan) ([]map[string]string, connector.ReadStats, error) {
	names := make([]string, len(o.Columns))
	for i, c := range o.Columns {
		names[i] = c.Name
	}
	if plan.Columns == nil {
		plan.Columns = names
	}
	var rows []map[string]string
	stats, err := s.(connector.TableReader).ReadTable(context.Background(), o.Ref, plan, func(r connector.Row) error {
		m := map[string]string{}
		for i, v := range r.Values {
			if v != nil {
				m[names[i]] = *v
			}
		}
		rows = append(rows, m)
		return nil
	})
	return rows, stats, err
}

func port(t testing.TB, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

// wireRecorder collects the name of every command the driver sends.
type wireRecorder struct {
	mu    sync.Mutex
	names map[string]int
}

func (w *wireRecorder) monitor() *event.CommandMonitor {
	return &event.CommandMonitor{Started: func(_ context.Context, e *event.CommandStartedEvent) {
		w.mu.Lock()
		if w.names == nil {
			w.names = map[string]int{}
		}
		w.names[e.CommandName]++
		w.mu.Unlock()
	}}
}

var _ = strings.Contains

// noAuthServer starts a server that does not enforce access control.
func noAuthServer(t testing.TB) *servers.Server {
	t.Helper()
	return servers.Shared(t, servers.Spec{Kind: "mongodb", Memory: "1g", Args: []string{"--noauth"},
		Env: map[string]string{"MONGO_INITDB_ROOT_USERNAME": "", "MONGO_INITDB_ROOT_PASSWORD": ""}})
}

// connectBare connects without credentials.
func connectBare(t testing.TB, srv *servers.Server) *mongo.Client {
	t.Helper()
	c, err := mongo.Connect(options.Client().SetHosts([]string{srv.Addr()}).SetDirect(true).SetServerSelectionTimeout(20 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Disconnect(context.Background()) })
	return c
}

// failNext makes the server fail the next commands of the scanner with a
// failpoint (the server is started with test commands enabled). data is the
// failCommand configuration without failCommands and appName.
func (e *env) failNext(commands []string, times int, data bson.D) {
	e.t.Helper()
	d := bson.D{{Key: "failCommands", Value: commands}, {Key: "appName", Value: "datactl"}}
	d = append(d, data...)
	e.run("admin", bson.D{{Key: "configureFailPoint", Value: "failCommand"}, {Key: "mode", Value: bson.D{{Key: "times", Value: times}}}, {Key: "data", Value: d}})
}

func (e *env) failOff() {
	e.t.Helper()
	e.run("admin", bson.D{{Key: "configureFailPoint", Value: "failCommand"}, {Key: "mode", Value: "off"}})
}

// failedCommands counts commands that failed on the wire.
type failRecorder struct {
	mu     sync.Mutex
	failed int
}

func (f *failRecorder) monitor() *event.CommandMonitor {
	return &event.CommandMonitor{Failed: func(context.Context, *event.CommandFailedEvent) { f.mu.Lock(); f.failed++; f.mu.Unlock() }}
}

func (f *failRecorder) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.failed }

func sh(t testing.TB, name string, args ...string) (string, error) {
	t.Helper()
	return runCommand(name, args...)
}

// allowedWire is every command name a test may see on the wire: the
// connector's own plus the ones the driver adds for the handshake,
// authentication, cursors and sessions.
var allowedWire = map[string]bool{
	"hello": true, "isMaster": true, "ismaster": true, "ping": true, "buildInfo": true, "connectionStatus": true, "listDatabases": true,
	"listCollections": true, "usersInfo": true, "rolesInfo": true, "find": true, "aggregate": true, "serverStatus": true,
	"getMore": true, "killCursors": true, "endSessions": true, "saslStart": true, "saslContinue": true, "authenticate": true,
}
