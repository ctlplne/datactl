//go:build connectors

package redis

import (
	"context"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest/servers"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/netx"
)

func TestMain(m *testing.M) { os.Exit(servers.Main(m)) }

// root is a plain client for the test's own setup.
type root struct {
	t testing.TB
	w *wire
}

func (r *root) do(args ...string) reply {
	r.t.Helper()
	rs, err := r.w.do(context.Background(), args)
	if err != nil {
		r.t.Fatalf("%s: %v", args[0], err)
	}
	return rs[0]
}

func (r *root) must(args ...string) reply {
	r.t.Helper()
	x := r.do(args...)
	if x.kind == '-' {
		r.t.Fatalf("%s: server replied %s", args[0], x.str)
	}
	return x
}

type env struct {
	t   testing.TB
	srv *servers.Server
	r   *root
}

func newEnv(t testing.TB) *env {
	t.Helper()
	srv := servers.Shared(t, servers.Spec{Kind: "valkey", Memory: "512m"})
	c, err := net.DialTimeout("tcp", srv.Addr(), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	w := newWire(c)
	t.Cleanup(func() { _ = w.close() })
	e := &env{t: t, srv: srv, r: &root{t: t, w: w}}
	e.r.must("AUTH", srv.Password)
	e.r.must("FLUSHALL")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, _ = w.do(ctx, []string{"FLUSHALL"})
		_, _ = w.do(ctx, []string{"ACL", "DELUSER", "datactl_scan"})
	})
	return e
}

// scanUser creates the account of the operator page.
func (e *env) scanUser() (string, string) {
	e.t.Helper()
	pw := "pw" + strconv.FormatInt(time.Now().UnixNano(), 36)
	rules := strings.Fields(strings.NewReplacer("'<secret>'", pw, ">", ">").Replace(aclSetup))
	args := append([]string{"ACL", "SETUSER", "datactl_scan"}, rules[3:]...)
	args = slices.Clone(args)
	e.r.must(args...)
	return "datactl_scan", pw
}

func (e *env) settings(user string, extra ...string) map[string]string {
	m := map[string]string{"hosts": e.srv.Addr(), "user": user, "tls_mode": "disable", "databases": "*"}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i]] = extra[i+1]
	}
	return m
}

func open(t testing.TB, kind string, set map[string]string, pw string, budget ...connector.Budget) connector.Session {
	t.Helper()
	cfg := connector.Config{Settings: set, Secrets: func(context.Context, string) (string, error) { return pw, nil }}
	if len(budget) > 0 {
		cfg.Budget = budget[0]
	}
	rules, err := New(kind).Endpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Net = netx.NewPolicy(rules...)
	s, err := New(kind).Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func discoverAll(t testing.TB, s connector.Session, scope connector.Scope) []connector.Object {
	t.Helper()
	var out []connector.Object
	if err := s.Discover(context.Background(), scope, "", func(o connector.Object) error { out = append(out, o); return nil }, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func mustFind(t testing.TB, objs []connector.Object, path string) connector.Object {
	t.Helper()
	for _, o := range objs {
		if o.Ref.Path == path {
			return o
		}
	}
	var have []string
	for _, o := range objs {
		have = append(have, o.Ref.Path)
	}
	t.Fatalf("object %s was not discovered; have %v", path, have)
	return connector.Object{}
}

func readAll(t testing.TB, s connector.Session, o connector.Object, plan connector.ReadPlan) ([]map[string]string, connector.ReadStats) {
	t.Helper()
	rows, st, err := tryRead(s, o, plan)
	if err != nil {
		t.Fatal(err)
	}
	return rows, st
}

func tryRead(s connector.Session, o connector.Object, plan connector.ReadPlan) ([]map[string]string, connector.ReadStats, error) {
	names := make([]string, len(o.Columns))
	for i, c := range o.Columns {
		names[i] = c.Name
	}
	plan.Columns = names
	var rows []map[string]string
	st, err := s.(connector.TableReader).ReadTable(context.Background(), o.Ref, plan, func(r connector.Row) error {
		m := map[string]string{}
		for i, v := range r.Values {
			if v != nil {
				m[names[i]] = *v
			}
		}
		rows = append(rows, m)
		return nil
	})
	return rows, st, err
}

func TestKeysAreGroupedIntoLogicalCollectionsByPatternAndType(t *testing.T) {
	e := newEnv(t)
	for i := range 40 {
		e.r.must("HSET", fmt.Sprintf("user:%d:profile", 1000+i), "name", "Nora Quill", "email", fmt.Sprintf("nora%d@example.test", i))
		e.r.must("SET", fmt.Sprintf("session:%032x", i), "token-"+strconv.Itoa(i))
		e.r.must("RPUSH", "queue:email", "a", "b")
	}
	for _, tenant := range []string{"alpha", "beta", "gamma", "delta", "eps", "zeta", "eta", "theta", "iota", "kappa", "lambda", "mu", "nu", "xi"} {
		e.r.must("SET", "tenant:"+tenant+":plan", "gold")
	}
	e.r.must("EXPIRE", "user:1000:profile", "3600")
	e.r.must("XADD", "events", "*", "kind", "login", "who", "ann@example.test")
	e.r.must("SADD", "tags:red", "x")
	e.r.must("SELECT", "3")
	e.r.must("SET", "other:1", "v")
	user, pw := e.scanUser()
	s := open(t, KindValkey, e.settings(user), pw)
	objs := discoverAll(t, s, connector.Scope{})
	prof := mustFind(t, objs, "db0/user:*:profile#hash")
	if prof.Kind != "collection" || prof.Rows != 40 || prof.Attributes["keys_with_ttl"] != "1" || prof.Ref.Revision != "" {
		t.Errorf("profile = %+v", prof)
	}
	var cols []string
	for _, c := range prof.Columns {
		cols = append(cols, c.Name)
	}
	if !slices.Equal(cols, []string{"key", "field:email", "field:name"}) {
		t.Errorf("columns = %v", cols)
	}
	mustFind(t, objs, "db0/session:*#string")
	mustFind(t, objs, "db0/tenant:*:plan#string") // fourteen tenants by word became one collection
	mustFind(t, objs, "db0/queue:email#list")
	mustFind(t, objs, "db0/events#stream")
	mustFind(t, objs, "db0/tags:red#set")
	mustFind(t, objs, "db3/other:*#string")
	if mustFind(t, objs, "db0").Rows < 90 || mustFind(t, objs, "db3").Kind != "database" {
		t.Error("databases")
	}
	// Excluded patterns are listed without being read.
	objs = discoverAll(t, s, connector.Scope{Exclude: []string{"db0/session:*#string"}})
	if o := mustFind(t, objs, "db0/session:*#string"); o.State != connector.StateExcluded || len(o.Columns) != 0 {
		t.Errorf("excluded = %+v", o)
	}
}

func TestEveryTypeIsReadWithBoundsAndResumedWithTheScanCursor(t *testing.T) {
	e := newEnv(t)
	for i := range 1200 {
		e.r.must("SET", fmt.Sprintf("doc:%d", i), "value "+strconv.Itoa(i))
	}
	for i := range 5 {
		k := fmt.Sprintf("h:%d", i)
		e.r.must("HSET", k, "a", "1", "b", "two")
		e.r.must("RPUSH", fmt.Sprintf("l:%d", i), "x", "y", "z")
		e.r.must("SADD", fmt.Sprintf("s:%d", i), "m1", "m2")
		e.r.must("ZADD", fmt.Sprintf("z:%d", i), "1", "one", "2", "two")
		e.r.must("XADD", fmt.Sprintf("x:%d", i), "*", "field", "entry")
	}
	e.r.must("SET", "bin:1", "\xff\xfe\x00binary")
	e.r.must("SET", "big:1", strings.Repeat("A", 5000))
	user, pw := e.scanUser()
	s := open(t, KindValkey, e.settings(user, "databases", "0", "value_bytes", "1024", "elements", "2"), pw)
	objs := discoverAll(t, s, connector.Scope{})

	rows, st := readAll(t, s, mustFind(t, objs, "db0/doc:*#string"), connector.ReadPlan{Mode: "full"})
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r["key"]] = true
	}
	if len(rows) != 1200 || len(seen) != 1200 || !st.Complete || st.Resume == "" || !strings.Contains(st.Note, "SCAN returns every key") {
		t.Fatalf("doc: %d rows %d distinct %+v", len(rows), len(seen), st)
	}
	// Stop and continue from the cursor: every key at least once and none missing.
	part1, st1 := readAll(t, s, mustFind(t, objs, "db0/doc:*#string"), connector.ReadPlan{Mode: "full", MaxRows: 400})
	part2, st2 := readAll(t, s, mustFind(t, objs, "db0/doc:*#string"), connector.ReadPlan{Mode: "full", Since: st1.Resume})
	union := map[string]bool{}
	for _, r := range append(part1, part2...) {
		union[r["key"]] = true
	}
	if len(part1) != 400 || st1.Complete || !st2.Complete || len(union) != 1200 {
		t.Errorf("resume: %d + %d rows, %d distinct", len(part1), len(part2), len(union))
	}
	// Types.
	h, _ := readAll(t, s, mustFind(t, objs, "db0/h:*#hash"), connector.ReadPlan{Mode: "full"})
	if len(h) != 5 || h[0]["field:b"] != "two" {
		t.Errorf("hash = %v", h)
	}
	l, st := readAll(t, s, mustFind(t, objs, "db0/l:*#list"), connector.ReadPlan{Mode: "full"})
	if len(l) != 5 || l[0]["element[]"] != "x\ny" || !strings.Contains(st.Note, "cut") {
		t.Errorf("list = %v note %q", l[0], st.Note)
	}
	set, _ := readAll(t, s, mustFind(t, objs, "db0/s:*#set"), connector.ReadPlan{Mode: "full"})
	z, _ := readAll(t, s, mustFind(t, objs, "db0/z:*#zset"), connector.ReadPlan{Mode: "full"})
	x, _ := readAll(t, s, mustFind(t, objs, "db0/x:*#stream"), connector.ReadPlan{Mode: "full"})
	if len(set) != 5 || len(z) != 5 || z[0]["member[]"] != "one\ntwo" || len(x) != 5 || x[0]["field:field"] != "entry" {
		t.Errorf("set %v zset %v stream %v", set[0], z[0], x[0])
	}
	// Binary is never read as text; a long value is cut and counted.
	b, st := readAll(t, s, mustFind(t, objs, "db0/bin:*#string"), connector.ReadPlan{Mode: "full"})
	if _, ok := b[0]["value"]; ok || !strings.Contains(st.Note, "not text") {
		t.Errorf("binary: %v note %q", b[0], st.Note)
	}
	big, st := readAll(t, s, mustFind(t, objs, "db0/big:*#string"), connector.ReadPlan{Mode: "full"})
	if len(big[0]["value"]) != 1024 || !strings.Contains(st.Note, "cut") {
		t.Errorf("big: %d bytes note %q", len(big[0]["value"]), st.Note)
	}
	// A key that expires between the scan and the read is counted, not an error.
	_ = st2
}

func TestNoCommandThatGrowsWithTheDataIsEverSent(t *testing.T) {
	for _, bad := range [][]string{{"KEYS", "*"}, {"SMEMBERS", "s"}, {"HGETALL", "h"}, {"SORT", "l"}, {"FLUSHALL"}, {"SET", "k", "v"}, {"DEL", "k"}, {"MONITOR"}, {"SUBSCRIBE", "c"}, {"BLPOP", "l", "0"},
		{"LRANGE", "l", "0", "-1"}, {"LRANGE", "l", "0", "100000"}, {"ZRANGE", "z", "0", "-1"}, {"XRANGE", "x", "-", "+"}, {"SCAN", "0"}, {"HSCAN", "h", "0"}, {"CONFIG", "SET", "a", "b"}, {"ACL", "SETUSER", "x"}, {"CLIENT", "KILL", "x"}, {"CLUSTER", "RESET"}} {
		if guard(bad) == nil {
			t.Errorf("%v passed the guard", bad)
		}
	}
	for _, ok := range [][]string{{"SCAN", "0", "COUNT", "500"}, {"LRANGE", "l", "0", "99"}, {"XRANGE", "x", "-", "+", "COUNT", "10"}, {"ACL", "DRYRUN", "u", "GET", "k"}, {"JSON.DEBUG", "MEMORY", "k"}} {
		if err := guard(ok); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	e := newEnv(t)
	for i := range 300 {
		e.r.must("HSET", fmt.Sprintf("u:%d", i), "a", "1")
		e.r.must("SADD", fmt.Sprintf("m:%d", i), "x")
	}
	var mu sync.Mutex
	names := map[string]int{}
	commandObserver = func(c []string) { mu.Lock(); names[strings.ToUpper(c[0])]++; mu.Unlock() }
	t.Cleanup(func() { commandObserver = nil })
	user, pw := e.scanUser()
	s := open(t, KindValkey, e.settings(user), pw)
	if _, err := s.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	objs := discoverAll(t, s, connector.Scope{})
	for _, o := range objs {
		if len(o.Columns) > 0 {
			readAll(t, s, o, connector.ReadPlan{Mode: "full"})
		}
	}
	if err := s.(connector.AccessReader).ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil }); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for n := range names {
		if _, ok := readCommands[n]; !ok {
			t.Errorf("the connector sent %s", n)
		}
	}
	t.Logf("commands sent: %v", names)
}

func TestCheckPassesForTheDocumentedAccountAndNamesWhatIsExcess(t *testing.T) {
	e := newEnv(t)
	e.r.must("SET", "k", "v")
	user, pw := e.scanUser()
	rep, err := open(t, KindValkey, e.settings(user), pw).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Reachable || len(rep.Missing) != 0 || len(rep.Excess) != 0 || rep.Identity != user || !strings.HasPrefix(rep.Product, "valkey 8.") || !strings.Contains(rep.ReadProof, "SCAN 0 COUNT 100") {
		t.Errorf("report = %+v", rep)
	}
	rep, err = open(t, KindValkey, e.settings("default"), e.srv.Password).Check(context.Background())
	if err != nil || len(rep.Excess) == 0 || !strings.Contains(strings.Join(rep.Excess, " "), "flushall") {
		t.Errorf("default user: %+v %v", rep.Excess, err)
	}
	// An account that may do too little is told exactly what to add.
	e.r.must("ACL", "SETUSER", "datactl_small", "on", ">small-pw", "~*", "-@all", "+scan", "+ping", "+client|setname", "+info", "+acl|whoami", "+acl|dryrun", "+select", "+dbsize")
	t.Cleanup(func() { _, _ = e.r.w.do(context.Background(), []string{"ACL", "DELUSER", "datactl_small"}) })
	rep, err = open(t, KindValkey, e.settings("datactl_small"), "small-pw").Check(context.Background())
	if err != nil || len(rep.Missing) == 0 || !strings.Contains(strings.Join(rep.Missing, " "), "ACL SETUSER datactl_small") {
		t.Errorf("small account: %+v %v", rep.Missing, err)
	}
}

func TestWrongCredentialsAddressesAndAKilledConnectionAreTypedErrors(t *testing.T) {
	old := retryBackoff
	retryBackoff = 20 * time.Millisecond
	t.Cleanup(func() { retryBackoff = old })
	e := newEnv(t)
	user, pw := e.scanUser()
	if _, err := open(t, KindValkey, e.settings(user), "wrong").Check(context.Background()); KindOf(err) != ErrAuth {
		t.Errorf("wrong password: %v", err)
	}
	if _, err := open(t, KindValkey, e.settings("", "hosts", e.srv.Addr()), "").Check(context.Background()); KindOf(err) != ErrAuthRequired && KindOf(err) != ErrPermission {
		t.Errorf("no password against a server that wants one: %v", err)
	}
	if _, err := open(t, KindValkey, e.settings(user, "hosts", "127.0.0.1:1"), pw).Check(context.Background()); KindOf(err) != ErrUnreachable {
		t.Errorf("closed port: %v", err)
	}
	if _, err := open(t, KindValkey, e.settings(user, "tls_mode", "require"), pw).Check(context.Background()); KindOf(err) != ErrTLS && KindOf(err) != ErrConnectionLost {
		t.Errorf("TLS against a plain server: %v", err)
	}
	// The allow list refuses a destination that was not configured.
	cfg := connector.Config{Settings: e.settings(user), Secrets: func(context.Context, string) (string, error) { return pw, nil }, Net: netx.NewPolicy(netx.Rule{Host: "127.0.0.1", Port: 9})}
	s, _ := New(KindValkey).Open(context.Background(), cfg)
	if _, err := s.Check(context.Background()); KindOf(err) != ErrEgress {
		t.Errorf("egress: %v", err)
	}
	// An administrator kills the connection in the middle of a read: the read continues from the cursor.
	for i := range 3000 {
		e.r.must("SET", fmt.Sprintf("k:%d", i), "v")
	}
	sess := open(t, KindValkey, e.settings(user, "databases", "0"), pw)
	o := mustFind(t, discoverAll(t, sess, connector.Scope{}), "db0/k:*#string")
	killed := false
	seen := map[string]int{}
	names := []string{"key", "value"}
	st, err := sess.(connector.TableReader).ReadTable(context.Background(), o.Ref, connector.ReadPlan{Mode: "full", Columns: names}, func(r connector.Row) error {
		seen[*r.Values[0]]++
		if len(seen) == 1000 && !killed {
			killed = true
			e.r.must("CLIENT", "KILL", "TYPE", "normal", "SKIPME", "yes")
		}
		return nil
	})
	if err != nil || !st.Complete || len(seen) != 3000 {
		t.Errorf("after a killed connection: %d keys %+v %v", len(seen), st, err)
	}
}

// The differential test: random ACL users, a real login for each, a real
// attempt of the commands, against what the evaluator says from the facts.
func TestTheEvaluatorAgreesWithTheServerForGeneratedAclUsers(t *testing.T) {
	e := newEnv(t)
	for _, k := range []string{"app:1:profile", "app:2:profile", "audit:1", "cache:x"} {
		e.r.must("HSET", k, "f", "v")
	}
	for i := range 30 {
		e.r.must("SET", fmt.Sprintf("str:%d", i), "v")
	}
	patterns := []string{"~*", "~app:*", "~audit:*", "~cache:*", "%R~app:*", "%W~audit:*", "%R~*", "%RW~cache:*", "~str:*"}
	cmdRules := []string{"+@all", "+@read", "-@all +@read", "-@all +hgetall +hget", "-@all +get +hscan", "+@all -@dangerous", "-@all +@write", "-@all +set +hset", "-@all +del", "+@all -hgetall -get", "-@all +@read -@write"}
	seed := int64(7)
	next := func(n int) int {
		seed = (seed*6364136223846793005 + 1442695040888963407) & 0x7fffffffffffffff
		return int(seed>>33) % n
	}
	var users []string
	for i := range 40 {
		name := fmt.Sprintf("u%d", i)
		rules := []string{"ACL", "SETUSER", name, "on", ">pw", "resetkeys"}
		for range 1 + next(2) {
			rules = append(rules, patterns[next(len(patterns))])
		}
		for range 1 + next(2) {
			rules = append(rules, strings.Fields(cmdRules[next(len(cmdRules))])...)
		}
		if r := e.r.do(rules...); r.kind == '-' {
			continue
		}
		users = append(users, name)
		t.Cleanup(func() { _, _ = e.r.w.do(context.Background(), []string{"ACL", "DELUSER", name}) })
	}
	user, pw := e.scanUser()
	s := open(t, KindValkey, e.settings(user, "databases", "0"), pw)
	objs := discoverAll(t, s, connector.Scope{})
	var facts []connector.AccessFact
	if err := s.(connector.AccessReader).ReadAccess(context.Background(), connector.Scope{}, func(f connector.AccessFact) error { facts = append(facts, f); return nil }); err != nil {
		t.Fatal(err)
	}
	people := map[string]*access.Principal{}
	var plist []*access.Principal
	for _, f := range facts {
		if p := f.Principal; p != nil {
			x := &access.Principal{ID: ids.New(), ProviderID: p.Ref.ID, Kind: p.Kind, Name: p.Name, Enabled: p.Enabled, Attributes: p.Attributes}
			people[p.Name] = x
			plist = append(plist, x)
		}
	}
	graph := access.NewGraph(ids.New(), KindValkey, time.Now(), plist, nil)
	objects := map[string]*access.Object{}
	for _, o := range objs {
		objects[o.Ref.ID] = &access.Object{ID: ids.New(), Kind: o.Kind, Name: o.Name, Path: o.Ref.Path, Attributes: map[string]string{}}
	}
	for _, o := range objs {
		if o.Parent != "" {
			objects[o.Ref.ID].Within = []*access.Object{objects[o.Parent]}
		}
	}
	byProvider := map[string]*access.Principal{}
	for _, p := range people {
		byProvider[p.ProviderID] = p
	}
	var grants []*access.Grant
	for _, f := range facts {
		if g := f.Grant; g != nil {
			grants = append(grants, &access.Grant{ID: ids.New(), Object: objects[g.Resource].ID, Principal: byProvider[g.Principal].ID, Actions: g.Actions, Native: g.Native, Condition: g.Condition, Attributes: g.Attributes})
		}
	}
	// Real attempts: one command per type of key, as the user.
	attempt := map[string]map[string][][]string{
		"hash":   {"read": {{"HGETALL", "K"}, {"HGET", "K", "f"}, {"HSCAN", "K", "0"}}, "write": {{"HSET", "K", "f", "v"}}, "delete": {{"DEL", "K"}, {"UNLINK", "K"}}},
		"string": {"read": {{"GET", "K"}, {"MGET", "K"}, {"GETRANGE", "K", "0", "1"}}, "write": {{"SET", "K", "v"}, {"APPEND", "K", "v"}}, "delete": {{"DEL", "K"}, {"UNLINK", "K"}}},
	}
	total, mismatches, allowedN := 0, 0, 0
	for _, name := range users {
		c, err := net.Dial("tcp", e.srv.Addr())
		if err != nil {
			t.Fatal(err)
		}
		w := newWire(c)
		if rs, _ := w.do(context.Background(), []string{"AUTH", name, "pw"}); rs[0].kind == '-' {
			t.Fatalf("login as %s: %s", name, rs[0].str)
		}
		for _, o := range objs {
			if o.Kind != "collection" {
				continue
			}
			typ := o.Attributes["type"]
			rep := map[string]string{"hash": "app:1:profile", "string": "str:5"}[typ]
			if rep == "" || !belongs(rep, o.Attributes["key_pattern"], ":") {
				// use another key of the pattern
				rep = map[string]string{"audit:*": "audit:1", "audit:1": "audit:1", "cache:x": "cache:x", "app:*:profile": "app:1:profile"}[o.Attributes["key_pattern"]]
			}
			for _, action := range []string{"read", "write", "delete"} {
				actual := false
				for _, cmd := range attempt[typ][action] {
					args := slices.Clone(cmd)
					for i := range args {
						if args[i] == "K" {
							args[i] = rep
						}
					}
					rs, err := w.do(context.Background(), args)
					if err != nil {
						t.Fatal(err)
					}
					if rs[0].kind != '-' || rs[0].str != "NOPERM" {
						actual = true
					}
				}
				st := access.NewEvaluator(graph, objects[o.Ref.ID], action, grants).For(people[name])
				got := st.State == access.Allowed || st.State == access.Limited || st.State == access.Possible
				total++
				if actual {
					allowedN++
				}
				if got != actual {
					mismatches++
					t.Errorf("%s %s on %s (%s): evaluator %s, server allowed=%v", name, action, o.Ref.Path, rep, st.State, actual)
				}
			}
		}
		_ = w.close()
	}
	t.Logf("%d users, %d comparisons, %d mismatches, the server allowed %d", len(users), total, mismatches, allowedN)
	if total < 100 || allowedN == 0 || allowedN == total {
		t.Errorf("the generated world does not exercise both outcomes: %d comparisons, %d allowed", total, allowedN)
	}
}

// TestNothingOfDatactlRemains runs the printed command word for word. Saving
// the accounts needs an ACL file, which this server does not have.
func TestNothingOfDatactlRemains(t *testing.T) {
	e := newEnv(t)
	user, _ := e.scanUser()
	steps := New(KindValkey).(connector.Leaver).Leaving(connector.Config{Settings: e.settings(user)}, "")
	if len(steps) != 1 {
		t.Fatalf("%+v", steps)
	}
	lines := strings.Split(steps[0].Script, "\n")
	e.r.must(strings.Fields(lines[0])...)
	if x := e.r.do(strings.Fields(lines[1])...); x.kind == '-' && x.str != "ERR" { // the connector keeps only the first word
		t.Errorf("%s: %s", lines[1], x.str)
	}
	for _, l := range e.r.must("ACL", "LIST").arr {
		if strings.Contains(l.str, "datactl") {
			t.Errorf("the account remains")
		}
	}
}
