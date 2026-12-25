//go:build connectors

package mongodb

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest/servers"
	"github.com/ctlplne/datactl/internal/netx"
)

// fast shortens the waits so that a failing server is given up on in seconds.
func fast(t *testing.T) {
	t.Helper()
	a, b, c, d := maxAttempts, retryBackoff, retryBackoffMax, selectionTimeout
	maxAttempts, retryBackoff, retryBackoffMax, selectionTimeout = 4, 50*time.Millisecond, 200*time.Millisecond, 2*time.Second
	t.Cleanup(func() { maxAttempts, retryBackoff, retryBackoffMax, selectionTimeout = a, b, c, d })
}

// readWithEvents reads a collection of 3000 documents and runs at(n) when the
// n-th row is delivered. It returns how often each document was read.
func readWithEvents(t *testing.T, s connector.Session, o connector.Object, plan connector.ReadPlan, at map[int]func()) (map[string]int, connector.ReadStats, error) {
	t.Helper()
	seen := map[string]int{}
	n := 0
	col := slicesIndex(o.Columns, "n")
	for _, c := range o.Columns {
		plan.Columns = append(plan.Columns, c.Name)
	}
	stats, err := s.(connector.TableReader).ReadTable(context.Background(), o.Ref, plan, func(r connector.Row) error {
		n++
		if r.Values[col] != nil {
			seen[*r.Values[col]]++
		}
		if f := at[n]; f != nil {
			f()
		}
		return nil
	})
	return seen, stats, err
}

func slicesIndex(cols []connector.Column, name string) int {
	for i, c := range cols {
		if c.Name == name {
			return i
		}
	}
	panic("no column " + name)
}

func exactlyOnce(t *testing.T, seen map[string]int, total int) {
	t.Helper()
	if len(seen) != total {
		t.Errorf("%d distinct documents were read, want %d", len(seen), total)
	}
	for k, c := range seen {
		if c != 1 {
			t.Fatalf("document %s was read %d times", k, c)
		}
	}
}

func bigCollection(t *testing.T, e *env, total int) (connector.Session, connector.Object) {
	app := e.db("app")
	e.insert(app, "c", mixedKeyDocs(total)...)
	return scanner(t, e, app, "c")
}

func TestADroppedConnectionInTheMiddleOfAReadIsRetriedFromTheLastKey(t *testing.T) {
	fast(t)
	e := newEnv(t)
	s, o := bigCollection(t, e, 3000)
	fr := &failRecorder{}
	testMonitor = fr.monitor()
	t.Cleanup(func() { testMonitor = nil })
	s2, o2 := scanner(t, e, strings.Split(o.Ref.Path, "/")[0], "c")
	_ = s
	var retried []string
	retryObserver = func(n int, err error) { retried = append(retried, fmt.Sprintf("%d:%s", n, KindOf(err))) }
	t.Cleanup(func() { retryObserver = nil })
	seen, st, err := readWithEvents(t, s2, o2, connector.ReadPlan{Mode: "full"}, map[int]func(){
		1500: func() { e.failNext([]string{"find"}, 1, bson.D{{Key: "closeConnection", Value: true}}) },
	})
	if err != nil || !st.Complete {
		t.Fatalf("stats %+v err %v", st, err)
	}
	exactlyOnce(t, seen, 3000)
	if fr.count() == 0 || len(retried) == 0 {
		t.Errorf("the fault was never injected or never retried (%d failed, retries %v)", fr.count(), retried)
	}
	t.Logf("retries: %v", retried)
}

func TestAPrimaryStepDownAndAThrottleAreRetriedAndAKillIsReportedWithAToken(t *testing.T) {
	fast(t)
	e := newEnv(t)
	s, o := bigCollection(t, e, 3000)
	retryObserver = func(n int, err error) { t.Logf("retry %d after %s", n, KindOf(err)) }
	t.Cleanup(func() { retryObserver = nil })
	for _, c := range []struct {
		name string
		data bson.D
	}{
		{"step down", bson.D{{Key: "errorCode", Value: 189}, {Key: "errorLabels", Value: bson.A{"RetryableWriteError"}}}},
		{"shutdown in progress", bson.D{{Key: "errorCode", Value: 91}}},
		{"overloaded", bson.D{{Key: "errorCode", Value: 462}, {Key: "errorLabels", Value: bson.A{"SystemOverloadedError", "RetryableError"}}}},
	} {
		seen, st, err := readWithEvents(t, s, o, connector.ReadPlan{Mode: "full"}, map[int]func(){1200: func() { e.failNext([]string{"find"}, 2, c.data) }})
		if err != nil || !st.Complete {
			t.Fatalf("%s: stats %+v err %v", c.name, st, err)
		}
		exactlyOnce(t, seen, 3000)
	}
	// A persistent overload is reported as such, with the position to continue from.
	_, st, err := readWithEvents(t, s, o, connector.ReadPlan{Mode: "full"}, map[int]func(){1200: func() {
		e.failNext([]string{"find"}, 100, bson.D{{Key: "errorCode", Value: 462}, {Key: "errorLabels", Value: bson.A{"SystemOverloadedError"}}})
	}})
	if KindOf(err) != ErrThrottled || st.Resume == "" {
		t.Errorf("throttled: err %v resume %q", err, st.Resume)
	}
	e.failOff()
	// An operation that an administrator kills is not retried; the token resumes it.
	first, st, err := readWithEvents(t, s, o, connector.ReadPlan{Mode: "full"}, map[int]func(){1200: func() { e.failNext([]string{"find"}, 1, bson.D{{Key: "errorCode", Value: 11601}}) }})
	if KindOf(err) != ErrQueryKilled || st.Resume == "" || st.Complete {
		t.Fatalf("killed: err %v stats %+v", err, st)
	}
	rest, st2, err := readWithEvents(t, s, o, connector.ReadPlan{Mode: "full", Since: st.Resume}, nil)
	if err != nil || !st2.Complete {
		t.Fatalf("resume: %+v %v", st2, err)
	}
	for k, c := range rest {
		first[k] += c
	}
	exactlyOnce(t, first, 3000)
}

func TestATimeoutIsATypedErrorAndNotARetry(t *testing.T) {
	fast(t)
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "c", mixedKeyDocs(100)...)
	user, pw := e.scanUser(app)
	// The server stalls every find for longer than the statement timeout.
	s := open(t, e.settings(user, "databases", app), pw, connector.Budget{StatementTimeout: 1500 * time.Millisecond})
	o := mustFind(t, discoverAll(t, s, connector.Scope{}), app+"/c")
	e.failNext([]string{"find"}, 1, bson.D{{Key: "blockConnection", Value: true}, {Key: "blockTimeMS", Value: 6000}})
	start := time.Now()
	_, _, err := tryRead(s, o, connector.ReadPlan{Mode: "full"})
	if KindOf(err) != ErrTimeout || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the read took %s to give up", d)
	}
	e.failOff()
	// maxTimeMS expiring on the server is the same typed error.
	e.failNext([]string{"find"}, 1, bson.D{{Key: "errorCode", Value: 50}})
	if _, _, err := tryRead(s, o, connector.ReadPlan{Mode: "full"}); KindOf(err) != ErrTimeout {
		t.Errorf("maxTimeMS: %v", err)
	}
}

func TestAPrivilegeRevokedInTheMiddleOfAReadStopsItWithAnActionableError(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "c", mixedKeyDocs(3000)...)
	user, pw := e.scanUser(app)
	role := e.prefix + "_scan" + "1"
	s := open(t, e.settings(user, "databases", app), pw)
	o := mustFind(t, discoverAll(t, s, connector.Scope{}), app+"/c")
	revoke := bson.D{{Key: "resource", Value: bson.D{{Key: "db", Value: app}, {Key: "collection", Value: ""}}}, {Key: "actions", Value: bson.A{"find"}}}
	seen, st, err := readWithEvents(t, s, o, connector.ReadPlan{Mode: "full"}, map[int]func(){1200: func() {
		e.run("admin", bson.D{{Key: "revokePrivilegesFromRole", Value: role}, {Key: "privileges", Value: bson.A{revoke}}})
	}})
	if KindOf(err) != ErrPermission || !errors.Is(err, connector.ErrDenied) || st.Resume == "" || st.Complete {
		t.Fatalf("err %v stats %+v", err, st)
	}
	if len(seen) < 1000 || len(seen) >= 3000 {
		t.Errorf("%d documents were read before the revocation took effect", len(seen))
	}
	// A discovery now reports the collection as denied, not as gone.
	if got := mustFind(t, discoverAll(t, s, connector.Scope{}), app+"/c"); got.State != connector.StateDenied || got.Ref.ID != o.Ref.ID {
		t.Errorf("after the revocation: %+v", got)
	}
	e.run("admin", bson.D{{Key: "grantPrivilegesToRole", Value: role}, {Key: "privileges", Value: bson.A{revoke}}})
	rest, st2, err := readWithEvents(t, s, o, connector.ReadPlan{Mode: "full", Since: st.Resume}, nil)
	if err != nil || !st2.Complete {
		t.Fatalf("after the grant: %+v %v", st2, err)
	}
	for k, c := range rest {
		seen[k] += c
	}
	exactlyOnce(t, seen, 3000)
}

func TestWrongCredentialsAndAddressesAreTypedErrors(t *testing.T) {
	fast(t)
	e := newEnv(t)
	user, pw := e.scanUser()
	check := func(set map[string]string, password string) error {
		s := open(t, set, password)
		_, err := s.Check(context.Background())
		return err
	}
	if err := check(e.settings(user), "wrong-"+pw); KindOf(err) != ErrAuth || !errors.Is(err, connector.ErrDenied) || strings.Contains(err.Error(), pw) {
		t.Errorf("wrong password: %v", err)
	}
	if err := check(e.settings("no-such-user"), pw); KindOf(err) != ErrAuth {
		t.Errorf("unknown user: %v", err)
	}
	if err := check(e.settings(user, "auth_source", "somewhere"), pw); KindOf(err) != ErrAuth {
		t.Errorf("wrong authentication database: %v", err)
	}
	if err := check(e.settings(user, "auth_mechanism", "SCRAM-SHA-1"), pw); err != nil && KindOf(err) != ErrAuth {
		t.Errorf("SCRAM-SHA-1: %v", err)
	}
	closed := e.settings(user, "hosts", "127.0.0.1:1")
	if err := check(closed, pw); KindOf(err) != ErrUnreachable && KindOf(err) != ErrNoMember {
		t.Errorf("closed port: %v", err)
	}
	// Asking for TLS from a server without it, and a replica set name the server does not have.
	if err := check(e.settings(user, "tls_mode", "require"), pw); KindOf(err) != ErrTLS && KindOf(err) != ErrConnectionLost && KindOf(err) != ErrNoMember {
		t.Errorf("TLS against a plain server: %v", err)
	}
	if err := check(e.settings(user, "replica_set", "nosuchset"), pw); KindOf(err) != ErrReplicaSet && KindOf(err) != ErrNoMember {
		t.Errorf("wrong replica set name: %v", err)
	}
}

func TestADestinationThatIsNotOnTheAllowListIsRefusedAndRecorded(t *testing.T) {
	fast(t)
	e := newEnv(t)
	user, pw := e.scanUser()
	cfg := connector.Config{Settings: e.settings(user), Secrets: func(context.Context, string) (string, error) { return pw, nil }}
	// The policy allows a different port than the one configured.
	cfg.Net = netx.NewPolicy(netx.Rule{Host: "127.0.0.1", Port: 9, Purpose: "elsewhere"})
	var mu sync.Mutex
	var refused []string
	cfg.Net.Observe(func(a netx.Attempt) {
		if !a.Allowed {
			mu.Lock()
			refused = append(refused, a.Address)
			mu.Unlock()
		}
	})
	s, err := New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.Check(context.Background())
	if KindOf(err) != ErrEgress || !errors.Is(err, netx.ErrNotAllowed) {
		t.Errorf("err = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(refused) == 0 || !strings.Contains(refused[0], fmt.Sprint(port(t, e.srv.Addr()))) {
		t.Errorf("refused attempts = %v", refused)
	}
}

func TestEveryCommandOnTheWireIsAReadCommand(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "c", mixedKeyDocs(2500)...)
	e.run(app, bson.D{{Key: "create", Value: "v"}, {Key: "viewOn", Value: "c"}, {Key: "pipeline", Value: bson.A{}}})
	rec := &wireRecorder{}
	testMonitor = rec.monitor()
	t.Cleanup(func() { testMonitor = nil })
	user, pw := e.scanUser(app)
	s := open(t, e.settings(user, "databases", app, "read_concern", "majority"), pw)
	ctx := context.Background()
	if _, err := s.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Estimate(ctx, connector.Scope{}); err != nil {
		t.Fatal(err)
	}
	objs := discoverAll(t, s, connector.Scope{})
	for _, o := range objs {
		if len(o.Columns) > 0 {
			readAll(t, s, o, connector.ReadPlan{Mode: "full"})
			readAll(t, s, o, connector.ReadPlan{Mode: "sample", MaxRows: 100})
		}
	}
	if _, err := readAccess(t, s); err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	for name := range rec.names {
		if !allowedWire[name] {
			t.Errorf("the connector sent %q, which is not a read command", name)
		}
	}
	for _, must := range []string{"find", "aggregate", "listCollections", "listDatabases", "usersInfo", "rolesInfo", "connectionStatus", "buildInfo", "getMore"} {
		if rec.names[must] == 0 {
			t.Errorf("%s was never sent, so the list was not exercised", must)
		}
	}
	t.Logf("commands seen on the wire: %v", rec.names)
}

func TestARestartOfTheServerInTheMiddleOfAReadDoesNotLoseOrRepeatADocument(t *testing.T) {
	fast(t)
	srv := servers.Start(t, servers.Spec{Kind: "mongodb", Memory: "1g", DataDir: "-", HostPort: freePorts(t, 1)[0]})
	root := connectRoot(t, srv)
	docs := mixedKeyDocs(3000)
	if _, err := root.Database("app").Collection("c").InsertMany(context.Background(), docs); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, srv: srv, root: root, prefix: "restart"}
	user, pw := e.scanUser("app")
	// A container takes a while to start again, and the read looks for its
	// server three times before it gives up with a resume token.
	maxAttempts, selectionTimeout = 12, 30*time.Second
	s := open(t, e.settings(user, "databases", "app"), pw)
	o := mustFind(t, discoverAll(t, s, connector.Scope{}), "app/c")
	var retried []string
	var back sync.Once
	restarted := make(chan error, 1)
	// The server comes back only after the read has met its absence. A fast
	// machine would otherwise restart it while the driver still looks for it.
	retryObserver = func(n int, err error) {
		retried = append(retried, fmt.Sprintf("%d:%s", n, KindOf(err)))
		back.Do(func() { go func() { restarted <- srv.Resume() }() })
	}
	t.Cleanup(func() { retryObserver = nil })
	s2 := open(t, e.settings(user, "databases", "app"), pw)
	seen, st, err := readWithEvents(t, s2, o, connector.ReadPlan{Mode: "full"}, map[int]func(){1100: func() {
		// The read waits until the server is gone, so the next batch is asked for from nothing.
		if err := srv.Stop(); err != nil {
			t.Errorf("stop: %v", err)
		}
	}})
	if len(retried) == 0 {
		t.Fatalf("the stop did not interrupt a batch, so nothing was proven: stats %+v err %v", st, err)
	}
	if rerr := <-restarted; rerr != nil {
		t.Fatalf("restart: %v", rerr)
	}
	if err != nil || !st.Complete {
		t.Fatalf("stats %+v err %v retries %v", st, err, retried)
	}
	exactlyOnce(t, seen, 3000)
	t.Logf("retries while the server restarted: %v", retried)
}

func TestAPausedServerEndsInATimeout(t *testing.T) {
	fast(t)
	srv := servers.Start(t, servers.Spec{Kind: "mongodb", Memory: "1g"})
	e := &env{t: t, srv: srv, root: connectRoot(t, srv), prefix: "pause"}
	e.insert("app", "c", bson.D{{Key: "n", Value: 1}})
	user, pw := e.scanUser("app")
	s := open(t, e.settings(user, "databases", "app"), pw, connector.Budget{StatementTimeout: 1500 * time.Millisecond})
	o := mustFind(t, discoverAll(t, s, connector.Scope{}), "app/c")
	if err := srv.Pause(); err != nil {
		t.Fatal(err)
	}
	defer srv.Unpause() //nolint:errcheck // best effort at the end of the test
	start := time.Now()
	_, _, err := tryRead(s, o, connector.ReadPlan{Mode: "full"})
	if k := KindOf(err); k != ErrTimeout && k != ErrNoMember {
		t.Errorf("err = %v", err)
	}
	if d := time.Since(start); d > 40*time.Second {
		t.Errorf("gave up after %s", d)
	}
	if err := srv.Unpause(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tryRead(s, o, connector.ReadPlan{Mode: "full"}); err != nil {
		t.Errorf("after the server came back: %v", err)
	}
}
