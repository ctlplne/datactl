//go:build connectors

package mysql

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// fastRetries shortens the back-off so that failures that exhaust the retries finish quickly.
func fastRetries(t *testing.T) {
	old := retryBase
	retryBase = 20 * time.Millisecond
	t.Cleanup(func() { retryBase = old })
}

// rowsTable creates a table of n rows with an int key.
func (e *env) rowsTable(db, name string, n int) {
	d := quoteIdent(db)
	if e.query1("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'seed'", db) == "0" {
		e.exec("CREATE TABLE " + d + ".seed (n INT PRIMARY KEY)")
		e.exec("INSERT INTO " + d + ".seed WITH RECURSIVE s(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM s WHERE n < 999) SELECT n FROM s")
	}
	e.exec("CREATE TABLE " + d + "." + name + " (id INT PRIMARY KEY, v VARCHAR(30))")
	e.exec(fmt.Sprintf("INSERT INTO %s.%s SELECT a.n * 1000 + b.n + 1, CONCAT('row-', a.n * 1000 + b.n + 1) FROM %s.seed a CROSS JOIN %s.seed b WHERE a.n < %d AND a.n * 1000 + b.n < %d",
		d, name, d, d, n/1000+1, n))
}

// slowView returns a view that takes about n*0.1 seconds to read.
func (e *env) slowView(db string, n int) {
	d := quoteIdent(db)
	if e.query1("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = 'seed'", db) == "0" {
		e.exec("CREATE TABLE " + d + ".seed (n INT PRIMARY KEY)")
		e.exec("INSERT INTO " + d + ".seed WITH RECURSIVE s(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM s WHERE n < 999) SELECT n FROM s")
	}
	e.exec(fmt.Sprintf("CREATE VIEW %s.slow AS SELECT n AS id, SLEEP(0.1) AS slept FROM %s.seed WHERE n < %d", d, d, n))
}

func keyOf(r []*string) string { return str(r[0]) }

// readAllRows reads a table in full mode and reports how often each row came.
func readCounting(t *testing.T, s *session, ref connector.Ref, plan connector.ReadPlan, each func(n int)) (map[string]int, connector.ReadStats, error) {
	t.Helper()
	got := map[string]int{}
	n := 0
	stats, err := s.ReadTable(context.Background(), ref, plan, func(r connector.Row) error {
		got[keyOf(r.Values)]++
		n++
		if each != nil {
			each(n)
		}
		return nil
	})
	return got, stats, err
}

func TestAServerThatRestartsMidScanIsWaitedFor(t *testing.T) {
	fastRetries(t)
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("restart")
		e.rowsTable(db, "t", 2000)
		u, pw := e.scanUser(db)
		px := newProxy(t, e.f.srv.Addr())
		s := e.openCfg(e.config(pw, e.settings(u, "databases", db, "hosts", px.addr)))
		o := mustGet(t, byPath(e.discover(s, connector.Scope{})), "table:"+db+"/t")
		restarted := false
		got, stats, err := readCounting(t, s, o.Ref, connector.ReadPlan{Mode: "full"}, func(n int) {
			if n == 600 && !restarted {
				restarted = true
				px.down()
				go func() { time.Sleep(300 * time.Millisecond); px.restore() }()
			}
		})
		if err != nil || len(got) != 2000 || !stats.Complete {
			t.Fatalf("a restart that ends within the back-off must not fail the read: %v, %d rows, %+v", err, len(got), stats)
		}
		for k, n := range got {
			if n != 1 {
				t.Errorf("row %s read %d times across the restart", k, n)
			}
		}
	})
}

func TestAServerThatStaysAwayLeavesAResumeToken(t *testing.T) {
	fastRetries(t)
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("gone")
		e.rowsTable(db, "t", 2000)
		u, pw := e.scanUser(db)
		px := newProxy(t, e.f.srv.Addr())
		s := e.openCfg(e.config(pw, e.settings(u, "databases", db, "hosts", px.addr)))
		o := mustGet(t, byPath(e.discover(s, connector.Scope{})), "table:"+db+"/t")
		down := false
		first, stats, err := readCounting(t, s, o.Ref, connector.ReadPlan{Mode: "full"}, func(n int) {
			if n == 600 && !down {
				down = true
				px.down()
			}
		})
		kind := KindOf(err)
		if err == nil || (kind != ErrUnreachable && kind != ErrConnectionLost) || strings.Contains(err.Error(), px.addr) {
			t.Fatalf("a server that does not come back: %v", err)
		}
		if stats.Resume == "" || stats.Complete || int(stats.Rows) != len(first) || len(first) < 500 {
			t.Fatalf("what was read must be reported with a token: %d rows, %+v", len(first), stats)
		}
		px.restore()
		rest, st2, err := readCounting(t, s, o.Ref, connector.ReadPlan{Mode: "full", Since: stats.Resume}, nil)
		if err != nil || !st2.Complete {
			t.Fatalf("resume: %v %+v", err, st2)
		}
		for k, n := range rest {
			first[k] += n
		}
		if len(first) != 2000 {
			t.Errorf("after resuming: %d distinct rows of 2000", len(first))
		}
		for k, n := range first {
			if n != 1 {
				t.Errorf("row %s read %d times", k, n)
			}
		}
	})
}

func TestAnotherHostTakesOverWhenTheChosenOneFails(t *testing.T) {
	fastRetries(t)
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("failover")
		e.rowsTable(db, "t", 2000)
		u, pw := e.scanUser(db)
		a, b := newProxy(t, e.f.srv.Addr()), newProxy(t, e.f.srv.Addr())
		s := e.openCfg(e.config(pw, e.settings(u, "databases", db, "hosts", a.addr+","+b.addr)))
		o := mustGet(t, byPath(e.discover(s, connector.Scope{})), "table:"+db+"/t")
		if s.host.String() != a.addr {
			t.Fatalf("the first host is chosen first: %s", s.host)
		}
		got, _, err := readCounting(t, s, o.Ref, connector.ReadPlan{Mode: "full"}, func(n int) {
			if n == 600 {
				a.down()
			}
		})
		if err != nil || len(got) != 2000 {
			t.Fatalf("%v %d", err, len(got))
		}
		if s.host.String() != b.addr {
			t.Errorf("the read should have moved to the second host, it is on %s", s.host)
		}
	})
}

func TestAKilledConnectionIsReplacedAndTheReadContinues(t *testing.T) {
	fastRetries(t)
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("kill")
		e.rowsTable(db, "t", 2000)
		u, pw := e.scanUser(db)
		s := e.open(u, pw, "databases", db)
		o := mustGet(t, byPath(e.discover(s, connector.Scope{})), "table:"+db+"/t")
		killed := 0
		got, _, err := readCounting(t, s, o.Ref, connector.ReadPlan{Mode: "full"}, func(n int) {
			if n == 600 {
				killed = e.killConnections(u)
			}
		})
		if err != nil || len(got) != 2000 || killed == 0 {
			t.Fatalf("killed %d connections: %v, %d rows", killed, err, len(got))
		}
		for k, n := range got {
			if n != 1 {
				t.Errorf("row %s read %d times", k, n)
			}
		}
	})
}

func (e *env) killConnections(user string) int {
	ids := e.ids("SELECT ID FROM information_schema.PROCESSLIST WHERE USER = ?", user)
	for _, id := range ids {
		e.exec(fmt.Sprintf("KILL CONNECTION %d", id))
	}
	return len(ids)
}

func TestARevokedPrivilegeStopsTheReadWithATypedErrorAndAToken(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("revoke")
		e.rowsTable(db, "t", 2000)
		u, pw := e.scanUser(db)
		s := e.open(u, pw, "databases", db)
		o := mustGet(t, byPath(e.discover(s, connector.Scope{})), "table:"+db+"/t")
		got, stats, err := readCounting(t, s, o.Ref, connector.ReadPlan{Mode: "full"}, func(n int) {
			if n == 600 {
				e.exec("REVOKE SELECT ON " + quoteIdent(db) + ".* FROM '" + u + "'@'%'")
			}
		})
		if KindOf(err) != ErrPermission || !errors.Is(err, connector.ErrDenied) {
			t.Fatalf("a privilege lost midway: %v", err)
		}
		if len(got) < 500 || len(got) >= 2000 || stats.Resume == "" || int(stats.Rows) != len(got) {
			t.Fatalf("read before the loss: %d rows, %+v", len(got), stats)
		}
		// Granting it back lets the read continue from where it stopped.
		e.exec("GRANT SELECT ON " + quoteIdent(db) + ".* TO '" + u + "'@'%'")
		rest, st, err := readCounting(t, s, o.Ref, connector.ReadPlan{Mode: "full", Since: stats.Resume}, nil)
		if err != nil || !st.Complete {
			t.Fatalf("resume: %v %+v", err, st)
		}
		for k, n := range rest {
			got[k] += n
		}
		if len(got) != 2000 {
			t.Errorf("%d rows after resuming", len(got))
		}
		// Discovery notices as well: the table is now denied or gone from the listing.
		e.exec("REVOKE SELECT ON " + quoteIdent(db) + ".* FROM '" + u + "'@'%'")
		objs := byPath(e.discover(s, connector.Scope{}))
		if o, ok := objs["table:"+db+"/t"]; ok && o.State != connector.StateDenied {
			t.Errorf("after the revoke: %s %q %+v; grants now: %s", o.State, o.StateNote, o.Columns, e.query1("SELECT GROUP_CONCAT(Select_priv, Show_view_priv) FROM mysql.db WHERE User = ?", u))
		}
	})
}

func TestAKilledQueryAndAStatementTimeoutAreTyped(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("slow")
		e.slowView(db, 60)
		u, pw := e.scanUser(db)
		s := e.open(u, pw, "databases", db)
		o := mustGet(t, byPath(e.discover(s, connector.Scope{})), "view:"+db+"/slow")
		// An administrator kills the statement.
		var err error
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _, err = readAll(t, s, o.Ref, connector.ReadPlan{Mode: "full"})
		}()
		// Only the statement that reads the view names this column. Killing one
		// of the short statements before it can come too late and do nothing.
		killed := false
		for reading := true; reading; {
			for _, id := range e.ids("SELECT ID FROM information_schema.PROCESSLIST WHERE USER = ? AND INFO LIKE '%slept%' AND COMMAND = 'Query'", u) {
				e.exec(fmt.Sprintf("KILL QUERY %d", id))
				killed = true
			}
			select {
			case <-done:
				reading = false
			case <-time.After(50 * time.Millisecond):
			}
		}
		if !killed || KindOf(err) != ErrQueryKilled {
			t.Errorf("a killed statement: killed=%v err=%v", killed, err)
		}
		// The statement timeout of the budget ends a statement that takes too long.
		cfg := e.config(pw, e.settings(u, "databases", db))
		cfg.Budget.StatementTimeout = time.Second
		s2 := e.openCfg(cfg)
		start := time.Now()
		_, _, err = readAll(t, s2, o.Ref, connector.ReadPlan{Mode: "full"})
		if KindOf(err) != ErrTimeout || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 15*time.Second {
			t.Errorf("statement timeout: %v after %s", err, time.Since(start))
		}
		// A caller that gives up is not an error of the source.
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		_, err = s.ReadTable(ctx, o.Ref, connector.ReadPlan{Mode: "full"}, func(connector.Row) error { return nil })
		if err == nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a cancelled read: %v", err)
		}
	})
}

func TestTooManyConnectionsAreTyped(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("conns")
		e.slowView(db, 100)
		u, pw := e.scanUser(db)
		e.exec("ALTER USER '" + u + "'@'%' WITH MAX_USER_CONNECTIONS 1")
		cfg := e.config(pw, e.settings(u, "databases", db))
		cfg.Budget.MaxConcurrency = 2
		s := e.openCfg(cfg)
		o := mustGet(t, byPath(e.discover(s, connector.Scope{})), "view:"+db+"/slow")
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = readAll(t, s, o.Ref, connector.ReadPlan{Mode: "full"})
		}()
		var err error
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(200 * time.Millisecond)
			if _, err = s.Check(context.Background()); err != nil {
				break
			}
		}
		e.killConnections(u)
		wg.Wait()
		if KindOf(err) != ErrTooManyConns || strings.Contains(err.Error(), pw) {
			t.Errorf("a second connection beyond the account's limit: %v", err)
		}
	})
}

func TestLoginFailuresAreTypedAndSafe(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("login")
		e.exec("CREATE TABLE " + quoteIdent(db) + ".t (id INT PRIMARY KEY)")
		u, pw := e.scanUser(db)
		wrong := "not-" + pw
		rep, err := e.open(u, wrong, "databases", db).Check(context.Background())
		if KindOf(err) != ErrAuth || !errors.Is(err, connector.ErrDenied) || !rep.Reachable || strings.Contains(joined(rep)+err.Error(), wrong) || strings.Contains(joined(rep)+err.Error(), u) {
			t.Errorf("wrong password: %v reachable=%v %s", err, rep.Reachable, joined(rep))
		}
		if _, err := e.open("nobody"+e.prefix, "x", "databases", db).Check(context.Background()); KindOf(err) != ErrAuth {
			t.Errorf("unknown user: %v", err)
		}
		// An account that may not connect from the address the worker has.
		other, opw := e.user("elsewhere", "GRANT SELECT ON "+quoteIdent(db)+".* TO %u")
		e.exec("DROP USER '" + other + "'@'%'")
		e.exec("CREATE USER '" + other + "'@'10.9.9.9' IDENTIFIED BY '" + opw + "'")
		e.users = append(e.users, "'"+other+"'@'10.9.9.9'")
		if _, err := e.open(other, opw, "databases", db).Check(context.Background()); KindOf(err) != ErrAuth {
			t.Errorf("an account for another address: %v", err)
		}
		// Expired password.
		e.exec("ALTER USER '" + u + "'@'%' PASSWORD EXPIRE")
		_, err = e.open(u, pw, "databases", db).Check(context.Background())
		if KindOf(err) != ErrPasswordExpired || !errors.Is(err, connector.ErrDenied) {
			t.Errorf("expired password: %v", err)
		}
		// Locked account.
		u2, pw2 := e.scanUser(db)
		e.exec("ALTER USER '" + u2 + "'@'%' ACCOUNT LOCK")
		if _, err := e.open(u2, pw2, "databases", db).Check(context.Background()); KindOf(err) != ErrAccountLocked || !errors.Is(err, connector.ErrDenied) {
			t.Errorf("locked account: %v", err)
		}
		// The database must not be in an error text either.
		for _, err := range []error{err} {
			if err != nil && strings.Contains(err.Error(), db) {
				t.Errorf("error text names the database: %v", err)
			}
		}
	})
}

func TestNothingListeningIsUnreachableNotAuthFailure(t *testing.T) {
	fastRetries(t)
	eachFamily(t, func(t *testing.T, e *env) {
		px := newProxy(t, e.f.srv.Addr())
		addr := px.addr
		px.down()
		u, pw := e.scanUser()
		rep, err := e.openCfg(e.config(pw, e.settings(u, "databases", "x", "hosts", addr))).Check(context.Background())
		if KindOf(err) != ErrUnreachable || rep.Reachable || errors.Is(err, connector.ErrDenied) {
			t.Errorf("%v %+v", err, rep)
		}
	})
}
