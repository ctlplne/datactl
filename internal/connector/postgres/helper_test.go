package postgres

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/testpg"
)

var seq atomic.Int64

// env is one throwaway database reachable over TCP through a proxy, because
// the product only dials through netx and netx dials host:port.
type env struct {
	t      testing.TB
	dsn    string // superuser, Unix socket
	db     string
	sock   string
	addr   string // host:port of the proxy
	prefix string
	super  *pgx.Conn
}

func newEnv(t testing.TB) *env {
	t.Helper()
	dsn := testpg.NewDatabase(t)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, dsn: dsn, db: strings.TrimPrefix(u.Path, "/"), sock: u.Query().Get("host"), prefix: fmt.Sprintf("r%d_%d", os.Getpid(), seq.Add(1))}
	port := u.Query().Get("port")
	if e.sock != "" && strings.HasPrefix(e.sock, "/") {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		e.addr = ln.Addr().String()
		var wg sync.WaitGroup
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					up, err := net.Dial("unix", filepath.Join(e.sock, ".s.PGSQL."+port))
					if err != nil {
						c.Close()
						return
					}
					go func() { _, _ = io.Copy(up, c); up.Close() }()
					_, _ = io.Copy(c, up)
					c.Close()
				}()
			}
		}()
		t.Cleanup(func() { ln.Close() })
	} else {
		e.addr = u.Host
	}
	ctx := context.Background()
	e.super, err = pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Roles are cluster-wide: remove what this test created before the
		// database goes away.
		ctx := context.Background()
		rows, _ := e.super.Query(ctx, "SELECT rolname FROM pg_roles WHERE rolname LIKE $1", e.prefix+"\\_%")
		var names []string
		for rows != nil && rows.Next() {
			var n string
			_ = rows.Scan(&n)
			names = append(names, n)
		}
		if rows != nil {
			rows.Close()
		}
		for _, n := range names {
			_, _ = e.super.Exec(ctx, "DROP OWNED BY "+pgx.Identifier{n}.Sanitize())
		}
		for _, n := range names {
			_, _ = e.super.Exec(ctx, "DROP ROLE IF EXISTS "+pgx.Identifier{n}.Sanitize())
		}
		e.super.Close(ctx)
	})
	return e
}

// role returns the unique name of a test role.
func (e *env) role(name string) string { return e.prefix + "_" + name }

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.super.Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatalf("setup %q: %v", firstLine(sql), err)
	}
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i > 0 {
		s = s[:i]
	}
	if len(s) > 100 {
		s = s[:100]
	}
	return s
}

func (e *env) query1(sql string, args ...any) string {
	e.t.Helper()
	var s *string
	if err := e.super.QueryRow(context.Background(), sql, args...).Scan(&s); err != nil {
		e.t.Fatalf("query %q: %v", firstLine(sql), err)
	}
	if s == nil {
		return "<null>"
	}
	return *s
}

// settings returns connector settings for a role.
func (e *env) settings(user string, extra ...string) map[string]string {
	m := map[string]string{"hosts": e.addr, "database": e.db, "user": user, "sslmode": "disable", "application_name": "datactl-test"}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i]] = extra[i+1]
	}
	return m
}

func (e *env) config(settings map[string]string) connector.Config {
	cfg := connector.Config{SourceID: "src_test", Settings: settings, Net: netx.NewPolicy(),
		Secrets: func(context.Context, string) (string, error) { return "", nil }}
	rules, err := New().Endpoints(cfg)
	if err != nil {
		e.t.Fatalf("endpoints: %v", err)
	}
	cfg.Net.Set(rules)
	return cfg
}

// open returns a session as the given role.
func (e *env) open(user string, extra ...string) *session {
	e.t.Helper()
	return e.openCfg(e.config(e.settings(user, extra...)))
}

func (e *env) openCfg(cfg connector.Config) *session {
	e.t.Helper()
	sess, err := New().Open(context.Background(), cfg)
	if err != nil {
		e.t.Fatalf("open: %v", err)
	}
	e.t.Cleanup(func() { sess.Close() })
	return sess.(*session)
}

// createRole creates a login role with the given extra attributes.
func (e *env) createRole(name, attrs string) string {
	n := e.role(name)
	e.exec("CREATE ROLE " + pgx.Identifier{n}.Sanitize() + " LOGIN " + attrs)
	return n
}

// discoverAll collects everything Discover emits.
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
		t.Fatalf("object %q was not discovered; have %d objects: %.600v", key, len(objs), keys)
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

func sleepMs(n int) { time.Sleep(time.Duration(n) * time.Millisecond) }

// execFresh runs a statement on a new connection so that its statistics are
// flushed when the connection ends instead of up to ten seconds later.
func (e *env) execFresh(sql string) {
	e.t.Helper()
	ctx := context.Background()
	c, err := pgx.Connect(ctx, e.dsn)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := c.Exec(ctx, sql); err != nil {
		e.t.Fatalf("setup %q: %v", firstLine(sql), err)
	}
	c.Close(ctx)
}
