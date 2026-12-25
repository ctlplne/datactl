package access_test

import (
	"context"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/postgres"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/testpg"
)

// target is a customer database that the product looks at from outside.
type target struct {
	t      *testing.T
	super  *pgx.Conn
	dsn    string
	name   string
	addr   string
	prefix string
	roles  []string
	tables []string
}

func newTarget(t *testing.T) *target {
	t.Helper()
	dsn := testpg.NewDatabase(t)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	tg := &target{t: t, dsn: dsn, name: strings.TrimPrefix(u.Path, "/"), addr: u.Host}
	tg.prefix = strings.ReplaceAll(tg.name, "_", "")
	if sock := u.Query().Get("host"); sock != "" {
		// Connectors speak TCP. Pass the connection on to the test server's socket.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		tg.addr = ln.Addr().String()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer func() { _ = c.Close() }()
					up, err := net.Dial("unix", filepath.Join(sock, ".s.PGSQL."+u.Query().Get("port")))
					if err != nil {
						return
					}
					defer func() { _ = up.Close() }()
					go func() { _, _ = io.Copy(up, c) }()
					_, _ = io.Copy(c, up)
				}()
			}
		}()
	}
	if tg.super, err = pgx.Connect(context.Background(), dsn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tg.reset()
		_ = tg.super.Close(context.Background())
	})
	return tg
}

func q(s string) string { return pgx.Identifier{s}.Sanitize() }

func (tg *target) try(sql string, args ...any) bool {
	_, err := tg.super.Exec(context.Background(), fmt.Sprintf(sql, args...))
	return err == nil
}

func (tg *target) reset() {
	ctx := context.Background()
	rows, err := tg.super.Query(ctx, "SELECT nspname FROM pg_namespace WHERE nspname LIKE $1", tg.prefix+"%")
	if err == nil {
		names, _ := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, n := range names {
			tg.try("DROP SCHEMA %s CASCADE", q(n))
		}
	}
	tg.try("ALTER DATABASE %s OWNER TO CURRENT_USER", q(tg.name))
	tg.try("GRANT CONNECT ON DATABASE %s TO PUBLIC", q(tg.name))
	for _, r := range tg.roles {
		tg.try("DROP OWNED BY %s", q(r))
	}
	for _, r := range tg.roles {
		tg.try("DROP ROLE IF EXISTS %s", q(r))
	}
	tg.roles, tg.tables = nil, nil
}

// build creates a random but valid world of roles, schemas, tables, grants and
// row policies.
func (tg *target) build(rng *rand.Rand, n int) {
	t := tg.t
	must := func(sql string, args ...any) {
		t.Helper()
		if _, err := tg.super.Exec(context.Background(), fmt.Sprintf(sql, args...)); err != nil {
			t.Fatalf("%s: %v", fmt.Sprintf(sql, args...), err)
		}
	}
	chance := func(p float64) bool { return rng.Float64() < p }
	for i := range 5 + rng.IntN(4) {
		r := fmt.Sprintf("%s_%d_r%d", tg.prefix, n, i)
		attr := "LOGIN"
		if chance(0.3) {
			attr = "NOLOGIN"
		}
		if chance(0.07) {
			attr += " SUPERUSER"
		}
		if chance(0.1) {
			attr += " BYPASSRLS"
		}
		must("CREATE ROLE %s %s", q(r), attr)
		tg.roles = append(tg.roles, r)
	}
	pick := func() string { return tg.roles[rng.IntN(len(tg.roles))] }
	grantee := func() string {
		if chance(0.12) {
			return "PUBLIC"
		}
		return q(pick())
	}
	for j := 1; j < len(tg.roles); j++ {
		for i := range j {
			p := 0.2
			if i == j-1 {
				p = 0.6 // long chains
			}
			if chance(p) {
				must("GRANT %s TO %s WITH INHERIT %t, SET %t", q(tg.roles[i]), q(tg.roles[j]), chance(0.65), chance(0.6))
			}
		}
	}
	if chance(0.25) {
		must("GRANT pg_read_all_data TO %s WITH INHERIT %t, SET %t", q(pick()), chance(0.7), chance(0.7))
	}
	if chance(0.4) {
		must("REVOKE CONNECT ON DATABASE %s FROM PUBLIC", q(tg.name))
		for range 1 + rng.IntN(4) {
			must("GRANT CONNECT ON DATABASE %s TO %s", q(tg.name), q(pick()))
		}
	}
	for s := range 2 {
		schema := fmt.Sprintf("%s_%d_s%d", tg.prefix, n, s)
		must("CREATE SCHEMA %s AUTHORIZATION %s", q(schema), q(pick()))
		for range 1 + rng.IntN(4) {
			must("GRANT USAGE ON SCHEMA %s TO %s", q(schema), grantee())
		}
		for k := range 2 + rng.IntN(2) {
			full := q(schema) + "." + q(fmt.Sprintf("t%d", k))
			must("CREATE TABLE %s (a int, b int, c int)", full)
			must("ALTER TABLE %s OWNER TO %s", full, q(pick()))
			for range rng.IntN(3) {
				must("GRANT SELECT ON %s TO %s", full, grantee())
			}
			for range rng.IntN(3) {
				must("GRANT SELECT (%s) ON %s TO %s", []string{"a", "b", "a, b", "a, b, c"}[rng.IntN(4)], full, grantee())
			}
			if chance(0.25) {
				must("ALTER TABLE %s ENABLE ROW LEVEL SECURITY", full)
				must("CREATE POLICY p ON %s FOR SELECT USING (a > 0)", full)
			}
			tg.tables = append(tg.tables, schema+"/"+fmt.Sprintf("t%d", k))
		}
	}
}

// reality logs in as a role and tries.
type reality struct {
	conn   *pgx.Conn
	become []string
}

func (tg *target) login(role string) *reality {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := pgx.Connect(ctx, testpg.AsUser(tg.t, tg.dsn, role))
	if err != nil {
		return nil // not a login or not allowed to connect
	}
	r := &reality{conn: c}
	for _, x := range tg.roles {
		if x != role && r.ok("SET ROLE "+q(x)) {
			r.become = append(r.become, x)
			r.ok("RESET ROLE")
		}
	}
	return r
}

func (r *reality) ok(sql string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := r.conn.Exec(ctx, sql)
	return err == nil
}

// read says what the current role can read of a table.
func (r *reality) read(table string) (access.State, []string) {
	schema, name, _ := strings.Cut(table, "/")
	full := q(schema) + "." + q(name)
	var cols []string
	for _, c := range []string{"a", "b", "c"} {
		if r.ok("SELECT " + c + " FROM " + full + " LIMIT 0") {
			cols = append(cols, c)
		}
	}
	if len(cols) == 0 {
		return access.None, nil
	}
	var filtered bool
	if err := r.conn.QueryRow(context.Background(), "SELECT row_security_active($1::regclass)", full).Scan(&filtered); err != nil {
		filtered = true
	}
	switch {
	case len(cols) == 3 && filtered:
		return access.Limited, nil
	case len(cols) == 3 && r.ok("SELECT * FROM "+full+" LIMIT 0"):
		return access.Allowed, nil
	}
	return access.Limited, cols
}

func (r *reality) state(table string) (access.State, []string) {
	st, cols := r.read(table)
	if st != access.None {
		return st, cols
	}
	for _, x := range r.become {
		r.ok("SET ROLE " + q(x))
		got, _ := r.read(table)
		r.ok("RESET ROLE")
		if got != access.None {
			return access.Possible, nil
		}
	}
	return access.None, nil
}

// collect runs the connector against the target and stores what it says in the
// product database, as a scan does.
func collect(t *testing.T, e dbtest.Env, tenant ids.UUID, tg *target) ids.UUID {
	t.Helper()
	ctx := context.Background()
	superUser := tg.super.Config().User
	cfg := connector.Config{SourceID: "src_test", Settings: map[string]string{"hosts": tg.addr, "database": tg.name, "user": superUser, "sslmode": "disable"}, Net: netx.NewPolicy(),
		Secrets: func(context.Context, string) (string, error) { return "", nil }}
	c := postgres.New()
	rules, err := c.Endpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Net.Set(rules)
	s, err := c.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	var objs []connector.Object
	if err := s.Discover(ctx, connector.Scope{}, "", func(o connector.Object) error { objs = append(objs, o); return nil }, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	var facts []connector.AccessFact
	if err := s.(connector.AccessReader).ReadAccess(ctx, connector.Scope{}, func(f connector.AccessFact) error { facts = append(facts, f); return nil }); err != nil {
		t.Fatal(err)
	}
	source, at := ids.New(), time.Now().UTC().Truncate(time.Microsecond)
	if err := e.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO sources (tenant_id, id, kind, name, status, read_mode, access_at) VALUES ($1,$2,'postgres',$3,'active','sample',$4)", tenant.String(), source.String(), source.String(), at); err != nil {
			return err
		}
		if _, err := inventory.UpsertObjects(ctx, tx, tenant, source, ids.Nil, at, objs); err != nil {
			return err
		}
		n, err := inventory.UpsertAccess(ctx, tx, tenant, source, at, facts)
		if err == nil && n > 0 {
			err = fmt.Errorf("%d facts point nowhere", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return source
}

func evaluator(t *testing.T, e dbtest.Env, tenant, source ids.UUID, path string) *access.Evaluator {
	t.Helper()
	var ev *access.Evaluator
	if err := e.DB.ReadTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM objects WHERE source_id = $1 AND path = $2", source.String(), path).Scan(&id); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return err
		}
		ev, err = access.LoadEvaluator(ctx, tx, u, "read", time.Time{})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return ev
}

// TestAnswersMatchPostgreSQL compares every answer with a real login that
// tries to read.
func TestAnswersMatchPostgreSQL(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "access")
	worlds := 30
	if testing.Short() {
		worlds = 5
	}
	checks, seen := 0, map[access.State]int{}
	for n := range worlds {
		tg := newTarget(t)
		rng := rand.New(rand.NewPCG(uint64(n+1), 0xACCE55)) //nolint:gosec // reproducible worlds
		tg.build(rng, n)
		source := collect(t, e, tenant, tg)
		logins := map[string]*reality{}
		for _, r := range tg.roles {
			logins[r] = tg.login(r)
		}
		for _, table := range tg.tables {
			ev := evaluator(t, e, tenant, source, table)
			answers := map[string]access.Access{}
			for _, a := range ev.All() {
				answers[a.Principal.Name] = a
			}
			for _, r := range tg.roles {
				want, cols := access.None, []string(nil)
				if l := logins[r]; l != nil {
					want, cols = l.state(table)
				}
				got := answers[r]
				state := got.State
				if state == "" || state == access.Blocked {
					state = access.None
				}
				checks++
				seen[want]++
				if state != want || want == access.Limited && !slices.Equal(got.Columns, cols) {
					t.Errorf("world %d: %s on %s: datactl says %s %v, PostgreSQL %s %v\npaths: %s", n, r, table, got.State, got.Columns, want, cols, describe(got))
				}
			}
		}
		for _, l := range logins {
			if l != nil {
				_ = l.conn.Close(context.Background())
			}
		}
		if t.Failed() {
			t.FailNow()
		}
	}
	t.Logf("%d worlds, %d answers compared with real logins, no mismatch: %v", worlds, checks, seen)
	for _, s := range []access.State{access.Allowed, access.Limited, access.Possible, access.None} {
		if seen[s] < 5 && !testing.Short() {
			t.Errorf("the worlds produce %d cases of %s; the comparison proves little", seen[s], s)
		}
	}
}

// TestProposedFixesWorkInPostgreSQL carries out proposals on a real server.
// The access has to end, everybody else has to end up exactly as predicted, and
// taking the change back has to restore what was there.
func TestProposedFixesWorkInPostgreSQL(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "fixes")
	ctx := context.Background()
	want := 40
	if testing.Short() {
		want = 8
	}
	tried, combined, skipped := 0, 0, 0
	for n := 0; tried < want && n < 60; n++ {
		tg := newTarget(t)
		rng := rand.New(rand.NewPCG(uint64(n+1), 0xF1C5)) //nolint:gosec // reproducible worlds
		tg.build(rng, n)
		fixer := tg.prefix + "_fixer"
		if !tg.try("CREATE ROLE %s LOGIN SUPERUSER", q(fixer)) {
			t.Fatal("no account for changes")
		}
		source := collect(t, e, tenant, tg)
		changer := openChanger(t, tg, fixer)
		// What everybody can do, by asking the server.
		look := func() map[string]string {
			out := map[string]string{}
			for _, r := range tg.roles {
				l := tg.login(r)
				for _, table := range tg.tables {
					st, cols := access.None, []string(nil)
					if l != nil {
						st, cols = l.state(table)
					}
					out[r+" on "+table] = fmt.Sprintf("%s %v", st, cols)
				}
				if l != nil {
					_ = l.conn.Close(ctx)
				}
			}
			return out
		}
		before := look()
		for _, table := range tg.tables {
			ev := evaluator(t, e, tenant, source, table)
			readers := ev.All()
			slices.SortFunc(readers, func(a, b access.Access) int { return strings.Compare(a.Principal.Name, b.Principal.Name) })
			for _, a := range readers {
				if !slices.Contains(tg.roles, a.Principal.Name) || a.State != access.Allowed && a.State != access.Limited || tried == want || rng.IntN(4) > 0 {
					continue
				}
				fixes := ev.Fixes(a.Principal)
				i := slices.IndexFunc(fixes, func(f access.Fix) bool { return f.Possible })
				if i < 0 {
					skipped++ // a superuser or an owner, for example
					continue
				}
				fix := fixes[i]
				tried++
				if len(fix.Steps) > 1 {
					combined++
				}
				refs := ev.Refs(fix)
				var was []connector.Target
				for _, ref := range refs {
					st, err := changer.Inspect(ctx, ref)
					if err != nil || st.Applied {
						t.Fatalf("world %d: %s: %+v %v", n, ref, st, err)
					}
					if err := changer.Apply(ctx, ref, st); err != nil {
						t.Fatalf("world %d: %s: %v", n, st.Statement, err)
					}
					was = append(was, st)
				}
				after := look()
				for _, other := range tg.tables {
					oe := evaluator(t, e, tenant, source, other).After(fix.Removal())
					answers := map[string]access.Access{}
					for _, x := range oe.All() {
						answers[x.Principal.Name] = x
					}
					for _, r := range tg.roles {
						got := answers[r]
						state, cols := got.State, []string(nil)
						if state == "" || state == access.Blocked {
							state = access.None
						}
						if state == access.Limited {
							cols = got.Columns
						}
						if s := fmt.Sprintf("%s %v", state, cols); s != after[r+" on "+other] {
							t.Errorf("world %d, after %v: %s on %s was predicted as %s and is %s", n, fix.Steps, r, other, s, after[r+" on "+other])
						}
					}
				}
				if s := after[a.Principal.Name+" on "+table]; s != "none []" {
					t.Errorf("world %d: %s still reads %s after %v: %s", n, a.Principal.Name, table, fix.Steps, s)
				}
				for i := len(refs) - 1; i >= 0; i-- {
					if err := changer.Revert(ctx, refs[i], was[i]); err != nil {
						t.Fatalf("world %d: %s: %v", n, was[i].Undo, err)
					}
				}
				if again := look(); !maps.Equal(again, before) {
					t.Errorf("world %d: taking back %v did not restore what was there", n, fix.Steps)
				}
				if t.Failed() {
					t.FailNow()
				}
			}
		}
		_ = changer.Close()
		tg.try("DROP ROLE %s", q(fixer))
	}
	t.Logf("%d proposals carried out and taken back, %d of them with several steps; %d accesses rest on rights that cannot be taken away", tried, combined, skipped)
	if !testing.Short() && (tried < want || combined < 3) {
		t.Errorf("only %d proposals and %d with several steps; the test proves little", tried, combined)
	}
}

func openChanger(t *testing.T, tg *target, user string) connector.Changer {
	t.Helper()
	cfg := connector.Config{SourceID: "src_test", Settings: map[string]string{"hosts": tg.addr, "database": tg.name, "user": tg.super.Config().User, "change_user": user, "sslmode": "disable"}, Net: netx.NewPolicy(),
		Secrets: func(context.Context, string) (string, error) { return "", nil }}
	c := postgres.New()
	rules, err := c.Endpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Net.Set(rules)
	ch, err := c.(connector.ChangeOpener).OpenChanger(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

func describe(a access.Access) string {
	var b strings.Builder
	for _, p := range a.Paths {
		fmt.Fprintf(&b, "\n  %s %s", p.State, p.Grant.Native)
		for _, s := range p.Steps {
			fmt.Fprintf(&b, " <- %s(inherit=%t set=%s)", s.Group, s.Inherits, s.Attributes["set_option"])
		}
		fmt.Fprintf(&b, " %v %v %s", p.Limits, p.Open, p.Why)
	}
	return b.String()
}
