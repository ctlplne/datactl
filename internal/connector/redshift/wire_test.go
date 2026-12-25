package redshift

// These tests run the PostgreSQL protocol path against a real PostgreSQL. They
// cover only what PostgreSQL and Redshift share: the connection, bound
// parameters, values as text, read only transactions, the statement timeout,
// error codes, the sampling statement with quoted names, and revoking and
// granting a privilege on a table, a schema or a column for one user. The
// catalogue views of Redshift do not exist there; the tests of the stand-in
// cover them.

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/testpg"
)

type wireWorld struct {
	admin *pgx.Conn
	user  string
	cfg   func(user string) connector.Config
}

func newWire(t *testing.T) *wireWorld {
	t.Helper()
	testPlain = true
	t.Cleanup(func() { testPlain = false })
	ctx := context.Background()
	dsn := testpg.NewDatabase(t)
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(dsn)
	host, port := u.Hostname(), u.Port()
	if host == "" {
		host, port = "127.0.0.1", u.Query().Get("port")
	}
	name := "rs_wire_" + strings.TrimPrefix(u.Path, "/")
	exec := func(sql string) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	password := "wire-" + name
	exec(`CREATE ROLE ` + quote(name) + ` LOGIN PASSWORD '` + password + `'`)
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, "DROP OWNED BY "+quote(name))
		_, _ = admin.Exec(ctx, "DROP ROLE "+quote(name))
		_ = admin.Close(ctx)
	})
	exec(`CREATE SCHEMA ` + quote("hr data"))
	exec(`CREATE TABLE ` + qualified("hr data", odd) + ` ("x" text, "n" int, "d" timestamp)`)
	exec(`INSERT INTO ` + qualified("hr data", odd) + ` VALUES ('one  ', 1, '2026-01-02 03:04:05'), (NULL, 2, NULL)`)
	exec(`GRANT USAGE ON SCHEMA "hr data" TO ` + quote(name))
	exec(`GRANT SELECT ON TABLE ` + qualified("hr data", odd) + ` TO ` + quote(name))
	n, _ := strconv.Atoi(port)
	adminUser := u.User.Username()
	adminPassword, _ := u.User.Password()
	return &wireWorld{admin: admin, user: name, cfg: func(user string) connector.Config {
		pw := password
		if user == adminUser {
			pw = adminPassword
			if pw == "" {
				pw = "trust"
			}
		}
		if user == "" {
			user, pw = adminUser, "trust"
		}
		return connector.Config{SourceID: "src_test", Settings: map[string]string{"transport": TransportWire, "host": host, "port": port, "database": strings.TrimPrefix(u.Path, "/"), "user": user},
			Net:     netx.NewPolicy(netx.Rule{Host: host, Port: n, Purpose: "test"}),
			Secrets: func(context.Context, string) (string, error) { return pw, nil }}
	}}
}

func (w *wireWorld) runner(t *testing.T, user string) runner {
	t.Helper()
	s, err := New().Open(context.Background(), w.cfg(user))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s.(*session).scan
}

func TestWireReadsWithBoundValuesAndReadOnlyOnARealServer(t *testing.T) {
	w := newWire(t)
	ctx := context.Background()
	r := w.runner(t, w.user)
	var got []record
	var values [][]*string
	sql := "SELECT " + quote("x") + ", " + quote("n") + ", " + quote("d") + " FROM " + qualified("hr data", odd) + " WHERE n <= CAST(:p1 AS int) ORDER BY n LIMIT 10"
	if err := r.query(ctx, sql, []string{"5"}, func(v record, row []*string) error {
		got, values = append(got, v), append(values, row)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0]["x"] != "one" || *values[0][0] != "one  " || got[0]["d"] != "2026-01-02 03:04:05" || values[1][0] != nil || values[1][2] != nil {
		t.Errorf("%v %v", got, values)
	}
	// A value that looks like SQL stays a value.
	n := 0
	if err := r.query(ctx, "SELECT CAST(:p1 AS text) AS v", []string{`'; DROP TABLE t; --`}, func(v record, _ []*string) error {
		if v["v"] == `'; DROP TABLE t; --` {
			n++
		}
		return nil
	}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	none := func(record, []*string) error { return nil }
	for sql, want := range map[string]error{
		"SELECT * FROM " + qualified("hr data", "nothing"): connector.ErrNotFound,
		"SELECT * FROM pg_catalog.pg_authid":               connector.ErrDenied,
	} {
		if err := r.query(ctx, sql, nil, none); !errors.Is(err, want) {
			t.Errorf("%s: %v", sql, err)
		}
	}
	// A read cannot write, also for a user that could.
	admin := w.runner(t, "")
	if err := admin.query(ctx, "CREATE TABLE made_by_a_read (x int)", nil, none); err == nil {
		t.Error("a read created a table")
	}
	cfg := w.cfg(w.user)
	cfg.Settings["statement_timeout_seconds"] = "1"
	s, err := New().Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.(*session).scan.query(ctx, "SELECT pg_sleep(3)", nil, none); !errors.Is(err, ErrTimeout) {
		t.Errorf("timeout: %v", err)
	}
	cfg.Secrets = func(context.Context, string) (string, error) { return "wrong-" + "password", nil }
	bad, err := New().Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	err = bad.(*session).scan.query(ctx, "SELECT 1", nil, none)
	if err != nil && (strings.Contains(err.Error(), "wrong-") || !errors.Is(err, ErrCredential)) {
		t.Errorf("a wrong password: %v", err) // a server that trusts local connections lets it in
	}
}

func TestWireRevokesAndGrantsOneUsersPrivilegeOnARealServer(t *testing.T) {
	w := newWire(t)
	ctx := context.Background()
	admin := w.runner(t, "")
	has := func(sql string) (yes bool) {
		t.Helper()
		if err := w.admin.QueryRow(ctx, sql, w.user).Scan(&yes); err != nil {
			t.Fatal(err)
		}
		return yes
	}
	table := "'" + strings.ReplaceAll(qualified("hr data", odd), "'", "''") + "'"
	for _, c := range []struct {
		ref changeRef
		has string
	}{
		{changeRef{Op: opPrivilege, GranteeType: "user", Grantee: w.user, On: onTable, Schema: "hr data", Object: odd, Privilege: "SELECT"}, "SELECT has_table_privilege($1, " + table + ", 'SELECT')"},
		{changeRef{Op: opPrivilege, GranteeType: "user", Grantee: w.user, On: onSchema, Schema: "hr data", Privilege: "USAGE"}, "SELECT has_schema_privilege($1, 'hr data', 'USAGE')"},
		{changeRef{Op: opPrivilege, GranteeType: "user", Grantee: w.user, On: onColumn, Schema: "hr data", Object: odd, Privilege: "UPDATE", Columns: []string{"x"}}, "SELECT has_column_privilege($1, " + table + ", 'x', 'UPDATE')"},
	} {
		if err := admin.write(ctx, c.ref.grant(false)); err != nil {
			t.Fatalf("%s: %v", c.ref.grant(false), err)
		}
		if !has(c.has) {
			t.Fatalf("not granted: %s", c.ref.grant(false))
		}
		if err := admin.write(ctx, c.ref.revoke()); err != nil || has(c.has) {
			t.Fatalf("%s: %v", c.ref.revoke(), err)
		}
		if err := admin.write(ctx, c.ref.grant(false)); err != nil {
			t.Fatal(err)
		}
	}
	// A user without the right is refused and the refusal is told apart from a
	// lost answer.
	err := w.runner(t, w.user).write(ctx, `CREATE SCHEMA nope`)
	if !errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrUncertain) {
		t.Errorf("%v", err)
	}
}
