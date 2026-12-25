package postgres

import (
	"context"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// TestNothingOfDatactlRemains sets datactl up the way the operator page says,
// lets it make a change, runs the printed statements word for word and looks
// for anything that still names it.
func TestNothingOfDatactlRemains(t *testing.T) {
	d := newDesk(t)
	scan := d.role("scan")
	for _, s := range []string{
		"CREATE ROLE " + qi(scan) + " LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
		"GRANT CONNECT ON DATABASE " + qi(d.query1("SELECT current_database()")) + " TO " + qi(scan),
		"GRANT USAGE ON SCHEMA public TO " + qi(scan),
		"GRANT SELECT ON ALL TABLES IN SCHEMA public TO " + qi(scan),
		"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO " + qi(scan),
		"GRANT pg_read_all_stats TO " + qi(scan),
		"CREATE TABLE later (a int)", // gets the default privilege
		"GRANT SELECT (person) ON payroll TO " + qi(scan),
	} {
		d.exec(s)
	}
	ctx := context.Background()
	c := d.changer(t, "")
	ref := d.membership(t, "g_support", "g_finance")
	was, err := c.Inspect(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, ref, was); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	customer := func() string {
		return d.query1(`SELECT string_agg(x, E'\n' ORDER BY x) FROM (
			SELECT format('%s in %s by %s', m.member::regrole, m.roleid::regrole, m.grantor::regrole) x FROM pg_auth_members m WHERE m.member::regrole::text NOT IN ($1, $2)
			UNION ALL SELECT format('%s %s', c.relname, a) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, unnest(c.relacl) a WHERE n.nspname = 'public' AND a::text NOT LIKE '%' || $1 || '=%' AND a::text NOT LIKE '%' || $2 || '=%') q`, scan, d.account)
	}
	before := customer()

	steps := New().(connector.Leaver).Leaving(connector.Config{Settings: d.settings(scan, "change_user", d.account)}, "")
	if len(steps) != 2 {
		t.Fatalf("%d steps for two accounts: %+v", len(steps), steps)
	}
	for _, s := range steps {
		if _, err := d.super.PgConn().Exec(ctx, s.Script).ReadAll(); err != nil {
			t.Fatalf("%s: %v\n%s", s.Title, err, s.Script)
		}
	}
	for what, sql := range map[string]string{
		"roles":              "SELECT count(*)::text FROM pg_roles WHERE rolname IN ($1, $2)",
		"schemas":            "SELECT count(*)::text FROM pg_namespace WHERE nspname LIKE 'datactl%' AND $1 <> $2",
		"functions":          "SELECT count(*)::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname LIKE 'datactl%' AND $1 <> $2",
		"table privileges":   "SELECT count(*)::text FROM pg_class c, unnest(c.relacl) a WHERE a::text LIKE '%' || $1 || '%' OR a::text LIKE '%' || $2 || '%'",
		"column privileges":  "SELECT count(*)::text FROM pg_attribute c, unnest(c.attacl) a WHERE a::text LIKE '%' || $1 || '%' OR a::text LIKE '%' || $2 || '%'",
		"database rights":    "SELECT count(*)::text FROM pg_database c, unnest(c.datacl) a WHERE a::text LIKE '%' || $1 || '%' OR a::text LIKE '%' || $2 || '%'",
		"schema rights":      "SELECT count(*)::text FROM pg_namespace c, unnest(c.nspacl) a WHERE a::text LIKE '%' || $1 || '%' OR a::text LIKE '%' || $2 || '%'",
		"default privileges": "SELECT count(*)::text FROM pg_default_acl c, unnest(c.defaclacl) a WHERE a::text LIKE '%' || $1 || '%' OR a::text LIKE '%' || $2 || '%'",
	} {
		if n := d.query1(sql, scan, d.account); n != "0" {
			t.Errorf("%s %s of datactl remain", n, what)
		}
	}
	// Nothing else moved, and what datactl took away stays away.
	if after := customer(); after != before {
		t.Errorf("the customer's own permissions changed:\n%s\n\nbefore:\n%s", after, before)
	}
	if got := d.options(t, "g_support", "g_finance"); got != "none" {
		t.Errorf("the change was undone by leaving: %s", got)
	}
	if d.reads(t, "agent", "salary") || !d.reads(t, "fin", "salary") {
		t.Error("the agent reads payroll again, or finance cannot")
	}
	// The statement in the report still brings exactly that permission back.
	if _, err := d.super.PgConn().Exec(ctx, was.Undo).ReadAll(); err != nil {
		t.Fatalf("%s: %v", was.Undo, err)
	}
	if got := d.options(t, "g_support", "g_finance"); !strings.Contains(got, "admin=t inherit=t set=f") {
		t.Errorf("after the statement: %s", got)
	}
}
