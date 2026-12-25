package postgres

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/testpg"
)

// desk is a database with the usual mistake and the change helper installed.
type desk struct {
	*env
	account string // the account for changes
	facts   []connector.AccessFact
}

func newDesk(t *testing.T) *desk {
	e := newEnv(t)
	d := &desk{env: e, account: e.role("change")}
	for _, r := range []string{"hr", "fin", "agent"} {
		e.exec("CREATE ROLE " + qi(e.role(r)) + " LOGIN")
	}
	for _, r := range []string{"g_payroll", "g_finance", "g_support"} {
		e.exec("CREATE ROLE " + qi(e.role(r)))
	}
	n := func(r string) string { return qi(e.role(r)) }
	e.exec("CREATE TABLE payroll (person text, salary int)")
	e.exec("GRANT SELECT ON payroll TO " + n("g_payroll"))
	e.exec("GRANT SELECT (person) ON payroll TO " + n("g_support"))
	e.exec("GRANT " + n("g_payroll") + " TO " + n("hr") + ", " + n("g_finance"))
	e.exec("GRANT " + n("g_finance") + " TO " + n("fin"))
	e.exec("GRANT " + n("g_finance") + " TO " + n("g_support") + " WITH ADMIN TRUE, SET FALSE")
	e.exec("GRANT " + n("g_support") + " TO " + n("agent"))
	// The script is for psql and names a fixed account. Tests share a server.
	script := strings.ReplaceAll(changeHelper, ":'change_password'", "'not-a-secret'")
	script = strings.ReplaceAll(script, "CREATE ROLE datactl_change ", "CREATE ROLE "+qi(d.account)+" ")
	script = strings.ReplaceAll(script, "TO datactl_change;", "TO "+qi(d.account)+";")
	if _, err := e.super.PgConn().Exec(context.Background(), script).ReadAll(); err != nil {
		t.Fatalf("the helper script: %v", err)
	}
	e.exec("INSERT INTO datactl_change.allowed VALUES ('role', $1), ('schema', 'public')", e.role("g_finance"))
	d.facts = accessAll(t, e.open("postgres"), connector.Scope{})
	return d
}

func (d *desk) changer(t *testing.T, addr string) connector.Changer {
	t.Helper()
	st := d.settings("postgres", "change_user", d.account)
	if addr != "" {
		st["hosts"] = addr
	}
	cfg := connector.Config{SourceID: "src_test", Settings: st, Net: netx.NewPolicy(), Secrets: func(context.Context, string) (string, error) { return "", nil }}
	rules, err := New().Endpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Net.Set(rules)
	c, err := New().(connector.ChangeOpener).OpenChanger(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// membership returns the stored change reference of one membership.
func (d *desk) membership(t *testing.T, member, group string) string {
	t.Helper()
	names := map[string]string{}
	for _, f := range d.facts {
		if f.Principal != nil {
			names[f.Principal.Ref.ID] = f.Principal.Name
		}
	}
	for _, f := range d.facts {
		if m := f.Membership; m != nil && names[m.Member] == d.role(member) && names[m.Group] == d.role(group) {
			return m.ChangeRef
		}
	}
	t.Fatalf("no membership of %s in %s", member, group)
	return ""
}

func (d *desk) grant(t *testing.T, holder, native string, columns int) string {
	t.Helper()
	names := map[string]string{}
	for _, f := range d.facts {
		if f.Principal != nil {
			names[f.Principal.Ref.ID] = f.Principal.Name
		}
	}
	for _, f := range d.facts {
		if g := f.Grant; g != nil && names[g.Principal] == d.role(holder) && g.Native == native && len(g.Columns) == columns {
			return g.ChangeRef
		}
	}
	t.Fatalf("no grant %s for %s", native, holder)
	return ""
}

// reads logs in as a role and tries.
func (d *desk) reads(t *testing.T, role, what string) bool {
	t.Helper()
	c, err := pgx.Connect(context.Background(), testpg.AsUser(t, d.dsn, d.role(role)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	_, err = c.Exec(context.Background(), "SELECT "+what+" FROM payroll LIMIT 1")
	return err == nil
}

func (d *desk) options(t *testing.T, member, group string) string {
	t.Helper()
	return d.query1(`SELECT COALESCE((SELECT format('admin=%s inherit=%s set=%s by=%s', m.admin_option, m.inherit_option, m.set_option, m.grantor::regrole)
		FROM pg_auth_members m WHERE m.roleid = $1::text::regrole AND m.member = $2::text::regrole), 'none')`, qi(d.role(group)), qi(d.role(member)))
}

func TestRemoveAndRestoreMembership(t *testing.T) {
	d := newDesk(t)
	ctx := context.Background()
	c := d.changer(t, "")
	ref := d.membership(t, "g_support", "g_finance")
	before, err := c.Inspect(ctx, ref)
	if err != nil || before.Applied || !strings.HasPrefix(before.Statement, "REVOKE ") || !strings.Contains(before.Undo, "ADMIN TRUE, INHERIT TRUE, SET FALSE") {
		t.Fatalf("%+v %v", before, err)
	}
	was := d.options(t, "g_support", "g_finance")
	if !d.reads(t, "agent", "salary") {
		t.Fatal("the agent cannot read payroll to begin with")
	}
	if err := c.Apply(ctx, ref, before); err != nil {
		t.Fatal(err)
	}
	if d.reads(t, "agent", "salary") {
		t.Error("the agent still reads payroll")
	}
	for _, r := range []string{"hr", "fin"} {
		if !d.reads(t, r, "salary") {
			t.Errorf("%s lost an access that had nothing to do with it", r)
		}
	}
	if err := c.Apply(ctx, ref, before); !errors.Is(err, connector.ErrConflict) {
		t.Errorf("removing twice: %v", err)
	}
	if err := c.Revert(ctx, ref, before); err != nil {
		t.Fatal(err)
	}
	if got := d.options(t, "g_support", "g_finance"); got != was || !d.reads(t, "agent", "salary") {
		t.Errorf("restored as %q, was %q", got, was)
	}
	if err := c.Revert(ctx, ref, before); !errors.Is(err, connector.ErrConflict) {
		t.Errorf("restoring twice: %v", err)
	}
}

// TestMembershipGivenTwice covers a membership that two roles gave. A person
// means both when they say "take the agent out of finance", and one of them
// alone would change nothing.
func TestMembershipGivenTwice(t *testing.T) {
	d := newDesk(t)
	ctx := context.Background()
	lead := qi(d.role("fin"))
	d.exec("GRANT " + qi(d.role("g_finance")) + " TO " + lead + " WITH ADMIN TRUE")
	d.exec("GRANT " + qi(d.role("g_finance")) + " TO " + qi(d.role("g_support")) + " WITH INHERIT FALSE, SET TRUE GRANTED BY " + lead)
	d.facts = accessAll(t, d.open("postgres"), connector.Scope{})
	n := 0
	names := map[string]string{}
	for _, f := range d.facts {
		if f.Principal != nil {
			names[f.Principal.Ref.ID] = f.Principal.Name
		}
	}
	for _, f := range d.facts {
		if m := f.Membership; m != nil && names[m.Member] == d.role("g_support") && names[m.Group] == d.role("g_finance") {
			n++
			if !m.Inherits || m.Attributes["set_option"] != "true" || m.Attributes["admin_option"] != "true" {
				t.Errorf("the member has less than its two grants give together: %+v", m)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d memberships instead of one", n)
	}
	c := d.changer(t, "")
	ref := d.membership(t, "g_support", "g_finance")
	before, err := c.Inspect(ctx, ref)
	if err != nil || strings.Count(before.Statement, "REVOKE ") != 2 || strings.Count(before.Undo, "GRANT ") != 2 {
		t.Fatalf("the plan does not show both steps: %+v %v", before, err)
	}
	all := `SELECT string_agg(format('%s/%s/%s/%s', m.grantor::regrole, m.admin_option, m.inherit_option, m.set_option), ',' ORDER BY m.grantor)
		FROM pg_auth_members m WHERE m.roleid = $1::text::regrole AND m.member = $2::text::regrole`
	was := d.query1(all, qi(d.role("g_finance")), qi(d.role("g_support")))
	if err := c.Apply(ctx, ref, before); err != nil {
		t.Fatal(err)
	}
	if d.reads(t, "agent", "salary") {
		t.Error("the agent still reads payroll")
	}
	if err := c.Revert(ctx, ref, before); err != nil {
		t.Fatal(err)
	}
	if got := d.query1(all, qi(d.role("g_finance")), qi(d.role("g_support"))); got != was {
		t.Errorf("restored as %s, was %s", got, was)
	}
}

// TestSomebodyElsesEditWins changes the same membership between review and
// execution. The reviewed change must not run over it.
func TestSomebodyElsesEditWins(t *testing.T) {
	d := newDesk(t)
	ctx := context.Background()
	c := d.changer(t, "")
	ref := d.membership(t, "g_support", "g_finance")
	reviewed, err := c.Inspect(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	d.exec("GRANT " + qi(d.role("g_finance")) + " TO " + qi(d.role("g_support")) + " WITH ADMIN FALSE")
	edited := d.options(t, "g_support", "g_finance")
	if err := c.Apply(ctx, ref, reviewed); !errors.Is(err, connector.ErrConflict) {
		t.Fatalf("the change ran over somebody else's edit: %v", err)
	}
	if got := d.options(t, "g_support", "g_finance"); got != edited {
		t.Errorf("the edit was lost: %s", got)
	}
	// After a removal, a colleague creates the membership again on purpose.
	now, err := c.Inspect(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, ref, now); err != nil {
		t.Fatal(err)
	}
	d.exec("GRANT " + qi(d.role("g_finance")) + " TO " + qi(d.role("g_support")) + " WITH INHERIT FALSE")
	kept := d.options(t, "g_support", "g_finance")
	if err := c.Revert(ctx, ref, now); !errors.Is(err, connector.ErrConflict) {
		t.Fatalf("the restore replaced a newer decision: %v", err)
	}
	if got := d.options(t, "g_support", "g_finance"); got != kept {
		t.Errorf("the newer membership was changed: %s", got)
	}
}

// TestChangeAccountCanDoNothingElse tries what a thief of the account's
// password would try.
func TestChangeAccountCanDoNothingElse(t *testing.T) {
	d := newDesk(t)
	ctx := context.Background()
	c := d.changer(t, "")
	ref := d.membership(t, "g_finance", "g_payroll") // not on the list
	st, err := c.Inspect(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, ref, st); !errors.Is(err, connector.ErrDenied) {
		t.Errorf("a role that is not listed: %v", err)
	}
	conn, err := pgx.Connect(ctx, testpg.AsUser(t, d.dsn, d.account))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	me, fin := pgx.Identifier{d.account}.Sanitize(), qi(d.role("g_finance"))
	for _, sql := range []string{
		"SELECT * FROM payroll",
		"GRANT " + fin + " TO " + me,
		"SET ROLE " + fin,
		"SELECT datactl_change.restore_membership('" + d.role("g_finance") + "', '" + d.account + "', 'postgres')",
		"SELECT datactl_change.object_grant('restore', 'table', 'public', 'payroll', '{}', '{SELECT}', '" + d.account + "', false)",
		"SELECT datactl_change.object_grant('remove', 'table', 'public', 'payroll; DROP TABLE payroll', '{}', '{SELECT}', 'x', false)",
		"INSERT INTO datactl_change.allowed VALUES ('role', 'postgres')",
		"SELECT * FROM datactl_change.removed",
	} {
		if _, err := conn.Exec(ctx, sql); err == nil {
			t.Errorf("the account for changes could run: %s", sql)
		}
	}
	if _, err := New().(connector.ChangeOpener).OpenChanger(ctx, connector.Config{Settings: map[string]string{"hosts": "x", "database": "x", "user": "same", "change_user": "same"}, Net: netx.NewPolicy()}); err == nil {
		t.Error("the scanning account was accepted for changes")
	}
}

func TestRemoveGrantKeepsOtherWork(t *testing.T) {
	d := newDesk(t)
	ctx := context.Background()
	c := d.changer(t, "")
	for _, x := range []struct{ holder, native string }{{"g_payroll", "SELECT"}, {"g_support", "SELECT"}} {
		columns := 0
		if x.holder == "g_support" {
			columns = 1
		}
		ref := d.grant(t, x.holder, x.native, columns)
		before, err := c.Inspect(ctx, ref)
		if err != nil || before.Applied {
			t.Fatalf("%+v %v", before, err)
		}
		// Meanwhile a colleague grants something on the same table.
		d.exec("GRANT INSERT ON payroll TO " + qi(d.role("fin")))
		if err := c.Apply(ctx, ref, before); err != nil {
			t.Fatalf("%s: %v", x.holder, err)
		}
		if now, err := c.Inspect(ctx, ref); err != nil || !now.Applied {
			t.Errorf("%s keeps the grant: %+v %v", x.holder, now, err)
		}
		if d.query1("SELECT has_table_privilege($1, 'payroll', 'INSERT')::text", d.role("fin")) != "true" {
			t.Error("the colleague's grant was lost")
		}
		if err := c.Revert(ctx, ref, before); err != nil {
			t.Fatal(err)
		}
		if now, err := c.Inspect(ctx, ref); err != nil || now.Version != before.Version {
			t.Errorf("%s got back %+v instead of %+v: %v", x.holder, now, before, err)
		}
	}
}

// TestTableGrantLeavesColumnGrants removes a grant on a table from a role that
// also has one on a column. PostgreSQL itself would take both.
func TestTableGrantLeavesColumnGrants(t *testing.T) {
	d := newDesk(t)
	ctx := context.Background()
	d.exec("GRANT SELECT (person) ON payroll TO " + qi(d.role("g_payroll")) + " WITH GRANT OPTION")
	d.facts = accessAll(t, d.open("postgres"), connector.Scope{})
	acl := func() string {
		return d.query1("SELECT coalesce((SELECT attacl::text FROM pg_attribute WHERE attrelid = 'payroll'::regclass AND attname = 'person'), '-')")
	}
	was := acl()
	for _, helper := range []bool{true, false} {
		if !helper {
			d.exec("DROP SCHEMA datactl_change CASCADE")
			d.exec("ALTER ROLE " + qi(d.account) + " SUPERUSER")
		}
		c := d.changer(t, "")
		ref := d.grant(t, "g_payroll", "SELECT", 0)
		before, err := c.Inspect(ctx, ref)
		if err != nil || !strings.Contains(before.Statement, "GRANT SELECT (\"person\")") {
			t.Fatalf("the reviewer does not see what happens to the column: %+v %v", before, err)
		}
		if err := c.Apply(ctx, ref, before); err != nil {
			t.Fatal(err)
		}
		if d.reads(t, "hr", "salary") || !d.reads(t, "hr", "person") {
			t.Errorf("helper %t: the table grant or the column grant is wrong after the removal", helper)
		}
		if got := acl(); got != was {
			t.Errorf("helper %t: the grant on the column became %s, was %s", helper, got, was)
		}
		if err := c.Revert(ctx, ref, before); err != nil {
			t.Fatal(err)
		}
		if !d.reads(t, "hr", "salary") || acl() != was {
			t.Errorf("helper %t: not restored", helper)
		}
	}
}

// TestLostAnswerIsUncertain loses the server's answer to the commit. The
// change happened, and the executor must not claim either way.
func TestLostAnswerIsUncertain(t *testing.T) {
	d := newDesk(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				server, err := net.Dial("tcp", d.addr)
				if err != nil {
					return
				}
				defer server.Close()
				cut := make(chan struct{})
				go func() {
					buf := make([]byte, 32<<10)
					for {
						n, err := client.Read(buf)
						if err != nil {
							return
						}
						last := bytes.Contains(bytes.ToLower(buf[:n]), []byte("commit"))
						if last {
							close(cut)
						}
						if _, err := server.Write(buf[:n]); err != nil {
							return
						}
						if last {
							time.Sleep(300 * time.Millisecond) // the server commits
							_ = client.Close()
							return
						}
					}
				}()
				buf := make([]byte, 32<<10)
				for {
					n, err := server.Read(buf)
					if err != nil {
						return
					}
					select {
					case <-cut:
						return // the answer never arrives
					default:
					}
					if _, err := client.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	ctx := context.Background()
	c := d.changer(t, ln.Addr().String())
	ref := d.membership(t, "g_support", "g_finance")
	before, err := c.Inspect(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, ref, before); !errors.Is(err, connector.ErrUncertain) {
		t.Fatalf("a lost answer is reported as %v", err)
	}
	if now, err := c.Inspect(ctx, ref); err != nil || !now.Applied {
		t.Errorf("looking again: %+v %v", now, err)
	}
}
