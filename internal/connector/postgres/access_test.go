package postgres

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/connector"
)

// factIndex makes access facts easy to query in tests.
type factIndex struct {
	t          testing.TB
	principals map[string]connector.Principal // by name
	byID       map[string]connector.Principal
	members    []connector.Membership
	grants     []connector.Grant
}

func index(t testing.TB, facts []connector.AccessFact) *factIndex {
	x := &factIndex{t: t, principals: map[string]connector.Principal{}, byID: map[string]connector.Principal{}}
	for _, f := range facts {
		switch {
		case f.Principal != nil:
			x.principals[f.Principal.Name] = *f.Principal
			x.byID[f.Principal.Ref.ID] = *f.Principal
		case f.Membership != nil:
			x.members = append(x.members, *f.Membership)
		case f.Grant != nil:
			x.grants = append(x.grants, *f.Grant)
		}
	}
	return x
}

func (x *factIndex) pid(name string) string {
	p, ok := x.principals[name]
	if !ok {
		x.t.Fatalf("principal %q not emitted", name)
	}
	return p.Ref.ID
}

// find returns grants on a resource for a principal whose Native mentions priv.
func (x *factIndex) find(resource, principal, priv string) []connector.Grant {
	var out []connector.Grant
	for _, g := range x.grants {
		if g.Resource == resource && g.Principal == principal && strings.Contains(g.Native, priv) && g.Attributes["implicit"] == "" {
			out = append(out, g)
		}
	}
	return out
}

func TestAccessPrincipalsMembershipsAndSuperuser(t *testing.T) {
	e := newEnv(t)
	boss := e.createRole("boss", "SUPERUSER")
	grp := e.role("grp")
	e.exec(`CREATE ROLE ` + grp + ` NOLOGIN`)
	inh := e.createRole("inh", "INHERIT")
	noinh := e.createRole("noinh", "NOINHERIT VALID UNTIL '2001-01-01'")
	e.exec(`GRANT ` + grp + ` TO ` + inh + `; GRANT ` + grp + ` TO ` + noinh)
	e.exec(`GRANT pg_read_all_data TO ` + inh)
	x := index(t, accessAll(t, e.open("postgres"), connector.Scope{}))

	if p := x.principals["PUBLIC"]; p.Kind != "everyone" {
		t.Fatalf("PUBLIC: %+v", p)
	}
	if p := x.principals[boss]; p.Attributes["superuser"] != "true" || p.Kind != "user" || p.Enabled == nil || !*p.Enabled {
		t.Fatalf("boss: %+v", p)
	}
	if p := x.principals[grp]; p.Kind != "group" || p.Enabled != nil {
		t.Fatalf("group: %+v", p)
	}
	// VALID UNTIL ends the password. The role can still sign in with a
	// certificate, so it is neither disabled nor simply active.
	if p := x.principals[noinh]; p.Enabled == nil || !*p.Enabled || p.Attributes["password_expired"] != "true" || p.Attributes["valid_until"] == "" || p.Attributes["inherit"] != "false" {
		t.Fatalf("expired role: %+v", p)
	}
	if p := x.principals["pg_read_all_data"]; p.Attributes["predefined"] != "true" {
		t.Fatalf("predefined: %+v", p)
	}
	var sawInh, sawNoInh bool
	for _, m := range x.members {
		if m.Group == x.pid(grp) && m.Member == x.pid(inh) {
			sawInh = m.Inherits && m.Attributes["set_option"] == "true"
			if !strings.Contains(m.ChangeRef, "revoke_membership") {
				t.Fatalf("membership change ref %q", m.ChangeRef)
			}
		}
		if m.Group == x.pid(grp) && m.Member == x.pid(noinh) {
			sawNoInh = !m.Inherits
		}
	}
	if !sawInh || !sawNoInh {
		t.Fatalf("memberships: inherit=%v noinherit=%v of %d", sawInh, sawNoInh, len(x.members))
	}
	// Superuser and the predefined role are implicit grants on the database.
	var su, pre bool
	for _, g := range x.grants {
		if g.Principal == x.pid(boss) && g.Native == "SUPERUSER" && g.Attributes["implicit"] == "superuser" {
			su = true
		}
		if g.Principal == x.pid("pg_read_all_data") && g.Attributes["implicit"] == "predefined_role" && strings.Contains(g.Attributes["covers"], "SELECT") {
			pre = true
		}
	}
	if !su || !pre {
		t.Fatalf("implicit grants: superuser=%v predefined=%v", su, pre)
	}
}

func TestAccessAclDefaultsPublicAndColumns(t *testing.T) {
	e := newEnv(t)
	owner := e.createRole("owner", "")
	reader := e.createRole("reader", "")
	colr := e.createRole("colr", "")
	e.exec(`
		REVOKE ALL ON SCHEMA public FROM PUBLIC;
		GRANT USAGE ON SCHEMA public TO ` + reader + `, ` + colr + `;
		CREATE TABLE null_acl (a int); ALTER TABLE null_acl OWNER TO ` + owner + `;
		CREATE TABLE shared (a int, b int); GRANT SELECT ON shared TO PUBLIC; GRANT UPDATE ON shared TO ` + reader + ` WITH GRANT OPTION;
		CREATE TABLE cols (a int, b int, c int); GRANT SELECT (a, c) ON cols TO ` + colr + `;
		CREATE SCHEMA closed; CREATE TABLE closed.t (a int); GRANT SELECT ON closed.t TO ` + reader + `;
		ALTER TABLE shared ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON shared USING (a > 0);
		REVOKE CONNECT ON DATABASE ` + e.db + ` FROM PUBLIC`)
	s := e.open("postgres")
	objs := byPath(discoverAll(t, s, connector.Scope{}))
	x := index(t, accessAll(t, s, connector.Scope{}))
	id := func(key string) string { return mustGet(t, objs, key).Ref.ID }

	// NULL ACL: the documented default gives the owner everything and nobody else anything.
	if g := x.find(id("table:public/null_acl"), x.pid(owner), "SELECT"); len(g) != 1 || g[0].Actions[0] != "read" {
		t.Fatalf("owner's default SELECT: %+v", g)
	}
	if g := x.find(id("table:public/null_acl"), x.pid("PUBLIC"), "SELECT"); len(g) != 0 {
		t.Fatalf("a NULL ACL must not grant PUBLIC anything: %+v", g)
	}
	var owned bool
	for _, g := range x.grants {
		owned = owned || (g.Resource == id("table:public/null_acl") && g.Native == "OWNER" && g.Principal == x.pid(owner) && g.Actions[0] == "admin")
	}
	if !owned {
		t.Fatal("ownership fact missing")
	}
	// PUBLIC grant.
	if g := x.find(id("table:public/shared"), x.pid("PUBLIC"), "SELECT"); len(g) != 1 || g[0].Attributes["schema_usage"] != "missing" {
		t.Fatalf("PUBLIC grant: %+v (schema public has no PUBLIC usage)", g)
	} else if !strings.Contains(g[0].Condition, "row level security") || !strings.Contains(g[0].Condition, "a > 0") {
		t.Fatalf("policy condition missing: %q", g[0].Condition)
	}
	if g := x.find(id("table:public/shared"), x.pid(reader), "UPDATE"); len(g) != 1 || g[0].Actions[0] != "write" || g[0].Attributes["grant_option"] != "true" {
		t.Fatalf("grant option: %+v", g)
	}
	// Column grants.
	g := x.find(id("table:public/cols"), x.pid(colr), "SELECT")
	if len(g) != 1 || strings.Join(g[0].Columns, ",") != "a,c" || g[0].Attributes["schema_usage"] != "granted" {
		t.Fatalf("column grant: %+v", g)
	}
	// Schema without USAGE for the grantee: the grant exists but says it does not reach.
	if g := x.find(id("table:closed/t"), x.pid(reader), "SELECT"); len(g) != 1 || g[0].Attributes["schema_usage"] != "missing" {
		t.Fatalf("grant without schema usage: %+v", g)
	}
	// Revoked default: PUBLIC no longer has CONNECT; schema public has no PUBLIC USAGE.
	if g := x.find(id("database:"+e.db), x.pid("PUBLIC"), "CONNECT"); len(g) != 0 {
		t.Fatalf("revoked default CONNECT still reported: %+v", g)
	}
	if g := x.find(id("schema:public"), x.pid("PUBLIC"), "USAGE"); len(g) != 0 {
		t.Fatalf("revoked schema USAGE still reported: %+v", g)
	}
	if g := x.find(id("schema:public"), x.pid(reader), "USAGE"); len(g) != 1 || g[0].Actions[0] != "list" {
		t.Fatalf("schema usage grant: %+v", g)
	}
	// Default database ACL when it was never touched is exercised by TestAccessDefaultDatabaseACL.
}

func TestAccessDefaultDatabaseACL(t *testing.T) {
	e := newEnv(t)
	x := index(t, accessAll(t, e.open("postgres"), connector.Scope{}))
	dbRes := ""
	for _, g := range x.grants {
		if g.Native == "OWNER" && strings.Count(g.Resource, ":") == 2 {
			dbRes = g.Resource
		}
	}
	if g := x.find(dbRes, x.pid("PUBLIC"), "CONNECT"); len(g) != 1 {
		t.Fatalf("the default database ACL gives PUBLIC CONNECT: %+v", g)
	}
}

// revokeSQL turns a ChangeRef into the statement an executor would run.
func revokeSQL(t testing.TB, ref string) string {
	t.Helper()
	var o objectRef
	if err := json.Unmarshal([]byte(ref), &o); err != nil || o.Op != "revoke" {
		t.Fatalf("change ref %q: %v", ref, err)
	}
	q := func(s string) string { return pgx.Identifier{s}.Sanitize() }
	grantee := "PUBLIC"
	if o.Grantee != "PUBLIC" {
		grantee = q(o.Grantee)
	}
	privs := strings.Join(o.Privileges, ", ")
	if len(o.Columns) > 0 {
		cs := make([]string, len(o.Columns))
		for i, c := range o.Columns {
			cs[i] = q(c)
		}
		var parts []string
		for _, p := range o.Privileges {
			parts = append(parts, p+" ("+strings.Join(cs, ", ")+")")
		}
		privs = strings.Join(parts, ", ")
	}
	on := ""
	switch o.Kind {
	case "table", "column":
		on = "TABLE " + pgx.Identifier{o.Schema, o.Object}.Sanitize()
	case "database":
		on = "DATABASE " + q(o.Database)
	}
	return "REVOKE " + privs + " ON " + on + " FROM " + grantee + " GRANTED BY " + q(o.Grantor)
}

func TestAccessChangeRefRevokesExactlyThatGrant(t *testing.T) {
	e := newEnv(t)
	a := e.createRole("a", "")
	b := e.createRole("b", "")
	e.exec(`CREATE TABLE t (x int, y int); GRANT SELECT ON t TO ` + a + `, ` + b + `; GRANT SELECT (x) ON t TO ` + b + `; GRANT USAGE ON SCHEMA public TO ` + a)
	s := e.open("postgres")
	id := mustGet(t, byPath(discoverAll(t, s, connector.Scope{})), "table:public/t").Ref.ID
	x := index(t, accessAll(t, s, connector.Scope{}))
	var target connector.Grant
	for _, g := range x.find(id, x.pid(a), "SELECT") {
		target = g
	}
	if target.ChangeRef == "" {
		t.Fatal("no change ref")
	}
	e.exec(revokeSQL(t, target.ChangeRef))
	if e.query1(`SELECT has_table_privilege($1, 't', 'SELECT')::text`, a) != "false" {
		t.Fatal("grant was not removed")
	}
	if e.query1(`SELECT has_table_privilege($1, 't', 'SELECT')::text`, b) != "true" {
		t.Fatal("another grantee lost access")
	}
	// The column-level grant is its own handle.
	var col connector.Grant
	for _, g := range x.find(id, x.pid(b), "SELECT") {
		if len(g.Columns) > 0 {
			col = g
		}
	}
	e.exec(revokeSQL(t, col.ChangeRef))
	if e.query1(`SELECT has_column_privilege($1, 't', 'x', 'SELECT')::text`, b) != "true" {
		t.Fatal("revoking the column grant must not remove the table grant")
	}
	// Membership handle.
	e.exec(`GRANT ` + a + ` TO ` + b)
	x = index(t, accessAll(t, s, connector.Scope{}))
	for _, m := range x.members {
		if m.Group == x.pid(a) && m.Member == x.pid(b) {
			// The handle names the membership as a whole; TestMembershipGivenTwice
			// covers one that several roles gave.
			var ref struct{ Role, Member string }
			if err := json.Unmarshal([]byte(m.ChangeRef), &ref); err != nil {
				t.Fatal(err)
			}
			e.exec("REVOKE " + pgx.Identifier{ref.Role}.Sanitize() + " FROM " + pgx.Identifier{ref.Member}.Sanitize())
		}
	}
	if e.query1(`SELECT pg_has_role($1, $2, 'MEMBER')::text`, b, a) != "false" {
		t.Fatal("membership was not removed")
	}
}
