//go:build connectors

package mysql

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

type factSet struct {
	principals map[string]connector.Principal
	members    []connector.Membership
	grants     []connector.Grant
}

func collect(facts []connector.AccessFact) factSet {
	f := factSet{principals: map[string]connector.Principal{}}
	for _, x := range facts {
		switch {
		case x.Principal != nil:
			f.principals[x.Principal.Ref.ID] = *x.Principal
		case x.Membership != nil:
			f.members = append(f.members, *x.Membership)
		case x.Grant != nil:
			f.grants = append(f.grants, *x.Grant)
		}
	}
	return f
}

func (f factSet) grantsOf(principal, resource string) []connector.Grant {
	var out []connector.Grant
	for _, g := range f.grants {
		if g.Principal == principal && (resource == "" || g.Resource == resource) {
			out = append(out, g)
		}
	}
	return out
}

func (f factSet) member(member, group string) *connector.Membership {
	for i, m := range f.members {
		if m.Member == member && m.Group == group {
			return &f.members[i]
		}
	}
	return nil
}

func hasAction(gs []connector.Grant, action, native string) bool {
	return slices.ContainsFunc(gs, func(g connector.Grant) bool {
		return slices.Contains(g.Actions, action) && (native == "" || strings.Contains(g.Native, native))
	})
}

func TestAccessFactsDescribeAccountsRolesAndGrants(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("acc")
		d := quoteIdent(db)
		e.exec("CREATE TABLE " + d + ".people (id INT PRIMARY KEY, name VARCHAR(20), salary INT)")
		e.exec("CREATE TABLE " + d + ".other (id INT PRIMARY KEY)")
		e.exec("CREATE VIEW " + d + ".v AS SELECT id, name FROM " + d + ".people")
		e.exec("CREATE PROCEDURE " + d + ".p() SQL SECURITY DEFINER SELECT 1")
		e.exec("CREATE PROCEDURE " + d + ".q() SQL SECURITY INVOKER SELECT 2")
		role := e.prefix + "_analyst"
		rolePrincipal := accountID(role, "%")
		if e.maria() {
			e.exec("CREATE ROLE " + quoteIdent(role))
			e.users = append(e.users, quoteIdent(role))
			rolePrincipal = accountID(role, "")
			e.exec("GRANT SELECT ON " + d + ".people TO " + quoteIdent(role))
		} else {
			e.exec("CREATE ROLE '" + role + "'@'%'")
			e.users = append(e.users, "'"+role+"'@'%'")
			e.exec("GRANT SELECT ON " + d + ".people TO '" + role + "'@'%'")
		}
		reader, _ := e.user("reader", "GRANT SELECT ON "+d+".* TO %u")
		colUser, _ := e.user("colonly", "GRANT SELECT (id, name), UPDATE (name) ON "+d+".people TO %u", "GRANT INSERT ON "+d+".other TO %u WITH GRANT OPTION")
		exec, _ := e.user("exec", "GRANT EXECUTE ON PROCEDURE "+d+".p TO %u", "GRANT EXECUTE ON PROCEDURE "+d+".q TO %u")
		member, _ := e.user("member")
		other, _ := e.user("other")
		locked, _ := e.user("locked")
		expired, _ := e.user("expired")
		e.exec("ALTER USER '" + locked + "'@'%' ACCOUNT LOCK")
		e.exec("ALTER USER '" + expired + "'@'%' PASSWORD EXPIRE")
		if e.maria() {
			e.exec("GRANT " + quoteIdent(role) + " TO '" + member + "'@'%' WITH ADMIN OPTION")
			e.exec("SET DEFAULT ROLE " + quoteIdent(role) + " FOR '" + member + "'@'%'")
			e.exec("GRANT " + quoteIdent(role) + " TO '" + other + "'@'%'")
		} else {
			e.exec("GRANT '" + role + "'@'%' TO '" + member + "'@'%' WITH ADMIN OPTION")
			e.exec("SET DEFAULT ROLE ALL TO '" + member + "'@'%'")
			e.exec("GRANT '" + role + "'@'%' TO '" + other + "'@'%'")
		}
		// GRANT PROXY needs a privileged client address; the rows are what it stores.
		e.exec("INSERT INTO mysql.proxies_priv (Host, User, Proxied_host, Proxied_user, With_grant, Grantor) VALUES ('%', '" + other + "', '%', '" + reader + "', 0, '')")
		e.exec("FLUSH PRIVILEGES")
		t.Cleanup(func() {
			_ = e.tryExec("DELETE FROM mysql.proxies_priv WHERE User = '" + other + "'")
			_ = e.tryExec("FLUSH PRIVILEGES")
		})
		scan, spw := e.scanUser(db)
		e.grantAccessReads(scan)
		s := e.open(scan, spw, "databases", db)
		f := collect(accessAll(t, s, connector.Scope{}))

		pid := func(name string) string { return accountID(name, "%") }
		// Principals.
		pr := f.principals[pid(reader)]
		if pr.Kind != "user" || pr.Name != reader+"@%" || pr.Attributes["host_any"] != "true" || pr.Enabled == nil || !*pr.Enabled || pr.Attributes["locked"] != "false" {
			t.Errorf("reader: %+v", pr)
		}
		if p := f.principals[pid(locked)]; p.Enabled == nil || *p.Enabled || p.Attributes["locked"] != "true" {
			t.Errorf("locked: %+v", p)
		}
		if p := f.principals[pid(expired)]; p.Enabled == nil || *p.Enabled || p.Attributes["password_expired"] != "true" {
			t.Errorf("expired: %+v", p)
		}
		ro := f.principals[rolePrincipal]
		if ro.Kind != "group" || ro.Enabled != nil || ro.Attributes["role"] != "true" {
			t.Errorf("role: %+v", ro)
		}
		if p := f.principals[publicID]; p.Kind != "everyone" || p.Name != "PUBLIC" {
			t.Errorf("PUBLIC: %+v", p)
		}
		// Memberships: default and admin option, a role that is granted but not default, a proxy.
		m := f.member(pid(member), rolePrincipal)
		if m == nil || !m.Inherits || m.Attributes["admin_option"] != "true" || m.Attributes["default_role"] != "true" || !strings.Contains(m.Condition, "default role") {
			t.Errorf("default role membership: %+v", m)
		}
		var ref map[string]any
		if m == nil || json.Unmarshal([]byte(m.ChangeRef), &ref) != nil || ref["op"] != "revoke_role" || ref["role"] != role || ref["user"] != member {
			t.Errorf("change ref: %v", ref)
		}
		if m2 := f.member(pid(other), rolePrincipal); m2 == nil || m2.Inherits || !strings.Contains(m2.Condition, "SET ROLE") || m2.Attributes["admin_option"] != "false" {
			t.Errorf("role that is not a default role: %+v", m2)
		}
		if px := f.member(pid(other), pid(reader)); px == nil || px.Inherits || px.Attributes["proxy"] != "true" {
			t.Errorf("proxy: %+v", px)
		}
		// Grants.
		dbRes, peopleRes, otherRes := dbID(db), tableID(db, "people"), tableID(db, "other")
		if gs := f.grantsOf(pid(reader), dbRes); !hasAction(gs, "read", "SELECT") || gs[0].Attributes["level"] != "database" || gs[0].Attributes["match"] != "exact" || gs[0].Attributes["rank"] != "128" || !strings.HasPrefix(gs[0].Attributes["pattern"], e.prefix) && !strings.Contains(gs[0].Attributes["pattern"], db) {
			t.Errorf("database grant: %+v", gs)
		}
		cg := f.grantsOf(pid(colUser), peopleRes)
		var sel, upd *connector.Grant
		for i := range cg {
			if cg[i].Native == "SELECT" {
				sel = &cg[i]
			}
			if cg[i].Native == "UPDATE" {
				upd = &cg[i]
			}
		}
		if sel == nil || upd == nil || !slices.Equal(sel.Columns, []string{"id", "name"}) || !slices.Equal(upd.Columns, []string{"name"}) || sel.Attributes["level"] != "column" || !slices.Contains(upd.Actions, "write") {
			t.Errorf("column grants: %+v", cg)
		}
		if gs := f.grantsOf(pid(colUser), otherRes); !hasAction(gs, "write", "INSERT") || gs[0].Attributes["grant_option"] != "true" || gs[0].Attributes["level"] != "table" {
			t.Errorf("table grant with grant option: %+v", gs)
		}
		if gs := f.grantsOf(rolePrincipal, peopleRes); !hasAction(gs, "read", "SELECT") {
			t.Errorf("a role's own grant: %+v", gs)
		}
		// Routines: execute is "list", and a DEFINER routine is marked as an indirect path.
		var defRoutine, invRoutine *connector.Grant
		eg := f.grantsOf(pid(exec), dbRes)
		for i := range eg {
			switch eg[i].Attributes["routine"] {
			case "p":
				defRoutine = &eg[i]
			case "q":
				invRoutine = &eg[i]
			}
		}
		if defRoutine == nil || invRoutine == nil || !slices.Contains(defRoutine.Actions, "list") || defRoutine.Attributes["kind"] != "routine" || defRoutine.Attributes["sql_security"] != "DEFINER" ||
			defRoutine.Attributes["indirect"] == "" || invRoutine.Attributes["sql_security"] != "" {
			t.Errorf("routine grants: %+v %+v", defRoutine, invRoutine)
		}
		// A DEFINER view has an admin grant for its definer that says reads run as it.
		var viewDef *connector.Grant
		for i, g := range f.grants {
			if g.Resource == tableID(db, "v") && g.Attributes["level"] == "definer" {
				viewDef = &f.grants[i]
			}
		}
		if viewDef == nil || !slices.Contains(viewDef.Actions, "admin") || viewDef.Attributes["indirect"] == "" || viewDef.Native != "SQL SECURITY DEFINER" {
			t.Errorf("view definer: %+v", viewDef)
		}
		// Every change reference parses and names what it removes.
		for _, g := range f.grants {
			if g.ChangeRef == "" {
				continue
			}
			var r map[string]any
			if err := json.Unmarshal([]byte(g.ChangeRef), &r); err != nil || r["v"] != float64(1) || (r["op"] != "revoke" && r["op"] != "restore_privileges") {
				t.Fatalf("change ref %q: %v", g.ChangeRef, err)
			}
		}
		// A scope keeps the other tables' grants out.
		scoped := collect(accessAll(t, s, connector.Scope{Include: []string{db + "/other"}}))
		for _, g := range scoped.grants {
			if g.Resource == peopleRes {
				t.Errorf("a grant on a table outside the scope: %+v", g)
			}
		}
		if len(scoped.grantsOf(pid(colUser), otherRes)) == 0 {
			t.Error("the scoped table's grant is missing")
		}
		// No password hash in any fact.
		blob, _ := json.Marshal(map[string]any{"principals": f.principals, "members": f.members, "grants": f.grants})
		if m := regexp.MustCompile(`\*[0-9A-F]{40}|\$A\$005\$|\$mysql`).Find(blob); m != nil {
			t.Errorf("a password hash is in the facts: %s", m)
		}
		if strings.Contains(string(blob), spw) {
			t.Error("the scanning password is in the facts")
		}
	})
}

func TestDatabasePatternsAreExpandedWithTheirEscapes(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		p := e.prefix
		lit, wild, other := p+"xw_1", p+"xwZ1", p+"xwq"
		for _, n := range []string{lit, wild, other} {
			e.dbNamed(n)
			e.exec("CREATE DATABASE " + quoteIdent(n))
			e.exec("CREATE TABLE " + quoteIdent(n) + ".t (id INT)")
		}
		esc, _ := e.user("escaped", "GRANT SELECT ON `"+p+`xw\_1`+"`.* TO %u")
		wc, _ := e.user("wild", "GRANT SELECT ON `"+p+"xw_1`.* TO %u")
		pct, _ := e.user("percent", "GRANT SELECT ON `"+p+"xw%`.* TO %u")
		scan, spw := e.user("scan", "GRANT SELECT ON *.* TO %u")
		e.grantAccessReads(scan)
		s := e.open(scan, spw, "databases", strings.Join([]string{lit, wild, other}, ","))
		f := collect(accessAll(t, s, connector.Scope{}))
		covers := func(user string) []string {
			var out []string
			for _, g := range f.grantsOf(accountID(user, "%"), "") {
				if g.Attributes["level"] == "database" {
					out = append(out, strings.TrimPrefix(g.Resource, "my:db:"+p+"x"))
				}
			}
			slices.Sort(out)
			return out
		}
		if got := covers(esc); !slices.Equal(got, []string{"w_1"}) {
			t.Errorf("an escaped underscore is literal: %v", got)
		}
		if got := covers(wc); !slices.Equal(got, []string{"wZ1", "w_1"}) {
			t.Errorf("an underscore is a wildcard: %v", got)
		}
		if got := covers(pct); !slices.Equal(got, []string{"wZ1", "w_1", "wq"}) {
			t.Errorf("a percent sign is a wildcard: %v", got)
		}
		g := f.grantsOf(accountID(wc, "%"), dbID(wild))[0]
		if g.Attributes["match"] != "wildcard" || g.Attributes["pattern"] != p+"xw_1" || g.Attributes["rank"] == "128" {
			t.Errorf("wildcard attributes: %v", g.Attributes)
		}
		if g := f.grantsOf(accountID(esc, "%"), dbID(lit))[0]; g.Attributes["match"] != "exact" || g.Attributes["rank"] != "128" {
			t.Errorf("escaped attributes: %v", g.Attributes)
		}
		// Global grants appear on every database in scope.
		if gs := f.grantsOf(accountID(scan, "%"), dbID(other)); !hasAction(gs, "read", "SELECT") || gs[0].Attributes["level"] != "global" {
			t.Errorf("global grant: %+v", gs)
		}
	})
}

func TestMySQLMandatoryRolesAndPartialRevokes(t *testing.T) {
	e := newEnv(t, KindMySQL)
	db := e.db("mand")
	other := e.db("mand2")
	e.exec("CREATE TABLE " + db + ".t (id INT)")
	e.exec("CREATE TABLE " + other + ".t (id INT)")
	role := e.prefix + "_mandatory"
	e.exec("CREATE ROLE '" + role + "'@'%'")
	e.users = append(e.users, "'"+role+"'@'%'")
	e.exec("GRANT SELECT ON " + quoteIdent(db) + ".* TO '" + role + "'@'%'")
	e.exec("SET GLOBAL mandatory_roles = '" + role + "@%'")
	t.Cleanup(func() { _ = e.tryExec("SET GLOBAL mandatory_roles = ''") })
	scan, spw := e.user("scan", "GRANT SELECT ON *.* TO %u")
	e.grantAccessReads(scan)
	s := e.open(scan, spw, "databases", db+","+other)
	f := collect(accessAll(t, s, connector.Scope{}))
	m := f.member(publicID, accountID(role, "%"))
	if m == nil || m.Inherits || !strings.Contains(m.Condition, "mandatory") || m.Attributes["mandatory"] != "true" {
		t.Errorf("mandatory role is granted to every account but needs SET ROLE: %+v", m)
	}
	e.exec("SET GLOBAL activate_all_roles_on_login = ON")
	t.Cleanup(func() { _ = e.tryExec("SET GLOBAL activate_all_roles_on_login = OFF") })
	f = collect(accessAll(t, s, connector.Scope{}))
	if m := f.member(publicID, accountID(role, "%")); m == nil || !m.Inherits {
		t.Errorf("with activate_all_roles_on_login the mandatory role is active: %+v", m)
	}
	e.exec("SET GLOBAL activate_all_roles_on_login = OFF")
	// Partial revokes.
	e.exec("SET GLOBAL partial_revokes = ON")
	u, _ := e.user("restricted", "GRANT SELECT ON *.* TO %u")
	t.Cleanup(func() {
		// The setting cannot go back while an account holds a restriction.
		_ = e.tryExec("DROP USER '" + u + "'@'%'")
		if err := e.tryExec("SET GLOBAL partial_revokes = OFF"); err != nil {
			t.Errorf("partial_revokes could not be turned off again: %v", err)
		}
	})
	e.exec("REVOKE SELECT ON " + quoteIdent(other) + ".* FROM '" + u + "'@'%'")
	f = collect(accessAll(t, s, connector.Scope{}))
	gs := f.grantsOf(accountID(u, "%"), dbID(other))
	var deny *connector.Grant
	for i := range gs {
		if gs[i].Effect == "deny" {
			deny = &gs[i]
		}
	}
	if deny == nil || !slices.Contains(deny.Actions, "read") || deny.Attributes["partial_revoke"] != "true" || !strings.Contains(f.principals[accountID(u, "%")].Attributes["partial_revokes"], other) {
		t.Errorf("partial revoke: %+v", gs)
	}
	if !hasAction(f.grantsOf(accountID(u, "%"), dbID(db)), "read", "SELECT") {
		t.Error("the database that is not revoked keeps its global grant")
	}
	// With partial revokes on, wildcards in grants are literal; a pattern matches only its own name.
	e.exec("GRANT SELECT ON `" + db[:len(db)-1] + "%`.* TO '" + u + "'@'%'")
	f = collect(accessAll(t, s, connector.Scope{}))
	for _, g := range f.grantsOf(accountID(u, "%"), dbID(db)) {
		if g.Attributes["level"] == "database" {
			t.Errorf("a wildcard grant matched a database although partial revokes make wildcards literal: %+v", g)
		}
	}
}

func TestMariaDBPublicRole(t *testing.T) {
	e := newEnv(t, KindMariaDB)
	db := e.db("pub")
	e.exec("CREATE TABLE " + db + ".t (id INT)")
	e.exec("CREATE TABLE " + db + ".t2 (id INT)")
	e.exec("GRANT SELECT ON " + db + ".t TO PUBLIC")
	t.Cleanup(func() { _ = e.tryExec("REVOKE SELECT ON " + db + ".t FROM PUBLIC") })
	scan, spw := e.user("scan", "GRANT SELECT ON *.* TO %u")
	e.grantAccessReads(scan)
	s := e.open(scan, spw, "databases", db)
	f := collect(accessAll(t, s, connector.Scope{}))
	if gs := f.grantsOf(publicID, tableID(db, "t")); !hasAction(gs, "read", "SELECT") {
		t.Errorf("a grant to PUBLIC belongs to the everyone principal: %+v", gs)
	}
	if _, ok := f.principals[accountID("PUBLIC", "")]; ok {
		t.Error("PUBLIC must not also appear as an ordinary role")
	}
	rep, err := s.Check(t.Context())
	if err != nil || !strings.Contains(rep.Properties["tls"], "TLS") {
		t.Errorf("%v %v", err, rep.Properties)
	}
}
