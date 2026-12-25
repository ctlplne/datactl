package mysql

import (
	"reflect"
	"strings"
	"testing"
)

// fakeHash has the shape of a mysql_native_password hash and is built at run
// time so that no secret-looking value is in the repository.
func fakeHash() string {
	return "*" + strings.ToUpper(strings.Repeat("c0ffee", 7)[:40])
}

func TestParseGrantStatements(t *testing.T) {
	cases := []struct {
		line      string
		level     string
		db, table string
		privs     []string
		cols      map[string][]string
		with      bool
		revoke    bool
	}{
		{"GRANT USAGE ON *.* TO `u`@`%`", "global", "*", "*", []string{"USAGE"}, nil, false, false},
		{"GRANT SELECT, INSERT ON `app`.* TO `u`@`%` WITH GRANT OPTION", "db", "app", "*", []string{"SELECT", "INSERT"}, nil, true, false},
		{"GRANT SELECT (`a`, `b c`), UPDATE (`a`) ON `app`.`t` TO `u`@`%`", "table", "app", "t", []string{"SELECT", "UPDATE"}, map[string][]string{"SELECT": {"a", "b c"}, "UPDATE": {"a"}}, false, false},
		{"GRANT ALL PRIVILEGES ON *.* TO `root`@`localhost` WITH GRANT OPTION", "global", "*", "*", []string{"ALL PRIVILEGES"}, nil, true, false},
		{"GRANT EXECUTE ON PROCEDURE `app`.`p` TO `u`@`%`", "routine", "app", "p", []string{"EXECUTE"}, nil, false, false},
		{"GRANT SELECT ON `we``ird.db`.`t.x` TO `u`@`%`", "table", "we`ird.db", "t.x", []string{"SELECT"}, nil, false, false},
		{"GRANT SELECT ON `d1`.`t` TO PUBLIC", "table", "d1", "t", []string{"SELECT"}, nil, false, false},
		{"GRANT SELECT ON *.* TO `u`@`%` IDENTIFIED BY PASSWORD '" + fakeHash() + "' WITH GRANT OPTION", "global", "*", "*", []string{"SELECT"}, nil, true, false},
		{"REVOKE SELECT ON `d1x`.* FROM `u1`@`%`", "db", "d1x", "*", []string{"SELECT"}, nil, false, true},
		{"GRANT BACKUP_ADMIN ON *.* TO `u`@`%`", "global", "*", "*", []string{"BACKUP_ADMIN"}, nil, false, false},
	}
	for _, c := range cases {
		g, ok := parseGrant(c.line)
		if !ok {
			t.Errorf("not parsed: %s", c.line)
			continue
		}
		var names []string
		for _, p := range g.privs {
			names = append(names, p.name)
			if want, has := c.cols[p.name]; has && !reflect.DeepEqual(p.columns, want) {
				t.Errorf("%s: columns of %s are %v, want %v", c.line, p.name, p.columns, want)
			}
		}
		if g.level != c.level || g.db != c.db || g.table != c.table || !reflect.DeepEqual(names, c.privs) || g.withGrant != c.with || g.revoke != c.revoke {
			t.Errorf("%s: parsed level=%s db=%q table=%q privs=%v with=%v revoke=%v", c.line, g.level, g.db, g.table, names, g.withGrant, g.revoke)
		}
	}
	if g, ok := parseGrant("GRANT `r1`@`%`, `r2`@`%` TO `u`@`%`"); !ok || g.level != "role" {
		t.Errorf("role grant: %+v %v", g, ok)
	}
	if g, ok := parseGrant("GRANT PROXY ON ''@'' TO 'root'@'localhost' WITH GRANT OPTION"); !ok || g.level != "proxy" {
		t.Errorf("proxy grant: %+v %v", g, ok)
	}
	if _, ok := parseGrant("SELECT 1"); ok {
		t.Error("a non-grant line was accepted")
	}
}

func TestParsedGrantsKeepNoPasswordHash(t *testing.T) {
	g, _ := parseGrant("GRANT SELECT ON *.* TO `u`@`%` IDENTIFIED BY PASSWORD '" + fakeHash() + "'")
	if strings.Contains(strings.ToUpper(strings.Join(namesOf(g), " ")), fakeHash()[1:7]) {
		t.Error("the hash reached a parsed grant")
	}
	set := &ownGrantSet{stmts: []grantStmt{g}}
	if !set.seesAllDatabases() || !set.reaches("anything") {
		t.Error("a global SELECT reaches every database")
	}
}

func namesOf(g grantStmt) []string {
	var out []string
	for _, p := range g.privs {
		out = append(out, p.name)
	}
	return out
}

func TestOwnGrantReach(t *testing.T) {
	parse := func(lines ...string) *ownGrantSet {
		s := &ownGrantSet{wildcards: true}
		for _, l := range lines {
			g, ok := parseGrant(l)
			if !ok {
				t.Fatalf("not parsed: %s", l)
			}
			s.stmts = append(s.stmts, g)
		}
		return s
	}
	g := parse("GRANT USAGE ON *.* TO `u`@`%`", "GRANT SELECT ON `app_%`.* TO `u`@`%`", "GRANT INSERT ON `other`.`t` TO `u`@`%`")
	if g.seesAllDatabases() {
		t.Error("USAGE sees nothing")
	}
	if !g.reaches("app_1") || !g.reaches("appX1") || g.reaches("billing") || !g.reaches("other") {
		t.Error("reach by pattern and by table-level grant")
	}
	g = parse("GRANT SHOW DATABASES ON *.* TO `u`@`%`")
	if !g.seesAllDatabases() || !g.hasGlobal("SHOW DATABASES") || g.hasGlobal("SELECT") {
		t.Error("SHOW DATABASES")
	}
	g = parse("GRANT USAGE ON *.* TO `u`@`%`", "REVOKE SELECT ON `x`.* FROM `u`@`%`")
	if g.reaches("x") {
		t.Error("a revoke grants nothing")
	}
}

func TestSplitHelpers(t *testing.T) {
	if got := splitAccounts("`r1`@`%`,`r,2`@`h`"); !reflect.DeepEqual(got, []string{"`r1`@`%`", "`r,2`@`h`"}) {
		t.Errorf("splitAccounts: %q", got)
	}
	if splitAccounts("NONE") != nil || splitAccounts("") != nil {
		t.Error("NONE is no role")
	}
	if u, h := splitAccountText("`my role`@`10.0.%`"); u != "my role" || h != "10.0.%" {
		t.Errorf("splitAccountText: %q %q", u, h)
	}
	if u, h := splitDefiner("a@b@localhost"); u != "a@b" || h != "localhost" {
		t.Errorf("splitDefiner: %q %q", u, h)
	}
}

func TestAccessGrantStatementsNeverNameTheHashColumn(t *testing.T) {
	for _, fam := range []family{famMySQL, famMariaDB} {
		all := strings.Join(accessGrantStatements(fam, "'a'@'%'"), "\n")
		if strings.Contains(strings.ToLower(all), "authentication_string") {
			t.Errorf("%s: the grants name authentication_string", fam)
		}
	}
	for _, fam := range []family{famMySQL, famMariaDB} {
		a := &accessCtx{fam: fam}
		for _, gp := range []bool{true, false} {
			q, _ := a.userQuery(gp)
			if strings.Contains(strings.ToLower(q), "authentication_string") || strings.Contains(q, "$.authentication") || strings.Contains(strings.ToLower(q), "additional_password") {
				t.Errorf("%s: the user query reads a hash: %s", fam, q)
			}
		}
	}
}
