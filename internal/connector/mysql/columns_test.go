package mysql

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func ns(s string) nullStr { return nullStr{s: s, Valid: true} }

func TestColumnsAreSelectedAndRenderedByKind(t *testing.T) {
	cases := []struct {
		dt       string
		wantKind colKind
		contains string
		width    int
	}{
		{"int", kindPlain, "CAST(`c` AS CHAR)", 1},
		{"decimal", kindPlain, "CAST(`c` AS CHAR)", 1},
		{"double", kindPlain, "CAST(`c` AS CHAR)", 1},
		{"datetime", kindPlain, "`c`", 1},
		{"varchar", kindText, "LEFT(`c`", 1},
		{"enum", kindText, "LEFT(`c`", 1},
		{"set", kindText, "LEFT(`c`", 1},
		{"json", kindText, "CAST(`c` AS CHAR)", 1},
		{"blob", kindBinary, "SUBSTRING(`c`", 2},
		{"varbinary", kindBinary, "OCTET_LENGTH(`c`)", 2},
		{"bit", kindBit, "BIN(", 1},
		{"point", kindGeometry, "ST_AsText(`c`)", 1},
		{"multipolygon", kindGeometry, "ST_AsText(`c`)", 1},
		{"vector", kindOther, "CAST(`c` AS CHAR)", 1},
		{"inet6", kindOther, "CAST(`c` AS CHAR)", 1},
	}
	for _, c := range cases {
		m := colMeta{name: "c", dataType: c.dt, colType: c.dt, readable: true}
		got := strings.Join(m.selectExprs(), " | ")
		if m.kind() != c.wantKind || !strings.Contains(got, c.contains) || m.outWidth() != c.width || len(m.selectExprs()) != c.width {
			t.Errorf("%s: kind %v exprs %s width %d", c.dt, m.kind(), got, m.outWidth())
		}
	}
	denied := colMeta{name: "secret", dataType: "varchar", readable: false}
	if e := denied.selectExprs(); len(e) != 1 || e[0] != "NULL" || denied.outWidth() != 1 {
		t.Errorf("an unreadable column must not be selected: %v", e)
	}
	if (colMeta{name: "a`b", dataType: "date", readable: true}).selectExprs()[0] != "`a``b`" {
		t.Error("backticks in a column name")
	}
	if (colMeta{dataType: "bit", colType: "bit(12)"}).width() != 12 || (colMeta{dataType: "bit", colType: "bit"}).width() != 1 {
		t.Error("bit width")
	}
}

func TestRenderingHandlesAwkwardValues(t *testing.T) {
	var st renderStats
	text := colMeta{dataType: "varchar", readable: true}
	if text.render([]nullStr{{}}, &st) != nil {
		t.Error("a database null is nil")
	}
	if v := text.render([]nullStr{ns("")}, &st); v == nil || *v != "" {
		t.Error("an empty string is not null")
	}
	bad := "caf\xe9 and \xff\xfe"
	v := text.render([]nullStr{ns(bad)}, &st)
	if v == nil || !utf8.ValidString(*v) || st.invalidUTF8 != 1 || !strings.Contains(*v, "caf") {
		t.Errorf("invalid UTF-8: %q %+v", *v, st)
	}
	// Zero dates and BIT are passed through as the server printed them.
	if v := (colMeta{dataType: "date", readable: true}).render([]nullStr{ns("0000-00-00")}, &st); *v != "0000-00-00" {
		t.Error("zero date")
	}
	if v := (colMeta{dataType: "bit", readable: true, colType: "bit(5)"}).render([]nullStr{ns("00101")}, &st); *v != "00101" {
		t.Error("bit")
	}
	bin := colMeta{dataType: "blob", readable: true}
	if v := bin.render([]nullStr{ns("{\"a\": 1}\n"), ns("9")}, &st); *v != "{\"a\": 1}\n" {
		t.Errorf("a blob that holds text is read as text: %q", *v)
	}
	st = renderStats{}
	if v := bin.render([]nullStr{ns("\x00\x01\x02\xff"), ns("4")}, &st); *v != "<binary 4 bytes>" || st.binary != 1 {
		t.Errorf("binary content must be reported by size only: %q", *v)
	}
	if v := bin.render([]nullStr{ns("\x1b[31mred"), ns("8")}, &st); *v != "<binary 8 bytes>" {
		t.Errorf("control characters make a blob binary: %q", *v)
	}
	long := strings.Repeat("x", valueCap)
	st = renderStats{}
	text.render([]nullStr{ns(long)}, &st)
	if st.truncated != 1 {
		t.Error("a value cut by the server is counted")
	}
}

func TestProductDetection(t *testing.T) {
	cases := []struct {
		version, comment string
		fam              family
		product          string
		num              int
	}{
		{"8.4.13", "MySQL Community Server - GPL", famMySQL, "mysql", 80413},
		{"8.0.36-0ubuntu0.22.04.1", "(Ubuntu)", famMySQL, "mysql", 80036},
		{"8.0.35-27", "Percona Server (GPL), Release '27', Revision '1'", famMySQL, "percona", 80035},
		{"11.8.5-MariaDB-ubu2404", "mariadb.org binary distribution", famMariaDB, "mariadb", 110805},
		{"5.5.5-10.11.6-MariaDB-1:10.11.6+maria~ubu2204", "mariadb.org binary distribution", famMariaDB, "mariadb", 101106},
		{"8.0.11-TiDB-v7.5.0", "TiDB Server (Apache License 2.0)", famMySQL, "tidb", 80011},
		{"5.7.99", "SingleStore", famMySQL, "singlestore", 50799},
	}
	for _, c := range cases {
		fam, product, num := detectProduct(c.version, c.comment)
		if fam != c.fam || product != c.product || num != c.num {
			t.Errorf("%s: %s %s %d", c.version, fam, product, num)
		}
	}
	if isStandardProduct("tidb") || !isStandardProduct("percona") {
		t.Error("only MySQL, MariaDB and Percona are supported products")
	}
	if parseVersion("garbage") != 0 {
		t.Error("garbage version")
	}
}

func TestInitStatementsMakeTheSessionReadOnlyFirst(t *testing.T) {
	s := &session{stmtTimeout: 90e9, lockTimeout: 5e9}
	my := s.initStatements(famMySQL)
	ma := s.initStatements(famMariaDB)
	for _, stmts := range [][]string{my, ma} {
		if !strings.HasPrefix(stmts[0], "SET SESSION TRANSACTION") || !strings.Contains(stmts[0], "READ ONLY") {
			t.Errorf("the first statement must make the session read-only: %s", stmts[0])
		}
		joined := strings.Join(stmts, ";")
		for _, want := range []string{"time_zone = '+00:00'", "lock_wait_timeout = 5", "innodb_lock_wait_timeout", "utf8mb4", "sql_mode"} {
			if !strings.Contains(joined, want) {
				t.Errorf("missing %s in %s", want, joined)
			}
		}
		if strings.Contains(strings.ToLower(joined), "read write") {
			t.Error("nothing may switch the session back to read-write")
		}
	}
	if !strings.Contains(strings.Join(my, ";"), "max_execution_time = 90000") || strings.Contains(strings.Join(my, ";"), "max_statement_time") {
		t.Error("MySQL bounds statements with max_execution_time in milliseconds")
	}
	if !strings.Contains(strings.Join(ma, ";"), "max_statement_time = 90.000") || strings.Contains(strings.Join(ma, ";"), "max_execution_time") {
		t.Error("MariaDB bounds statements with max_statement_time in seconds")
	}
}

func TestIdentifiersAreQuotedAndIDsDoNotCollide(t *testing.T) {
	if quoteIdent("a`b") != "`a``b`" || qualified("d", "t x") != "`d`.`t x`" {
		t.Error("quoting")
	}
	if tableID("a/b", "c") == tableID("a", "b/c") {
		t.Error("a slash in a name made two tables share an ID")
	}
	if accountID("a@b", "c") == accountID("a", "b@c") {
		t.Error("an at sign in a name made two accounts share an ID")
	}
	db, tb, ok := parseTableID(tableID("we/ird%2F", "t@x"))
	if !ok || db != "we/ird%2F" || tb != "t@x" {
		t.Errorf("round trip %q %q %v", db, tb, ok)
	}
	if _, _, ok := parseTableID("my:db:x"); ok {
		t.Error("a database ID is not a table ID")
	}
	c, err := parseCursor(cursor{Schema: "d", Table: "t"}.String())
	if err != nil || c.Schema != "d" || c.Table != "t" {
		t.Errorf("cursor %v %v", c, err)
	}
	if _, err := parseCursor("garbage"); err == nil {
		t.Error("garbage cursor")
	}
	if c, err := parseCursor(""); err != nil || c.Schema != "" {
		t.Error("empty cursor starts at the beginning")
	}
}

func TestStatisticsSettingAndEstimateStatements(t *testing.T) {
	fresh := &session{stmtTimeout: 60e9, lockTimeout: 5e9}
	cached := &session{stmtTimeout: 60e9, lockTimeout: 5e9, st: settings{cached: true}}
	if !strings.Contains(strings.Join(fresh.initStatements(famMySQL), ";"), "information_schema_stats_expiry = 0") {
		t.Error("fresh statistics ask the server for current values")
	}
	if strings.Contains(strings.Join(cached.initStatements(famMySQL), ";"), "information_schema_stats_expiry") {
		t.Error("cached statistics leave the server's setting alone")
	}
	if strings.Contains(strings.Join(fresh.initStatements(famMariaDB), ";"), "stats_expiry") {
		t.Error("MariaDB has no such variable")
	}
	my, ma := estimateBytesSQL(famMySQL, 20e9), estimateBytesSQL(famMariaDB, 20e9)
	if !strings.HasPrefix(my, "SELECT /*+ MAX_EXECUTION_TIME(20000) */ SUM(") || !strings.HasPrefix(ma, "SET STATEMENT max_statement_time=20 FOR SELECT SUM(") {
		t.Errorf("%q / %q", my, ma)
	}
}
