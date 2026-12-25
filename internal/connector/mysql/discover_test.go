//go:build connectors

package mysql

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestDiscoverDescribesDatabasesTablesViewsAndPartitions(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("d")
		d := quoteIdent(db)
		e.exec("CREATE TABLE " + d + ".people (id BIGINT PRIMARY KEY COMMENT 'identity', email VARCHAR(80) NOT NULL COMMENT 'contact', born DATE NULL, " +
			"shout VARCHAR(81) GENERATED ALWAYS AS (CONCAT(email, '!')) VIRTUAL, upper_email VARCHAR(80) GENERATED ALWAYS AS (UPPER(email)) STORED, bio TEXT) ENGINE=InnoDB COMMENT='customers'")
		e.exec("INSERT INTO " + d + ".people (id, email, born, bio) VALUES (1, 'ada@example.test', '1815-12-10', 'x'), (2, 'bo@example.test', NULL, NULL)")
		e.exec("CREATE TABLE " + d + ".mem (k INT PRIMARY KEY, v INT) ENGINE=MEMORY")
		e.exec("CREATE TABLE " + d + ".iso (a INT) ENGINE=MyISAM")
		e.exec("CREATE TABLE " + d + ".events (id INT NOT NULL, ts DATE NOT NULL, PRIMARY KEY (id, ts)) PARTITION BY RANGE COLUMNS (ts) " +
			"(PARTITION p2020 VALUES LESS THAN ('2021-01-01'), PARTITION p2021 VALUES LESS THAN ('2022-01-01'), PARTITION pmax VALUES LESS THAN (MAXVALUE))")
		e.exec("INSERT INTO " + d + ".events VALUES (1, '2020-05-05'), (2, '2021-06-06'), (3, '2030-01-01')")
		e.exec("CREATE VIEW " + d + ".v_def AS SELECT id, email FROM " + d + ".people")
		e.exec("CREATE SQL SECURITY INVOKER VIEW " + d + ".v_inv AS SELECT id FROM " + d + ".people")
		bhOK := e.tryExec("CREATE TABLE "+d+".bh (a INT) ENGINE=BLACKHOLE") == nil
		u, pw := e.scanUser(db)
		s := e.open(u, pw, "databases", db)
		objs := e.discover(s, connector.Scope{})
		m := byPath(objs)

		dbo := mustGet(t, m, "database:"+db)
		if dbo.Ref.ID != "my:db:"+db || dbo.State != connector.StatePresent || dbo.Attributes["charset"] == "" || dbo.Attributes["tables"] != "6" && dbo.Attributes["tables"] != "7" {
			t.Errorf("database: %+v", dbo)
		}
		people := mustGet(t, m, "table:"+db+"/people")
		if people.Ref.ID != "my:t:"+db+"/people" || people.Parent != dbo.Ref.ID || people.Ref.Namespace != db || people.Name != "people" {
			t.Errorf("ids: %+v", people.Ref)
		}
		var names []string
		for _, c := range people.Columns {
			names = append(names, c.Name)
		}
		if !slices.Equal(names, []string{"id", "email", "born", "shout", "upper_email", "bio"}) {
			t.Errorf("columns in table order: %v", names)
		}
		col := func(n string) connector.Column {
			for _, c := range people.Columns {
				if c.Name == n {
					return c
				}
			}
			t.Fatalf("no column %s", n)
			return connector.Column{}
		}
		if col("id").Comment != "identity" || col("email").Comment != "contact" || col("email").Nullable || !col("born").Nullable || !strings.HasPrefix(col("id").Type, "bigint") {
			t.Errorf("column details: %+v %+v %+v", col("id"), col("email"), col("born"))
		}
		a := people.Attributes
		if a["engine"] != "InnoDB" || a["comment"] != "customers" || a["generated_columns"] != "shout,upper_email" || a["collation"] == "" {
			t.Errorf("attributes: %v", a)
		}
		if people.Size <= 0 || people.State != connector.StatePresent || people.StateNote != "" {
			t.Errorf("size %d state %s %q", people.Size, people.State, people.StateNote)
		}
		if !strings.HasPrefix(people.Ref.Revision, "s:") {
			t.Errorf("revision %q", people.Ref.Revision)
		}
		// Row estimates and sizes of other engines.
		if mem := mustGet(t, m, "table:"+db+"/mem"); mem.Attributes["engine"] != "MEMORY" || mem.State != connector.StatePresent {
			t.Errorf("memory table: %+v", mem)
		}
		if iso := mustGet(t, m, "table:"+db+"/iso"); iso.Attributes["engine"] != "MyISAM" {
			t.Errorf("myisam table: %+v", iso.Attributes)
		}
		if bhOK {
			if bh := mustGet(t, m, "table:"+db+"/bh"); bh.State != connector.StateUnsupported || !strings.Contains(bh.StateNote, "BLACKHOLE") {
				t.Errorf("blackhole: %s %q", bh.State, bh.StateNote)
			}
		}
		// Views and what they run as.
		vd := mustGet(t, m, "view:"+db+"/v_def")
		vi := mustGet(t, m, "view:"+db+"/v_inv")
		if vd.Protection["sql_security"] != "DEFINER" || vi.Protection["sql_security"] != "INVOKER" || !strings.Contains(vd.Attributes["view_semantics"], "definer") || vd.Owner == "" ||
			!strings.Contains(vi.Attributes["view_semantics"], "reader's own") || len(vd.Columns) != 2 || vd.Ref.Revision == "" {
			t.Errorf("views: %+v / %+v", vd, vi)
		}
		// Partitions.
		ev := mustGet(t, m, "table:"+db+"/events")
		if ev.Attributes["partitioned"] != "parent" || ev.Attributes["partitions"] != "3" || ev.Attributes["partition_method"] == "" || ev.Attributes["partition_key"] == "" {
			t.Errorf("partitioned table: %v", ev.Attributes)
		}
		for _, p := range []string{"p2020", "p2021", "pmax"} {
			po := mustGet(t, m, "partition:"+db+"/events/"+p)
			if po.Parent != ev.Ref.ID || po.Ref.ID != "my:p:"+db+"/events/"+p || po.Attributes["partition_of"] != ev.Ref.ID {
				t.Errorf("partition %s: %+v", p, po)
			}
		}
		// A stable ID and a changing revision.
		before := people.Ref
		e.exec("ALTER TABLE " + d + ".people ADD COLUMN nickname VARCHAR(20)")
		again := mustGet(t, byPath(e.discover(s, connector.Scope{})), "table:"+db+"/people")
		if again.Ref.ID != before.ID || again.Ref.Revision == before.Revision || len(again.Columns) != 7 {
			t.Errorf("after ALTER TABLE: id %s -> %s, revision %s -> %s", before.ID, again.Ref.ID, before.Revision, again.Ref.Revision)
		}
		// A comment alone changes the revision too, a no-op does not.
		e.exec("ALTER TABLE " + d + ".people COMMENT = 'clients'")
		third := mustGet(t, byPath(e.discover(s, connector.Scope{})), "table:"+db+"/people")
		stable := mustGet(t, byPath(e.discover(s, connector.Scope{})), "table:"+db+"/people")
		if third.Ref.Revision == again.Ref.Revision || stable.Ref.Revision != third.Ref.Revision {
			t.Errorf("revisions: %s %s %s", again.Ref.Revision, third.Ref.Revision, stable.Ref.Revision)
		}
		// A scope pattern keeps the rest out.
		only := byPath(e.discover(s, connector.Scope{Include: []string{db + "/people"}}))
		if _, ok := only["table:"+db+"/mem"]; ok || len(only) == 0 {
			t.Errorf("scope: %v", len(only))
		}
		if _, ok := only["table:"+db+"/people"]; !ok {
			t.Error("the scoped table is missing")
		}
		if _, ok := byPath(e.discover(s, connector.Scope{Exclude: []string{db + "/**"}}))["table:"+db+"/people"]; ok {
			t.Error("an excluded database was listed")
		}
		est, err := s.Estimate(context.Background(), connector.Scope{})
		if err != nil || !est.ObjectsKnown || est.Objects < 6 || est.Bytes <= 0 {
			t.Errorf("estimate: %+v %v", est, err)
		}
	})
}

func TestDiscoverTellsAbsentEmptyDeniedAndUnsupportedApart(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		full := e.db("full")
		empty := e.db("empty")
		hidden := e.db("hidden")
		e.exec("CREATE TABLE " + quoteIdent(full) + ".readable (id INT PRIMARY KEY, a INT, b INT, c INT)")
		e.exec("CREATE TABLE " + quoteIdent(full) + ".writeonly (id INT PRIMARY KEY)")
		e.exec("CREATE TABLE " + quoteIdent(full) + ".cols (id INT PRIMARY KEY, a INT, b INT, c INT)")
		e.exec("CREATE TABLE " + quoteIdent(full) + ".secret (id INT PRIMARY KEY)")
		e.exec("CREATE TABLE " + quoteIdent(hidden) + ".t (id INT PRIMARY KEY)")
		f := quoteIdent(full)
		u, pw := e.user("mixed",
			"GRANT SELECT ON "+f+".readable TO %u",
			"GRANT INSERT ON "+f+".writeonly TO %u",
			"GRANT SELECT (id, a), INSERT (b) ON "+f+".cols TO %u",
			"GRANT SELECT ON "+quoteIdent(empty)+".* TO %u",
			"GRANT SHOW DATABASES ON *.* TO %u")
		s := e.open(u, pw, "databases", strings.Join([]string{full, empty, hidden}, ","))
		objs := e.discover(s, connector.Scope{})
		m := byPath(objs)
		if o := mustGet(t, m, "table:"+full+"/readable"); o.State != connector.StatePresent {
			t.Errorf("readable: %s %q", o.State, o.StateNote)
		}
		// Present but not readable: a privilege that is not SELECT makes the table visible.
		if o := mustGet(t, m, "table:"+full+"/writeonly"); o.State != connector.StateDenied || !strings.Contains(o.StateNote, "no SELECT") {
			t.Errorf("writeonly: %s %q", o.State, o.StateNote)
		}
		// Readable columns only.
		cols := mustGet(t, m, "table:"+full+"/cols")
		if cols.State != connector.StatePresent || !strings.Contains(cols.StateNote, "2 of 3 visible columns") || cols.Attributes["readable_columns"] != "2" || len(cols.Columns) != 3 {
			t.Errorf("cols: %s %q %v", cols.State, cols.StateNote, cols.Attributes)
		}
		// id and a are readable, b is visible through INSERT but not readable, c is not visible at all.
		for _, c := range cols.Columns {
			want := c.Name == "b"
			if (c.Masked != "") != want || c.Name == "c" {
				t.Errorf("column %s masked=%q", c.Name, c.Masked)
			}
		}
		// A table with no privilege at all does not exist for this account.
		if _, ok := m["table:"+full+"/secret"]; ok {
			t.Error("a table with no privilege is visible")
		}
		// An empty database is present with a note; a database the account holds
		// SHOW DATABASES for but nothing in is denied; a missing one is denied
		// (or absent) honestly.
		em := mustGet(t, m, "database:"+empty)
		if em.State != connector.StatePresent || !strings.Contains(em.StateNote, "empty") || em.Attributes["tables"] != "0" {
			t.Errorf("empty database: %+v", em)
		}
		hd := mustGet(t, m, "database:"+hidden)
		if hd.State != connector.StateDenied || !strings.Contains(hd.StateNote, "no privilege") {
			t.Errorf("hidden database: %s %q", hd.State, hd.StateNote)
		}
		// With SHOW DATABASES the account sees every database, so an absent one is not found.
		withGone := e.open(u, pw, "databases", full+",nosuchdb"+e.prefix)
		err := withGone.Discover(context.Background(), connector.Scope{}, "", func(connector.Object) error { return nil }, func(string) error { return nil })
		if !errors.Is(err, connector.ErrNotFound) {
			t.Errorf("a configured database that does not exist, seen by an account that can list them all: %v", err)
		}
		// Without SHOW DATABASES the two cannot be told apart, and the object says so.
		u2, pw2 := e.user("narrow", "GRANT SELECT ON "+quoteIdent(empty)+".* TO %u")
		objs2 := byPath(e.discover(e.open(u2, pw2, "databases", empty+",nosuchdb"+e.prefix), connector.Scope{}))
		gone := mustGet(t, objs2, "database:nosuchdb"+e.prefix)
		if gone.State != connector.StateDenied || !strings.Contains(gone.StateNote, "does not exist, or") {
			t.Errorf("an invisible database: %s %q", gone.State, gone.StateNote)
		}
	})
}

func TestIDsDoNotDependOnTheAccountOrTheServerAddress(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("ids")
		d := quoteIdent(db)
		e.exec("CREATE TABLE " + d + ".a (id INT PRIMARY KEY)")
		e.exec("CREATE TABLE " + d + ".`we/ird@name` (id INT PRIMARY KEY)")
		u1, p1 := e.scanUser(db)
		u2, p2 := e.user("other", "GRANT SELECT ON "+d+".* TO %u")
		px := newProxy(t, e.f.srv.Addr())
		ids := func(s *session) []string {
			var out []string
			for _, o := range e.discover(s, connector.Scope{}) {
				out = append(out, o.Ref.ID)
			}
			sort.Strings(out)
			return out
		}
		a := ids(e.open(u1, p1, "databases", db))
		b := ids(e.openCfg(e.config(p2, e.settings(u2, "databases", db, "hosts", px.addr))))
		if !slices.Equal(a, b) || len(a) != 3 {
			t.Errorf("ids differ between accounts and server addresses: %v vs %v", a, b)
		}
		// A rename gives a new ID: the server offers nothing that survives both a rename and an ALTER.
		e.exec("RENAME TABLE " + d + ".a TO " + d + ".renamed")
		c := ids(e.open(u1, p1, "databases", db))
		if slices.Contains(c, "my:t:"+db+"/a") || !slices.Contains(c, "my:t:"+db+"/renamed") {
			t.Errorf("after rename: %v", c)
		}
		renamed := mustGet(t, byPath(e.discover(e.open(u1, p1, "databases", db), connector.Scope{})), "table:"+db+"/renamed")
		if renamed.Ref.Path != db+"/renamed" {
			t.Errorf("path %s", renamed.Ref.Path)
		}
	})
}

func TestDiscoverResumesFromAnyCheckpoint(t *testing.T) {
	old := pageSize
	pageSize = 5
	t.Cleanup(func() { pageSize = old })
	eachFamily(t, func(t *testing.T, e *env) {
		dbA, dbB := e.db("pa"), e.db("pb")
		for _, db := range []string{dbA, dbB} {
			for i := 0; i < 13; i++ {
				e.exec(fmt.Sprintf("CREATE TABLE %s.t%02d (id INT PRIMARY KEY)", quoteIdent(db), i))
			}
			// Names that differ in case and in leading punctuation sort byte by byte.
			for _, n := range []string{"B1", "a1", "_x", "Z", "T", "t"} {
				e.exec(fmt.Sprintf("CREATE TABLE %s.`%s` (id INT PRIMARY KEY)", quoteIdent(db), n))
			}
		}
		u, pw := e.scanUser(dbA, dbB)
		s := e.open(u, pw, "databases", dbA+","+dbB)
		all := map[string]bool{}
		for _, o := range e.discover(s, connector.Scope{}) {
			if o.Kind == "table" {
				all[o.Ref.ID] = true
			}
		}
		want := all
		if len(all) != 38 {
			t.Fatalf("expected 38 tables, got %d", len(all))
		}
		stop := errors.New("stop here")
		for stopAt := 1; stopAt <= 7; stopAt++ {
			seen := map[string]bool{}
			var cursors []string
			n := 0
			err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
				if o.Kind == "table" {
					seen[o.Ref.ID] = true
				}
				return nil
			}, func(c string) error {
				cursors = append(cursors, c)
				if n++; n == stopAt {
					return stop
				}
				return nil
			})
			if !errors.Is(err, stop) {
				t.Fatalf("stop at %d: %v", stopAt, err)
			}
			last := cursors[len(cursors)-1]
			err = s.Discover(context.Background(), connector.Scope{}, last, func(o connector.Object) error {
				if o.Kind == "table" {
					seen[o.Ref.ID] = true
				}
				return nil
			}, func(string) error { return nil })
			if err != nil {
				t.Fatalf("resume from %s: %v", last, err)
			}
			for id := range want {
				if !seen[id] {
					t.Errorf("stop at %d: %s was missed after resuming from %s", stopAt, id, last)
				}
			}
		}
		if _, err := parseCursor(`{"v":2,"s":"x"}`); err == nil {
			t.Error("an unknown cursor version")
		}
		if err := s.Discover(context.Background(), connector.Scope{}, "not a cursor", func(connector.Object) error { return nil }, func(string) error { return nil }); err == nil {
			t.Error("a cursor that is not ours must be refused")
		}
	})
}
