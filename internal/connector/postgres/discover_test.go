package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestDiscoverEveryObjectKind(t *testing.T) {
	e := newEnv(t)
	scan := e.createRole("scan", "")
	e.exec(`
		CREATE SCHEMA app; COMMENT ON SCHEMA app IS 'application data';
		CREATE TABLE app.people (id int PRIMARY KEY, name text NOT NULL, born date, full_name text GENERATED ALWAYS AS (name || '!') STORED, n int GENERATED ALWAYS AS IDENTITY);
		COMMENT ON TABLE app.people IS 'people'; COMMENT ON COLUMN app.people.name IS 'display name';
		INSERT INTO app.people (id, name) SELECT g, 'p' || g FROM generate_series(1, 100) g;
		ANALYZE app.people;
		CREATE TABLE app.events (id int, at date) PARTITION BY RANGE (at);
		CREATE TABLE app.events_2024 PARTITION OF app.events FOR VALUES FROM ('2024-01-01') TO ('2025-01-01');
		CREATE VIEW app.v_plain AS SELECT id, name FROM app.people;
		CREATE VIEW app.v_barrier WITH (security_barrier = true, security_invoker = true) AS SELECT id FROM app.people;
		CREATE MATERIALIZED VIEW app.mv AS SELECT id FROM app.people;
		CREATE FOREIGN DATA WRAPPER dummy; CREATE SERVER s1 FOREIGN DATA WRAPPER dummy;
		CREATE FOREIGN TABLE app.ft (a int) SERVER s1;
		CREATE SEQUENCE app.seq;
		CREATE UNLOGGED TABLE app.unlogged (a int);
		ALTER TABLE app.people ENABLE ROW LEVEL SECURITY;
		CREATE POLICY mine ON app.people FOR SELECT TO PUBLIC USING (id < 10);
		ALTER DEFAULT PRIVILEGES IN SCHEMA app GRANT SELECT ON TABLES TO PUBLIC;
		GRANT USAGE ON SCHEMA app TO ` + scan + `;
		GRANT SELECT ON ALL TABLES IN SCHEMA app TO ` + scan)
	s := e.open(scan)
	objs := byPath(discoverAll(t, s, connector.Scope{}))

	db := mustGet(t, objs, "database:"+e.db)
	if db.State != connector.StatePresent || !strings.HasPrefix(db.Ref.ID, "pg:") {
		t.Fatalf("database object %+v", db)
	}
	sch := mustGet(t, objs, "schema:app")
	if sch.Parent != db.Ref.ID || sch.Attributes["comment"] != "application data" || !strings.Contains(sch.Attributes["default_privileges"], "r") {
		t.Fatalf("schema %+v", sch)
	}
	people := mustGet(t, objs, "table:app/people")
	if people.Parent != sch.Ref.ID || len(people.Columns) != 5 {
		t.Fatalf("people %+v", people)
	}
	if c := people.Columns[1]; c.Name != "name" || c.Type != "text" || c.Nullable || c.Comment != "display name" {
		t.Fatalf("column %+v", c)
	}
	if people.Attributes["generated_columns"] != "full_name" || people.Attributes["identity_columns"] != "n" || people.Attributes["comment"] != "people" {
		t.Fatalf("attributes %v", people.Attributes)
	}
	if people.Protection["row_level_security"] != "enabled" || !strings.Contains(people.Protection["rls_policies"], `"name":"mine"`) || !strings.Contains(people.Protection["rls_policies"], "id < 10") {
		t.Fatalf("protection %v", people.Protection)
	}
	if people.Rows != 100 || people.Size <= 0 || people.Attributes["last_analyze"] == "" || people.Attributes["last_analyze"] == "never" {
		t.Fatalf("stats rows=%d size=%d %v", people.Rows, people.Size, people.Attributes)
	}
	if people.Attributes["tablespace"] != "(default)" || people.Ref.Revision == "" || !strings.Contains(people.Attributes["revision_basis"], "pg_stat") {
		t.Fatalf("revision %q %v", people.Ref.Revision, people.Attributes)
	}
	if p := mustGet(t, objs, "table:app/events"); p.Attributes["partitioned"] != "parent" || !strings.Contains(p.Attributes["partition_key"], "RANGE") {
		t.Fatalf("partitioned parent %v", p.Attributes)
	}
	part := mustGet(t, objs, "table:app/events_2024")
	parent := mustGet(t, objs, "table:app/events")
	if part.Attributes["partitioned"] != "partition" || part.Attributes["partition_of"] != parent.Ref.ID || !strings.Contains(part.Attributes["partition_bound"], "2024-01-01") {
		t.Fatalf("partition %v", part.Attributes)
	}
	if v := mustGet(t, objs, "view:app/v_plain"); v.Protection["security_invoker"] != "false" || v.Protection["security_barrier"] != "false" || v.Attributes["view_semantics"] == "" {
		t.Fatalf("view %v", v)
	}
	if v := mustGet(t, objs, "view:app/v_barrier"); v.Protection["security_invoker"] != "true" || v.Protection["security_barrier"] != "true" {
		t.Fatalf("barrier view %v", v.Protection)
	}
	mustGet(t, objs, "materialized_view:app/mv")
	ft := mustGet(t, objs, "foreign_table:app/ft")
	if !strings.Contains(ft.StateNote, "foreign data wrapper") {
		t.Fatalf("foreign table note %q", ft.StateNote)
	}
	if u := mustGet(t, objs, "table:app/unlogged"); u.Attributes["persistence"] != "unlogged" {
		t.Fatalf("unlogged %v", u.Attributes)
	}
	for k := range objs {
		if strings.Contains(k, "seq") && !strings.HasPrefix(k, "schema") {
			t.Fatalf("sequences must be skipped, found %s", k)
		}
		if strings.Contains(k, "pg_catalog") || strings.Contains(k, "information_schema") {
			t.Fatalf("system schema leaked: %s", k)
		}
	}
}

func TestDiscoverIDsSurviveRenames(t *testing.T) {
	e := newEnv(t)
	e.exec(`CREATE TABLE public.before (id int)`)
	s := e.open("postgres")
	first := mustGet(t, byPath(discoverAll(t, s, connector.Scope{})), "table:public/before")
	e.exec(`ALTER TABLE public.before RENAME TO after_rename; CREATE SCHEMA moved; ALTER TABLE public.after_rename SET SCHEMA moved`)
	second := mustGet(t, byPath(discoverAll(t, s, connector.Scope{})), "table:moved/after_rename")
	if first.Ref.ID != second.Ref.ID {
		t.Fatalf("ID changed on rename: %s -> %s", first.Ref.ID, second.Ref.ID)
	}
	if first.Ref.Path == second.Ref.Path || second.Name != "after_rename" {
		t.Fatalf("path did not follow the rename: %s %s", first.Ref.Path, second.Ref.Path)
	}
	// Reading by the old reference still finds the relation by OID.
	rows, _, err := readAll(t, s, first.Ref, connector.ReadPlan{Mode: "full"})
	if err != nil || len(rows) != 0 {
		t.Fatalf("read after rename: %v %v", rows, err)
	}
	e.exec(`DROP TABLE moved.after_rename`)
	if _, _, err := readAll(t, s, first.Ref, connector.ReadPlan{Mode: "full"}); !errors.Is(err, connector.ErrNotFound) {
		t.Fatalf("a dropped table must be ErrNotFound, got %v", err)
	}
}

func TestDiscoverRevisionChangesWithContent(t *testing.T) {
	e := newEnv(t)
	e.exec(`CREATE TABLE public.t (id int); INSERT INTO t VALUES (1)`)
	s := e.open("postgres")
	rev := func() string {
		return mustGet(t, byPath(discoverAll(t, s, connector.Scope{})), "table:public/t").Ref.Revision
	}
	// Statistics are flushed asynchronously: poll for the change.
	a := rev()
	if a != rev() {
		t.Fatal("revision must be stable when nothing changed")
	}
	e.execFresh(`INSERT INTO t VALUES (2)`)
	pollRevision(t, rev, a, "insert")
	b := rev()
	e.execFresh(`ALTER TABLE t ADD COLUMN extra text`)
	pollRevision(t, rev, b, "add column")
	c := rev()
	e.execFresh(`TRUNCATE t`)
	pollRevision(t, rev, c, "truncate")
}

func pollRevision(t *testing.T, rev func() string, old, what string) {
	t.Helper()
	for range 100 {
		if rev() != old {
			return
		}
		sleepMs(50)
	}
	t.Fatalf("revision did not change after %s", what)
}

func TestDiscoverDeniedObjects(t *testing.T) {
	e := newEnv(t)
	scan := e.createRole("scan", "")
	e.exec(`
		CREATE SCHEMA open_s; CREATE SCHEMA closed_s; CREATE SCHEMA mixed_s;
		CREATE TABLE open_s.readable (a int); CREATE TABLE open_s.hidden (a int);
		CREATE TABLE closed_s.t (a int); CREATE TABLE mixed_s.cols (a int, b int);
		REVOKE ALL ON SCHEMA public FROM PUBLIC;
		GRANT USAGE ON SCHEMA open_s TO ` + scan + `; GRANT USAGE ON SCHEMA mixed_s TO ` + scan + `;
		GRANT SELECT ON open_s.readable TO ` + scan + `;
		GRANT SELECT ON closed_s.t TO ` + scan + `;
		GRANT SELECT (a) ON mixed_s.cols TO ` + scan)
	objs := byPath(discoverAll(t, e.open(scan), connector.Scope{}))
	if o := mustGet(t, objs, "table:open_s/readable"); o.State != connector.StatePresent || o.StateNote != "" {
		t.Fatalf("readable: %+v", o)
	}
	if o := mustGet(t, objs, "table:open_s/hidden"); o.State != connector.StateDenied || !strings.Contains(o.StateNote, "SELECT") {
		t.Fatalf("hidden: %+v", o)
	}
	if o := mustGet(t, objs, "table:closed_s/t"); o.State != connector.StateDenied || !strings.Contains(o.StateNote, "USAGE") {
		t.Fatalf("a SELECT grant without schema USAGE must read as denied: %+v", o)
	}
	if o := mustGet(t, objs, "schema:closed_s"); o.State != connector.StateDenied {
		t.Fatalf("closed schema: %+v", o)
	}
	cols := mustGet(t, objs, "table:mixed_s/cols")
	if cols.State != connector.StatePresent || !strings.Contains(cols.StateNote, "1 of 2") || cols.Columns[0].Masked != "" || !strings.HasPrefix(cols.Columns[1].Masked, "denied") {
		t.Fatalf("column-level access: %+v", cols)
	}
}

func TestDiscoverScope(t *testing.T) {
	e := newEnv(t)
	e.exec(`CREATE SCHEMA a; CREATE SCHEMA b; CREATE TABLE a.x (i int); CREATE TABLE a.y (i int); CREATE TABLE b.z (i int)`)
	s := e.open("postgres")
	objs := byPath(discoverAll(t, s, connector.Scope{Include: []string{e.db + "/a/**"}, Exclude: []string{e.db + "/a/y"}}))
	if _, ok := objs["table:a/x"]; !ok {
		t.Fatal("included table missing")
	}
	for _, k := range []string{"table:a/y", "table:b/z", "schema:b"} {
		if _, ok := objs[k]; ok {
			t.Fatalf("%s must be out of scope", k)
		}
	}
}

// TestDiscoverPagingResumes lists thousands of tables, interrupts after a few
// pages and resumes from the last checkpoint. Nothing may be missed.
func TestDiscoverPagingResumes(t *testing.T) {
	e := newEnv(t)
	e.exec(`CREATE SCHEMA big`)
	e.exec(`DO $$ BEGIN FOR i IN 1..5000 LOOP EXECUTE format('CREATE TABLE big.t%s (id int, v text)', i); END LOOP; END $$`)
	s := e.open("postgres")
	var checkpoints []string
	seen := map[string]bool{}
	stop := errors.New("interrupted")
	cur := ""
	pass := 0
	for {
		pass++
		pages := 0
		err := s.Discover(context.Background(), connector.Scope{}, cur, func(o connector.Object) error {
			if o.Kind == "table" {
				seen[o.Ref.ID] = true
			}
			return nil
		}, func(c string) error {
			checkpoints = append(checkpoints, c)
			cur = c
			pages++
			if pages == 3 && pass < 4 {
				return stop
			}
			return nil
		})
		if errors.Is(err, stop) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		break
	}
	if len(seen) != 5000 {
		t.Fatalf("saw %d of 5000 tables after %d passes", len(seen), pass)
	}
	if pass != 4 || len(checkpoints) < 10 {
		t.Fatalf("expected an interrupted listing: passes=%d checkpoints=%d", pass, len(checkpoints))
	}
	if _, err := parseCursor("garbage"); err == nil {
		t.Fatal("a foreign cursor must be refused")
	}
	// A table created after the checkpoint with a higher OID is found by the resumed listing.
	e.exec(`CREATE TABLE big.late (id int)`)
	found := false
	if err := s.Discover(context.Background(), connector.Scope{}, checkpoints[len(checkpoints)/2], func(o connector.Object) error {
		found = found || o.Ref.Path == "big/late"
		return nil
	}, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("resume missed a table created after the checkpoint")
	}
}

func TestDiscoverAllDatabases(t *testing.T) {
	e := newEnv(t)
	scan := e.createRole("scan", "")
	other := e.prefix + "_other"
	e.exec(`CREATE DATABASE ` + other + ` TEMPLATE template0`)
	t.Cleanup(func() { _, _ = e.super.Exec(context.Background(), `DROP DATABASE IF EXISTS `+other+` WITH (FORCE)`) })
	e.exec(`REVOKE CONNECT ON DATABASE ` + other + ` FROM PUBLIC`)
	e.exec(`CREATE TABLE public.one (a int); GRANT USAGE ON SCHEMA public TO ` + scan + `; GRANT SELECT ON public.one TO ` + scan)
	s := e.openCfg(e.config(e.settings(scan, "database", "*")))
	objs := discoverAll(t, s, connector.Scope{Include: []string{e.db + "/**", e.db, other}})
	var sawDB, sawTable, sawDenied bool
	for _, o := range objs {
		sawDB = sawDB || (o.Kind == "database" && o.Name == e.db && o.State == connector.StatePresent)
		sawTable = sawTable || o.Ref.Path == "public/one"
		sawDenied = sawDenied || (o.Kind == "database" && o.Name == other && o.State == connector.StateDenied)
	}
	if !sawDB || !sawTable || !sawDenied {
		t.Fatalf("all-databases listing: db=%v table=%v denied=%v", sawDB, sawTable, sawDenied)
	}
}
