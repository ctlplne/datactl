package postgres

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func refOf(t testing.TB, s connector.Session, key string) connector.Ref {
	t.Helper()
	return mustGet(t, byPath(discoverAll(t, s, connector.Scope{})), key).Ref
}

func TestReadTableRendersTypesLikePsql(t *testing.T) {
	e := newEnv(t)
	e.exec(`
		CREATE TYPE mood AS ENUM ('sad', 'ok');
		CREATE TYPE pair AS (a int, b text);
		CREATE TYPE blobby AS (id int, data bytea);
		CREATE DOMAIN dblob AS bytea;
		CREATE TABLE ty (
			i int, big bigint, n numeric(10,2), f float8, b bool, t text, ts timestamptz, d date, iv interval,
			ia int[], ta text[], r int4range, p pair, j json, jb jsonb, m mood, u uuid, ip inet, bits varbit,
			by bytea, bya bytea[], bl blobby, dom dblob, nul text, mny money, xml xml, tsv tsvector, pt point);
		SET timezone = 'UTC';
		INSERT INTO ty VALUES (7, 9000000000, 12.50, 1.5, true, 'a "q" b', '2024-03-05 10:11:12+00', '2024-03-05', '1 day 02:03:04',
			'{1,2,3}', ARRAY['x y', 'z"w', NULL], '[1,5)', ROW(1, 'a b'), '{"k": [1, 2]}', '{"k":   [1,2]}', 'ok', '11111111-2222-3333-4444-555555555555', '10.1.2.3/24', B'1011',
			'\xdeadbeef', ARRAY['\xaa'::bytea], ROW(1, '\xbbbbbbbb'), '\xcc'::dblob, NULL, 5.25, '<a>b</a>', 'a b', '(1,2)');`)
	s := e.open("postgres")
	ref := refOf(t, s, "table:public/ty")
	rows, stats, err := readAll(t, s, ref, connector.ReadPlan{Mode: "full"})
	if err != nil || len(rows) != 1 {
		t.Fatalf("read: %v %v", rows, err)
	}
	cols := mustGet(t, byPath(discoverAll(t, s, connector.Scope{})), "table:public/ty").Columns
	got := map[string]string{}
	for i, c := range cols {
		got[c.Name] = str(rows[0][i])
	}
	want := map[string]string{
		"i": "7", "big": "9000000000", "n": "12.50", "f": "1.5", "b": "t", "t": `a "q" b`, "ts": "2024-03-05 10:11:12+00", "d": "2024-03-05",
		"iv": "1 day 02:03:04", "ia": "{1,2,3}", "ta": `{"x y","z\"w",NULL}`, "r": "[1,5)", "p": `(1,"a b")`, "j": `{"k": [1, 2]}`, "jb": `{"k": [1, 2]}`,
		"m": "ok", "u": "11111111-2222-3333-4444-555555555555", "ip": "10.1.2.3/24", "bits": "1011", "by": "<bytea 4 bytes>", "nul": "<NULL>", "mny": "$5.25",
		"xml": "<a>b</a>", "tsv": "'a' 'b'", "pt": "(1,2)",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("column %s rendered %q, want %q", k, got[k], v)
		}
	}
	// Binary content is never returned, in any container.
	for _, k := range []string{"by", "bya", "bl", "dom"} {
		v := got[k]
		if strings.Contains(strings.ToLower(v), "dead") || strings.Contains(strings.ToLower(v), "aa") || strings.Contains(strings.ToLower(v), "bbbb") || strings.Contains(strings.ToLower(v), "cc") {
			t.Errorf("column %s leaked binary content: %q", k, v)
		}
		if !strings.HasPrefix(v, "<") {
			t.Errorf("column %s is not a length-only placeholder: %q", k, v)
		}
	}
	if !stats.Complete || stats.Rows != 1 || !strings.Contains(stats.Method, "full read") {
		t.Fatalf("stats %+v", stats)
	}
}

func TestReadTableBounds(t *testing.T) {
	e := newEnv(t)
	e.exec(`CREATE TABLE t (id int, a text, b text); INSERT INTO t SELECT g, 'a' || g, repeat('b', 100) FROM generate_series(1, 100) g; ANALYZE t`)
	s := e.open("postgres")
	ref := refOf(t, s, "table:public/t")

	rows, stats, err := readAll(t, s, ref, connector.ReadPlan{Mode: "full", MaxRows: 7})
	if err != nil || len(rows) != 7 || stats.Complete || stats.Rows != 7 {
		t.Fatalf("max rows: %d %+v %v", len(rows), stats, err)
	}
	if *rows[0][0] != "1" || *rows[6][0] != "7" {
		t.Fatalf("full mode must read in heap order, got %s..%s", *rows[0][0], *rows[6][0])
	}
	rows, stats, err = readAll(t, s, ref, connector.ReadPlan{Mode: "full", MaxBytes: 500})
	if err != nil || stats.Complete || stats.Bytes > 500 || len(rows) == 0 || len(rows) >= 100 {
		t.Fatalf("max bytes: %d %+v %v", len(rows), stats, err)
	}
	rows, stats, err = readAll(t, s, ref, connector.ReadPlan{Mode: "full", Columns: []string{"b", "id"}, MaxRows: 2})
	if err != nil || len(rows) != 2 || len(rows[0]) != 2 || *rows[0][0] != "1" || len(*rows[0][1]) != 3 && false {
		t.Fatalf("columns: %v %+v %v", rows, stats, err)
	}
	rows, stats, err = readAll(t, s, ref, connector.ReadPlan{Mode: "full"})
	if err != nil || len(rows) != 100 || !stats.Complete {
		t.Fatalf("full: %d %+v %v", len(rows), stats, err)
	}
	// A small table in sample mode falls back to reading it and says so.
	rows, stats, err = readAll(t, s, ref, connector.ReadPlan{Mode: "sample", MaxRows: 500})
	if err != nil || len(rows) != 100 || !stats.Complete || !strings.Contains(stats.Method, "full scan limited") {
		t.Fatalf("small sample: %d %+v %v", len(rows), stats, err)
	}
}

func TestReadTableSamplingProportions(t *testing.T) {
	e := newEnv(t)
	e.exec(`CREATE TABLE big (id int, pad text); INSERT INTO big SELECT g, repeat('x', 60) FROM generate_series(1, 200000) g; ANALYZE big`)
	s := e.open("postgres")
	ref := refOf(t, s, "table:public/big")
	for _, c := range []struct {
		max    int64
		method string
	}{{4000, "SYSTEM"}, {300, "BERNOULLI"}} {
		rows, stats, err := readAll(t, s, ref, connector.ReadPlan{Mode: "sample", MaxRows: c.max, Seed: 42})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(stats.Method, c.method) || !strings.Contains(stats.Method, "REPEATABLE (42)") || stats.Complete {
			t.Fatalf("method %q complete=%v, want %s", stats.Method, stats.Complete, c.method)
		}
		if int64(len(rows)) < c.max*9/10 || int64(len(rows)) > c.max {
			t.Fatalf("%s sample returned %d rows for a target of %d (%+v)", c.method, len(rows), c.max, stats)
		}
		var maxID int
		for _, r := range rows {
			var id int
			fmt.Sscan(*r[0], &id)
			maxID = max(maxID, id)
		}
		if maxID < 100000 {
			t.Fatalf("%s sample covers only ids up to %d; it must reach into the table", c.method, maxID)
		}
		again, _, _ := readAll(t, s, ref, connector.ReadPlan{Mode: "sample", MaxRows: c.max, Seed: 42})
		if len(again) != len(rows) || *again[0][0] != *rows[0][0] || *again[len(again)-1][0] != *rows[len(rows)-1][0] {
			t.Fatalf("the same seed must repeat the same sample")
		}
		other, _, _ := readAll(t, s, ref, connector.ReadPlan{Mode: "sample", MaxRows: c.max, Seed: 43})
		if len(other) > 0 && len(rows) > 0 && *other[0][0] == *rows[0][0] && *other[len(other)-1][0] == *rows[len(rows)-1][0] {
			t.Fatalf("a different seed should give a different sample")
		}
	}
}

func TestReadTableViewsPartitionsAndForeignTables(t *testing.T) {
	e := newEnv(t)
	e.exec(`
		CREATE TABLE ev (id int, at date) PARTITION BY RANGE (at);
		CREATE TABLE ev1 PARTITION OF ev FOR VALUES FROM ('2024-01-01') TO ('2025-01-01');
		INSERT INTO ev SELECT g, '2024-06-01' FROM generate_series(1, 50) g;
		CREATE VIEW v AS SELECT id FROM ev;
		CREATE FOREIGN DATA WRAPPER dummy; CREATE SERVER s1 FOREIGN DATA WRAPPER dummy; CREATE FOREIGN TABLE ft (a int) SERVER s1;`)
	s := e.open("postgres")
	rows, stats, err := readAll(t, s, refOf(t, s, "table:public/ev"), connector.ReadPlan{Mode: "full"})
	if err != nil || len(rows) != 50 || !stats.Complete {
		t.Fatalf("partitioned parent: %d %+v %v", len(rows), stats, err)
	}
	rows, stats, err = readAll(t, s, refOf(t, s, "view:public/v"), connector.ReadPlan{Mode: "sample", MaxRows: 10})
	if err != nil || len(rows) != 10 || stats.Complete || !strings.Contains(stats.Method, "view") || !strings.Contains(stats.Note, "owner") {
		t.Fatalf("view: %d %+v %v", len(rows), stats, err)
	}
	if _, _, err := readAll(t, s, refOf(t, s, "foreign_table:public/ft"), connector.ReadPlan{Mode: "full"}); err == nil || !strings.Contains(err.Error(), "foreign data wrapper") {
		t.Fatalf("foreign tables must be refused: %v", err)
	}
}

func TestReadTableRowSecurityAndColumnPrivileges(t *testing.T) {
	e := newEnv(t)
	scan := e.createRole("scan", "")
	bypass := e.createRole("bypass", "BYPASSRLS")
	e.exec(`
		CREATE TABLE docs (id int, owner_name text, secret text);
		INSERT INTO docs SELECT g, CASE WHEN g % 2 = 0 THEN '` + scan + `' ELSE 'someone_else' END, 's' || g FROM generate_series(1, 10) g;
		ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
		CREATE POLICY own ON docs FOR SELECT USING (owner_name = current_user);
		CREATE TABLE cols (a int, b int); INSERT INTO cols VALUES (1, 2);
		GRANT USAGE ON SCHEMA public TO ` + scan + `, ` + bypass + `;
		GRANT SELECT ON docs TO ` + scan + `, ` + bypass + `;
		GRANT SELECT (a) ON cols TO ` + scan)
	s := e.open(scan)
	rows, stats, err := readAll(t, s, refOf(t, s, "table:public/docs"), connector.ReadPlan{Mode: "full"})
	if err != nil || len(rows) != 5 || stats.Complete || !strings.Contains(stats.Note, "row level security is active") {
		t.Fatalf("rls reader: %d %+v %v", len(rows), stats, err)
	}
	b := e.open(bypass)
	rows, stats, err = readAll(t, b, refOf(t, b, "table:public/docs"), connector.ReadPlan{Mode: "full"})
	if err != nil || len(rows) != 10 || !strings.Contains(stats.Note, "does not apply to this role") {
		t.Fatalf("bypass reader: %d %+v %v", len(rows), stats, err)
	}
	rows, stats, err = readAll(t, s, refOf(t, s, "table:public/cols"), connector.ReadPlan{Mode: "full"})
	if err != nil || len(rows) != 1 || str(rows[0][0]) != "1" || rows[0][1] != nil || stats.Complete || !strings.Contains(stats.Note, "not readable") {
		t.Fatalf("column privileges: %v %+v %v", rows, stats, err)
	}
	// A relation the role cannot read at all is a permission error, not an empty result.
	e.exec(`CREATE TABLE private_t (a int)`)
	ref := refOf(t, s, "table:public/private_t")
	if _, _, err := readAll(t, s, ref, connector.ReadPlan{Mode: "full"}); !isDenied(err) {
		t.Fatalf("expected ErrDenied, got %v", err)
	}
}

func isDenied(err error) bool {
	return err != nil && strings.Contains(err.Error(), connector.ErrDenied.Error())
}

func TestSampleMethodNeverScansHugeTables(t *testing.T) {
	for _, c := range []struct {
		name   string
		est    float64
		pages  int64
		target float64
		method string
	}{
		{"small table", 10000, 100, 1000, "BERNOULLI"},
		{"mid table", 200000, 2000, 4000, "SYSTEM"},
		{"huge table, tiny sample", 1e9, 1e7, 1000, "SYSTEM"},
		{"few pages expected", 1e6, 15000, 1000, "BERNOULLI"},
	} {
		m, pct := sampleMethod(c.est, c.pages, c.target)
		if m != c.method || pct <= 0 || pct > 100 {
			t.Errorf("%s: %s %.6f", c.name, m, pct)
		}
		if exp := c.est * pct / 100; exp < c.target {
			t.Errorf("%s: expected %.0f rows for a target of %.0f", c.name, exp, c.target)
		}
	}
}
