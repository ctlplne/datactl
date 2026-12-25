//go:build connectors

package mysql

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestValuesAreRenderedAsTheServerPrintsThem(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("types")
		d := quoteIdent(db)
		e.exec("CREATE TABLE " + d + ".types (id INT PRIMARY KEY, t_int INT, t_big BIGINT UNSIGNED, t_dec DECIMAL(12,3), t_float FLOAT, t_double DOUBLE, " +
			"t_date DATE, t_dt DATETIME(3), t_ts TIMESTAMP NULL, t_time TIME, t_year YEAR, t_char CHAR(5), t_varchar VARCHAR(50), t_text TEXT, " +
			"t_enum ENUM('red','green'), t_set SET('a','b','c'), t_bit BIT(12), t_json JSON, t_bin VARBINARY(20), t_blob BLOB, t_blobtext BLOB, t_geom POINT, " +
			"t_latin1 VARCHAR(20) CHARACTER SET latin1, t_sjis VARCHAR(20) CHARACTER SET sjis, t_big_text LONGTEXT) DEFAULT CHARSET utf8mb4")
		e.exec("INSERT INTO " + d + ".types VALUES (1, -123, 18446744073709551615, 12345.670, 1.5, 2.25, '2020-02-29', '2020-02-29 12:34:56.789', '2020-02-03 04:05:06', '-12:34:56', 2024, " +
			"'abc', 'Zoë ✓ 日本', 'line one\\nline two', 'green', 'a,c', b'101010101010', '{\"b\": 2, \"a\": [1, 2]}', 0x000102ff, 0x000102ff, 'plain text in a blob', " +
			"ST_GeomFromText('POINT(1 2)'), CONVERT(0xE9DF USING latin1), CONVERT(_utf8mb4 0xE38182 USING sjis), REPEAT('x', 300000))")
		e.exec("INSERT INTO " + d + ".types (id) VALUES (2)")
		// Zero and invalid dates exist in old data; the server's own sql_mode would refuse them.
		e.exec("SET SESSION sql_mode = ''")
		if err := e.tryExecOn("INSERT INTO " + d + ".types (id, t_date, t_dt) VALUES (3, '0000-00-00', '0000-00-00 00:00:00')"); err != nil {
			t.Fatal(err)
		}
		u, pw := e.scanUser(db)
		s := e.open(u, pw, "databases", db)
		o := mustGet(t, byPath(e.discover(s, connector.Scope{})), "table:"+db+"/types")
		for _, mode := range []string{"sample", "full"} {
			rows, stats, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: mode})
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 3 || stats.Rows != 3 || len(rows[0]) != len(o.Columns) {
				t.Fatalf("%s: %d rows of %d values", mode, len(rows), len(rows[0]))
			}
			col := func(row []*string, name string) string {
				for i, c := range o.Columns {
					if c.Name == name {
						return str(row[i])
					}
				}
				t.Fatalf("no column %s", name)
				return ""
			}
			r1, r2, r3 := rows[0], rows[1], rows[2]
			want := map[string]string{
				"t_int": "-123", "t_big": "18446744073709551615", "t_dec": "12345.670", "t_float": "1.5", "t_double": "2.25",
				"t_date": "2020-02-29", "t_dt": "2020-02-29 12:34:56.789", "t_ts": "2020-02-03 04:05:06", "t_time": "-12:34:56", "t_year": "2024",
				"t_char": "abc", "t_varchar": "Zoë ✓ 日本", "t_text": "line one\nline two", "t_enum": "green", "t_set": "a,c", "t_bit": "101010101010",
				"t_bin": "<binary 4 bytes>", "t_blob": "<binary 4 bytes>", "t_blobtext": "plain text in a blob", "t_geom": "POINT(1 2)", "t_latin1": "éß",
			}
			for k, v := range want {
				if got := col(r1, k); got != v {
					t.Errorf("%s %s: %q, want %q", mode, k, got, v)
				}
			}
			if got := col(r1, "t_json"); !strings.Contains(got, `"a"`) || !strings.Contains(got, `"b"`) {
				t.Errorf("json: %q", got)
			}
			if got := col(r1, "t_sjis"); got != "あ" {
				t.Errorf("a column in another character set must arrive converted to UTF-8: %q", got)
			}
			if got := col(r1, "t_big_text"); len([]rune(got)) != valueCap {
				t.Errorf("a value over the cap is cut to %d characters, got %d", valueCap, len([]rune(got)))
			}
			for _, c := range o.Columns {
				if c.Name != "id" && col(r2, c.Name) != "<NULL>" {
					t.Errorf("%s of a row of nulls: %q", c.Name, col(r2, c.Name))
				}
			}
			if col(r3, "t_date") != "0000-00-00" || col(r3, "t_dt") != "0000-00-00 00:00:00.000" && col(r3, "t_dt") != "0000-00-00 00:00:00" {
				t.Errorf("zero dates: %q %q", col(r3, "t_date"), col(r3, "t_dt"))
			}
			if stats.Complete || !strings.Contains(stats.Note, "were cut") || !strings.Contains(stats.Note, "binary values are reported by size only") {
				t.Errorf("%s: a cut value must make the read incomplete and be reported: %+v", mode, stats)
			}
		}
	})
}

func (e *env) tryExecOn(q string) error {
	conn, err := e.f.root.Conn(context.Background())
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), "SET SESSION sql_mode = ''"); err != nil {
		return err
	}
	_, err = conn.ExecContext(context.Background(), q)
	return err
}

func TestColumnPrivilegesAreRespectedWhenReading(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("colpriv")
		d := quoteIdent(db)
		e.exec("CREATE TABLE " + d + ".t (id INT PRIMARY KEY, shown VARCHAR(20), hidden VARCHAR(20))")
		e.exec("INSERT INTO " + d + ".t VALUES (1, 'visible', 'secret'), (2, 'also', 'secret2')")
		u, pw := e.user("cols", "GRANT SELECT (id, shown) ON "+d+".t TO %u")
		s := e.open(u, pw, "databases", db)
		o := mustGet(t, byPath(e.discover(s, connector.Scope{})), "table:"+db+"/t")
		for _, mode := range []string{"sample", "full"} {
			rows, stats, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: mode})
			if err != nil {
				t.Fatalf("%s: %v", mode, err)
			}
			// The column the account cannot see is not in the table description, so
			// the row has the visible columns and the unreadable one is never asked for.
			if len(rows) != 2 || len(rows[0]) != len(o.Columns) {
				t.Fatalf("%s: %d rows of %d values for %d columns", mode, len(rows), len(rows[0]), len(o.Columns))
			}
			for _, row := range rows {
				for _, v := range row {
					if strings.Contains(str(v), "secret") {
						t.Errorf("%s: a column without SELECT was read: %q", mode, *v)
					}
				}
			}
			if stats.Rows != 2 {
				t.Errorf("%+v", stats)
			}
		}
		// Visible through INSERT but not readable: nulls and a note, never an error.
		e.exec("GRANT INSERT (hidden) ON " + d + ".t TO '" + u + "'@'%'")
		o = mustGet(t, byPath(e.discover(s, connector.Scope{})), "table:"+db+"/t")
		rows, stats, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: "full"})
		if err != nil || len(rows) != 2 || len(rows[0]) != 3 {
			t.Fatalf("%v %d", err, len(rows))
		}
		idx := slices.IndexFunc(o.Columns, func(c connector.Column) bool { return c.Name == "hidden" })
		if rows[0][idx] != nil || rows[1][idx] != nil || o.Columns[idx].Masked == "" {
			t.Errorf("hidden column: %v masked=%q", rows[0][idx], o.Columns[idx].Masked)
		}
		if !strings.Contains(stats.Note, "1 of 3 requested columns are not readable") || stats.Complete {
			t.Errorf("note %q complete=%v", stats.Note, stats.Complete)
		}
		// Asking for a subset reads only that subset.
		rows, _, err = readAll(t, s, o.Ref, connector.ReadPlan{Mode: "sample", Columns: []string{"shown"}})
		if err != nil || len(rows[0]) != 1 || str(rows[0][0]) != "visible" && str(rows[0][0]) != "also" {
			t.Errorf("subset: %v %v", err, rows)
		}
		// Revoking everything midway is a typed refusal, not an empty read.
		e.exec("REVOKE SELECT (id, shown) ON " + d + ".t FROM '" + u + "'@'%'")
		_, _, err = readAll(t, s, o.Ref, connector.ReadPlan{Mode: "sample"})
		if err == nil || KindOf(err) == "" {
			t.Errorf("a table the account can no longer read: %v", err)
		}
	})
}

// seedBigTable creates a table of n rows with a bigint key.
func (e *env) seedBigTable(db, name string, n int) {
	d := quoteIdent(db)
	e.exec("CREATE TABLE " + d + ".seed (n INT PRIMARY KEY)")
	e.exec("INSERT INTO " + d + ".seed WITH RECURSIVE s(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM s WHERE n < 999) SELECT n FROM s")
	e.exec("CREATE TABLE " + d + "." + name + " (id BIGINT PRIMARY KEY, grp INT, name VARCHAR(40), amount DECIMAL(10,2))")
	e.exec(fmt.Sprintf("INSERT INTO %s.%s SELECT a.n * 1000 + b.n + 1, MOD(a.n * 1000 + b.n, 97), CONCAT('name-', a.n * 1000 + b.n + 1), (a.n * 1000 + b.n) / 7 FROM %s.seed a CROSS JOIN %s.seed b WHERE a.n < %d",
		d, name, d, d, n/1000))
	e.exec("ANALYZE TABLE " + d + "." + name)
}

func TestSamplingAMillionRowTableReadsAboutTheSampleSize(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("big")
		e.seedBigTable(db, "big", 1_000_000)
		u, pw := e.scanUser(db)
		s := e.open(u, pw, "databases", db)
		o := mustGet(t, byPath(e.discover(s, connector.Scope{})), "table:"+db+"/big")
		if o.Rows < 500_000 || o.Rows > 2_000_000 || o.Size <= 0 {
			t.Fatalf("estimate: %d rows %d bytes", o.Rows, o.Size)
		}
		readStats := []string{"Innodb_rows_read", "Handler_read_rnd_next", "Handler_read_first", "Handler_read_key", "Handler_read_next", "Handler_read_last", "Handler_read_prev"}
		// Baseline: what the connector reads of the catalogs for a small table.
		small := e.db("small")
		e.exec("CREATE TABLE " + quoteIdent(small) + ".t (id INT PRIMARY KEY)")
		us, pws := e.scanUser(small)
		ss := e.open(us, pws, "databases", small)
		so := mustGet(t, byPath(e.discover(ss, connector.Scope{})), "table:"+small+"/t")
		b0 := e.status(readStats...)
		if _, _, err := readAll(t, ss, so.Ref, connector.ReadPlan{Mode: "sample", MaxRows: 1000}); err != nil {
			t.Fatal(err)
		}
		b1 := e.status(readStats...)
		overhead := b1["Innodb_rows_read"] - b0["Innodb_rows_read"]

		before := e.status(readStats...)
		rows, stats, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: "sample", MaxRows: 1000, Seed: 11})
		if err != nil {
			t.Fatal(err)
		}
		after := e.status(readStats...)
		examined := after["Innodb_rows_read"] - before["Innodb_rows_read"]
		t.Logf("%s: sample of %d rows from %d; server rows examined: %d (catalog overhead %d); method: %s", e.kind(), len(rows), 1_000_000, examined, overhead, stats.Method)
		t.Logf("handler counters: first %d key %d next %d last %d rnd_next %d", after["Handler_read_first"]-before["Handler_read_first"], after["Handler_read_key"]-before["Handler_read_key"],
			after["Handler_read_next"]-before["Handler_read_next"], after["Handler_read_last"]-before["Handler_read_last"], after["Handler_read_rnd_next"]-before["Handler_read_rnd_next"])
		if len(rows) != 1000 || stats.Rows != 1000 || stats.Complete || !strings.HasPrefix(stats.Method, "key-range blocks on PRIMARY (id)") {
			t.Fatalf("sample: %d rows, %+v", len(rows), stats)
		}
		// Rows the storage engine handed to the server: index reads, not scans.
		handled := int64(0)
		for _, k := range []string{"Handler_read_first", "Handler_read_key", "Handler_read_next", "Handler_read_last", "Handler_read_prev"} {
			handled += after[k] - before[k]
		}
		t.Logf("%s: index rows handled by the server for the sample: %d", e.kind(), handled)
		if examined > 3000 || handled > 3000 {
			t.Errorf("a sample of 1000 rows examined %d rows (%d index reads) on the server; it must not scan the table", examined, handled)
		}
		if scans := after["Handler_read_rnd_next"] - before["Handler_read_rnd_next"]; scans > 5000 {
			t.Errorf("Handler_read_rnd_next moved by %d: a table scan happened", scans)
		}
		// Representative: ids from every quarter of the key range, no duplicates, in no sorted order guarantee.
		quarters := [4]int{}
		seen := map[string]bool{}
		for _, r := range rows {
			id, _ := strconv.Atoi(str(r[0]))
			quarters[(id-1)*4/1_000_000]++
			if seen[str(r[0])] {
				t.Errorf("duplicate row %s", str(r[0]))
			}
			seen[str(r[0])] = true
		}
		for q, n := range quarters {
			if n < 120 {
				t.Errorf("quarter %d of the key range has only %d of 1000 sampled rows: %v", q, n, quarters)
			}
		}
		// The same seed repeats the sample, another seed does not.
		again, _, _ := readAll(t, s, o.Ref, connector.ReadPlan{Mode: "sample", MaxRows: 1000, Seed: 11})
		other, _, _ := readAll(t, s, o.Ref, connector.ReadPlan{Mode: "sample", MaxRows: 1000, Seed: 12})
		ids := func(rs [][]*string) string {
			var out []string
			for _, r := range rs {
				out = append(out, str(r[0]))
			}
			return strings.Join(out, ",")
		}
		if ids(again) != ids(rows) || ids(other) == ids(rows) {
			t.Errorf("seed: repeat equal=%v other equal=%v", ids(again) == ids(rows), ids(other) == ids(rows))
		}
		// A full read of a prefix pages by key, a row limit leaves a resume token.
		_, st, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: "full", MaxRows: 1200})
		if err != nil || st.Rows != 1200 || st.Complete || st.Resume == "" {
			t.Errorf("limited full read: %+v %v", st, err)
		}
	})
}

func TestSamplingCoversTheKeyTypesAndShapes(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("shapes")
		d := quoteIdent(db)
		e.exec("CREATE TABLE " + d + ".seed (n INT PRIMARY KEY)")
		e.exec("INSERT INTO " + d + ".seed WITH RECURSIVE s(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM s WHERE n < 999) SELECT n FROM s")
		const rowsN = 20000
		fill := func(table, ddl, cols, exprs string) {
			e.exec("CREATE TABLE " + d + "." + table + " (" + ddl + ")")
			e.exec(fmt.Sprintf("INSERT INTO %s.%s (%s) SELECT %s FROM %s.seed a CROSS JOIN %s.seed b WHERE a.n < %d", d, table, cols, exprs, d, d, rowsN/1000))
			e.exec("ANALYZE TABLE " + d + "." + table)
		}
		fill("by_uuid", "id CHAR(32) PRIMARY KEY, v INT", "id, v", "MD5(a.n * 1000 + b.n), a.n * 1000 + b.n")
		fill("by_composite", "tenant INT NOT NULL, id INT NOT NULL, v INT, PRIMARY KEY (tenant, id)", "tenant, id, v", "MOD(a.n, 7), a.n * 1000 + b.n, 1")
		fill("by_datetime", "ts DATETIME NOT NULL PRIMARY KEY, v INT", "ts, v", "TIMESTAMP('2020-01-01') + INTERVAL (a.n * 1000 + b.n) * 7 MINUTE, 1")
		fill("by_decimal", "amount DECIMAL(12,2) NOT NULL PRIMARY KEY, v INT", "amount, v", "(a.n * 1000 + b.n) / 4, 1")
		fill("by_binary", "id BINARY(16) NOT NULL PRIMARY KEY, v INT", "id, v", "UNHEX(MD5(a.n * 1000 + b.n)), 1")
		fill("by_unique", "a INT, id INT NOT NULL, UNIQUE KEY uq (id)", "a, id", "1, a.n * 1000 + b.n")
		fill("no_key", "a INT, b INT", "a, b", "a.n, b.n")
		e.exec("CREATE TABLE " + d + ".by_float (f DOUBLE PRIMARY KEY, v INT)")
		e.exec("INSERT INTO " + d + ".by_float SELECT n * 1.5, 1 FROM " + d + ".seed")
		e.exec("CREATE TABLE " + d + ".parted (id INT NOT NULL, d INT NOT NULL, PRIMARY KEY (id, d)) PARTITION BY HASH (d) PARTITIONS 8")
		e.exec(fmt.Sprintf("INSERT INTO %s.parted SELECT a.n * 1000 + b.n, MOD(a.n * 1000 + b.n, 8) FROM %s.seed a CROSS JOIN %s.seed b WHERE a.n < %d", d, d, d, rowsN/1000))
		e.exec("ANALYZE TABLE " + d + ".parted")
		e.exec("CREATE TABLE " + d + ".small (id INT PRIMARY KEY)")
		e.exec("INSERT INTO " + d + ".small VALUES (1), (2), (3)")
		e.exec("CREATE TABLE " + d + ".nothing (id INT PRIMARY KEY)")
		e.exec("CREATE VIEW " + d + ".aview AS SELECT id, v FROM " + d + ".by_uuid")
		u, pw := e.scanUser(db)
		s := e.open(u, pw, "databases", db)
		m := byPath(e.discover(s, connector.Scope{}))
		sample := func(table string, n int64) ([][]*string, connector.ReadStats) {
			kind := "table"
			if table == "aview" {
				kind = "view"
			}
			o := mustGet(t, m, kind+":"+db+"/"+table)
			rows, stats, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: "sample", MaxRows: n, Seed: 5})
			if err != nil {
				t.Fatalf("%s: %v", table, err)
			}
			return rows, stats
		}
		distinct := func(rows [][]*string, cols ...int) int {
			seen := map[string]bool{}
			for _, r := range rows {
				var k []string
				for _, c := range cols {
					k = append(k, str(r[c]))
				}
				seen[strings.Join(k, "|")] = true
			}
			return len(seen)
		}
		for _, tc := range []struct {
			table string
			cols  []int
		}{{"by_uuid", []int{0}}, {"by_composite", []int{0, 1}}, {"by_datetime", []int{0}}, {"by_decimal", []int{0}}, {"by_unique", []int{1}}, {"parted", []int{0, 1}}} {
			rows, stats := sample(tc.table, 400)
			if len(rows) < 300 || len(rows) > 400 || distinct(rows, tc.cols...) != len(rows) || !strings.HasPrefix(stats.Method, "key-range blocks") || stats.Complete {
				t.Errorf("%s: %d rows (%d distinct), %+v", tc.table, len(rows), distinct(rows, tc.cols...), stats)
			}
			t.Logf("%s: %d rows; %s", tc.table, len(rows), stats.Method)
		}
		// A key whose type cannot be probed falls back to the start of the key order and says so.
		rows, stats := sample("by_binary", 400)
		if len(rows) < 300 || !strings.HasPrefix(stats.Method, "key-range blocks") {
			t.Errorf("by_binary: %d rows %+v", len(rows), stats)
		}
		rows, stats = sample("by_float", 5)
		if len(rows) != 5 || !strings.Contains(stats.Method, "plain read") && !strings.Contains(stats.Method, "first") || !strings.Contains(stats.Note, "key") {
			t.Errorf("by_float: %d rows %+v", len(rows), stats)
		}
		rows, stats = sample("no_key", 400)
		if len(rows) != 400 || !strings.Contains(stats.Method, "no usable primary or unique key") || stats.Complete || !strings.Contains(stats.Note, "not a random sample") {
			t.Errorf("no_key: %d rows %+v", len(rows), stats)
		}
		rows, stats = sample("aview", 100)
		if len(rows) != 100 || !strings.Contains(stats.Method, "a view cannot be sampled") || stats.Complete {
			t.Errorf("view: %d rows %+v", len(rows), stats)
		}
		// Small tables are read whole and say so; empty ones too.
		rows, stats = sample("small", 100)
		if len(rows) != 3 || !stats.Complete {
			t.Errorf("small: %d %+v", len(rows), stats)
		}
		rows, stats = sample("nothing", 100)
		if len(rows) != 0 || !stats.Complete {
			t.Errorf("empty: %d %+v", len(rows), stats)
		}
		// Partitioned tables are visited across their partitions.
		rows, stats = sample("parted", 400)
		parts := map[string]bool{}
		for _, r := range rows {
			parts[str(r[1])] = true
		}
		if len(parts) < 6 || !strings.Contains(stats.Method, "over 8 partitions") {
			t.Errorf("partitions: %d seen, %+v", len(parts), stats)
		}
	})
}

func TestAFullReadPagesByKeyAndResumes(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("full")
		d := quoteIdent(db)
		e.exec("CREATE TABLE " + d + ".c (tenant INT NOT NULL, id INT NOT NULL, tag VARBINARY(8) NOT NULL, v VARCHAR(20), PRIMARY KEY (tenant, id, tag))")
		e.exec("CREATE TABLE " + d + ".seed (n INT PRIMARY KEY)")
		e.exec("INSERT INTO " + d + ".seed WITH RECURSIVE s(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM s WHERE n < 999) SELECT n FROM s")
		e.exec("INSERT INTO " + d + ".c SELECT MOD(n, 5), n, CONCAT('t', MOD(n, 3)), CONCAT('v', n) FROM " + d + ".seed a")
		e.exec("INSERT INTO " + d + ".c SELECT MOD(n, 5), n + 1000, UNHEX('00FF'), 'bin' FROM " + d + ".seed a WHERE n < 600")
		u, pw := e.scanUser(db)
		s := e.open(u, pw, "databases", db)
		o := mustGet(t, byPath(e.discover(s, connector.Scope{})), "table:"+db+"/c")
		const total = 1600
		rows, stats, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: "full"})
		if err != nil || len(rows) != total || stats.Rows != total || !stats.Complete || stats.Resume != "" {
			t.Fatalf("full read: %d rows %+v %v", len(rows), stats, err)
		}
		if !strings.Contains(stats.Method, "keyset paging on PRIMARY (tenant, id, tag)") {
			t.Errorf("method %q", stats.Method)
		}
		key := func(r []*string) string { return str(r[0]) + "/" + str(r[1]) + "/" + str(r[2]) }
		seen := map[string]bool{}
		var last string
		for _, r := range rows {
			if seen[key(r)] {
				t.Fatalf("row %s twice", key(r))
			}
			seen[key(r)] = true
			_ = last
		}
		// Read in slices of 450 rows, each continuing from the token of the one before.
		got := map[string]int{}
		since := ""
		total2 := 0
		for i := 0; i < 10; i++ {
			rs, st, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: "full", MaxRows: 450, Since: since})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rs {
				got[key(r)]++
			}
			total2 += len(rs)
			if st.Complete {
				break
			}
			if st.Resume == "" || st.Resume == since {
				t.Fatalf("slice %d: no progress: %+v", i, st)
			}
			since = st.Resume
		}
		if total2 != total || len(got) != total {
			t.Errorf("slices: %d rows, %d distinct, want %d", total2, len(got), total)
		}
		for k, n := range got {
			if n != 1 {
				t.Errorf("row %s read %d times", k, n)
			}
		}
		// Tokens are only good for the table and key they came from.
		o2 := mustGet(t, byPath(e.discover(s, connector.Scope{})), "table:"+db+"/seed")
		if _, _, err := readAll(t, s, o2.Ref, connector.ReadPlan{Mode: "full", Since: since}); err == nil {
			t.Error("a token of another table was accepted")
		}
		if _, _, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: "full", Since: "k1:bm9wZQ"}); err == nil {
			t.Error("a garbled token was accepted")
		}
		// Byte limit.
		rs, st, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: "full", MaxBytes: 200})
		if err != nil || len(rs) == 0 || len(rs) > 40 || st.Complete || st.Resume == "" || st.Bytes > 200+20 {
			t.Errorf("byte limit: %d rows %+v %v", len(rs), st, err)
		}
	})
}

func TestBudgetsAreHonoured(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("budget")
		d := quoteIdent(db)
		e.exec("CREATE TABLE " + d + ".t (id INT PRIMARY KEY, pad CHAR(100))")
		e.exec("CREATE TABLE " + d + ".seed (n INT PRIMARY KEY)")
		e.exec("INSERT INTO " + d + ".seed WITH RECURSIVE s(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM s WHERE n < 999) SELECT n FROM s")
		e.exec("INSERT INTO " + d + ".t SELECT n, REPEAT('x', 100) FROM " + d + ".seed")
		u, pw := e.scanUser(db)
		o := mustGet(t, byPath(e.discover(e.open(u, pw, "databases", db), connector.Scope{})), "table:"+db+"/t")
		// Bytes per second: 1000 rows of about 104 bytes, 200 rows per... the read must take about as long as the rate says.
		cfg := e.config(pw, e.settings(u, "databases", db))
		cfg.Budget.BytesPerSecond = 40_000
		s := e.openCfg(cfg)
		start := nowMs()
		rows, stats, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: "full"})
		took := nowMs() - start
		if err != nil || len(rows) != 1000 {
			t.Fatalf("%v %d", err, len(rows))
		}
		// pageRows rows are read per statement; the pacing is applied between statements, so
		// the last page is not waited for: at least (bytes - lastPage)/rate.
		minWait := int64(float64(stats.Bytes-int64(500*104)) / 40_000 * 1000)
		if took < minWait*8/10 {
			t.Errorf("a read of %d bytes at 40000 bytes per second took %d ms, want at least %d", stats.Bytes, took, minWait)
		}
		// Requests per second spaces the statements.
		cfg = e.config(pw, e.settings(u, "databases", db))
		cfg.Budget.RequestsPerSecond = 4
		s = e.openCfg(cfg)
		start = nowMs()
		for i := 0; i < 5; i++ {
			if _, err := s.Estimate(context.Background(), connector.Scope{}); err != nil {
				t.Fatal(err)
			}
		}
		if took := nowMs() - start; took < 2000 {
			t.Errorf("fifteen or more statements at 4 per second took %d ms", took)
		}
		// Concurrency: the pool never opens more connections than the budget allows.
		u3, pw3 := e.scanUser(db)
		cfg = e.config(pw3, e.settings(u3, "databases", db))
		cfg.Budget.MaxConcurrency = 1
		s = e.openCfg(cfg)
		if _, err := s.Check(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: "sample", MaxRows: 5}); err != nil {
			t.Fatal(err)
		}
		if n, _ := strconv.Atoi(e.query1("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER = ?", u3)); n != 1 {
			t.Errorf("%d connections of the account with MaxConcurrency 1", n)
		}
		cfg.Budget.MaxConcurrency = 50
		if got := e.openCfg(cfg).conns; got != maxConns {
			t.Errorf("concurrency is capped at %d, got %d", maxConns, got)
		}
		_ = sort.Ints
	})
}
