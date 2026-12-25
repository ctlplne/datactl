// Package fill puts rows into every table of a migrated database, read from the
// catalog, so that a new table is covered without a change here. The values are
// the ones that get lost in translation: tabs, line breaks, backslashes, the
// text of a NULL, quotes in arrays, the ends of number ranges. Only tests use it.
package fill

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
)

// Filler is a filled database.
type Filler struct {
	Tenants []string // stored identifiers
	Rows    int      // rows that were made up

	t    *testing.T
	conn *pgx.Conn
	rng  *rand.Rand
	used map[string]int // how many stored rows have a value: table, column and value
}

type column struct {
	name, typ string
	null      bool
	allowed   []string // from a check such as state IN (…)
}

type reference struct {
	parent     string
	cols, pcol []string
}

var (
	inList  = regexp.MustCompile(`\(\(?(\w+) = ANY \(ARRAY\[(.*?)\]\)`)
	quoted  = regexp.MustCompile(`'((?:[^']|'')*)'`)
	nasty   = []string{"", "tab\there", "line\nbreak\r\n", `back\slash \N \. \t`, "Ünïcode 漢字 🙂 \u202e", `quotes " ' {a,b} $1`, "\v\f\b\x01\x7f", "NULL", " around ", `\x41`, strings.Repeat("long ", 8_000)}
	doubles = []string{"0.1", "NaN", "Infinity", "-Infinity", "1e-300", "-0", "0.30000000000000004", "1.7976931348623157e308"}
	times   = []string{"2026-12-25 10:20:30.123456+00", "2031-01-01 00:00:00+00", "1970-01-01 00:00:00+00", "infinity", "2025-02-28 23:59:59.999999+00"}
	spans   = []string{"24 hours", "1 year 2 mons 3 days 04:05:06.789", "-00:00:01", "90 days"}
	texts   = []string{"{}", `{"a,b","c\"d",NULL,"NULL","\\"}`, "{ü}"}
	objects = []string{"{}", `{"a": [1, null, "tab\there \\ \" 漢"], "n": 1e400}`, `"text"`, "[]", "null"}
)

// real are tables that a check looks into. The product writes them.
var real = map[string]bool{"schema_migrations": true, "installation": true, "tenants": true, "tenant_keys": true, "audit_heads": true, "audit_events": true, "audit_checkpoints": true}

// All makes three tenants and up to rows rows in every table.
func All(t *testing.T, owner string, app *db.DB, root crypto.Key, rows int, seed uint64) *Filler {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	f := &Filler{t: t, conn: conn, rng: rand.New(rand.NewPCG(seed, 1)), used: map[string]int{}} //nolint:gosec // test data
	km, err := keys.New(root)
	if err != nil {
		t.Fatal(err)
	}
	f.exec("UPDATE datactl.installation SET claimed_at = now()")
	for i := range 3 {
		id := ids.New()
		if err := app.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
			_, err := tx.Exec(ctx, "SELECT datactl.tenant_create($1, $2, $3)", id.String(), fmt.Sprintf("tenant-%d", i), nasty[1+i])
			return err
		}); err != nil {
			t.Fatal(err)
		}
		f.Tenants = append(f.Tenants, id.String())
		if err := app.InTenant(ctx, id, func(ctx context.Context, tx db.Tx) error {
			for _, p := range []string{keys.Secrets, keys.Lookup, keys.Files} {
				if _, err := km.Data(ctx, tx, id, p); err != nil {
					return err
				}
			}
			for j := range 7 * (i + 1) {
				if err := audit.Append(ctx, tx, id, audit.Event{Actor: audit.System, Action: "test.event", Outcome: audit.Success, Target: audit.Target{Type: "thing", ID: fmt.Sprint(j)}, Detail: map[string]any{"count": j}}); err != nil {
					return err
				}
			}
			_, err := audit.SignCheckpoint(ctx, tx, km, id, "ins_test")
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range f.order() {
		if real[table] {
			continue
		}
		cols, refs := f.columns(table), f.references(table)
		got := 0
		for try := 0; got < rows && try < 200+rows*40; try++ {
			if f.insert(table, cols, refs, try) {
				got++
			}
		}
		if got == 0 {
			t.Fatalf("no row fits into %s", table)
		}
		f.Rows += got
	}
	return f
}

func (f *Filler) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.conn.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

func (f *Filler) list(sql string, args ...any) []string {
	f.t.Helper()
	rows, err := f.conn.Query(context.Background(), sql, args...)
	if err != nil {
		f.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

// order returns the tables with every parent before its children.
func (f *Filler) order() []string {
	all := f.list(`SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'datactl' AND c.relkind IN ('r','p') AND NOT c.relispartition ORDER BY 1`)
	var out []string
	for len(out) < len(all) {
		before := len(out)
		for _, t := range all {
			if slices.Contains(out, t) {
				continue
			}
			if !slices.ContainsFunc(f.references(t), func(r reference) bool { return r.parent != t && !slices.Contains(out, r.parent) }) {
				out = append(out, t)
			}
		}
		if len(out) == before {
			f.t.Fatal("the references go in a circle")
		}
	}
	return out
}

func (f *Filler) references(table string) []reference {
	rows, err := f.conn.Query(context.Background(), `SELECT p.relname::text,
		(SELECT array_agg(a.attname::text ORDER BY k.i) FROM unnest(c.conkey) WITH ORDINALITY k(n, i) JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.n),
		(SELECT array_agg(a.attname::text ORDER BY k.i) FROM unnest(c.confkey) WITH ORDINALITY k(n, i) JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.n)
		FROM pg_constraint c JOIN pg_class p ON p.oid = c.confrelid WHERE c.contype = 'f' AND c.conrelid = ('datactl.' || $1)::regclass ORDER BY c.conname`, table)
	if err != nil {
		f.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (reference, error) {
		var x reference
		err := r.Scan(&x.parent, &x.cols, &x.pcol)
		return x, err
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f *Filler) columns(table string) []column {
	checks := strings.Join(f.list(`SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE contype = 'c' AND conrelid = ('datactl.' || $1)::regclass`, table), "\n")
	allowed := map[string][]string{}
	for _, m := range inList.FindAllStringSubmatch(checks, -1) {
		for _, v := range quoted.FindAllStringSubmatch(m[2], -1) {
			allowed[m[1]] = append(allowed[m[1]], v[1])
		}
	}
	rows, err := f.conn.Query(context.Background(), `SELECT attname::text, format_type(atttypid, atttypmod), NOT attnotnull FROM pg_attribute WHERE attrelid = ('datactl.' || $1)::regclass AND attnum > 0 AND NOT attisdropped AND attgenerated = '' AND attidentity <> 'a' ORDER BY attnum`, table)
	if err != nil {
		f.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (column, error) {
		var c column
		err := r.Scan(&c.name, &c.typ, &c.null)
		c.allowed = allowed[c.name]
		return c, err
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func pick[T any](f *Filler, from []T) T { return from[f.rng.IntN(len(from))] }

// state picks one of the values that a column allows. Every other time it is
// the one that the table has least of, so that a test which looks at a state
// finds rows in it, whatever the dice say.
func (f *Filler) state(table string, c column) string {
	best := pick(f, c.allowed)
	if f.rng.IntN(2) == 0 {
		return best
	}
	for _, v := range c.allowed {
		if f.used[table+"."+c.name+"="+v] < f.used[table+"."+c.name+"="+best] {
			best = v
		}
	}
	return best
}

func (f *Filler) value(table string, c column) string {
	if len(c.allowed) > 0 {
		return f.state(table, c)
	}
	switch c.typ {
	case "text":
		if f.rng.IntN(3) == 0 {
			return "a" + strings.ReplaceAll(ids.New().String(), "-", "")[20:] // fits names and slugs
		}
		if strings.HasSuffix(c.name, "class_id") {
			return "custom." + pick(f, nasty[:8])
		}
		return pick(f, nasty)
	case "uuid":
		return ids.New().String()
	case "uuid[]":
		return "{" + ids.New().String() + "," + ids.New().String() + "}"
	case "text[]":
		return pick(f, texts)
	case "bytea":
		b := make([]byte, f.rng.IntN(70))
		for i := range b {
			b[i] = byte(f.rng.IntN(256))
		}
		return `\x` + hex.EncodeToString(b)
	case "boolean":
		return pick(f, []string{"true", "false"})
	case "smallint":
		return pick(f, []string{"-32768", "32767", "0"})
	case "integer":
		return pick(f, []string{"-2147483648", "2147483647", "0", "7"})
	case "bigint":
		return pick(f, []string{"0", "7", "9007199254740993", fmt.Sprint(f.rng.IntN(1 << 30))})
	case "xid8":
		return pick(f, []string{"0", "7", fmt.Sprint(f.rng.IntN(1 << 30))})
	case "double precision":
		return pick(f, doubles)
	case "interval":
		return pick(f, spans)
	case "jsonb":
		return pick(f, objects)
	case "timestamp with time zone":
		return pick(f, times)
	case "date":
		return pick(f, []string{"2026-01-02", "1999-12-31", "2000-02-29"})
	case "integer[]":
		return pick(f, []string{"{}", "{0,6}", "{1,2,3}"})
	}
	f.t.Fatalf("no value for the type %s; add one", c.typ)
	return ""
}

// hasParents returns the tenants that have a row in every parent table, so that
// a table with two parents does not fail only because the parents landed in
// different tenants. When no tenant has them all, every tenant is tried.
func (f *Filler) hasParents(refs []reference) []string {
	out := f.Tenants
	for _, r := range refs {
		if r.parent == "tenants" || !slices.Contains(r.pcol, "tenant_id") {
			continue
		}
		have := f.list("SELECT DISTINCT tenant_id::text FROM datactl." + r.parent)
		out = slices.DeleteFunc(slices.Clone(out), func(t string) bool { return !slices.Contains(have, t) })
	}
	if len(out) == 0 {
		return f.Tenants
	}
	return out
}

func (f *Filler) insert(table string, cols []column, refs []reference, try int) bool {
	ctx := context.Background()
	cands := f.hasParents(refs)
	tenant := cands[try%len(cands)] // in turn, so that every tenant gets rows and children find parents
	fixed := map[string]*string{}
	if slices.ContainsFunc(cols, func(c column) bool { return c.name == "tenant_id" }) {
		fixed["tenant_id"] = &tenant
	}
	for _, r := range refs {
		if r.parent == "tenants" {
			continue
		}
		var got []*string
		sel := make([]string, len(r.pcol))
		for i, p := range r.pcol {
			sel[i] = p + "::text"
		}
		where, args := "tenant_id = $1", []any{tenant}
		// Two references may share a column, such as the group of a rollout.
		for i, c := range r.cols {
			if v := fixed[c]; v != nil && c != "tenant_id" {
				args = append(args, *v)
				where += fmt.Sprintf(" AND %s::text = $%d", r.pcol[i], len(args))
			}
		}
		rows, err := f.conn.Query(ctx, "SELECT ARRAY["+strings.Join(sel, ",")+"] FROM datactl."+r.parent+" WHERE "+where+" ORDER BY random() LIMIT 1", args...)
		if err != nil {
			f.t.Fatal(err)
		}
		found, err := pgx.CollectRows(rows, pgx.RowTo[[]*string])
		if err != nil {
			f.t.Fatal(err)
		}
		if len(found) == 1 {
			got = found[0]
		}
		for i, c := range r.cols {
			if c == "tenant_id" {
				continue
			}
			if got == nil {
				fixed[c] = nil
			} else {
				fixed[c] = got[i]
			}
		}
	}
	var names, marks []string
	var args []any
	for _, c := range cols {
		v, ok := fixed[c.name]
		if !ok && (!c.null || f.rng.IntN(3) > 0) {
			s := f.value(table, c)
			v = &s
		}
		if v == nil {
			continue // NULL or the default
		}
		names = append(names, pgx.Identifier{c.name}.Sanitize())
		args = append(args, *v)
		marks = append(marks, fmt.Sprintf("$%d::text::%s", len(args), c.typ))
	}
	if _, err := f.conn.Exec(ctx, "INSERT INTO datactl."+table+" ("+strings.Join(names, ",")+") VALUES ("+strings.Join(marks, ",")+")", args...); err != nil {
		return false
	}
	for i, n := range names {
		if v := args[i].(string); len(v) < 64 { // the name of a state is short
			f.used[table+"."+strings.Trim(n, `"`)+"="+v]++
		}
	}
	return true
}
