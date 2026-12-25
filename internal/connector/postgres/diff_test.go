package postgres

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/connector"
)

// reference evaluates effective SELECT access from emitted facts alone. It
// knows PostgreSQL's rules in four sentences:
//  1. A role holds what it was granted, what PUBLIC was granted, and what the
//     roles it inherits from hold; inheritance follows only memberships whose
//     Inherits flag is set, transitively.
//  2. Superusers pass every check; pg_read_all_data passes SELECT and USAGE.
//  3. Table access is a whole-table SELECT grant, or for one column a grant
//     naming that column.
//  4. Schema USAGE is a separate fact, so access to a table also needs it.
type reference struct {
	super    map[string]bool
	names    map[string]string // principal ID -> name
	everyone string
	parents  map[string][]connector.Membership // member -> memberships
	grants   map[string][]connector.Grant      // resource -> grants
}

func newReference(facts []connector.AccessFact) *reference {
	r := &reference{super: map[string]bool{}, names: map[string]string{}, parents: map[string][]connector.Membership{}, grants: map[string][]connector.Grant{}}
	for _, f := range facts {
		switch {
		case f.Principal != nil:
			r.names[f.Principal.Ref.ID] = f.Principal.Name
			if f.Principal.Kind == "everyone" {
				r.everyone = f.Principal.Ref.ID
			}
			if f.Principal.Attributes["superuser"] == "true" {
				r.super[f.Principal.Ref.ID] = true
			}
		case f.Membership != nil:
			r.parents[f.Membership.Member] = append(r.parents[f.Membership.Member], *f.Membership)
		case f.Grant != nil:
			r.grants[f.Grant.Resource] = append(r.grants[f.Grant.Resource], *f.Grant)
		}
	}
	return r
}

// reach returns the principals whose privileges role holds on objects of a database.
func (r *reference) reach(role, dbRes string) map[string]bool {
	seen := map[string]bool{role: true, r.everyone: true}
	queue := []string{role}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, m := range r.parents[cur] {
			if !m.Inherits || seen[m.Group] {
				continue
			}
			if d := m.Attributes["database_id"]; d != "" && d != dbRes {
				continue
			}
			seen[m.Group] = true
			queue = append(queue, m.Group)
		}
	}
	return seen
}

func (r *reference) readAll(reach map[string]bool) bool {
	for id := range reach {
		if r.names[id] == "pg_read_all_data" {
			return true
		}
	}
	return false
}

func dbOf(res string) string {
	p := strings.Split(res, ":")
	return strings.Join(p[:3], ":")
}

func (r *reference) super0(role string) bool { return r.super[role] }

func (r *reference) tableSelect(role, table string) bool {
	reach := r.reach(role, dbOf(table))
	if r.super0(role) || r.readAll(reach) {
		return true
	}
	for _, g := range r.grants[table] {
		if reach[g.Principal] && len(g.Columns) == 0 && slices.Contains(g.Actions, "read") && strings.Contains(g.Native, "SELECT") {
			return true
		}
	}
	return false
}

func (r *reference) columnSelect(role, table, col string) bool {
	if r.tableSelect(role, table) {
		return true
	}
	reach := r.reach(role, dbOf(table))
	for _, g := range r.grants[table] {
		if reach[g.Principal] && slices.Contains(g.Columns, col) && strings.Contains(g.Native, "SELECT") {
			return true
		}
	}
	return false
}

func (r *reference) schemaUsage(role, schema string) bool {
	reach := r.reach(role, dbOf(schema))
	if r.super0(role) || r.readAll(reach) {
		return true
	}
	for _, g := range r.grants[schema] {
		if reach[g.Principal] && strings.Contains(g.Native, "USAGE") {
			return true
		}
	}
	return false
}

type graph struct {
	roles   []string
	schemas []string
	tables  []string // schema.table
	sql     []string
}

func (g *graph) add(format string, a ...any) { g.sql = append(g.sql, fmt.Sprintf(format, a...)) }

func qi(s string) string { return pgx.Identifier{s}.Sanitize() }

// generate builds a random role graph. Memberships only point from a higher
// index to a lower one, so there are no cycles, and chains can be deep.
func generate(rng *rand.Rand, e *env, n int) *graph {
	g := &graph{}
	nr := 4 + rng.IntN(6)
	for i := range nr {
		g.roles = append(g.roles, e.role(fmt.Sprintf("g%d_r%d", n, i)))
	}
	pick := func() string { return g.roles[rng.IntN(nr)] }
	grantee := func() string {
		if rng.IntN(6) == 0 {
			return "PUBLIC"
		}
		return qi(pick())
	}
	for i, r := range g.roles {
		attrs := "LOGIN"
		if rng.IntN(3) == 0 {
			attrs += " NOINHERIT"
		}
		if i > 0 && rng.IntN(12) == 0 {
			attrs += " SUPERUSER"
		}
		g.add("CREATE ROLE %s %s", qi(r), attrs)
	}
	for j := 1; j < nr; j++ {
		for i := 0; i < j; i++ {
			// A chain edge is likelier so that nesting gets deep.
			p := 0.18
			if i == j-1 {
				p = 0.5
			}
			if rng.Float64() < p {
				g.add("GRANT %s TO %s WITH INHERIT %t, SET %t", qi(g.roles[i]), qi(g.roles[j]), rng.IntN(3) != 0, rng.IntN(2) == 0)
			}
		}
	}
	if rng.IntN(5) == 0 {
		g.add("GRANT pg_read_all_data TO %s WITH INHERIT %t", qi(pick()), rng.IntN(4) != 0)
	}
	// The database owner becomes pg_database_owner, which owns schema public.
	g.add("ALTER DATABASE %s OWNER TO %s", qi(e.db), qi(pick()))
	for si := range 2 + rng.IntN(2) {
		s := e.role(fmt.Sprintf("g%d_s%d", n, si))
		g.schemas = append(g.schemas, s)
		g.add("CREATE SCHEMA %s AUTHORIZATION %s", qi(s), qi(pick()))
		if rng.IntN(3) == 0 {
			g.add("REVOKE ALL ON SCHEMA %s FROM PUBLIC", qi(s))
		}
		for range rng.IntN(4) {
			g.add("GRANT USAGE ON SCHEMA %s TO %s", qi(s), grantee())
		}
	}
	if rng.IntN(3) == 0 {
		g.add("REVOKE ALL ON SCHEMA public FROM PUBLIC")
	}
	if rng.IntN(2) == 0 {
		g.add("GRANT USAGE ON SCHEMA public TO %s", grantee())
	}
	all := append(slices.Clone(g.schemas), "public")
	for ti := range 3 + rng.IntN(4) {
		s := all[rng.IntN(len(all))]
		t := fmt.Sprintf("t%d_%d", n, ti)
		g.tables = append(g.tables, s+"."+t)
		fq := qi(s) + "." + qi(t)
		g.add("CREATE TABLE %s (a int, b int, c int)", fq)
		g.add("ALTER TABLE %s OWNER TO %s", fq, qi(pick()))
		if rng.IntN(4) == 0 {
			g.add("REVOKE ALL ON %s FROM PUBLIC", fq)
		}
		if rng.IntN(5) == 0 { // an owner can revoke from itself
			g.add("REVOKE SELECT ON %s FROM %s", fq, "CURRENT_USER")
			g.add("REVOKE ALL ON %s FROM %s", fq, qi(pick()))
		}
		for range rng.IntN(4) {
			opt := ""
			if rng.IntN(5) == 0 {
				opt = " WITH GRANT OPTION"
			}
			g.add("GRANT SELECT ON %s TO %s%s", fq, grantee(), opt)
		}
		for range rng.IntN(3) {
			cols := []string{"a", "b", "c"}
			rng.Shuffle(3, func(i, j int) { cols[i], cols[j] = cols[j], cols[i] })
			g.add("GRANT SELECT (%s) ON %s TO %s", strings.Join(cols[:1+rng.IntN(3)], ", "), fq, grantee())
		}
		if rng.IntN(6) == 0 {
			g.add("REVOKE SELECT ON %s FROM %s", fq, grantee())
		}
		if rng.IntN(7) == 0 {
			g.add("REVOKE SELECT (a) ON %s FROM %s", fq, grantee())
		}
	}
	return g
}

func TestDifferentialEffectiveSelectAccess(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	s := e.open("postgres")
	graphs := 200
	if testing.Short() {
		graphs = 25
	}
	var checks, columns, trueTable, trueSchema, trueCol, stmts, refused, noInherit int
	for n := range graphs {
		seed := uint64(n + 1)
		rng := rand.New(rand.NewPCG(seed, 0xDA7AC71))
		g := generate(rng, e, n)
		failed := false
		for _, q := range g.sql {
			stmts++
			if _, err := e.super.Exec(ctx, q); err != nil {
				// A generated statement can be refused, for example revoking from a
				// role that is its own grantor. Skipping keeps the graph valid.
				refused++
				continue
			}
			if strings.Contains(q, "WITH INHERIT false") {
				noInherit++
			}
		}
		facts := accessAll(t, s, connector.Scope{})
		ref := newReference(facts)
		ids := map[string]string{}  // "schema.table" -> resource ID
		sids := map[string]string{} // schema name -> resource ID
		for _, o := range discoverAll(t, s, connector.Scope{Include: []string{e.db + "/**"}}) {
			switch o.Kind {
			case "table":
				ids[strings.Replace(o.Ref.Path, "/", ".", 1)] = o.Ref.ID
			case "schema":
				sids[o.Name] = o.Ref.ID
			}
		}
		pidByName := map[string]string{}
		for id, name := range ref.names {
			pidByName[name] = id
		}
		rows, err := e.super.Query(ctx, `SELECT r.rolname, n.nspname, c.relname, a.attname,
				has_table_privilege(r.oid, c.oid, 'SELECT'), has_schema_privilege(r.oid, n.oid, 'USAGE'), has_column_privilege(r.oid, c.oid, a.attnum, 'SELECT')
			FROM pg_roles r, pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_attribute a ON a.attrelid = c.oid
			WHERE r.rolname = ANY($1) AND c.relname = ANY($2) AND a.attnum > 0 AND NOT a.attisdropped`, g.roles, tableNames(g))
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var role, schema, table, col string
			var tSel, sUse, cSel bool
			if err := rows.Scan(&role, &schema, &table, &col, &tSel, &sUse, &cSel); err != nil {
				t.Fatal(err)
			}
			rid, tid, sid := pidByName[role], ids[schema+"."+table], sids[schema]
			if rid == "" || tid == "" || sid == "" {
				t.Fatalf("graph %d: facts miss %s %s.%s", n, role, schema, table)
			}
			checks++
			if tSel {
				trueTable++
			}
			if sUse {
				trueSchema++
			}
			if cSel {
				trueCol++
			}
			if got := ref.tableSelect(rid, tid); got != tSel {
				t.Errorf("graph %d (seed %d): table SELECT of %s on %s.%s: facts say %v, has_table_privilege says %v", n, seed, role, schema, table, got, tSel)
				failed = true
			}
			if got := ref.schemaUsage(rid, sid); got != sUse {
				t.Errorf("graph %d (seed %d): schema USAGE of %s on %s: facts say %v, has_schema_privilege says %v", n, seed, role, schema, got, sUse)
				failed = true
			}
			columns++
			if got := ref.columnSelect(rid, tid, col); got != cSel {
				t.Errorf("graph %d (seed %d): column SELECT of %s on %s.%s.%s: facts say %v, has_column_privilege says %v", n, seed, role, schema, table, col, got, cSel)
				failed = true
			}
		}
		rows.Close()
		// Every table grant states whether the grantee can pass the schema.
		for _, gr := range facts {
			if gr.Grant == nil || gr.Grant.Attributes["kind"] != "table" && gr.Grant.Attributes["kind"] != "column" || gr.Grant.Principal == ref.everyone {
				continue
			}
			if gr.Grant.Attributes["implicit"] != "" {
				continue
			}
			parent := ""
			for k, v := range ids {
				if v == gr.Grant.Resource {
					parent = sids[strings.SplitN(k, ".", 2)[0]]
				}
			}
			if parent == "" {
				continue
			}
			want := "missing"
			if ref.schemaUsage(gr.Grant.Principal, parent) {
				want = "granted"
			}
			// The attribute describes the grantee's own reach, so it must agree
			// with the reference evaluator for that principal.
			if got := gr.Grant.Attributes["schema_usage"]; got != want {
				t.Errorf("graph %d (seed %d): grant to %s says schema_usage=%s, reference says %s", n, seed, ref.names[gr.Grant.Principal], got, want)
				failed = true
			}
		}
		if failed {
			t.Logf("graph %d statements:\n%s", n, strings.Join(g.sql, ";\n"))
			t.FailNow()
		}
		// Reset for the next graph.
		e.exec(fmt.Sprintf("ALTER DATABASE %s OWNER TO postgres", qi(e.db)))
		for _, sc := range g.schemas {
			e.exec("DROP SCHEMA " + qi(sc) + " CASCADE")
		}
		e.exec("DROP TABLE IF EXISTS " + strings.Join(publicTables(g), ", "))
		for _, r := range g.roles {
			e.exec("DROP OWNED BY " + qi(r))
		}
		for _, r := range g.roles {
			e.exec("DROP ROLE " + qi(r))
		}
		e.exec("GRANT USAGE ON SCHEMA public TO PUBLIC")
	}
	t.Logf("%d graphs, %d role/table/column checks (table SELECT true in %d, schema USAGE true in %d, column SELECT true in %d), %d statements of which %d refused, %d NOINHERIT memberships: no mismatch",
		graphs, checks, trueTable, trueSchema, trueCol, stmts, refused, noInherit)
	if trueTable == 0 || trueTable == checks || trueSchema == 0 || trueSchema == checks || trueCol <= trueTable || refused*10 > stmts {
		t.Fatal("the generated graphs do not exercise both outcomes; the comparison proves little")
	}
	if checks == 0 {
		t.Fatal("nothing was compared")
	}
}

func tableNames(g *graph) []string {
	var out []string
	for _, t := range g.tables {
		out = append(out, strings.SplitN(t, ".", 2)[1])
	}
	return out
}

func publicTables(g *graph) []string {
	out := []string{"public.nonexistent_placeholder"}
	for _, t := range g.tables {
		if strings.HasPrefix(t, "public.") {
			out = append(out, qi("public")+"."+qi(strings.TrimPrefix(t, "public.")))
		}
	}
	return out
}
