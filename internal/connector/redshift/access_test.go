package redshift

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

type facts struct {
	principals map[string]connector.Principal
	members    []connector.Membership
	grants     []connector.Grant
	gaps       []connector.Gap
}

func readFacts(t *testing.T, s *session) facts {
	t.Helper()
	f := facts{principals: map[string]connector.Principal{}}
	if err := s.ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error {
		switch {
		case a.Principal != nil:
			f.principals[a.Principal.Ref.ID] = *a.Principal
		case a.Membership != nil:
			f.members = append(f.members, *a.Membership)
		case a.Grant != nil:
			f.grants = append(f.grants, *a.Grant)
		case a.Gap != nil:
			f.gaps = append(f.gaps, *a.Gap)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return f
}

// states asks the product who can read a table of a schema.
func states(t *testing.T, f facts, table, schema string) map[string]access.State {
	t.Helper()
	uid := map[string]ids.UUID{}
	var ps []*access.Principal
	for id, p := range f.principals {
		uid[id] = ids.New()
		ps = append(ps, &access.Principal{ID: uid[id], ProviderID: id, Kind: p.Kind, Name: p.Name, Enabled: p.Enabled, Attributes: p.Attributes})
	}
	var es []*access.Edge
	for _, m := range f.members {
		if uid[m.Member].IsNil() || uid[m.Group].IsNil() {
			t.Fatalf("a membership of somebody unknown: %+v", m)
		}
		es = append(es, &access.Edge{ID: ids.New(), Member: uid[m.Member], Group: uid[m.Group], Inherits: m.Inherits})
	}
	d := &access.Object{ID: ids.New(), Kind: "database", Attributes: map[string]string{}}
	sc := &access.Object{ID: ids.New(), Kind: "schema", Attributes: map[string]string{}, Within: []*access.Object{d}}
	o := &access.Object{ID: ids.New(), Kind: "table", Attributes: map[string]string{}, Protection: map[string]string{}, Within: []*access.Object{sc, d}}
	at := map[string]ids.UUID{table: o.ID, schema: sc.ID, "redshift://analytics/database/dev": d.ID}
	var gs []*access.Grant
	for _, g := range f.grants {
		if on, ok := at[g.Resource]; ok {
			if uid[g.Principal].IsNil() {
				t.Fatalf("a grant to somebody unknown: %+v", g)
			}
			gs = append(gs, &access.Grant{ID: ids.New(), Object: on, Principal: uid[g.Principal], Actions: g.Actions, Native: g.Native, Columns: g.Columns, Attributes: g.Attributes})
		}
	}
	graph := access.NewGraph(ids.New(), Kind, time.Now(), ps, es)
	ev := access.NewEvaluator(graph, o, "read", gs)
	out := map[string]access.State{}
	for id, p := range f.principals {
		if p.Kind == "user" || p.Kind == "external" {
			out[id] = ev.For(graph.Principal(uid[id])).State
		}
	}
	return out
}

// model is a warehouse as the documentation describes it, with its own answer
// to who can read a table.
type model struct {
	users   []string
	super   map[string]bool
	roles   map[string][]string // user or role -> roles granted to it
	groups  map[string][]string // group -> users
	owner   string              // of the table
	nsOwner string              // of the schema
	// identities, as "user:x", "role:x", "group:x" or "public"
	sel, usage, scoped map[string]bool
}

// holds reports whether the user is, or is in, one of the identities of a set.
func (m *model) holds(u string, set map[string]bool) bool {
	if set["user:"+u] || set["public"] {
		return true
	}
	for g, us := range m.groups {
		if slices.Contains(us, u) && set["group:"+g] {
			return true
		}
	}
	queue := slices.Clone(m.roles[u])
	seen := map[string]bool{}
	for len(queue) > 0 {
		r := queue[0]
		queue = queue[1:]
		if !seen[r] {
			seen[r] = true
			if set["role:"+r] {
				return true
			}
			queue = append(queue, m.roles[r]...)
		}
	}
	return false
}

// reads answers from the documented rules: a superuser reads everything; else
// SELECT on the table, on the tables of its schema, or ownership of the table,
// and USAGE on the schema or ownership of it.
func (m *model) reads(u string) bool {
	if m.super[u] {
		return true
	}
	table := m.owner == u || m.holds(u, m.sel) || m.holds(u, m.scoped)
	schema := m.nsOwner == u || m.holds(u, m.usage)
	return table && schema
}

func randomModel(r *rand.Rand) *model {
	m := &model{users: []string{"u0", "u1", "u2", "u3"}, super: map[string]bool{}, roles: map[string][]string{}, groups: map[string][]string{}, sel: map[string]bool{}, usage: map[string]bool{}, scoped: map[string]bool{}}
	roles := []string{"r0", "r1", "r2"}
	for _, u := range m.users {
		m.super[u] = r.IntN(10) == 0
		for _, role := range roles {
			if r.IntN(4) == 0 {
				m.roles[u] = append(m.roles[u], role)
			}
		}
		if r.IntN(3) == 0 {
			m.groups["g0"] = append(m.groups["g0"], u)
		}
	}
	for i, parent := range roles {
		for _, child := range roles[i+1:] {
			if r.IntN(3) == 0 {
				m.roles[parent] = append(m.roles[parent], child)
			}
		}
	}
	m.owner, m.nsOwner = "nobody", "nobody"
	if r.IntN(3) == 0 {
		m.owner = m.users[r.IntN(4)]
	}
	if r.IntN(4) == 0 {
		m.nsOwner = m.users[r.IntN(4)]
	}
	var all []string
	for _, u := range m.users {
		all = append(all, "user:"+u)
	}
	all = append(all, "role:r0", "role:r1", "role:r2", "group:g0", "public")
	for _, id := range all {
		if r.IntN(7) == 0 {
			m.sel[id] = true
		}
		if r.IntN(4) == 0 {
			m.usage[id] = true
		}
		if r.IntN(14) == 0 {
			m.scoped[id] = true
		}
	}
	return m
}

func (m *model) serve(f *fake) {
	f.views, f.tables, f.classes = map[string][]rec{}, map[string][]rec{}, map[string][]rec{}
	f.view(qSchemas, rec{"schema_name": "s", "schema_type": "local"})
	id := map[string]string{"nobody": "1"}
	for i, u := range m.users {
		id[u] = strconv.Itoa(100 + i)
		f.view(qUsers, rec{"usesysid": id[u], "usename": u, "usesuper": strconv.FormatBool(m.super[u])})
		for _, role := range m.roles[u] {
			f.view(qUserGrants, rec{"user_name": u, "role_name": role})
		}
	}
	for _, role := range []string{"r0", "r1", "r2"} {
		f.view(qRoles, rec{"role_name": role})
		for _, child := range m.roles[role] {
			f.view(qRoleParents, rec{"role_name": role, "granted_role_name": child})
		}
	}
	var members []string
	for _, u := range m.groups["g0"] {
		members = append(members, id[u])
	}
	f.view(qGroups, rec{"groname": "g0", "grolist": "{" + strings.Join(members, ",") + "}"})
	f.view(qNamespaces, rec{"nspname": "s", "nspowner": id[m.nsOwner]})
	f.table("s", "t", "9", "BASE TABLE", id[m.owner], [2]string{"x", "integer"})
	split := func(identity string) (string, string) {
		if identity == "public" {
			return "public", "public"
		}
		kind, name, _ := strings.Cut(identity, ":")
		return kind, name
	}
	for identity := range m.sel {
		kind, name := split(identity)
		f.view(qRelationPriv, rec{"namespace_name": "s", "relation_name": "t", "privilege_type": "SELECT", "identity_type": kind, "identity_name": name})
	}
	for identity := range m.usage {
		kind, name := split(identity)
		f.view(qSchemaPriv, rec{"namespace_name": "s", "privilege_type": "USAGE", "identity_type": kind, "identity_name": name, "privilege_scope": "SCHEMA"})
	}
	for identity := range m.scoped {
		kind, name := split(identity)
		f.view(qSchemaPriv, rec{"namespace_name": "s", "privilege_type": "SELECT", "identity_type": kind, "identity_name": name, "privilege_scope": "TABLES"})
	}
}

func TestReadersAgreeWithAnIndependentEvaluator(t *testing.T) {
	f := newFake(t)
	seen := map[bool]int{}
	for seed := range uint64(120) {
		m := randomModel(rand.New(rand.NewPCG(seed, 3)))
		f.mu.Lock()
		m.serve(f)
		f.mu.Unlock()
		got := states(t, readFacts(t, f.session(nil)), "redshift://analytics/table/dev/9", "redshift://analytics/schema/dev/s")
		for _, u := range m.users {
			want := m.reads(u)
			have := got["redshift://analytics/user/"+u]
			seen[want]++
			if want != (have == access.Allowed) || !want && have != access.None && have != access.Blocked {
				t.Fatalf("seed %d, %s: the documentation gives %v, datactl says %s\n%+v", seed, u, want, have, m)
			}
		}
	}
	if seen[true] < 50 || seen[false] < 50 {
		t.Errorf("the random warehouses hardly give both answers: %v", seen)
	}
}

func TestOwnersColumnsDefaultsSharesAndGapsWithTheStatementThatOpensThem(t *testing.T) {
	f := newFake(t)
	estate(f)
	got := readFacts(t, f.session(nil))
	if len(got.gaps) != 0 {
		t.Errorf("gaps for a user that sees everything: %+v", got.gaps)
	}
	read := states(t, got, "redshift://analytics/table/dev/500", "redshift://analytics/schema/dev/public")
	for who, want := range map[string]access.State{"ana": access.Allowed, "cara": access.Limited, "ben": access.None, "admin": access.Allowed} {
		if s := read["redshift://analytics/user/"+who]; s != want {
			t.Errorf("%s reads orders: %s, want %s", who, s, want)
		}
	}
	if s := read["redshift://analytics/share_reader/partner"]; s != access.Allowed {
		t.Errorf("the datashare: %s", s)
	}
	var defaults, refs int
	for _, g := range got.grants {
		if strings.Contains(g.Native, "creates later") {
			defaults++
			if g.ChangeRef != "" || g.Attributes["scope"] != "this" {
				t.Errorf("%+v", g)
			}
		}
		if g.ChangeRef != "" {
			refs++
		}
	}
	if defaults != 1 || refs < 5 {
		t.Errorf("default privileges %d, changeable %d", defaults, refs)
	}
	// A plain user sees only its own grants: every schema and the database say so.
	f.users["datactl_scan"] = &user{}
	got = readFacts(t, f.session(nil))
	var all []string
	for _, g := range got.gaps {
		all = append(all, g.Object+" "+g.Reason)
	}
	text := strings.Join(all, "\n")
	for _, w := range []string{"redshift://analytics/database/dev ", "GRANT ACCESS SYSTEM TABLE TO ROLE", `redshift://analytics/schema/dev/public grants`, `ALTER USER "datactl_scan" SYSLOG ACCESS UNRESTRICTED`} {
		if !strings.Contains(text, w) {
			t.Errorf("gaps lack %q:\n%s", w, text)
		}
	}
	for _, p := range got.principals {
		if p.Kind == "role" && p.Attributes["members"] != connector.MembersUnknown {
			t.Errorf("a role whose holders cannot be seen: %+v", p)
		}
	}
}

func TestTheWarehouseIsAskedWhetherTheViewsShowEveryGrant(t *testing.T) {
	f := newFake(t)
	estate(f)
	got := readFacts(t, f.session(nil))
	if len(got.gaps) != 0 || f.asked == 0 || f.asked > verifyPairs {
		t.Fatalf("a warehouse that agrees: %d asked, gaps %+v", f.asked, got.gaps)
	}
	asked := f.statements()
	for _, who := range f.hasUsers {
		if who == "admin" {
			t.Fatal("a superuser is asked about, which proves nothing")
		}
	}
	// The same pairs are asked about again, in whatever order users arrive.
	slices.Reverse(f.views[qUsers])
	readFacts(t, f.session(nil))
	var first, second []string
	for i, sql := range f.statements() {
		if strings.HasPrefix(sql, "SELECT HAS_TABLE_PRIVILEGE(") {
			if i < len(asked) {
				first = append(first, sql)
			} else {
				second = append(second, sql)
			}
		}
	}
	if !slices.Equal(first, second) {
		t.Error("the sample changes between readings")
	}
	// The warehouse lets ben read a table that no view shows.
	f.truth = map[string]bool{"ben " + qualified("public", "orders"): true}
	got = readFacts(t, f.session(nil))
	var hidden []string
	for _, g := range got.gaps {
		if strings.HasPrefix(g.Reason, hiddenGrants) {
			hidden = append(hidden, g.Object)
			if !strings.Contains(g.Reason, `"ben" on "public"."orders"`) || !strings.Contains(g.Reason, `lacks a right to see every grant`) {
				t.Errorf("reason %q", g.Reason)
			}
			for _, never := range []string{"CREATEUSER", "superuser"} {
				if strings.Contains(g.Reason, never) {
					t.Errorf("the reason recommends %s: %q", never, g.Reason)
				}
			}
		}
	}
	if len(hidden) != 3 {
		t.Errorf("every schema has a gap: %v", hidden)
	}
	rep, err := f.session(nil).Check(context.Background())
	if err != nil || !strings.Contains(strings.Join(rep.Missing, "\n"), hiddenGrants) {
		t.Errorf("check: %+v %v", rep.Missing, err)
	}
	// The other way round is a sign of a defect and changes no answer.
	f.truth = map[string]bool{"ana " + qualified("public", "orders"): false}
	got = readFacts(t, f.session(nil))
	ana := got.principals["redshift://analytics/user/ana"]
	if len(got.gaps) != 0 || ana.Attributes["warehouse_disagrees"] == "" {
		t.Errorf("gaps %+v, ana %+v", got.gaps, ana.Attributes)
	}
	if s := states(t, got, "redshift://analytics/table/dev/500", "redshift://analytics/schema/dev/public")["redshift://analytics/user/ana"]; s != access.Allowed {
		t.Errorf("the answer changed: %s", s)
	}
	// A function that cannot answer leaves the views unproven.
	f.truth, f.noHas = nil, true
	got = readFacts(t, f.session(nil))
	if len(got.gaps) != 3 || !strings.Contains(got.gaps[0].Reason, unverified) || strings.Contains(got.gaps[0].Reason, "secret-name") {
		t.Errorf("%+v", got.gaps)
	}
	// A superuser sees everything and is not asked about.
	f.noHas, f.asked = false, 0
	f.users["datactl_scan"] = &user{superuser: true}
	readFacts(t, f.session(nil))
	if f.asked != 0 {
		t.Errorf("%d questions for a superuser", f.asked)
	}
}

func TestCheckGivesTheComparisonABoundedTime(t *testing.T) {
	f := newFake(t)
	estate(f)
	s := f.session(nil)
	old := checkTime
	checkTime = time.Nanosecond
	t.Cleanup(func() { checkTime = old })
	rep, err := s.Check(context.Background())
	if err != nil || !strings.Contains(strings.Join(rep.Warnings, "\n"), "the next scan finishes it") {
		t.Errorf("%v %+v", err, rep)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Check(ctx); err == nil {
		t.Error("a check that was called off succeeded")
	}
}

func TestTheSampleSpreadsOverSchemasAndUsers(t *testing.T) {
	var users []pair
	for i := range 30 {
		users = append(users, pair{userID: fmt.Sprint("u", i)})
	}
	tables := map[string][]pair{}
	for _, schema := range []string{"a", "b", "c"} {
		for i := range 1000 {
			tables[schema] = append(tables[schema], pair{schema: schema, tabID: fmt.Sprint(schema, i)})
		}
	}
	got := sample(users, tables)
	seen, perSchema, perUser := map[string]bool{}, map[string]int{}, map[string]int{}
	for _, p := range got {
		seen[p.userID+" "+p.tabID] = true
		perSchema[p.schema]++
		perUser[p.userID]++
	}
	if len(got) != verifyPairs || len(seen) != verifyPairs || perSchema["a"] < 60 || perSchema["c"] < 60 || len(perUser) != 30 {
		t.Errorf("%d pairs, %d distinct, schemas %v, %d users", len(got), len(seen), perSchema, len(perUser))
	}
	// Few tables: each user is asked about each, and no pair twice.
	few := sample(users[:3], map[string][]pair{"a": tables["a"][:2]})
	distinct := map[string]bool{}
	for _, p := range few {
		distinct[p.userID+" "+p.tabID] = true
	}
	if len(few) != 6 || len(distinct) != 6 {
		t.Errorf("%d pairs, %d distinct", len(few), len(distinct))
	}
}
