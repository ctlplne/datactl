package snowflake

import (
	"context"
	"math/rand/v2"
	"slices"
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
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return f
}

// states asks the product who can do something with a table.
func states(t *testing.T, f facts, table, schema, database string, protection map[string]string, action string) map[string]access.State {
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
		es = append(es, &access.Edge{ID: ids.New(), Member: uid[m.Member], Group: uid[m.Group], Inherits: m.Inherits, Condition: m.Condition, ExpiresAt: m.ExpiresAt, Attributes: m.Attributes})
	}
	d := &access.Object{ID: ids.New(), Kind: "database", Name: "d", Attributes: map[string]string{}}
	sc := &access.Object{ID: ids.New(), Kind: "schema", Name: "s", Attributes: map[string]string{}}
	o := &access.Object{ID: ids.New(), Kind: "table", Name: "t", Attributes: map[string]string{}, Protection: protection, Within: []*access.Object{sc, d}}
	at := map[string]ids.UUID{table: o.ID, schema: sc.ID, database: d.ID}
	var gs []*access.Grant
	for _, g := range f.grants {
		if on, ok := at[g.Resource]; ok {
			if uid[g.Principal].IsNil() {
				t.Fatalf("a grant to somebody unknown: %+v", g)
			}
			gs = append(gs, &access.Grant{ID: ids.New(), Object: on, Principal: uid[g.Principal], Actions: g.Actions, Native: g.Native, Columns: g.Columns, Condition: g.Condition, Attributes: g.Attributes})
		}
	}
	graph := access.NewGraph(ids.New(), Kind, time.Now(), ps, es)
	ev := access.NewEvaluator(graph, o, action, gs)
	out := map[string]access.State{}
	for id, p := range f.principals {
		if p.Kind == "user" || p.Kind == "service" || p.Kind == "external" {
			out[id] = ev.For(graph.Principal(uid[id])).State
		}
	}
	return out
}

// model is an account as the documentation describes it, with its own answer to
// who can read a table.
type model struct {
	roles     []string            // account roles r0.., then database roles d0..
	roleRoles map[string][]string // role -> roles granted to it
	users     []modelUser
	// privilege -> holders. A holder is a role or "user:NAME".
	sel, own, useDB, useSchema map[string]bool
}

type modelUser struct {
	name, def string
	all, off  bool
	direct    []string
}

// closure is the set of roles whose privileges are active when the given roles
// are: the roles, everything granted to them, and PUBLIC with what it holds.
func (m *model) closure(start []string) map[string]bool {
	out := map[string]bool{}
	queue := append([]string{"PUBLIC"}, start...)
	for len(queue) > 0 {
		r := queue[0]
		queue = queue[1:]
		if !out[r] {
			out[r] = true
			queue = append(queue, m.roleRoles[r]...)
		}
	}
	return out
}

func (m *model) holds(set map[string]bool, roles map[string]bool, user string) bool {
	if user != "" && set["user:"+user] {
		return true
	}
	for r := range roles {
		if set[r] {
			return true
		}
	}
	return false
}

// reads answers from the documented rules: SELECT or OWNERSHIP on the table
// and USAGE on the schema and the database, through the roles that are active.
// At sign-in those are the default role, or all of them with secondary roles
// ALL; a user can activate every granted role later. Privileges granted to the
// user directly count only with secondary roles.
func (m *model) reads(u modelUser) access.State {
	if u.off {
		return access.None
	}
	can := func(active []string, directToo bool) bool {
		roles := m.closure(active)
		name := ""
		if directToo {
			name = u.name
		}
		return (m.holds(m.sel, roles, name) || m.holds(m.own, roles, name)) && m.holds(m.useSchema, roles, name) && m.holds(m.useDB, roles, name)
	}
	login := []string{}
	switch {
	case u.all:
		login = u.direct
	case slices.Contains(u.direct, u.def):
		login = []string{u.def}
	}
	switch {
	case can(login, u.all):
		return access.Allowed
	case can(u.direct, true):
		return access.Possible
	}
	return access.None
}

func randomModel(r *rand.Rand) *model {
	m := &model{roles: []string{"r0", "r1", "r2", "r3", "r4", "d0", "d1"}, roleRoles: map[string][]string{}, sel: map[string]bool{}, own: map[string]bool{}, useDB: map[string]bool{}, useSchema: map[string]bool{}}
	account := m.roles[:5]
	// A role can be granted only so that no cycle arises: to an earlier one.
	for i, parent := range m.roles {
		for _, child := range m.roles[i+1:] {
			if r.IntN(5) == 0 && (!strings.HasPrefix(parent, "d") || strings.HasPrefix(child, "d")) {
				m.roleRoles[parent] = append(m.roleRoles[parent], child)
			}
		}
	}
	if r.IntN(3) == 0 {
		m.roleRoles["PUBLIC"] = []string{account[r.IntN(5)]}
	}
	for _, name := range []string{"U0", "U1", "U2", "U3"} {
		u := modelUser{name: name, all: r.IntN(3) == 0, off: r.IntN(8) == 0}
		for _, role := range account {
			if r.IntN(4) == 0 {
				u.direct = append(u.direct, role)
			}
		}
		u.def = account[r.IntN(5)]
		m.users = append(m.users, u)
	}
	holders := append([]string{"PUBLIC"}, m.roles...)
	for _, u := range m.users {
		holders = append(holders, "user:"+u.name)
	}
	for _, h := range holders {
		isUser := strings.HasPrefix(h, "user:")
		if r.IntN(6) == 0 {
			m.sel[h] = true
		}
		if r.IntN(14) == 0 && !isUser {
			m.own[h] = true
		}
		if r.IntN(3) == 0 {
			m.useDB[h] = true
		}
		if r.IntN(3) == 0 {
			m.useSchema[h] = true
		}
	}
	return m
}

// serve writes the model as the rows that ACCOUNT_USAGE would hold.
func (m *model) serve(f *fake) {
	f.views = map[string][]rec{}
	f.add("DATABASES", rec{"DATABASE_ID": "1", "DATABASE_NAME": "D", "TYPE": "STANDARD"})
	f.add("SCHEMATA", rec{"SCHEMA_ID": "2", "SCHEMA_NAME": "S", "CATALOG_NAME": "D"})
	f.add("TABLES", rec{"TABLE_ID": "3", "TABLE_NAME": "T", "TABLE_SCHEMA": "S", "TABLE_CATALOG": "D", "TABLE_TYPE": "BASE TABLE"})
	isDB := func(r string) bool { return strings.HasPrefix(r, "d") }
	for _, r := range m.roles {
		if isDB(r) {
			f.add("ROLES", rec{"NAME": r, "ROLE_TYPE": "DATABASE_ROLE", "ROLE_DATABASE_NAME": "D"})
		} else {
			f.add("ROLES", rec{"NAME": r, "ROLE_TYPE": "ROLE"})
		}
	}
	for _, u := range m.users {
		x := rec{"NAME": u.name, "DEFAULT_ROLE": u.def, "DISABLED": "false", "TYPE": "PERSON"}
		if u.all {
			x["DEFAULT_SECONDARY_ROLE"] = "ALL"
		}
		if u.off {
			x["DISABLED"] = "true"
		}
		f.add("USERS", x)
		for _, role := range u.direct {
			f.add("GRANTS_TO_USERS", rec{"ROLE": role, "GRANTEE_NAME": u.name, "GRANTED_BY": "SECURITYADMIN"})
		}
	}
	grantee := func(x rec, h string) rec {
		switch name, isUser := strings.CutPrefix(h, "user:"); {
		case isUser:
			x["GRANTED_TO"], x["GRANTEE_NAME"] = "USER", name
		case isDB(h):
			x["GRANTED_TO"], x["GRANTEE_NAME"] = "DATABASE_ROLE", h
		default:
			x["GRANTED_TO"], x["GRANTEE_NAME"] = "ROLE", h
		}
		x["GRANTED_BY"], x["GRANT_OPTION"] = "SYSADMIN", "false"
		return x
	}
	for parent, children := range m.roleRoles {
		for _, c := range children {
			x := rec{"PRIVILEGE": "USAGE", "GRANTED_ON": "ROLE", "NAME": c}
			if isDB(c) {
				x["GRANTED_ON"], x["TABLE_CATALOG"] = "DATABASE_ROLE", "D"
			}
			f.add("GRANTS_TO_ROLES", grantee(x, parent))
		}
	}
	for _, p := range []struct {
		set              map[string]bool
		privilege, on    string
		name, db, schema string
	}{{m.sel, "SELECT", "TABLE", "T", "D", "S"}, {m.own, "OWNERSHIP", "TABLE", "T", "D", "S"}, {m.useDB, "USAGE", "DATABASE", "D", "", ""}, {m.useSchema, "USAGE", "SCHEMA", "S", "D", ""}} {
		for h := range p.set {
			x := rec{"PRIVILEGE": p.privilege, "GRANTED_ON": p.on, "NAME": p.name}
			if p.db != "" {
				x["TABLE_CATALOG"] = p.db
			}
			if p.schema != "" {
				x["TABLE_SCHEMA"] = p.schema
			}
			f.add("GRANTS_TO_ROLES", grantee(x, h))
		}
	}
}

func TestReadersAgreeWithAnIndependentEvaluator(t *testing.T) {
	f := newFake(t)
	seen := map[access.State]int{}
	for seed := range uint64(150) {
		m := randomModel(rand.New(rand.NewPCG(seed, 7)))
		f.mu.Lock()
		m.serve(f)
		f.mu.Unlock()
		got := states(t, readFacts(t, f.session(nil)), "snowflake://myorg-acct/table/3", "snowflake://myorg-acct/schema/2", "snowflake://myorg-acct/database/1", nil, "read")
		for _, u := range m.users {
			want, have := m.reads(u), got["snowflake://myorg-acct/user/"+u.name]
			if have == access.Blocked {
				have = access.None
			}
			seen[want]++
			if want != have {
				t.Fatalf("seed %d, user %+v: the documentation gives %s, datactl says %s\nmodel %+v", seed, u, want, got["snowflake://myorg-acct/user/"+u.name], m)
			}
		}
	}
	for _, s := range []access.State{access.Allowed, access.Possible, access.None} {
		if seen[s] < 30 {
			t.Errorf("the random accounts hardly give %s: %v", s, seen)
		}
	}
}

func TestSharesAdministratorsPoliciesAndWhatCannotBeChanged(t *testing.T) {
	f := newFake(t)
	estate(f)
	got := readFacts(t, f.session(nil))
	user := func(n string) string { return "snowflake://myorg-acct/user/" + n }
	table := func(n string) string { return "snowflake://myorg-acct/table/" + n }
	read := states(t, got, table("100"), "snowflake://myorg-acct/schema/20", "snowflake://myorg-acct/database/10", nil, "read")
	want := map[string]access.State{user("ANA"): access.Allowed, user("BEN"): access.Possible, user("LOADER"): access.None,
		"snowflake://myorg-acct/share_reader/PARTNER": access.Blocked}
	for id, s := range want {
		if read[id] != s {
			t.Errorf("%s reads CUSTOMERS: %s, want %s", id, read[id], s)
		}
	}
	// A database role granted to the role of a service user, with a row policy.
	people := states(t, got, table("102"), "snowflake://myorg-acct/schema/21", "snowflake://myorg-acct/database/10", map[string]string{"row_access_policy": "P"}, "read")
	if people[user("LOADER")] != access.Limited || people[user("ANA")] != access.None {
		t.Errorf("people: %v", people)
	}
	var admin, share int
	for _, g := range got.grants {
		if g.Attributes["implicit"] == "manage_grants" {
			admin++
			if g.ChangeRef != "" || slices.Contains(g.Actions, "read") {
				t.Errorf("an administrator grant: %+v", g)
			}
		}
		if g.Principal == "snowflake://myorg-acct/share_reader/PARTNER" {
			share++
		}
		if g.Native == "OWNERSHIP" && g.ChangeRef != "" {
			t.Errorf("ownership cannot be revoked: %+v", g)
		}
	}
	if admin != 2 || share != 1 {
		t.Errorf("administrator grants %d, share grants %d", admin, share)
	}
	// The right to administer a database is not USAGE on it: whoever holds it
	// and SELECT on a table still cannot read the table.
	f.add("GRANTS_TO_USERS", rec{"ROLE": "SECURITYADMIN", "GRANTEE_NAME": "DAN", "GRANTED_BY": "A"})
	f.add("USERS", rec{"NAME": "DAN", "DEFAULT_ROLE": "SECURITYADMIN", "DISABLED": "false"})
	f.add("GRANTS_TO_ROLES", rec{"PRIVILEGE": "SELECT", "GRANTED_ON": "TABLE", "NAME": "CUSTOMERS", "TABLE_CATALOG": "SALES", "TABLE_SCHEMA": "PUBLIC", "GRANTED_TO": "ROLE", "GRANTEE_NAME": "SECURITYADMIN", "GRANTED_BY": "A"})
	f.add("GRANTS_TO_ROLES", rec{"PRIVILEGE": "USAGE", "GRANTED_ON": "SCHEMA", "NAME": "PUBLIC", "TABLE_CATALOG": "SALES", "GRANTED_TO": "ROLE", "GRANTEE_NAME": "SECURITYADMIN", "GRANTED_BY": "A"})
	dan := states(t, readFacts(t, f.session(nil)), table("100"), "snowflake://myorg-acct/schema/20", "snowflake://myorg-acct/database/10", nil, "read")[user("DAN")]
	if dan != access.Blocked {
		t.Errorf("an administrator without USAGE: %s", dan)
	}
	// Shares that cannot be read leave the collection incomplete, not empty.
	f.deniedViews["GRANTS_TO_SHARES"] = true
	err := f.session(nil).ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil })
	if !isIncomplete(err) {
		t.Errorf("shares denied: %v", err)
	}
	f.deniedViews["GRANTS_TO_ROLES"] = true
	err = f.session(nil).ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil })
	if err == nil || isIncomplete(err) {
		t.Errorf("grants denied: %v", err)
	}
}

func TestAScanOfChangesGetsEveryGrantOfTheChangedObjects(t *testing.T) {
	f := newFake(t)
	estate(f)
	s := f.session(nil)
	whole := readFacts(t, f.session(nil))
	var want, got int
	for _, g := range whole.grants {
		if g.Resource == "snowflake://myorg-acct/table/100" {
			want++
		}
	}
	for range 2 {
		got = 0
		if err := s.ReadObjectAccess(context.Background(), []connector.Ref{{ID: "snowflake://myorg-acct/table/100"}}, func(a connector.AccessFact) error {
			if a.Grant != nil {
				got++
				if a.Grant.Resource != "snowflake://myorg-acct/table/100" {
					t.Errorf("a grant on another object: %+v", a.Grant)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if got != want || want == 0 {
			t.Fatalf("%d grants, want %d", got, want)
		}
	}
}

// A future grant says who reads what is created later, and nothing about the
// tables that exist.
func TestFutureGrantsShowWhoWillReadNewTables(t *testing.T) {
	f := newFake(t)
	estate(f)
	f.futures[`SCHEMA "SALES"."PUBLIC"`] = []rec{{"privilege": "SELECT", "grant_on": "TABLE", "grant_to": "ROLE", "grantee_name": "INTERN"}}
	f.add("USERS", rec{"NAME": "IDA", "DEFAULT_ROLE": "INTERN", "DISABLED": "false"})
	f.add("GRANTS_TO_USERS", rec{"ROLE": "INTERN", "GRANTEE_NAME": "IDA", "GRANTED_BY": "A"})
	got := readFacts(t, f.session(nil))
	var found []connector.Grant
	for _, g := range got.grants {
		if g.Attributes["future"] == "true" {
			found = append(found, g)
		}
	}
	if len(found) != 1 || found[0].Resource != "snowflake://myorg-acct/schema/20" || found[0].Native != "SELECT on future table objects" || found[0].ChangeRef != "" {
		t.Fatalf("%+v", found)
	}
	read := states(t, got, "snowflake://myorg-acct/table/100", "snowflake://myorg-acct/schema/20", "snowflake://myorg-acct/database/10", nil, "read")
	if s := read["snowflake://myorg-acct/user/IDA"]; s != access.None {
		t.Errorf("a future grant reads an existing table: %s", s)
	}
}
