package opensearch

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// openGroups are built in groups as the page of the default action groups gives
// them.
func openGroups(f *fakeCluster) {
	for name, actions := range map[string][]string{
		"read":        {"indices:data/read*", "indices:admin/mappings/fields/get*", "indices:admin/resolve/index"},
		"write":       {"indices:data/write*", "indices:admin/mapping/put"},
		"delete":      {"indices:data/write/delete*"},
		"crud":        {"read", "write"},
		"indices_all": {"indices:*"},
	} {
		f.doc("actiongroups", name, m{"allowed_actions": actions})
	}
}

type facts struct {
	principals map[string]*connector.Principal
	member     map[string][]string
	grants     []connector.Grant
	gaps       map[string]string
}

func readFacts(t testing.TB, s *session) facts {
	t.Helper()
	out := facts{principals: map[string]*connector.Principal{}, member: map[string][]string{}, gaps: map[string]string{}}
	if err := s.ReadAccess(context.Background(), connector.Scope{}, func(x connector.AccessFact) error {
		switch {
		case x.Principal != nil:
			out.principals[x.Principal.Ref.ID] = x.Principal
		case x.Membership != nil:
			for _, id := range []string{x.Membership.Member, x.Membership.Group} {
				if out.principals[id] == nil {
					t.Errorf("a membership names %s before it is reported", id)
				}
			}
			out.member[x.Membership.Member] = append(out.member[x.Membership.Member], x.Membership.Group)
		case x.Grant != nil:
			if out.principals[x.Grant.Principal] == nil {
				t.Errorf("a grant names %s before it is reported", x.Grant.Principal)
			}
			out.grants = append(out.grants, *x.Grant)
		case x.Gap != nil:
			out.gaps[x.Gap.Object] = x.Gap.Reason
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// can follows memberships and grants. full means that nothing is left open and
// no field is hidden.
func (f facts) can(who, object, action string) (yes, full bool) {
	held := map[string]bool{}
	var walk func(string)
	walk = func(p string) {
		if !held[p] {
			held[p] = true
			for _, g := range f.member[p] {
				walk(g)
			}
		}
	}
	walk(who)
	for _, g := range f.grants {
		onIt := g.Resource == object || g.Resource == "search:Uu1" && g.Attributes["scope"] != "this"
		if held[g.Principal] && onIt && slices.Contains(g.Actions, action) {
			yes = true
			full = full || g.Condition == "" && g.Columns == nil
		}
	}
	return yes, full
}

// The oracle is written from the vendor pages and shares nothing with the
// connector.
func like(pattern, s string) bool {
	switch {
	case pattern == "":
		return s == ""
	case pattern[0] == '*':
		return like(pattern[1:], s) || s != "" && like(pattern, s[1:])
	case s == "":
		return false
	}
	return (pattern[0] == '?' || pattern[0] == s[0]) && like(pattern[1:], s[1:])
}

func names(pattern, name string) bool {
	if pattern == "/ord.*/" {
		return strings.HasPrefix(name, "ord")
	}
	return like(pattern, name)
}

var (
	objects = []struct{ name, id, alias string }{
		{"customers", "search:Uu1/index/customers", ""}, {"orders-2026", "search:Uu1/index/orders-2026", "orders"}, {"logs", "search:Uu1/stream/logs", ""},
	}
	patterns = []string{"*", "cust*", "orders-?026", "orders", "logs", "/ord.*/", "nothing*", "customers"}
	// What each name in a role lets one do, by the pages.
	openGives = map[string][]string{
		"read": {aRead}, "write": {aWrite, aDelete}, "delete": {aDelete}, "crud": {aRead, aWrite, aDelete},
		"indices_all": everyAction, "indices:data/read*": {aRead}, "indices:data/write/index": {aWrite}, "indices:admin/mappings/get": {aList},
		"indices:data/write*": {aWrite, aDelete},
	}
)

func pick[T any](r *rand.Rand, from []T, atLeast, atMost int) []T {
	out := slices.Clone(from)
	r.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out[:atLeast+r.IntN(atMost-atLeast+1)]
}

type entry struct {
	patterns, gives []string
	query           bool
}

// expected says what the roles give on one object.
func expected(list []entry, gives map[string][]string, name, alias, action string) (yes, full bool) {
	for _, e := range list {
		direct := slices.ContainsFunc(e.patterns, func(p string) bool { return names(p, name) })
		through := alias != "" && slices.ContainsFunc(e.patterns, func(p string) bool { return names(p, alias) })
		if !direct && !through {
			continue
		}
		if slices.ContainsFunc(e.gives, func(g string) bool { return slices.Contains(gives[g], action) }) {
			yes = true
			full = full || direct && !e.query
		}
	}
	return yes, full
}

func randomEntry(r *rand.Rand, gives map[string][]string) entry {
	var all []string
	for g := range gives {
		all = append(all, g)
	}
	slices.Sort(all)
	return entry{patterns: pick(r, patterns, 1, 2), gives: pick(r, all, 1, 2), query: r.IntN(4) == 0}
}

func TestOpenSearchAccessAgreesWithTheRulesOfThePlugin(t *testing.T) {
	users, backends, roleNames := []string{"ann", "bo", "cy", "al"}, []string{"sales", "ops", "hr"}, []string{"r0", "r1", "r2", "r3"}
	for seed := range uint64(60) {
		r := rand.New(rand.NewPCG(seed, 1))
		f := shop(t, false)
		openGroups(f)
		roles := map[string][]entry{}
		for _, n := range roleNames {
			var perms []m
			for range 1 + r.IntN(2) {
				e := randomEntry(r, openGives)
				roles[n] = append(roles[n], e)
				p := m{"index_patterns": e.patterns, "allowed_actions": e.gives}
				if e.query {
					p["dls"] = `{"term":{"region":"eu"}}`
				}
				perms = append(perms, p)
			}
			f.doc("roles", n, m{"index_permissions": perms})
		}
		backendOf, direct := map[string][]string{}, map[string][]string{}
		for _, u := range users {
			backendOf[u] = pick(r, backends, 0, 2)
			direct[u] = pick(r, roleNames, 0, 1)
			f.doc("internalusers", u, m{"backend_roles": backendOf[u], "opendistro_security_roles": direct[u]})
		}
		mapped := map[string][]string{}
		for _, n := range pick(r, roleNames, 1, 4) {
			us := pick(r, []string{"ann", "bo", "a*", "*", "nobody"}, 0, 1)
			bs := pick(r, backends, 0, 1)
			f.doc("rolesmapping", n, m{"users": us, "backend_roles": bs})
			for _, u := range users {
				if slices.ContainsFunc(us, func(p string) bool { return like(p, u) }) || slices.ContainsFunc(bs, func(b string) bool { return slices.Contains(backendOf[u], b) }) {
					mapped[u] = append(mapped[u], n)
				}
			}
		}
		s := open(t, f, nil)
		got := readFacts(t, s)
		if len(got.gaps) != 0 {
			t.Fatalf("seed %d: gaps %v", seed, got.gaps)
		}
		for _, u := range users {
			var held []entry
			for _, n := range append(slices.Clone(direct[u]), mapped[u]...) {
				held = append(held, roles[n]...)
			}
			for _, o := range objects {
				for _, a := range everyAction {
					wantYes, wantFull := expected(held, openGives, o.name, o.alias, a)
					yes, full := got.can(userID(u), o.id, a)
					if yes != wantYes || full != wantFull {
						t.Fatalf("seed %d: %s %s %s: datactl says %v/%v, the plugin %v/%v (roles %v)", seed, u, a, o.name, yes, full, wantYes, wantFull, held)
					}
				}
			}
		}
	}
}

var elasticGives = map[string][]string{
	"all": everyAction, "read": {aRead}, "write": {aWrite, aDelete}, "index": {aWrite}, "create_doc": {aWrite}, "delete": {aDelete},
	"delete_index": {aDelete}, "manage": {aDelete, aAdmin, aList}, "view_index_metadata": {aList}, "monitor": {aList}, "indices:data/read/*": {aRead},
}

func esDoc(list []entry) m {
	var indices []m
	for _, e := range list {
		x := m{"names": e.patterns, "privileges": e.gives}
		if e.query {
			x["query"] = `{"term":{"region":"eu"}}`
		}
		indices = append(indices, x)
	}
	return m{"cluster": []string{}, "indices": indices, "metadata": m{}}
}

func TestElasticsearchAccessAgreesWithItsRules(t *testing.T) {
	users, roleNames := []string{"ann", "bo", "cy"}, []string{"r0", "r1", "r2"}
	for seed := range uint64(60) {
		r := rand.New(rand.NewPCG(seed, 2))
		f := shop(t, true)
		roles := map[string][]entry{}
		for _, n := range roleNames {
			for range 1 + r.IntN(2) {
				roles[n] = append(roles[n], randomEntry(r, elasticGives))
			}
			f.doc("role", n, esDoc(roles[n]))
		}
		held := map[string][]entry{}
		for _, u := range users {
			mine := pick(r, roleNames, 0, 2)
			for _, n := range mine {
				held[u] = append(held[u], roles[n]...)
			}
			f.doc("user", u, m{"roles": mine, "enabled": true})
		}
		// A key is limited by its owner and can ask for less.
		limit := []entry{randomEntry(r, elasticGives), randomEntry(r, elasticGives)}
		var ask []entry
		descriptors := m{}
		if r.IntN(3) > 0 {
			ask = []entry{randomEntry(r, elasticGives)}
			descriptors["own"] = esDoc(ask)
		}
		f.doc("api_key", "k1", m{"id": "k1", "name": "loader", "username": "ann", "role_descriptors": descriptors, "limited_by": []any{m{"lim": esDoc(limit)}}})
		f.doc("api_key", "old", m{"id": "old", "name": "old", "username": "ann", "invalidated": true, "limited_by": []any{m{"lim": esDoc(limit)}}})
		s := open(t, f, nil)
		got := readFacts(t, s)
		if len(got.gaps) != 0 {
			t.Fatalf("seed %d: gaps %v", seed, got.gaps)
		}
		for _, o := range objects {
			for _, a := range everyAction {
				for _, u := range users {
					wantYes, wantFull := expected(held[u], elasticGives, o.name, o.alias, a)
					if yes, full := got.can(userID(u), o.id, a); yes != wantYes || full != wantFull {
						t.Fatalf("seed %d: %s %s %s: %v/%v, want %v/%v", seed, u, a, o.name, yes, full, wantYes, wantFull)
					}
				}
				wantYes, wantFull := expected(limit, elasticGives, o.name, o.alias, a)
				if ask != nil {
					y, fl := expected(ask, elasticGives, o.name, o.alias, a)
					wantYes, wantFull = wantYes && y, wantFull && fl
				}
				if yes, full := got.can("search:apikey:k1", o.id, a); yes != wantYes || full != wantFull {
					t.Fatalf("seed %d: the key %s %s: %v/%v, want %v/%v (limit %v ask %v)", seed, a, o.name, yes, full, wantYes, wantFull, limit, ask)
				}
			}
		}
		if got.principals["search:apikey:old"] != nil {
			t.Fatalf("an invalidated key is listed")
		}
	}
}

func TestFieldRulesMasksAndOutsideUsers(t *testing.T) {
	f := shop(t, false)
	openGroups(f)
	f.doc("roles", "support", m{"index_permissions": []m{{"index_patterns": []string{"customers"}, "allowed_actions": []string{"read"}, "fls": []string{"~email"}, "masked_fields": []string{"name::/./::*"}}}})
	f.doc("roles", "marketing", m{"index_permissions": []m{{"index_patterns": []string{"customers"}, "allowed_actions": []string{"read"}, "fls": []string{"address"}}}})
	f.doc("rolesmapping", "support", m{"backend_roles": []string{"helpdesk"}, "hosts": []string{"10.0.*"}, "and_backend_roles": []string{"a", "b"}})
	f.doc("rolesmapping", "marketing", m{"users": []string{"mia"}})
	s := open(t, f, nil)
	got := readFacts(t, s)
	by := map[string]connector.Grant{}
	for _, g := range got.grants {
		by[g.Principal] = g
	}
	g := by[roleID("support")]
	if !slices.Equal(g.Columns, []string{"_id", "address.city", "name", "scan", "_unmapped"}) || g.Condition != "the values of name are masked" {
		t.Errorf("support: %q %q", g.Columns, g.Condition)
	}
	if g := by[roleID("marketing")]; !slices.Equal(g.Columns, []string{"_id", "address.city"}) {
		t.Errorf("marketing: %q", g.Columns)
	}
	if got.principals[userID("mia")].Kind != "external" {
		t.Error("mia is not an internal user and is not marked as external")
	}
	for _, id := range []string{"search:hosts:support", "search:all-of:support"} {
		if got.principals[id] == nil {
			t.Errorf("%s is missing", id)
		}
	}
	if got.principals["search:hosts:support"].Attributes["members"] != connector.MembersUnknown {
		t.Error("who sends requests from a host is unknown")
	}
	// Internal sign-in is the only one, so a backend role has no further members.
	if got.principals[backendID("helpdesk")].Attributes["members"] != "" {
		t.Error("helpdesk is said to have unknown members")
	}
}

func TestAClusterWithoutSecurityAndAnonymousAccess(t *testing.T) {
	for _, elastic := range []bool{false, true} {
		f := shop(t, elastic)
		f.secured = false
		s := open(t, f, map[string]string{"auth": "none"})
		got := readFacts(t, s)
		for _, a := range everyAction {
			if yes, _ := got.can("search:everyone", "search:Uu1/index/customers", a); !yes {
				t.Errorf("%v: everyone cannot %s", elastic, a)
			}
		}
		if got.principals["search:everyone"].Kind != "everyone" || len(s.Notes()) == 0 {
			t.Errorf("%v: %v", elastic, s.Notes())
		}

		f = shop(t, elastic)
		f.secured, f.proxy = false, true
		got = readFacts(t, open(t, f, nil))
		if got.principals["search:everyone"] != nil || got.gaps["search:Uu1"] == "" {
			t.Errorf("%v: behind a proxy: %v %v", elastic, got.principals["search:everyone"], got.gaps)
		}

		f = shop(t, elastic)
		openGroups(f)
		f.anonRole = []string{"public"}
		if elastic {
			f.doc("role", "public", esDoc([]entry{{patterns: []string{"orders*"}, gives: []string{"read"}}}))
		} else {
			f.doc("roles", "public", m{"index_permissions": []m{{"index_patterns": []string{"orders*"}, "allowed_actions": []string{"read"}}}})
		}
		got = readFacts(t, open(t, f, nil))
		if yes, full := got.can("search:anonymous", "search:Uu1/index/orders-2026", aRead); !yes || !full {
			t.Errorf("%v: anonymous cannot read orders", elastic)
		}
		if yes, _ := got.can("search:anonymous", "search:Uu1/index/customers", aRead); yes {
			t.Errorf("%v: anonymous reads customers", elastic)
		}
	}
}

func TestWhatMayNotBeReadIsAGapAndNeverEmpty(t *testing.T) {
	for _, part := range []string{"internalusers", "roles", "rolesmapping", "actiongroups"} {
		f := shop(t, false)
		f.denied["GET "+securityAPI+part] = true
		got := readFacts(t, open(t, f, nil))
		if got.gaps["search:Uu1"] == "" {
			t.Errorf("%s: no gap", part)
		}
	}
	for _, part := range []string{"user", "role", "role_mapping", "api_key"} {
		f := shop(t, true)
		f.denied["GET /_security/"+part] = true
		if got := readFacts(t, open(t, f, nil)); got.gaps["search:Uu1"] == "" {
			t.Errorf("%s: no gap", part)
		}
	}
	// A role that is held and not described, and a name that is not understood.
	f := shop(t, true)
	f.doc("user", "ann", m{"roles": []string{"from-a-file"}})
	if got := readFacts(t, open(t, f, nil)); got.gaps["search:Uu1"] == "" {
		t.Error("a role from a file: no gap")
	}
	f = shop(t, true)
	f.doc("role", "odd", esDoc([]entry{{patterns: []string{"*"}, gives: []string{"a_privilege_of_the_future"}}}))
	if got := readFacts(t, open(t, f, nil)); got.gaps["search:Uu1"] == "" {
		t.Error("an unknown privilege: no gap")
	}
	f = shop(t, true)
	f.doc("user", "root", m{"roles": []string{"superuser"}})
	got := readFacts(t, open(t, f, nil))
	if yes, full := got.can(userID("root"), "search:Uu1/index/customers", aDelete); !yes || !full || len(got.gaps) != 0 {
		t.Errorf("superuser %v %v %v", yes, full, got.gaps)
	}
}

func TestTheReviewedChangesAreConditionalAndCanBeTakenBack(t *testing.T) {
	ctx := context.Background()
	f := shop(t, false)
	openGroups(f)
	f.doc("roles", "sales", m{"index_permissions": []m{{"index_patterns": []string{"customers"}, "allowed_actions": []string{"read"}}}})
	f.doc("rolesmapping", "sales", m{"users": []string{"ann", "bo"}, "backend_roles": []string{}})
	changer := func(f *fakeCluster) connector.Changer {
		c, err := New().(connector.ChangeOpener).OpenChanger(ctx, f.config(nil))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	c := changer(f)
	if who, err := c.Identity(ctx); err != nil || who != "datactl_change" {
		t.Fatalf("%q %v", who, err)
	}
	ref := mappingRef("sales", "users", "ann")
	before, err := c.Inspect(ctx, ref)
	if err != nil || before.Applied || before.Version == "" || !strings.Contains(before.Text, "made in the same second") {
		t.Fatalf("%+v %v", before, err)
	}
	f.doc("rolesmapping", "sales", m{"users": []string{"ann", "bo", "cy"}})
	if err := c.Apply(ctx, ref, before); !errors.Is(err, connector.ErrConflict) {
		t.Fatalf("after somebody else's edit: %v", err)
	}
	now, err := c.Inspect(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, ref, now); err != nil {
		t.Fatal(err)
	}
	// A write that the cluster answers and does not keep is not reported done.
	f.drop = true
	other, err := c.Inspect(ctx, mappingRef("sales", "users", "bo"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, mappingRef("sales", "users", "bo"), other); !errors.Is(err, connector.ErrUncertain) {
		t.Errorf("a write that was not kept: %v", err)
	}
	f.drop = false
	users := func() []string { return strs(f.docs["rolesmapping"]["sales"].(m)["users"]) }
	if !slices.Equal(users(), []string{"bo", "cy"}) {
		t.Fatalf("after the change: %v", users())
	}
	if err := c.Revert(ctx, ref, now); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(users(), []string{"bo", "cy", "ann"}) {
		t.Fatalf("after the way back: %v", users())
	}
	if err := c.Revert(ctx, ref, now); !errors.Is(err, connector.ErrConflict) {
		t.Errorf("a second way back: %v", err)
	}

	f = shop(t, true)
	f.doc("role", "sales", m{"cluster": []string{"monitor"}, "indices": []m{{"names": []string{"customers"}, "privileges": []string{"read", "write"}, "query": "q"}},
		"metadata": m{}, "transient_metadata": m{"enabled": true}})
	f.doc("role", "built", m{"indices": []m{{"names": []string{"*"}, "privileges": []string{"all", "read"}}}, "metadata": m{"_reserved": true}})
	c = changer(f)
	ref = grantRef("sales", []string{"customers"}, "write")
	was, err := c.Inspect(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, ref, was); err != nil {
		t.Fatal(err)
	}
	entry := f.docs["role"]["sales"].(m)["indices"].([]any)[0].(m)
	if !slices.Equal(strs(entry["privileges"]), []string{"read"}) || entry["query"] != "q" || !slices.Equal(strs(f.docs["role"]["sales"].(m)["cluster"]), []string{"monitor"}) {
		t.Fatalf("after the change: %v", f.docs["role"]["sales"])
	}
	if _, err := c.Inspect(ctx, grantRef("sales", []string{"customers"}, "read")); !errors.Is(err, connector.ErrImpossible) {
		t.Errorf("the last privilege: %v", err)
	}
	if _, err := c.Inspect(ctx, grantRef("built", []string{"*"}, "read")); !errors.Is(err, connector.ErrImpossible) {
		t.Errorf("a built-in role: %v", err)
	}
	if _, err := c.Inspect(ctx, mappingRef("sales", "users", "ann")); !errors.Is(err, connector.ErrImpossible) {
		t.Errorf("a mapping entry on Elasticsearch: %v", err)
	}
	// The grants carry the references that the changes read.
	got := readFacts(t, open(t, f, nil))
	if !slices.ContainsFunc(got.grants, func(g connector.Grant) bool { return g.ChangeRef == grantRef("sales", []string{"customers"}, "read") }) {
		t.Error("no grant carries the reference")
	}
	if slices.ContainsFunc(got.grants, func(g connector.Grant) bool { return g.Attributes["role"] == "built" && g.ChangeRef != "" }) {
		t.Error("a built-in role offers a change")
	}
}

func TestCheckNamesWhatIsMissingAndWhatIsTooMuch(t *testing.T) {
	ctx := context.Background()
	f := shop(t, false)
	openGroups(f)
	f.doc("internalusers", "datactl_scan", m{"opendistro_security_roles": []string{"scan", "extra"}})
	f.doc("roles", "scan", m{"index_permissions": []m{{"index_patterns": []string{"*"}, "allowed_actions": []string{"read"}}}})
	f.doc("roles", "extra", m{"cluster_permissions": []string{"*"}, "index_permissions": []m{{"index_patterns": []string{"*"}, "allowed_actions": []string{"indices_all"}}}})
	f.denied["GET "+securityAPI+"rolesmapping"] = true
	rep, err := open(t, f, nil).Check(ctx)
	if err != nil {
		t.Fatal(err)
	}
	excess := strings.Join(rep.Excess, "; ")
	if !rep.Reachable || rep.Identity != "datactl_scan" || len(rep.Missing) != 1 || !strings.Contains(rep.Missing[0], "rolesmapping") ||
		!strings.Contains(excess, "extra administers") || !strings.Contains(excess, "extra gives admin, delete, write") || strings.Contains(excess, "scan ") {
		t.Errorf("%+v", rep)
	}

	f = shop(t, true)
	f.doc("has", "cluster:manage_security", true)
	f.doc("has", "index:write", true)
	f.denied["GET /_security/api_key"] = true
	rep, err = open(t, f, nil).Check(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rep.Excess, []string{"cluster privilege manage_security", "write on every index"}) || len(rep.Missing) != 1 || rep.ReadProof == "" {
		t.Errorf("%+v", rep)
	}
}

func TestLeavingNamesWhatWasSetUp(t *testing.T) {
	steps := New().(connector.Leaver).Leaving(connector.Config{Settings: map[string]string{"user": "datactl_scan", "change_user": "bad name\n; x"}}, "")
	var all []string
	for _, s := range steps {
		all = append(all, s.Title+" "+s.Script)
	}
	text := strings.Join(all, "\n")
	if len(steps) != 3 || !strings.Contains(text, "internalusers/datactl_scan") || strings.Contains(text, "bad name") {
		t.Errorf("%q", all)
	}
}

func TestUserNamedIndexRightsRequireBothTheNameAndTheRole(t *testing.T) {
	for _, pattern := range []string{"${user_name}", "${user.name}"} {
		f := shop(t, false)
		openGroups(f)
		for _, name := range []string{"customers", "orders", "old", "ann"} {
			f.doc("internalusers", name, m{"backend_roles": []string{"staff"}})
		}
		f.doc("roles", "personal", m{"index_permissions": []m{{"index_patterns": []string{pattern, "logs"}, "allowed_actions": []string{"read"}}}})
		f.doc("rolesmapping", "personal", m{"users": []string{"cust*", "orders", "ann"}})
		s := open(t, f, nil)
		got := readFacts(t, s)
		for _, tc := range []struct {
			who, index string
			yes, full  bool
		}{
			{"customers", "customers", true, true},
			{"ann", "customers", false, false},
			{"orders", "orders-2026", true, false},
			{"customers", "orders-2026", false, false},
			{"old", "old", false, false},
			{"ann", "logs", true, true},
		} {
			id := s.indexID(tc.index)
			if tc.index == "logs" {
				id = s.streamID(tc.index)
			}
			if yes, full := got.can(userID(tc.who), id, aRead); yes != tc.yes || full != tc.full {
				t.Errorf("%s user %s index %s got (%t, %t), want (%t, %t)", pattern, tc.who, tc.index, yes, full, tc.yes, tc.full)
			}
		}
	}
}

func TestRestoringTheLastMemberOfAMapping(t *testing.T) {
	for _, field := range []string{"users", "backend_roles"} {
		f := shop(t, false)
		f.doc("rolesmapping", "sales", m{field: []string{"staff"}, "hosts": []string{"example.test"}})
		ctx := t.Context()
		c, err := New().(connector.ChangeOpener).OpenChanger(ctx, f.config(nil))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		ref := mappingRef("sales", field, "staff")
		before, err := c.Inspect(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		if err = c.Apply(ctx, ref, before); err != nil {
			t.Fatal(err)
		}
		doc := f.docs["rolesmapping"]["sales"].(m)
		if _, ok := doc[field]; ok {
			t.Fatal("expected an absent field after removing the last member")
		}
		if err := c.Revert(ctx, ref, before); err != nil {
			t.Fatal(err)
		}
		again, err := c.Inspect(ctx, ref)
		if err != nil || again.Applied || again.Version != before.Version {
			t.Error("recovery did not restore the exact membership with other mapping rules intact")
		}
	}
}
