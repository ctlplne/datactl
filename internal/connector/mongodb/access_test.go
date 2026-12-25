//go:build connectors

package mongodb

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

type facts struct {
	principals  map[string]connector.Principal
	memberships []connector.Membership
	grants      []connector.Grant
	all         []connector.AccessFact
}

func readAccess(t testing.TB, s connector.Session) (facts, error) {
	t.Helper()
	f := facts{principals: map[string]connector.Principal{}}
	err := s.(connector.AccessReader).ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error {
		f.all = append(f.all, a)
		switch {
		case a.Principal != nil:
			f.principals[a.Principal.Ref.ID] = *a.Principal
		case a.Membership != nil:
			f.memberships = append(f.memberships, *a.Membership)
		case a.Grant != nil:
			f.grants = append(f.grants, *a.Grant)
		}
		return nil
	})
	return f, err
}

// model feeds facts to the evaluator that answers operators.
type model struct {
	graph   *access.Graph
	who     map[string]*access.Principal
	dbs     map[string]*access.Object
	objects map[string]*access.Object // by connector object ID
	grants  []*access.Grant
}

func newModel(t testing.TB, f facts, objs []connector.Object) *model {
	t.Helper()
	m := &model{who: map[string]*access.Principal{}, dbs: map[string]*access.Object{}, objects: map[string]*access.Object{}}
	var people []*access.Principal
	var edges []*access.Edge
	for _, p := range f.principals {
		x := &access.Principal{ID: ids.New(), ProviderID: p.Ref.ID, Kind: p.Kind, Name: p.Name, Enabled: p.Enabled, Attributes: p.Attributes}
		m.who[p.Ref.ID] = x
		people = append(people, x)
	}
	for _, o := range objs {
		if o.Kind != "database" {
			continue
		}
		x := &access.Object{ID: ids.New(), Kind: "database", Name: o.Name, Path: o.Ref.Path, Attributes: map[string]string{"provider_id": o.Ref.ID}}
		m.dbs[o.Ref.Namespace], m.objects[o.Ref.ID] = x, x
	}
	for _, o := range objs {
		if o.Kind == "database" {
			continue
		}
		x := &access.Object{ID: ids.New(), Kind: o.Kind, Name: o.Name, Path: o.Ref.Path, Attributes: map[string]string{"provider_id": o.Ref.ID}}
		for _, c := range o.Columns {
			x.Columns = append(x.Columns, c.Name)
		}
		if d := m.dbs[o.Ref.Namespace]; d != nil {
			x.Within = []*access.Object{d}
		}
		m.objects[o.Ref.ID] = x
	}
	for _, e := range f.memberships {
		if m.who[e.Member] == nil || m.who[e.Group] == nil {
			t.Fatalf("membership %s -> %s names an unknown principal", e.Member, e.Group)
		}
		edges = append(edges, &access.Edge{ID: ids.New(), Member: m.who[e.Member].ID, Group: m.who[e.Group].ID, Inherits: e.Inherits, Attributes: e.Attributes})
	}
	for _, g := range f.grants {
		if m.who[g.Principal] == nil || m.objects[g.Resource] == nil {
			t.Fatalf("grant of %s on %s names an unknown principal or object", g.Principal, g.Resource)
		}
		m.grants = append(m.grants, &access.Grant{ID: ids.New(), Object: m.objects[g.Resource].ID, Principal: m.who[g.Principal].ID, Actions: g.Actions, Native: g.Native,
			Deny: g.Effect == "deny", Columns: g.Columns, Condition: g.Condition, Attributes: g.Attributes})
	}
	m.graph = access.NewGraph(ids.New(), "mongodb", time.Now(), people, edges)
	return m
}

func (m *model) can(principal, object, action string) (access.State, *access.Access) {
	a := access.NewEvaluator(m.graph, m.objects[object], action, m.grants).For(m.who[principal])
	return a.State, &a
}

func TestUsersRolesInheritedRolesAndPrivilegesBecomeFacts(t *testing.T) {
	e := newEnv(t)
	app, other := e.db("app"), e.db("other")
	e.insert(app, "customers", bson.D{{Key: "x", Value: 1}})
	e.insert(app, "orders", bson.D{{Key: "x", Value: 1}})
	e.insert(other, "notes", bson.D{{Key: "x", Value: 1}})
	// viewer: find on one collection; analyst inherits viewer and reads the app database; clerk holds readWrite on app.
	viewer, analyst := e.prefix+"_viewer", e.prefix+"_analyst"
	e.run("admin", bson.D{{Key: "createRole", Value: viewer}, {Key: "roles", Value: bson.A{}}, {Key: "privileges", Value: bson.A{
		bson.D{{Key: "resource", Value: bson.D{{Key: "db", Value: other}, {Key: "collection", Value: "notes"}}}, {Key: "actions", Value: bson.A{"find"}}}}}})
	e.run("admin", bson.D{{Key: "createRole", Value: analyst}, {Key: "roles", Value: bson.A{bson.D{{Key: "role", Value: viewer}, {Key: "db", Value: "admin"}}}}, {Key: "privileges", Value: bson.A{
		bson.D{{Key: "resource", Value: bson.D{{Key: "db", Value: app}, {Key: "collection", Value: ""}}}, {Key: "actions", Value: bson.A{"find"}}}}}})
	e.roles = append(e.roles, [2]string{"admin", viewer}, [2]string{"admin", analyst})
	ann, _ := e.user("admin", e.prefix+"_ann", bson.A{bson.D{{Key: "role", Value: analyst}, {Key: "db", Value: "admin"}}})
	clerk, _ := e.user(app, e.prefix+"_clerk", bson.A{bson.D{{Key: "role", Value: "readWrite"}, {Key: "db", Value: app}}})
	nobody, _ := e.user("admin", e.prefix+"_nobody", bson.A{})
	user, pw := e.scanUser()
	s := open(t, e.settings(user, "databases", app+","+other), pw)
	objs := discoverAll(t, s, connector.Scope{})
	f, err := readAccess(t, s)
	if err != nil {
		t.Fatal(err)
	}
	annID, clerkID, nobodyID := userID("admin", ann), userID(app, clerk), userID("admin", nobody)
	for _, id := range []string{annID, clerkID, nobodyID, roleID("admin", viewer), roleID("admin", analyst), roleID(app, "readWrite")} {
		if _, ok := f.principals[id]; !ok {
			t.Errorf("principal %s is missing", id)
		}
	}
	if p := f.principals[annID]; p.Kind != "user" || p.Attributes["auth_db"] != "admin" || !strings.Contains(p.Attributes["mechanisms"], "SCRAM-SHA-256") || p.Attributes["user_id"] == "" {
		t.Errorf("ann = %+v", p)
	}
	if p := f.principals[roleID(app, "readWrite")]; p.Attributes["builtin"] != "true" {
		t.Errorf("readWrite = %+v", p)
	}
	hasEdge := func(m, g string) bool {
		return slices.ContainsFunc(f.memberships, func(e connector.Membership) bool { return e.Member == m && e.Group == g && e.Inherits })
	}
	if !hasEdge(annID, roleID("admin", analyst)) || !hasEdge(roleID("admin", analyst), roleID("admin", viewer)) || !hasEdge(clerkID, roleID(app, "readWrite")) {
		t.Errorf("memberships = %+v", f.memberships)
	}

	m := newModel(t, f, objs)
	customers := mustFind(t, objs, app+"/customers").Ref.ID
	notes := mustFind(t, objs, other+"/notes").Ref.ID
	cases := []struct {
		who, object, action string
		want                bool
	}{
		{annID, customers, "read", true}, // through analyst, database grant
		{annID, notes, "read", true},     // through analyst -> viewer, collection grant
		{annID, customers, "write", false},
		{clerkID, customers, "read", true},
		{clerkID, customers, "write", true},
		{clerkID, customers, "delete", true},
		{clerkID, notes, "read", false},
		{nobodyID, customers, "read", false},
	}
	for _, c := range cases {
		st, a := m.can(c.who, c.object, c.action)
		got := st == access.Allowed || st == access.Limited
		if got != c.want {
			t.Errorf("%s %s on %s: state %s, want allowed=%v", c.who, c.action, c.object, st, c.want)
		}
		if got && len(a.Paths) == 0 {
			t.Errorf("%s: allowed without a path that explains why", c.who)
		}
	}
	// The explanation for ann reading notes names the inherited role.
	_, a := m.can(annID, notes, "read")
	var steps []string
	for _, p := range a.Paths {
		for _, e := range p.Steps {
			steps = append(steps, m.graph.Principal(e.Group).Name)
		}
	}
	if !slices.Contains(steps, "admin."+viewer) {
		t.Errorf("the path does not go through the inherited role: %v", steps)
	}
	// System collections are not reachable through database grants.
	for _, g := range f.grants {
		if strings.Contains(g.Resource, "system.") {
			t.Errorf("a grant on a system collection: %+v", g)
		}
	}
}

func TestAServerWithoutAccessControlGivesEverybodyEverything(t *testing.T) {
	srv := noAuthServer(t)
	root := connectBare(t, srv)
	db := "noauthapp"
	if _, err := root.Database(db).Collection("people").InsertOne(context.Background(), bson.D{{Key: "name", Value: "Nora Quill"}}); err != nil {
		t.Fatal(err)
	}
	set := map[string]string{"hosts": srv.Addr(), "tls_mode": "disable", "databases": db, "read_preference": "primary"}
	s := open(t, set, "")
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Properties["access_control"] != "not enforced" || rep.Identity != "no authentication" || !strings.Contains(strings.Join(rep.Excess, " "), "without authentication") {
		t.Errorf("report = %+v", rep)
	}
	objs := discoverAll(t, s, connector.Scope{})
	f, err := readAccess(t, s)
	if err != nil {
		t.Fatal(err)
	}
	anon, ok := f.principals[anonymousID]
	if !ok || anon.Kind != "anonymous" {
		t.Fatalf("principals = %v", f.principals)
	}
	m := newModel(t, f, objs)
	people := mustFind(t, objs, db+"/people").Ref.ID
	for _, action := range []string{"read", "write", "delete", "admin"} {
		if st, _ := m.can(anonymousID, people, action); st != access.Allowed {
			t.Errorf("anonymous %s = %s", action, st)
		}
	}
}

func TestWithoutViewUserTheAccessReadFailsWithTheExactStatement(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "c", bson.D{{Key: "x", Value: 1}})
	role := e.prefix + "_noview"
	e.run("admin", bson.D{{Key: "createRole", Value: role}, {Key: "roles", Value: bson.A{}}, {Key: "privileges", Value: bson.A{
		bson.D{{Key: "resource", Value: bson.D{{Key: "db", Value: app}, {Key: "collection", Value: ""}}}, {Key: "actions", Value: bson.A{"find", "listCollections"}}}}}})
	e.roles = append(e.roles, [2]string{"admin", role})
	user, pw := e.user("admin", e.prefix+"_noview", bson.A{bson.D{{Key: "role", Value: role}, {Key: "db", Value: "admin"}}})
	s := open(t, e.settings(user, "databases", app), pw)
	_, err := readAccess(t, s)
	if KindOf(err) != ErrPermission || !errors.Is(err, connector.ErrDenied) || !strings.Contains(err.Error(), `grantPrivilegesToRole("datactlScan"`) || !strings.Contains(err.Error(), "viewUser") {
		t.Errorf("err = %v", err)
	}
}

func TestRolesThatPointAtEachOtherEndTheWalk(t *testing.T) {
	// A real server refuses a cycle of roles, so the reply is made up.
	s := &session{st: settings{databases: []string{"app"}}, stmt: time.Minute, pace: &pacer{}}
	role := func(name string, parents ...string) bson.D {
		ps := bson.A{}
		for _, p := range parents {
			ps = append(ps, bson.D{{Key: "role", Value: p}, {Key: "db", Value: "admin"}})
		}
		return bson.D{{Key: "role", Value: name}, {Key: "db", Value: "admin"}, {Key: "isBuiltin", Value: false}, {Key: "roles", Value: ps}, {Key: "privileges", Value: bson.A{}}}
	}
	calls := 0
	s.fake = func(_ context.Context, _ string, cmd bson.D) (bson.Raw, error) {
		calls++
		if calls > 50 {
			t.Fatal("the walk does not end")
		}
		var doc bson.D
		switch cmd[0].Key {
		case "connectionStatus":
			doc = bson.D{{Key: "authInfo", Value: bson.D{{Key: "authenticatedUsers", Value: bson.A{}}, {Key: "authenticatedUserPrivileges", Value: bson.A{}}}}}
		case "listDatabases":
			doc = bson.D{{Key: "databases", Value: bson.A{bson.D{{Key: "name", Value: "app"}, {Key: "sizeOnDisk", Value: 1}, {Key: "empty", Value: false}}}}}
		case "usersInfo":
			doc = bson.D{{Key: "users", Value: bson.A{bson.D{{Key: "user", Value: "u"}, {Key: "db", Value: "admin"}, {Key: "roles", Value: bson.A{bson.D{{Key: "role", Value: "a"}, {Key: "db", Value: "admin"}}}}}}}}
		case "rolesInfo":
			doc = bson.D{{Key: "roles", Value: bson.A{role("a", "b"), role("b", "c"), role("c", "a")}}}
		case "listCollections":
			doc = bson.D{{Key: "cursor", Value: bson.D{{Key: "firstBatch", Value: bson.A{}}}}}
		case "hello":
			doc = bson.D{{Key: "isWritablePrimary", Value: true}}
		default:
			return nil, errors.New("unexpected " + cmd[0].Key)
		}
		b, _ := bson.Marshal(doc)
		return b, nil
	}
	var n int
	var edges int
	err := s.ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error {
		n++
		if a.Membership != nil {
			edges++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if edges != 4 { // user->a, a->b, b->c, c->a: finite, and each edge once
		t.Errorf("memberships = %d", edges)
	}
}
