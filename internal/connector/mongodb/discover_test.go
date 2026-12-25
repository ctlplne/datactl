//go:build connectors

package mongodb

import (
	"context"
	"slices"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestDiscoveryListsEverythingTheAccountMaySee(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "customers", bson.D{{Key: "_id", Value: 1}, {Key: "name", Value: "Nora Quill"}, {Key: "address", Value: bson.D{{Key: "city", Value: "Testville"}}}},
		bson.D{{Key: "_id", Value: 2}, {Key: "name", Value: "Omar Vance"}, {Key: "tags", Value: bson.A{"a", "b"}}})
	e.insert(app, "empty") // created, no documents
	e.run(app, bson.D{{Key: "create", Value: "customer_names"}, {Key: "viewOn", Value: "customers"}, {Key: "pipeline", Value: bson.A{bson.D{{Key: "$project", Value: bson.D{{Key: "name", Value: 1}}}}}}})
	e.run(app, bson.D{{Key: "create", Value: "capped_log"}, {Key: "capped", Value: true}, {Key: "size", Value: 4096}})
	e.run(app, bson.D{{Key: "create", Value: "readings"}, {Key: "timeseries", Value: bson.D{{Key: "timeField", Value: "t"}, {Key: "metaField", Value: "m"}}}})
	user, pw := e.scanUser(app)
	s := open(t, e.settings(user, "databases", app), pw)
	objs := discoverAll(t, s, connector.Scope{})

	db := mustFind(t, objs, app)
	if db.Kind != "database" || db.State != connector.StatePresent || db.Ref.ID != "mdb:db:"+app {
		t.Errorf("database = %+v", db)
	}
	c := mustFind(t, objs, app+"/customers")
	if c.Kind != "collection" || c.Rows != 2 || !strings.HasPrefix(c.Ref.ID, "mdb:col:") || c.Parent != db.Ref.ID || c.Ref.Revision == "" || c.Size == 0 {
		t.Errorf("customers = %+v", c)
	}
	if c.Attributes["rows_basis"] == "" || !strings.Contains(c.Attributes["schema"], "complete") {
		t.Errorf("attributes = %v", c.Attributes)
	}
	var names []string
	for _, col := range c.Columns {
		names = append(names, col.Name)
	}
	if !slices.Equal(names, []string{"_id", "address.city", "name", "tags[]"}) {
		t.Errorf("columns = %v", names)
	}
	em := mustFind(t, objs, app+"/empty")
	if em.Attributes["empty"] != "true" || em.State != connector.StatePresent || em.Rows != 0 {
		t.Errorf("empty = %+v", em)
	}
	v := mustFind(t, objs, app+"/customer_names")
	if v.Kind != "view" || v.Attributes["view_on"] != "customers" || v.Attributes["view_fields"] != "name" || !strings.HasPrefix(v.Ref.ID, "mdb:view:") {
		t.Errorf("view = %+v", v)
	}
	if len(v.Columns) == 0 {
		t.Error("a view has columns from the documents it returns")
	}
	if cp := mustFind(t, objs, app+"/capped_log"); cp.Attributes["capped"] != "true" {
		t.Errorf("capped = %+v", cp.Attributes)
	}
	if ts := mustFind(t, objs, app+"/readings"); ts.Attributes["timeseries"] != "true" {
		t.Errorf("timeseries = %+v", ts)
	}
	sv := mustFind(t, objs, app+"/system.views")
	if sv.State != connector.StateUnsupported || sv.StateNote == "" || len(sv.Columns) != 0 {
		t.Errorf("system.views = %+v", sv)
	}
	if strings.Contains(strings.Join(allPaths(objs), " "), "system.buckets") && mustFind(t, objs, app+"/system.buckets.readings").State != connector.StateUnsupported {
		t.Error("time series storage must be unsupported")
	}
}

func allPaths(objs []connector.Object) []string {
	var out []string
	for _, o := range objs {
		out = append(out, o.Ref.Path)
	}
	return out
}

func TestDatabasesTheAccountCannotReadAreDeniedNotMissing(t *testing.T) {
	e := newEnv(t)
	open1, secret := e.db("open"), e.db("secret")
	e.insert(open1, "a", bson.D{{Key: "x", Value: 1}})
	e.insert(secret, "b", bson.D{{Key: "y", Value: 1}})
	// A scanner that holds find on one database only and can list all databases.
	user, pw := e.scanUser(open1)
	s := open(t, e.settings(user, "databases", open1+","+secret), pw)
	objs := discoverAll(t, s, connector.Scope{})
	if d := mustFind(t, objs, secret); d.State != connector.StateDenied || d.StateNote == "" {
		t.Errorf("the unreadable database = %+v", d)
	}
	if find(objs, secret+"/b") != nil {
		t.Error("a collection of a denied database was listed")
	}
	if d := mustFind(t, objs, open1); d.State != connector.StatePresent {
		t.Errorf("open = %+v", d)
	}
	// A database that does not exist looks the same as one that is denied, and
	// the note says so.
	s2 := open(t, e.settings(user, "databases", e.db("nope")), pw)
	objs = discoverAll(t, s2, connector.Scope{})
	if d := objs[0]; d.State != connector.StateDenied || !strings.Contains(d.StateNote, "does not exist") {
		t.Errorf("missing database = %+v", d)
	}
}

func TestACollectionWithoutFindIsDeniedAndAReaderOfSingleCollectionsStillSeesThem(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "readable", bson.D{{Key: "x", Value: 1}})
	e.insert(app, "writeonly", bson.D{{Key: "x", Value: 1}})
	role := e.prefix + "_mixed"
	e.run("admin", bson.D{{Key: "createRole", Value: role}, {Key: "roles", Value: bson.A{}}, {Key: "privileges", Value: bson.A{
		bson.D{{Key: "resource", Value: bson.D{{Key: "db", Value: app}, {Key: "collection", Value: "readable"}}}, {Key: "actions", Value: bson.A{"find", "collStats"}}},
		bson.D{{Key: "resource", Value: bson.D{{Key: "db", Value: app}, {Key: "collection", Value: "writeonly"}}}, {Key: "actions", Value: bson.A{"insert"}}},
	}}})
	e.roles = append(e.roles, [2]string{"admin", role})
	user, pw := e.user("admin", e.prefix+"_mixed", bson.A{bson.D{{Key: "role", Value: role}, {Key: "db", Value: "admin"}}})
	s := open(t, e.settings(user, "databases", app), pw)
	objs := discoverAll(t, s, connector.Scope{})
	if o := mustFind(t, objs, app+"/readable"); o.State != connector.StatePresent || len(o.Columns) == 0 {
		t.Errorf("readable = %+v", o)
	}
	if o := mustFind(t, objs, app+"/writeonly"); o.State != connector.StateDenied {
		t.Errorf("writeonly = %+v", o)
	}
	// Without listCollections the UUID is invisible: the identity falls back to the name, and says so.
	if o := mustFind(t, objs, app+"/readable"); !strings.HasPrefix(o.Ref.ID, "mdb:named:") || !strings.Contains(o.Attributes["identity"], "listCollections") {
		t.Errorf("identity = %q %q", o.Ref.ID, o.Attributes["identity"])
	}
}

func TestIdentitySurvivesRenameAndChangesWithDropAndCreate(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "before", bson.D{{Key: "x", Value: 1}})
	user, pw := e.scanUser(app)
	s := open(t, e.settings(user, "databases", app), pw)
	first := mustFind(t, discoverAll(t, s, connector.Scope{}), app+"/before")

	e.run("admin", bson.D{{Key: "renameCollection", Value: app + ".before"}, {Key: "to", Value: app + ".after"}})
	second := mustFind(t, discoverAll(t, s, connector.Scope{}), app+"/after")
	if first.Ref.ID != second.Ref.ID {
		t.Errorf("a renamed collection changed its identity: %s -> %s", first.Ref.ID, second.Ref.ID)
	}
	// A read through the old reference still finds it, by identity.
	rows, _ := readAll(t, s, first, connector.ReadPlan{Mode: "full"})
	if len(rows) != 1 {
		t.Errorf("read through the old path = %d rows", len(rows))
	}
	e.run(app, bson.D{{Key: "drop", Value: "after"}})
	e.insert(app, "after", bson.D{{Key: "x", Value: 1}})
	third := mustFind(t, discoverAll(t, s, connector.Scope{}), app+"/after")
	if third.Ref.ID == first.Ref.ID {
		t.Error("a dropped and recreated collection kept its identity")
	}
	_, _, err := tryRead(s, first, connector.ReadPlan{Mode: "full"})
	if KindOf(err) != ErrNotFound {
		t.Errorf("reading a collection that was dropped and recreated: %v", err)
	}
}

func TestTheRevisionChangesWithTheDataAndOnlyThen(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "c", bson.D{{Key: "_id", Value: 1}, {Key: "v", Value: "a"}}, bson.D{{Key: "_id", Value: 2}, {Key: "v", Value: "b"}})
	e.insert(app, "other", bson.D{{Key: "_id", Value: 1}})
	user, pw := e.scanUser(app)
	s := open(t, e.settings(user, "databases", app), pw)
	rev := func(name string) string {
		return mustFind(t, discoverAll(t, s, connector.Scope{}), app+"/"+name).Ref.Revision
	}
	r0 := rev("c")
	if r0 == "" || r0 != rev("c") {
		t.Fatalf("an unchanged collection must keep its revision: %q", r0)
	}
	coll := e.root.Database(app).Collection("c")
	check := func(what string, f func()) {
		t.Helper()
		before := rev("c")
		f()
		if after := rev("c"); after == before {
			t.Errorf("%s did not change the revision", what)
		}
	}
	check("an update that keeps the size", func() {
		if _, err := coll.UpdateOne(context.Background(), bson.D{{Key: "_id", Value: 1}}, bson.D{{Key: "$set", Value: bson.D{{Key: "v", Value: "z"}}}}); err != nil {
			t.Fatal(err)
		}
	})
	check("an insert", func() { e.insert(app, "c", bson.D{{Key: "_id", Value: 3}}) })
	check("a delete", func() {
		if _, err := coll.DeleteOne(context.Background(), bson.D{{Key: "_id", Value: 3}}); err != nil {
			t.Fatal(err)
		}
	})
	// A change in another collection does not touch this one.
	before := rev("c")
	e.insert(app, "other", bson.D{{Key: "_id", Value: 2}})
	if rev("c") != before {
		t.Error("a change elsewhere changed the revision")
	}
}

func TestScopeSkipsExcludesAndResumes(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	for i := range 7 {
		e.insert(app, "c"+string(rune('a'+i)), bson.D{{Key: "x", Value: i}})
	}
	user, pw := e.scanUser(app)
	s := open(t, e.settings(user, "databases", app), pw)
	objs := discoverAll(t, s, connector.Scope{Exclude: []string{app + "/cb"}, Include: []string{app + "/c*"}})
	if o := mustFind(t, objs, app+"/cb"); o.State != connector.StateExcluded || len(o.Columns) != 0 {
		t.Errorf("excluded = %+v", o)
	}
	if find(objs, app+"/system.views") != nil {
		t.Error("an object outside Include was listed")
	}
	// Resume: stop after the first checkpointed database, then continue.
	var cursors []string
	var seen []string
	err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error { seen = append(seen, o.Ref.Path); return nil }, func(c string) error { cursors = append(cursors, c); return nil })
	if err != nil || len(cursors) == 0 {
		t.Fatalf("cursors %v err %v", cursors, err)
	}
	var again []string
	if err := s.Discover(context.Background(), connector.Scope{}, cursors[len(cursors)-1], func(o connector.Object) error { again = append(again, o.Ref.Path); return nil }, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Errorf("a finished listing returned %v after its last cursor", again)
	}
	if err := s.Discover(context.Background(), connector.Scope{}, "garbage", func(connector.Object) error { return nil }, func(string) error { return nil }); err == nil {
		t.Error("a garbage cursor was accepted")
	}
	est, err := s.Estimate(context.Background(), connector.Scope{})
	if err != nil || !est.ObjectsKnown || est.Objects < 7 {
		t.Errorf("estimate = %+v err %v", est, err)
	}
}

func TestACountsOnlyListingLeavesSizesUnknown(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "c", bson.D{{Key: "x", Value: 1}})
	user, pw := e.scanUser(app)
	s := open(t, e.settings(user, "databases", app, "statistics", "counts"), pw)
	o := mustFind(t, discoverAll(t, s, connector.Scope{}), app+"/c")
	if o.Rows != 1 || o.Size != 0 || !strings.Contains(o.Attributes["size"], "unknown") {
		t.Errorf("object = %+v", o)
	}
}

func TestAnAccountWithoutCollStatsAndServerStatusStillListsAndSaysWhatIsUnknown(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "c", bson.D{{Key: "x", Value: 1}})
	role := e.prefix + "_nostats"
	e.run("admin", bson.D{{Key: "createRole", Value: role}, {Key: "roles", Value: bson.A{}}, {Key: "privileges", Value: bson.A{
		bson.D{{Key: "resource", Value: bson.D{{Key: "db", Value: app}, {Key: "collection", Value: ""}}}, {Key: "actions", Value: bson.A{"find", "listCollections"}}}}}})
	e.roles = append(e.roles, [2]string{"admin", role})
	user, pw := e.user("admin", e.prefix+"_nostats", bson.A{bson.D{{Key: "role", Value: role}, {Key: "db", Value: "admin"}}})
	s := open(t, e.settings(user, "databases", app), pw)
	o := mustFind(t, discoverAll(t, s, connector.Scope{}), app+"/c")
	if o.State != connector.StatePresent || !strings.Contains(o.Attributes["statistics"], "collStats") || o.Ref.Revision != "" || len(o.Columns) == 0 {
		t.Errorf("object = %+v", o)
	}
}
