package databricks

import (
	"context"
	"math/rand/v2"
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

// states asks the product who can read a table or a file below main.sales.
func states(t *testing.T, f facts, kind, id string, protection map[string]string) map[string]access.State {
	t.Helper()
	uid := map[string]ids.UUID{}
	var ps []*access.Principal
	for pid, p := range f.principals {
		uid[pid] = ids.New()
		ps = append(ps, &access.Principal{ID: uid[pid], ProviderID: pid, Kind: p.Kind, Name: p.Name, Enabled: p.Enabled, Attributes: p.Attributes})
	}
	var es []*access.Edge
	for _, m := range f.members {
		es = append(es, &access.Edge{ID: ids.New(), Member: uid[m.Member], Group: uid[m.Group], Inherits: m.Inherits})
	}
	object := func(kind string, within ...*access.Object) *access.Object {
		return &access.Object{ID: ids.New(), Kind: kind, Attributes: map[string]string{}, Protection: map[string]string{}, Within: within}
	}
	m := object("account")
	c := object("database", m)
	sc := object("schema", c, m)
	at := map[string]ids.UUID{base + "/metastore/m1": m.ID, base + "/catalog/main": c.ID, base + "/schema/main/sales": sc.ID}
	within := []*access.Object{sc, c, m}
	if kind == "file" {
		v := object("folder", within...)
		at[base+"/volume/main/sales/landing"] = v.ID
		within = append([]*access.Object{v}, within...)
	}
	o := object(kind, within...)
	o.Protection = protection
	at[base+id] = o.ID
	var gs []*access.Grant
	for _, g := range f.grants {
		if on, ok := at[g.Resource]; ok {
			if uid[g.Principal].IsNil() {
				t.Fatalf("a grant to somebody unknown: %+v", g)
			}
			gs = append(gs, &access.Grant{ID: ids.New(), Object: on, Principal: uid[g.Principal], Actions: g.Actions, Native: g.Native, Condition: g.Condition, Attributes: g.Attributes})
		}
	}
	graph := access.NewGraph(ids.New(), Kind, time.Now(), ps, es)
	ev := access.NewEvaluator(graph, o, "read", gs)
	out := map[string]access.State{}
	for pid := range f.principals {
		out[strings.TrimPrefix(pid, base+"/")] = ev.For(graph.Principal(uid[pid])).State
	}
	return out
}

func TestReadersNeedTheRightAndUseOfWhatIsAbove(t *testing.T) {
	f := newFake(t)
	estate(f)
	// SELECT on the metastore is not passed down.
	f.grant("metastore/m1", "cara", "SELECT", "USE_CATALOG", "USE_SCHEMA")
	got := readFacts(t, f.session(nil))
	table := states(t, got, "table", "/table/main/sales/customers", nil)
	for who, want := range map[string]access.State{
		"principal/" + ana: access.Allowed, "principal/analysts": access.Allowed, "principal/" + ben: access.Blocked, "principal/" + scanApp: access.Allowed,
		"principal/metastore%20admins": access.Allowed, // owns the table and what is above it
		"recipient/partner":            access.None,
		"principal/cara":               access.None,
	} {
		if table[who] != want {
			t.Errorf("%s: %s, not %s", who, table[who], want)
		}
	}
	if s := states(t, got, "table", "/table/main/sales/orders", nil); s["recipient/partner"] != access.Allowed || s["principal/"+ana] != access.None {
		t.Errorf("shared table: %v", s)
	}
	f.grant("catalog/main", "cara", "USE_CATALOG", "USE_SCHEMA")
	if s := states(t, readFacts(t, f.session(nil)), "table", "/table/main/sales/customers", nil); s["principal/cara"] != access.None {
		t.Errorf("a grant on the metastore reaches a table: %s", s["principal/cara"])
	}
	// READ VOLUME reaches the files, SELECT does not.
	file := states(t, got, "file", "/file/main/sales/landing/x", nil)
	if file["principal/"+ana] != access.Allowed || file["principal/"+ben] != access.None {
		t.Errorf("file: %v", file)
	}
	if s := states(t, got, "table", "/table/main/sales/customers", map[string]string{"deny_policy": "d"}); s["principal/"+ana] == access.Allowed {
		t.Error("a deny policy leaves the answer certain")
	}
	var reasons []string
	for _, g := range got.gaps {
		reasons = append(reasons, g.Object+" "+g.Reason)
	}
	if len(got.gaps) != 1 || !strings.Contains(reasons[0], "hive_metastore") {
		t.Errorf("gaps %v", reasons)
	}
	if p := got.principals[base+"/principal/metastore%20admins"]; p.Attributes["members"] != connector.MembersUnknown {
		t.Errorf("a group with no listed member: %+v", p)
	}
	// A listed member reads, and the group may have more than are listed.
	if p := got.principals[base+"/principal/analysts"]; p.Attributes["members"] != connector.MembersUnknown || table["principal/analysts"] != access.Allowed || table["principal/"+ana] != access.Allowed {
		t.Errorf("a group with a listed member: %+v", p)
	}
}

func TestOwningTheCatalogAloneLeavesUseOfTheSchemaOpen(t *testing.T) {
	f := newFake(t)
	estate(f)
	f.schemas["main"][0]["owner"], f.tables["main.sales"][0]["owner"] = "", ""
	f.grant("table/main.sales.customers", "metastore admins", "SELECT")
	if s := states(t, readFacts(t, f.session(nil)), "table", "/table/main/sales/customers", nil)["principal/metastore%20admins"]; s != access.Possible {
		t.Errorf("%s", s)
	}
}

func TestWhatCannotBeReadIsAGap(t *testing.T) {
	for denied, want := range map[string]string{
		"/scim/v2/Groups": "Groups", "/unity-catalog/permissions/table/main.sales.orders": "grants of this object", "/unity-catalog/recipients": "recipients",
		"/unity-catalog/shares": "shares", "/shares/outward/permissions": "goes to", "/unity-catalog/schemas": "schemas", "/unity-catalog/volumes": "volumes",
		"/storage-credentials": "storage_credentials", "/policies/schema": "policies",
	} {
		f := newFake(t)
		estate(f)
		f.denied = []string{denied}
		var all string
		for _, g := range readFacts(t, f.session(nil)).gaps {
			all += g.Reason + "\n"
		}
		if !strings.Contains(all, want) {
			t.Errorf("%s refused and no gap says %q: %s", denied, want, all)
		}
	}
	f := newFake(t)
	estate(f)
	f.grants["metastore/m1"] = nil
	f.policies["catalog/main"] = []obj{{"name": "everyone reads", "policy_type": "POLICY_TYPE_GRANT"}}
	var all string
	for _, g := range readFacts(t, f.session(nil)).gaps {
		all += g.Reason + "\n"
	}
	for _, want := range []string{"GRANT READ METADATA ON METASTORE TO `scan-app`", "grant policies may give further rights: everyone reads"} {
		if !strings.Contains(all, want) {
			t.Errorf("no gap says %q: %s", want, all)
		}
	}
}

// The second evaluator is written from the privilege pages: SELECT granted on
// the table, the schema or the catalog, and USE SCHEMA (on the schema or the
// catalog) and USE CATALOG, each held directly or through a group.
func TestReadersAgreeWithASecondEvaluatorOnRandomGrants(t *testing.T) {
	who := []string{ana, ben, "analysts", "g3", "account users"}
	places := []string{"catalog/main", "schema/main.sales", "table/main.sales.customers"}
	privileges := []string{"SELECT", "USE_CATALOG", "USE_SCHEMA", "ALL_PRIVILEGES", "MODIFY", "READ_VOLUME", "BROWSE"}
	seen := map[bool]int{}
	for seed := range uint64(60) {
		f := newFake(t)
		estate(f)
		r := rand.New(rand.NewPCG(seed, 9))
		f.grants = map[string]map[string][]string{"metastore/m1": {scanApp: {"READ_METADATA"}}}
		f.owner = "nobody"
		f.catalogs[0]["owner"], f.schemas["main"][0]["owner"], f.tables["main.sales"][0]["owner"] = "", "", ""
		member := map[string][]string{ana: {"account users"}, ben: {"account users"}}
		f.groups = []obj{}
		for _, g := range []string{"analysts", "g3"} {
			var l []obj
			for _, u := range []string{ana, ben} {
				if r.IntN(2) == 0 {
					l = append(l, obj{"value": "id-" + u})
					member[u] = append(member[u], g)
				}
			}
			f.groups = append(f.groups, obj{"id": g, "displayName": g, "members": l})
		}
		for _, p := range places {
			for _, w := range who {
				for _, v := range privileges {
					if r.IntN(9) == 0 {
						f.grant(p, w, v)
					}
				}
			}
		}
		got := states(t, readFacts(t, f.session(nil)), "table", "/table/main/sales/customers", nil)
		for _, u := range []string{ana, ben} {
			holds := func(places []string, wanted ...string) bool {
				for _, p := range places {
					for _, name := range append([]string{u}, member[u]...) {
						for _, v := range f.grants[p][name] {
							for _, w := range wanted {
								if v == w {
									return true
								}
							}
						}
					}
				}
				return false
			}
			want := holds(places, "SELECT", "ALL_PRIVILEGES") && holds(places[:1], "USE_CATALOG", "ALL_PRIVILEGES") && holds(places[:2], "USE_SCHEMA", "ALL_PRIVILEGES")
			state := got["principal/"+u]
			if (state == access.Allowed) != want {
				t.Fatalf("seed %d %s: want %v, datactl says %s; %v", seed, u, want, state, f.grants)
			}
			seen[want]++
		}
	}
	if seen[true] < 10 || seen[false] < 10 {
		t.Errorf("the random grants hardly give both answers: %v", seen)
	}
}
