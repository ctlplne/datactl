package bigquery

import (
	"context"
	"math/rand/v2"
	"slices"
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

func readFacts(t *testing.T, s *session) (facts, error) {
	t.Helper()
	f := facts{principals: map[string]connector.Principal{}}
	err := s.ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error {
		switch {
		case a.Principal != nil:
			f.principals[a.Principal.Ref.ID] = *a.Principal
		case a.Membership != nil:
			f.members = append(f.members, *a.Membership)
		case a.Grant != nil:
			f.grants = append(f.grants, *a.Grant)
		}
		return nil
	})
	return f, err
}

// states asks the product who can read a table of a dataset.
func states(t *testing.T, f facts, dataset, table string) map[string]access.State {
	t.Helper()
	uid := map[string]ids.UUID{}
	var ps []*access.Principal
	for id, p := range f.principals {
		uid[id] = ids.New()
		ps = append(ps, &access.Principal{ID: uid[id], ProviderID: id, Kind: p.Kind, Name: p.Name, Attributes: p.Attributes})
	}
	var es []*access.Edge
	for _, m := range f.members {
		if uid[m.Member].IsNil() || uid[m.Group].IsNil() {
			t.Fatalf("a membership of somebody unknown: %+v", m)
		}
		es = append(es, &access.Edge{ID: ids.New(), Member: uid[m.Member], Group: uid[m.Group], Inherits: m.Inherits, Condition: m.Condition})
	}
	p := &access.Object{ID: ids.New(), Kind: "project", Attributes: map[string]string{}}
	d := &access.Object{ID: ids.New(), Kind: "dataset", Attributes: map[string]string{}, Within: []*access.Object{p}}
	o := &access.Object{ID: ids.New(), Kind: "table", Attributes: map[string]string{}, Protection: map[string]string{}, Within: []*access.Object{d, p}}
	at := map[string]ids.UUID{table: o.ID, dataset: d.ID, "bigquery://proj-one-12345": p.ID}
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
	for id, p := range f.principals {
		if p.Kind == "user" || p.Kind == "service" {
			out[p.Attributes["member"]] = ev.For(graph.Principal(uid[id])).State
		}
	}
	return out
}

// given is one right of the random account.
type given struct {
	where, member, role string
	conditional         bool
}

// evaluate answers from the documentation: a role that holds
// bigquery.tables.getData on the table, its dataset, the project, a folder or
// the organisation lets the member read; the basic names of a dataset entry
// stand for predefined roles; projectReaders, projectWriters and projectOwners
// are the holders of the basic roles; a condition leaves it open; and a view
// that the dataset authorises lets whoever may read the view see what the view
// selects.
func evaluate(rights []given, authorised bool, who string) access.State {
	getData := map[string]bool{"roles/bigquery.dataViewer": true, "roles/bigquery.dataEditor": true, "roles/bigquery.dataOwner": true,
		"READER": true, "WRITER": true, "OWNER": true}
	basicRole := map[string]string{"special:projectReaders": "roles/viewer", "special:projectWriters": "roles/editor", "special:projectOwners": "roles/owner"}
	is := func(member string) bool {
		if member == who {
			return true
		}
		for _, g := range rights {
			if g.where == "projects/proj-one-12345" || g.where == "folders/7" {
				if g.member == who && g.role == basicRole[member] {
					return true
				}
			}
		}
		return false
	}
	best := access.None
	for _, g := range rights {
		if !getData[g.role] || !is(g.member) {
			continue
		}
		switch g.where {
		case "projects/proj-one-12345", "folders/7", "dataset sales", "sales.orders":
			if !g.conditional {
				return access.Allowed
			}
			best = access.Possible
		}
		// Through the view: rights that let the member read the view.
		if authorised {
			switch g.where {
			case "projects/proj-one-12345", "folders/7", "dataset reports", "reports.v_sales":
				best = access.Possible
			}
		}
	}
	return best
}

var people = []string{"user:a@example.com", "user:b@example.com", "serviceAccount:c@p.iam.gserviceaccount.com", "user:d@example.com"}

func randomRights(r *rand.Rand) []given {
	var out []given
	roles := []string{"roles/bigquery.dataViewer", "roles/bigquery.dataEditor", "roles/bigquery.jobUser", "roles/bigquery.metadataViewer", "roles/viewer", "roles/owner", "roles/editor"}
	for _, where := range []string{"projects/proj-one-12345", "folders/7", "sales.orders", "reports.v_sales", "dataset sales", "dataset reports"} {
		for range r.IntN(3) {
			g := given{where: where, member: people[r.IntN(len(people))], role: roles[r.IntN(len(roles))], conditional: r.IntN(5) == 0}
			if where == "dataset sales" || where == "dataset reports" {
				g.role = []string{"READER", "WRITER", "OWNER", "roles/bigquery.metadataViewer"}[r.IntN(4)]
				if r.IntN(3) == 0 {
					g.member = []string{"special:projectReaders", "special:projectWriters", "special:projectOwners"}[r.IntN(3)]
					g.conditional = false
				}
			}
			out = append(out, g)
		}
	}
	return out
}

func (f *fake) serveRights(rights []given, authorised bool) {
	f.policies = map[string]obj{}
	lists := map[string][]any{}
	for _, g := range rights {
		var cond obj
		if g.conditional {
			cond = obj{"title": "t", "expression": "false"}
		}
		if d, ok := map[string]string{"dataset sales": "sales", "dataset reports": "reports"}[g.where]; ok {
			e := obj{"role": g.role}
			switch {
			case len(g.member) > 8 && g.member[:8] == "special:":
				e["specialGroup"] = g.member[8:]
			case g.member[:5] == "user:":
				e["userByEmail"] = g.member[5:]
			default:
				e["userByEmail"] = g.member[len("serviceAccount:"):]
			}
			if cond != nil {
				e["condition"] = cond
			}
			lists[d] = append(lists[d], e)
			continue
		}
		b := obj{"role": g.role, "members": []any{g.member}}
		if cond != nil {
			b["condition"] = cond
		}
		p := f.policies[g.where]
		if p == nil {
			p = obj{"etag": "e", "bindings": []any{}}
			f.policies[g.where] = p
		}
		p["bindings"] = append(p["bindings"].([]any), b)
	}
	if authorised {
		lists["sales"] = append(lists["sales"], obj{"view": obj{"projectId": "proj-one-12345", "datasetId": "reports", "tableId": "v_sales"}})
	}
	for _, d := range []string{"sales", "reports"} {
		f.datasets[d] = obj{"datasetReference": obj{"datasetId": d}, "etag": "x", "access": lists[d]}
	}
}

func TestReadersAgreeWithAnIndependentEvaluator(t *testing.T) {
	f := newFake(t)
	f.roles["roles/editor"] = []string{"bigquery.datasets.create"}
	f.parents["projects/proj-one-12345"] = "folders/7"
	f.addTable("sales", "orders", "TABLE", 1, fld("x", "STRING"))
	f.addTable("reports", "v_sales", "VIEW", 0, fld("x", "STRING"))
	seen := map[access.State]int{}
	for seed := range uint64(120) {
		r := rand.New(rand.NewPCG(seed, 11))
		rights, authorised := randomRights(r), r.IntN(2) == 0
		f.mu.Lock()
		f.serveRights(rights, authorised)
		f.mu.Unlock()
		got, err := readFacts(t, f.session(nil))
		if err != nil {
			t.Fatal(err)
		}
		have := states(t, got, "bigquery://proj-one-12345/sales", "bigquery://proj-one-12345/sales/orders")
		for _, who := range people {
			want, is := evaluate(rights, authorised, who), have[who]
			if is == "" {
				is = access.None
			}
			seen[want]++
			if want != is {
				t.Fatalf("seed %d, %s: the documentation gives %s, datactl says %s\nrights %+v authorised %v", seed, who, want, is, rights, authorised)
			}
		}
	}
	for _, s := range []access.State{access.Allowed, access.Possible, access.None} {
		if seen[s] < 30 {
			t.Errorf("the random accounts hardly give %s: %v", s, seen)
		}
	}
}

func TestInheritedGrantsViewsListingsAndUnknowns(t *testing.T) {
	f := newFake(t)
	estate(f)
	set := map[string]string{"listing_location": "eu"}
	got, err := readFacts(t, f.session(set))
	if err != nil {
		t.Fatal(err)
	}
	have := states(t, got, "bigquery://proj-one-12345/sales", "bigquery://proj-one-12345/sales/orders")
	for who, want := range map[string]access.State{"user:ana@example.com": access.Allowed, "user:vic@example.com": access.Allowed, "user:olu@example.com": access.Allowed,
		"user:cyn@example.com": access.Possible, "user:ren@example.com": access.Possible, "user:tam@example.com": access.Allowed, "user:dee@example.com": access.Allowed} {
		if have[who] != want {
			t.Errorf("%s: %s, want %s", who, have[who], want)
		}
	}
	var folder, listing bool
	for _, g := range got.grants {
		if g.Attributes["level"] == "folders/7" {
			folder = true
			if g.ChangeRef != "" {
				t.Errorf("an inherited grant can be changed: %+v", g)
			}
		}
		listing = listing || g.Native == "Analytics Hub listing"
	}
	if !folder || !listing {
		t.Errorf("folder %v listing %v", folder, listing)
	}
	for _, id := range []string{"group:data-admins@example.com", "group:analysts@example.com"} {
		if p := got.principals["bigquery://member/"+id]; p.Attributes["members"] != connector.MembersUnknown {
			t.Errorf("%s: %+v", id, p)
		}
	}
	// What cannot be read is unknown, not absent.
	for _, what := range []string{"folders/7:getIamPolicy", "/tables/orders:getIamPolicy", "/roles/bigquery.dataViewer", "/datasets/reports"} {
		f.denied = map[string]bool{what: true}
		got, err = readFacts(t, f.session(nil))
		if !isIncomplete(err) {
			t.Errorf("%s denied: %v", what, err)
		}
		if what == "/roles/bigquery.dataViewer" {
			i := slices.IndexFunc(got.grants, func(g connector.Grant) bool { return g.Native == "roles/bigquery.dataViewer" })
			if i < 0 || got.grants[i].Condition == "" {
				t.Errorf("an unknown role must leave the answer open")
			}
		}
		if what == "folders/7:getIamPolicy" {
			if p := got.principals["bigquery://member/special:projectReaders"]; p.Attributes["members"] != connector.MembersUnknown {
				t.Errorf("special group with an unread level above: %+v", p)
			}
		}
	}
}

func TestViewsThroughViewsAndWhereTheChainEnds(t *testing.T) {
	f := newFake(t)
	f.addTable("base", "t", "TABLE", 1, fld("x", "STRING"))
	view := func(d, n string) obj {
		return obj{"view": obj{"projectId": "proj-one-12345", "datasetId": d, "tableId": n}}
	}
	dataset := func(d string, access ...any) {
		f.datasets[d] = obj{"datasetReference": obj{"datasetId": d}, "etag": "x", "access": access}
	}
	// outer reads mid.v2, which reads v1 of middle, which reads base.
	dataset("base", view("middle", "v1"))
	dataset("middle", view("upper", "v2"))
	dataset("upper", view("outer", "v3"))
	dataset("outer", obj{"role": "READER", "userByEmail": "end@example.com"})
	for d, n := range map[string]string{"middle": "v1", "upper": "v2", "outer": "v3"} {
		f.addTable(d, n, "VIEW", 0, fld("x", "STRING"))
	}
	got, err := readFacts(t, f.session(nil))
	if err != nil {
		t.Fatal(err)
	}
	ask := func(g facts) access.State {
		return states(t, g, "bigquery://proj-one-12345/base", "bigquery://proj-one-12345/base/t")["user:end@example.com"]
	}
	if s := ask(got); s != access.Possible {
		t.Errorf("through three views: %s", s)
	}
	// A dataset in the middle cannot be read: who comes through it is unknown,
	// not nobody.
	f.denied["/datasets/upper"] = true
	got, err = readFacts(t, f.session(nil))
	if !isIncomplete(err) {
		t.Fatal(err)
	}
	if p := got.principals["bigquery://member/view:proj-one-12345.upper.v2"]; p.Attributes["members"] != connector.MembersUnknown {
		t.Errorf("the view of a dataset that was not read: %+v", p)
	}
}
