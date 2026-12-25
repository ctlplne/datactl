package atlassian

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	ac "github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

var march = time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)

func world(t testing.TB) *Fake {
	f := NewFake(t)
	f.Groups["staff"] = []string{scanner, remover, "alice", "bob"}
	f.Groups["hr"] = []string{scanner, "bob"}
	f.Spaces = []*FSpace{{ID: "10", Key: "ENG", Perms: []FPerm{{1, "group", "staff", "read", "space"}, {2, "user", "carol", "read", "space"},
		{3, "group", "staff", "create", "page"}, {4, "user", remover, "administer", "space"}}}}
	f.Pages = []*FPage{
		{ID: "100", Space: "10", Title: "Handbook", Body: "Welcome &amp; rules", Version: 3, Modified: march, Comments: []string{"a remark"}, Files: map[string]string{"att1": "attached words"}},
		{ID: "101", Space: "10", Parent: "100", Title: "Salaries", Body: "MARK-123", Version: 1, Modified: march, Users: []string{remover, "alice"}, Groups: []string{"hr"}},
		{ID: "102", Space: "10", Parent: "101", Title: "Bonus", Body: "numbers", Version: 1, Modified: march},
		{ID: "103", Space: "10", Title: "Closed", Body: "hidden from the scanner", Version: 1, Modified: march, Users: []string{"alice"}},
		{ID: "200", Space: "10", Title: "News", Body: "post", Version: 1, Modified: march, Blog: true},
	}
	f.Projects = []*FProject{{ID: "500", Key: "PAY", Lead: "lead", Roles: map[string][]string{"10002": {"user:dev", "group:hr"}},
		Browse: []FHolder{{Type: "group", Parameter: "group-staff", Value: "staff"}, {Type: "projectRole", Parameter: "10002"}, {Type: "projectLead"}, {Type: "reporter"}}}}
	f.Levels["900"] = []FHolder{{Type: "group", Value: "hr"}, {Type: "assignee"}}
	f.Issues = []*FIssue{
		{ID: "1", Project: "500", Key: "PAY-1", Text: "open issue", Reporter: "erin", Updated: march, Comments: []string{"looks fine"}, Files: map[string]string{"9001": "a file"}},
		{ID: "2", Project: "500", Key: "PAY-2", Text: "MARK-456", Level: "900", Reporter: "erin", Assignee: "alice", Custom: []string{"frank"}, Updated: march},
		{ID: "3", Project: "500", Key: "PAY-3", Text: "third", Updated: march},
	}
	return f
}

func session(t testing.TB, f *Fake, c connector.Connector, extra map[string]string) connector.Session {
	t.Helper()
	s, err := c.Open(context.Background(), f.Config(t, c, extra))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func discovered(t testing.TB, s connector.Session, cursor string) ([]connector.Object, map[string]connector.Object, []string) {
	t.Helper()
	var list []connector.Object
	var cursors []string
	byPath := map[string]connector.Object{}
	err := s.Discover(context.Background(), connector.Scope{}, cursor, func(o connector.Object) error {
		list = append(list, o)
		byPath[o.Ref.Path] = o
		return nil
	}, func(c string) error { cursors = append(cursors, c); return nil })
	if err != nil {
		t.Fatal(err)
	}
	return list, byPath, cursors
}

func read(t testing.TB, s connector.Session, o connector.Object) string {
	t.Helper()
	r, _, err := s.(connector.ObjectReader).OpenObject(context.Background(), o.Ref, connector.ReadPlan{})
	if err != nil {
		t.Fatalf("%s: %v", o.Ref.Path, err)
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func accessFacts(t testing.TB, s connector.Session) []connector.AccessFact {
	t.Helper()
	var out []connector.AccessFact
	if err := s.(connector.AccessReader).ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error { out = append(out, a); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func gapsOf(facts []connector.AccessFact) []string {
	var out []string
	for _, f := range facts {
		if f.Gap != nil {
			out = append(out, f.Gap.Object+f.Gap.Group)
		}
	}
	slices.Sort(out)
	return out
}

// view is what the product makes of the listing and the facts.
type view struct {
	graph   *ac.Graph
	who     map[string]*ac.Principal
	objects map[string]*ac.Object
	grants  []*ac.Grant
	refs    map[string]ids.UUID
}

func look(t testing.TB, s connector.Session, kind string) *view {
	t.Helper()
	v := &view{who: map[string]*ac.Principal{}, objects: map[string]*ac.Object{}, refs: map[string]ids.UUID{}}
	list, _, _ := discovered(t, s, "")
	parent := map[string]string{}
	for _, o := range list {
		parent[o.Ref.ID] = o.Parent
		v.objects[o.Ref.ID] = &ac.Object{ID: ids.New(), Kind: o.Kind, Name: o.Name, Path: o.Ref.Path, Protection: o.Protection}
	}
	for id, o := range v.objects {
		for p := parent[id]; p != ""; p = parent[p] {
			if v.objects[p] == nil {
				t.Fatalf("%s has a parent that was not listed: %s", id, p)
			}
			o.Within = append(o.Within, v.objects[p])
		}
	}
	var principals []*ac.Principal
	var edges []*ac.Edge
	for _, f := range accessFacts(t, s) {
		switch {
		case f.Principal != nil:
			p := f.Principal
			x := &ac.Principal{ID: ids.New(), ProviderID: p.Ref.ID, Kind: p.Kind, Name: p.Name, Attributes: p.Attributes, Enabled: p.Enabled}
			v.who[p.Ref.ID], principals = x, append(principals, x)
		case f.Membership != nil:
			m := f.Membership
			if v.who[m.Member] == nil || v.who[m.Group] == nil {
				t.Fatalf("a membership before its principals: %+v", m)
			}
			edges = append(edges, &ac.Edge{ID: ids.New(), Member: v.who[m.Member].ID, Group: v.who[m.Group].ID, Inherits: true})
		case f.Grant != nil:
			g := f.Grant
			if v.who[g.Principal] == nil {
				t.Fatalf("a grant names somebody who was not emitted: %+v", g)
			}
			if v.objects[g.Resource] == nil {
				continue // on a page that the listing does not show
			}
			x := &ac.Grant{ID: ids.New(), Object: v.objects[g.Resource].ID, Principal: v.who[g.Principal].ID, Actions: g.Actions, Native: g.Native, Attributes: g.Attributes, ChangeRef: g.ChangeRef}
			v.grants = append(v.grants, x)
			if g.ChangeRef != "" {
				v.refs[g.ChangeRef] = x.ID
			}
		}
	}
	v.graph = ac.NewGraph(ids.New(), kind, time.Now(), principals, edges)
	return v
}

func (v *view) reads(object, principal string, removed ids.UUID) bool {
	o, p := v.objects[object], v.who[principal]
	if o == nil || p == nil {
		return false
	}
	var on []*ac.Grant
	for _, x := range v.grants {
		if x.ID != removed && (x.Object == o.ID || slices.ContainsFunc(o.Within, func(w *ac.Object) bool { return w.ID == x.Object })) {
			on = append(on, x)
		}
	}
	return ac.NewEvaluator(v.graph, o, "read", on).For(p).State == ac.Allowed
}

func sprint(v ...any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func is(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}
