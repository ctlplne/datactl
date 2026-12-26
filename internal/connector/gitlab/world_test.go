package gitlab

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

var march = time.Date(2026, 3, 10, 9, 0, 0, 0, time.UTC)

// world: group acme with subgroup team; user 1 owns acme, 2 is a developer of
// team, 3 a guest of acme; partner (60) is invited into the project.
func world(t testing.TB) *Fake {
	f := NewFake(t)
	f.Groups = []*FGroup{{ID: 10, Path: "acme", Members: []FMember{{User: 1, Level: 50}, {User: 3, Level: 10}}, Tokens: []FDeployToken{{ID: 70, Scopes: []string{"read_repository"}}}},
		{ID: 11, Parent: 10, Path: "team", Members: []FMember{{User: 2, Level: 30}, {User: 7, Level: 30, Expires: "2026-01-01"}}},
		{ID: 60, Path: "partner", Members: []FMember{{User: 5, Level: 40}}}}
	f.Projects = []*FProject{{ID: 100, Group: 11, Name: "payments", Visibility: "private", Activity: march,
		Members: []FMember{{User: 4, Level: 20}}, Shares: []FShare{{Group: 60, Level: 20}},
		Branches: map[string]map[string]string{"main": {"README.md": "how it works", "pay.go": "code MARK-123", "model.bin": "version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 1\n"}, "release": {"notes.txt": "release"}},
		Commits: []FCommit{{ID: "c2c2c2c2c2c2", At: march, Diffs: []diff{{Old: "pay.go", New: "pay.go", Diff: "@@ -1 +1 @@\n-x\n+code MARK-123"}, {Old: "old.env", New: "old.env", Diff: "@@\n-gone", Deleted: true}, {Old: "a.png", New: "a.png"}}},
			{ID: "c1c1c1c1c1c1", At: march.Add(-time.Hour), Diffs: []diff{{New: "old.env", Old: "old.env", Diff: "@@\n+password = MARK-456"}}}},
		Issues: []FThread{{IID: 1, Title: "Crash", Body: "it breaks", Updated: march, Notes: []FNote{{Body: "me too"}, {Body: "MARK-789 internal", Internal: true}}},
			{IID: 2, Title: "Secret", Body: "confidential body", Confidential: true, Updated: march}},
		Merges:   []FThread{{IID: 1, Title: "Fix", Body: "the fix", Updated: march}},
		Snippets: map[int]string{5: "snippet text"}, Wiki: map[string]string{"home": "wiki text"},
		Keys:   []FDeployKey{{ID: 400, Title: "deploy", Key: "ssh-ed25519 AAAAexample"}},
		Tokens: []FDeployToken{{ID: 71, Scopes: []string{"read_repository", "read_package_registry"}}}},
		{ID: 101, Group: 10, Name: "site", Visibility: "public", Activity: march, Access: map[string]string{code: "private"}, Branches: map[string]map[string]string{"main": {"index.html": "hello"}}},
	}
	return f
}

func open(t testing.TB, f *Fake, extra map[string]string) *session {
	t.Helper()
	s, err := New().Open(context.Background(), f.Config(t, extra))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s.(*session)
}

func discovered(t testing.TB, s *session, cursor string) ([]connector.Object, map[string]connector.Object, []string) {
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

func read(t testing.TB, s *session, o connector.Object) (string, error) {
	t.Helper()
	r, _, err := s.OpenObject(context.Background(), o.Ref, connector.ReadPlan{})
	if err != nil {
		return "", err
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	return string(b), err
}

func accessFacts(t testing.TB, s *session) []connector.AccessFact {
	t.Helper()
	var out []connector.AccessFact
	if err := s.ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error { out = append(out, a); return nil }); err != nil {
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

// view is what the product makes of the facts, for the parts of projects.
type view struct {
	graph   *ac.Graph
	who     map[string]*ac.Principal
	objects map[string]*ac.Object
	grants  []*ac.Grant
	edges   []*ac.Edge
	refs    map[string]ids.UUID // change reference to a grant or membership
	host    string
}

func look(t testing.TB, s *session) *view {
	t.Helper()
	v := &view{who: map[string]*ac.Principal{}, objects: map[string]*ac.Object{}, refs: map[string]ids.UUID{}}
	tr, err := s.read(context.Background(), connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range tr.projects {
		project := &ac.Object{ID: ids.New(), Kind: "repository", Name: p.Path}
		v.objects[s.id("project", pid(p.ID))] = project
		for _, f := range features {
			v.objects[s.id("project", pid(p.ID), f)] = &ac.Object{ID: ids.New(), Kind: "feature", Name: f, Within: []*ac.Object{project}}
		}
	}
	var principals []*ac.Principal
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
			e := &ac.Edge{ID: ids.New(), Member: v.who[m.Member].ID, Group: v.who[m.Group].ID, Inherits: true, ChangeRef: m.ChangeRef}
			v.edges = append(v.edges, e)
			if m.ChangeRef != "" {
				v.refs[m.ChangeRef] = e.ID
			}
		case f.Grant != nil:
			g := f.Grant
			if v.who[g.Principal] == nil || v.objects[g.Resource] == nil {
				t.Fatalf("a grant names something that was not emitted: %+v", g)
			}
			x := &ac.Grant{ID: ids.New(), Object: v.objects[g.Resource].ID, Principal: v.who[g.Principal].ID, Actions: g.Actions, Condition: g.Condition, Attributes: g.Attributes, ChangeRef: g.ChangeRef}
			v.grants = append(v.grants, x)
			if g.ChangeRef != "" {
				v.refs[g.ChangeRef] = x.ID
			}
		}
	}
	v.graph = ac.NewGraph(ids.New(), Kind, time.Now(), principals, v.edges)
	return v
}

// state answers as the product would without what was removed. Removing a
// reference removes everything that carries it.
func (v *view) state(object, principal, action, removed string) ac.State {
	o, p := v.objects[object], v.who[principal]
	if o == nil || p == nil {
		return ac.None
	}
	var on []*ac.Grant
	for _, x := range v.grants {
		if (removed == "" || x.ChangeRef != removed) && (x.Object == o.ID || slices.ContainsFunc(o.Within, func(w *ac.Object) bool { return w.ID == x.Object })) {
			on = append(on, x)
		}
	}
	var without []ids.UUID
	for _, e := range v.edges {
		if removed != "" && e.ChangeRef == removed {
			without = append(without, e.ID)
		}
	}
	g := v.graph.Without(without...)
	return ac.NewEvaluator(g, o, action, on).For(p).State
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
