package github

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

func patch(v string) *string { return &v }

func world(t testing.TB) *Fake {
	f := NewFake(t)
	for i, login := range []string{"olga", "ada", "ben", "cleo", "otto"} {
		f.Users = append(f.Users, FUser{ID: int64(i + 1), Login: login})
	}
	f.Owners, f.Members = []string{"olga"}, []string{"olga", "ada", "ben", "cleo"}
	f.Teams = []*FTeam{{ID: 50, Slug: "core", Members: []string{"ada"}}, {ID: 51, Slug: "sre", Parent: "core", Members: []string{"ben"}}}
	f.Apps = []FApp{{ID: 77, Selection: "all", Contents: "read"}}
	f.Repos = []*FRepo{
		{ID: 100, Name: "payments", Visibility: "private", Pushed: march, Wiki: true,
			Branches:   map[string]map[string]string{"main": {"README.md": "how it works", "src/pay.go": "package pay // MARK-123", "big.bin": "version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 1\n"}, "release": {"notes.txt": "release notes"}},
			Submodules: []string{"vendor/lib"},
			Commits: []FCommit{{SHA: "c2c2c2c2c2c2c2c2", At: march, Files: []change{{Filename: "src/pay.go", Status: "modified", Patch: patch("@@ -1 +1 @@\n-old\n+package pay // MARK-123")},
				{Filename: "config.env", Status: "removed", Patch: patch("@@ -1 +0,0 @@\n-gone")}, {Filename: "logo.png", Status: "added"}}},
				{SHA: "c1c1c1c1c1c1c1c1", At: march.Add(-time.Hour), Files: []change{{Filename: "config.env", Status: "added", Patch: patch("@@ -0,0 +1 @@\n+password = MARK-456")}}}},
			Issues: []FIssue{{Number: 1, Title: "Crash", Body: "it breaks", Comments: []string{"me too"}, Updated: march},
				{Number: 2, Title: "Fix", Body: "the fix", Pull: true, ReviewComments: []string{"rename this"}, Updated: march}},
			Releases:      []FRelease{{ID: 300, Tag: "v1", Body: "first", Assets: []FAsset{{ID: 301, Name: "tool.txt", Content: "asset bytes"}}}},
			Teams:         map[string]string{"core": "push"},
			Collaborators: map[string]string{"otto": "pull", "cleo": "admin"},
			Keys:          []FKey{{ID: 400, Title: "deploy", Key: "ssh-ed25519 AAAAexample", ReadOnly: true}},
		},
		{ID: 200, Name: "site", Visibility: "public", Pushed: march, Branches: map[string]map[string]string{"main": {"index.html": "<p>hello</p>"}}},
		{ID: 201, Name: "tools", Visibility: "internal", Pushed: march, Branches: map[string]map[string]string{}},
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

// view is what the product makes of the repositories and the facts.
type view struct {
	graph   *ac.Graph
	who     map[string]*ac.Principal
	objects map[string]*ac.Object
	grants  []*ac.Grant
	refs    map[string]ids.UUID
}

func look(t testing.TB, s *session) *view {
	t.Helper()
	v := &view{who: map[string]*ac.Principal{}, objects: map[string]*ac.Object{}, refs: map[string]ids.UUID{}}
	root := &ac.Object{ID: ids.New(), Kind: "organisation", Name: org}
	v.objects[s.id("org", org)] = root
	repos, err := s.repositories(context.Background(), connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range repos {
		v.objects[s.id("repo", rid(r))] = &ac.Object{ID: ids.New(), Kind: "repository", Name: r.Name, Within: []*ac.Object{root}}
	}
	var principals []*ac.Principal
	var edges []*ac.Edge
	seen := map[string]bool{}
	for _, f := range accessFacts(t, s) {
		switch {
		case f.Principal != nil:
			p := f.Principal
			x := &ac.Principal{ID: ids.New(), ProviderID: p.Ref.ID, Kind: p.Kind, Name: p.Name, Attributes: p.Attributes}
			v.who[p.Ref.ID], principals = x, append(principals, x)
		case f.Membership != nil:
			m := f.Membership
			if v.who[m.Member] == nil || v.who[m.Group] == nil {
				t.Fatalf("a membership before its principals: %+v", m)
			}
			edges = append(edges, &ac.Edge{ID: ids.New(), Member: v.who[m.Member].ID, Group: v.who[m.Group].ID, Inherits: true})
		case f.Grant != nil:
			g := f.Grant
			if v.who[g.Principal] == nil || v.objects[g.Resource] == nil {
				t.Fatalf("a grant names something that was not emitted: %+v", g)
			}
			x := &ac.Grant{ID: ids.New(), Object: v.objects[g.Resource].ID, Principal: v.who[g.Principal].ID, Actions: g.Actions, Condition: g.Condition, Native: g.Native, Attributes: g.Attributes, ChangeRef: g.ChangeRef}
			key := g.Resource + g.Principal + g.Native + g.ChangeRef
			if seen[key] {
				continue
			}
			seen[key] = true
			v.grants = append(v.grants, x)
			if g.ChangeRef != "" {
				v.refs[g.ChangeRef] = x.ID
			}
		}
	}
	v.graph = ac.NewGraph(ids.New(), Kind, time.Now(), principals, edges)
	return v
}

// can reports whether a principal may certainly take an action.
func (v *view) can(object, principal, action string, removed ids.UUID) bool {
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
	return ac.NewEvaluator(v.graph, o, action, on).For(p).State == ac.Allowed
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
