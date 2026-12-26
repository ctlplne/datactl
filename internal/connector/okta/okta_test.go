package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	ac "github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

func world(t testing.TB) *Fake {
	f := NewFake(t)
	f.Users = []*FUser{{"u1", "ACTIVE", "ada@halden.example"}, {"u2", "ACTIVE", "ben@halden.example"}, {"u3", "DEPROVISIONED", "cleo@halden.example"}}
	f.Groups = []*FGroup{{"g1", "OKTA_GROUP", []string{"u2", "u3"}}, {"g2", "OKTA_GROUP", []string{"u1"}}, {"g3", "APP_GROUP", []string{"u1"}}}
	f.Rules = []FRule{{"ACTIVE", []string{"g2"}}}
	f.Apps = []*FApp{{ID: "a1", Status: "ACTIVE", SignOn: "SAML_2_0", Users: []string{"u1", "u3"}, Groups: []string{"g1"}},
		{ID: "a2", Status: "INACTIVE", SignOn: "OPENID_CONNECT", Users: []string{"u2"}}}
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

func accessFacts(t testing.TB, s *session) []connector.AccessFact {
	t.Helper()
	var out []connector.AccessFact
	if err := s.ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error { out = append(out, a); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

type view struct {
	graph   *ac.Graph
	who     map[string]*ac.Principal
	objects map[string]*ac.Object
	grants  []*ac.Grant
	edges   []*ac.Edge
	refs    map[string]bool
}

func look(t testing.TB, s *session) *view {
	t.Helper()
	v := &view{who: map[string]*ac.Principal{}, objects: map[string]*ac.Object{}, refs: map[string]bool{}}
	err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
		v.objects[o.Ref.ID] = &ac.Object{ID: ids.New(), Kind: o.Kind, Name: o.Name}
		return nil
	}, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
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
			e := &ac.Edge{ID: ids.New(), Member: v.who[m.Member].ID, Group: v.who[m.Group].ID, Inherits: true, ChangeRef: m.ChangeRef}
			v.edges = append(v.edges, e)
			if m.ChangeRef != "" {
				v.refs[m.ChangeRef] = true
			}
		case f.Grant != nil:
			g := f.Grant
			if v.who[g.Principal] == nil || v.objects[g.Resource] == nil {
				t.Fatalf("a grant names something that was not emitted: %+v", g)
			}
			v.grants = append(v.grants, &ac.Grant{ID: ids.New(), Object: v.objects[g.Resource].ID, Principal: v.who[g.Principal].ID, Actions: g.Actions, ChangeRef: g.ChangeRef})
			if g.ChangeRef != "" {
				v.refs[g.ChangeRef] = true
			}
		}
	}
	v.graph = ac.NewGraph(ids.New(), Kind, time.Now(), principals, v.edges)
	return v
}

func (v *view) reaches(object, principal, removed string) bool {
	o, p := v.objects[object], v.who[principal]
	if o == nil || p == nil {
		return false
	}
	var on []*ac.Grant
	for _, x := range v.grants {
		if x.Object == o.ID && (removed == "" || x.ChangeRef != removed) {
			on = append(on, x)
		}
	}
	var without []ids.UUID
	for _, e := range v.edges {
		if removed != "" && e.ChangeRef == removed {
			without = append(without, e.ID)
		}
	}
	return ac.NewEvaluator(v.graph.Without(without...), o, "read", on).For(p).State == ac.Allowed
}

// documented: an active application is reached by those who can sign in and are
// assigned to it, directly or as members of an assigned group.
func documented(f *Fake, u *FUser, a *FApp) bool {
	if a.Status != "ACTIVE" || u.Status == "DEPROVISIONED" || u.Status == "SUSPENDED" || u.Status == "LOCKED_OUT" {
		return false
	}
	if slices.Contains(a.Users, u.ID) {
		return true
	}
	return slices.ContainsFunc(a.Groups, func(g string) bool { return slices.Contains(f.Group(g).Members, u.ID) })
}

func random(t testing.TB, rng *rand.Rand) *Fake {
	f := NewFake(t)
	f.PageSize = 1 + rng.IntN(4)
	for i := range 2 + rng.IntN(5) {
		f.Users = append(f.Users, &FUser{"u" + strconv.Itoa(i), []string{"ACTIVE", "ACTIVE", "PASSWORD_EXPIRED", "SUSPENDED", "DEPROVISIONED", "STAGED"}[rng.IntN(6)], fmt.Sprintf("p%d@halden.example", i)})
	}
	some := func() (out []string) {
		for _, u := range f.Users {
			if rng.IntN(3) == 0 {
				out = append(out, u.ID)
			}
		}
		return out
	}
	for i := range 1 + rng.IntN(3) {
		f.Groups = append(f.Groups, &FGroup{"g" + strconv.Itoa(i), []string{"OKTA_GROUP", "OKTA_GROUP", "APP_GROUP"}[rng.IntN(3)], some()})
	}
	for i := range 1 + rng.IntN(3) {
		a := &FApp{ID: "a" + strconv.Itoa(i), Status: []string{"ACTIVE", "ACTIVE", "INACTIVE"}[rng.IntN(3)], SignOn: "SAML_2_0", Users: some()}
		for _, g := range f.Groups {
			if rng.IntN(3) == 0 {
				a.Groups = append(a.Groups, g.ID)
			}
		}
		f.Apps = append(f.Apps, a)
	}
	return f
}

func agree(t *testing.T, f *Fake, s *session, v *view, removed, what string) {
	t.Helper()
	for _, a := range f.Apps {
		for _, u := range f.Users {
			if got, want := v.reaches(s.appID(a.ID), userID(u.ID), removed), documented(f, u, a); got != want {
				t.Fatalf("%s: %+v reaching %s: the product says %t, the documentation %t", what, *u, a.ID, got, want)
			}
		}
	}
}

func changerFor(t testing.TB, f *Fake) connector.Changer {
	t.Helper()
	c, err := New().(connector.ChangeOpener).OpenChanger(context.Background(), f.Config(t, changeSettings))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestEffectiveAccessMatchesTheDocumentation(t *testing.T) {
	removals := map[string]int{}
	for seed := range uint64(60) {
		f := random(t, rand.New(rand.NewPCG(seed, 2)))
		s := open(t, f, nil)
		v := look(t, s)
		agree(t, f, s, v, "", fmt.Sprintf("seed %d", seed))
		refs := slices.Sorted(maps.Keys(v.refs))
		if len(refs) == 0 {
			continue
		}
		ref := refs[int(seed*7)%len(refs)]
		c := changerFor(t, f)
		was, err := c.Inspect(context.Background(), ref)
		if errors.Is(err, connector.ErrImpossible) {
			continue
		}
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if err := c.Apply(context.Background(), ref, was); err != nil {
			t.Fatalf("seed %d: %s: %v", seed, ref, err)
		}
		r, _ := parseRef(ref)
		removals[r.Op]++
		// Removing a direct assignment leaves what a group gives; the
		// prediction must show that too.
		agree(t, f, s, v, ref, fmt.Sprintf("seed %d, prediction of %s", seed, ref))
		after := open(t, f, nil)
		agree(t, f, after, look(t, after), "", fmt.Sprintf("seed %d, after %s", seed, ref))
	}
	if removals["assignment"] < 5 || removals["membership"] < 5 {
		t.Errorf("too few removals: %v", removals)
	}
}

func TestPeopleAreFedForLinkingWithTheirStates(t *testing.T) {
	f := world(t)
	who := map[string]*connector.Principal{}
	refs := map[string]bool{}
	for _, x := range accessFacts(t, open(t, f, map[string]string{"factors": "true"})) {
		if x.Principal != nil {
			who[x.Principal.Ref.ID] = x.Principal
		}
		if x.Membership != nil && x.Membership.ChangeRef != "" {
			refs[x.Membership.Group] = true
		}
	}
	ada, cleo := who[userID("u1")], who[userID("u3")]
	if ada.Email != "ada@halden.example" || !*ada.Enabled || ada.Attributes["administrator"] != "true" || ada.Attributes["identity_class"] != "human" || ada.Attributes["factors"] != "push" {
		t.Errorf("%+v", ada)
	}
	if *cleo.Enabled || cleo.Attributes["state"] != "DEPROVISIONED" {
		t.Errorf("somebody who left: %+v", cleo)
	}
	if who["okta:token:tok1"].Kind != "service" || who["okta:client:a2"].Kind != "application" {
		t.Error("machines are missing")
	}
	// Only a group that people fill by hand can lose a member.
	if !refs[groupID("g1")] || refs[groupID("g2")] || refs[groupID("g3")] {
		t.Errorf("removable: %v", refs)
	}
}

func TestWhatCannotBeReadIsAGapNotNobody(t *testing.T) {
	for suffix, want := range map[string]string{"/groups/g1/users": groupID("g1"), "/apps/a1/users": "app/a1", "/apps/a1/groups": "app/a1"} {
		f := world(t)
		f.Refuse = func(path string) int {
			if strings.HasSuffix(path, suffix) {
				return 403
			}
			return 0
		}
		var gaps []string
		for _, x := range accessFacts(t, open(t, f, nil)) {
			if x.Gap != nil {
				gaps = append(gaps, x.Gap.Object+x.Gap.Group)
			}
		}
		if !slices.ContainsFunc(gaps, func(g string) bool { return strings.HasSuffix(g, want) }) {
			t.Errorf("%s: %v", suffix, gaps)
		}
	}
}

func TestAMissingFieldThatReadersDependOnIsNeverSilent(t *testing.T) {
	for _, c := range []struct{ path, field string }{
		{"/api/v1/users", "*.id"}, {"/api/v1/users", "*.status"}, {"/api/v1/users", "*.profile"}, {"/api/v1/users", "*.profile.login"},
		{"/api/v1/groups", "*.id"}, {"/api/v1/groups", "*.profile"}, {"/groups/g1/users", "*.id"},
		{"/api/v1/apps", "*.id"}, {"/api/v1/apps", "*.status"}, {"/apps/a1/users", "*.id"}, {"/apps/a1/users", "*.scope"}, {"/apps/a1/groups", "*.id"},
	} {
		f := world(t)
		dropped := 0
		f.Drop = func(path string) string {
			if strings.HasSuffix(path, c.path) {
				return c.field
			}
			return ""
		}
		f.Dropped = func() { dropped++ }
		silent := true
		err := open(t, f, nil).ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error {
			if a.Gap != nil {
				silent = false
			}
			return nil
		})
		if dropped == 0 {
			t.Errorf("%s %s: never in an answer", c.path, c.field)
		} else if err == nil && silent {
			t.Errorf("%s %s: went unnoticed", c.path, c.field)
		}
	}
}

func TestChangesAreReviewedOnesAlone(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	c := changerFor(t, f)
	membership := changeRef{Op: "membership", Group: "g1", User: "u2"}.String()
	assignment := changeRef{Op: "assignment", App: "a1", User: "u1"}.String()
	for ref, back := range map[string]bool{membership: true, assignment: false} {
		was, err := c.Inspect(ctx, ref)
		if err != nil || was.Applied || (was.Detail[connector.NoWayBack] == "") != back {
			t.Fatalf("%+v %v", was, err)
		}
		if err := c.Apply(ctx, ref, was); err != nil {
			t.Fatal(err)
		}
		is(t, c.Apply(ctx, ref, was), connector.ErrConflict)
		err = c.Revert(ctx, ref, was)
		if back && err != nil {
			t.Fatal(err)
		}
		if !back {
			is(t, err, connector.ErrImpossible)
		}
	}
	if !slices.Contains(f.Group("g1").Members, "u2") || slices.Contains(f.App("a1").Users, "u1") {
		t.Error("not as planned")
	}
	_, err := c.Inspect(ctx, changeRef{Op: "membership", Group: "g2", User: "u1"}.String())
	is(t, err, connector.ErrImpossible) // a rule fills it
	for _, bad := range []string{"", "{}", `{"v":1,"op":"membership","group":"g1"}`, `{"v":1,"op":"assignment","app":"a","group":"g","user":"u"}`} {
		_, err := c.Inspect(ctx, bad)
		is(t, err, connector.ErrImpossible)
	}
	was, err := c.Inspect(ctx, membership)
	if err != nil {
		t.Fatal(err)
	}
	f.Ignore = true
	is(t, c.Apply(ctx, membership, was), connector.ErrUncertain)
	other, err := New().(connector.ChangeOpener).OpenChanger(ctx, f.Config(t, map[string]string{"change_user": scanClient, "change_key_id": "k1"}))
	if err != nil {
		t.Fatal(err)
	}
	_, err = other.Identity(ctx)
	is(t, err, connector.ErrDenied)
}

func is(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func TestCheckActivityThrottlingAndRequests(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	r, err := open(t, f, changeSettings).Check(ctx)
	if err != nil || !r.Reachable || len(r.Missing) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	f.Refuse = func(path string) int {
		if strings.HasSuffix(path, "/api-tokens") {
			return 403
		}
		return 0
	}
	if r, err = open(t, f, nil).Check(ctx); err != nil || !strings.Contains(strings.Join(r.Missing, " "), "okta.apiTokens.read") {
		t.Errorf("%+v %v", r, err)
	}
	f.Refuse = nil
	s := open(t, f, map[string]string{"activity": "true"})
	var waits []time.Duration
	s.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	f.Limit = 1
	event := func(at, kind string) map[string]any {
		return map[string]any{"published": at, "eventType": kind, "actor": map[string]any{"id": "u1"}, "target": []any{map[string]any{"id": "a1", "type": "AppInstance"}},
			"outcome": map[string]any{"result": "SUCCESS"}}
	}
	f.Log = []map[string]any{event("2026-03-01T00:00:00Z", "user.authentication.sso"), event("2026-03-02T00:00:00Z", "user.session.start"), event("2026-03-03T00:00:00Z", "user.authentication.sso")}
	var got []string
	through, err := s.ReadActivity(ctx, time.Time{}, func(a connector.Activity) error {
		got = append(got, a.Action+" "+a.Principal+" "+a.Resource)
		return nil
	})
	if err != nil || through.Day() != 3 || len(got) != 2 || got[0] != "read okta:user:u1 "+s.appID("a1") || len(waits) != 1 || waits[0] != 20*time.Second {
		t.Fatalf("%v %v %q %v", through, err, got, waits)
	}
	got = nil
	if _, err = s.ReadActivity(ctx, through, func(a connector.Activity) error { got = append(got, a.Native); return nil }); err != nil || len(got) != 0 {
		t.Errorf("read again: %q %v", got, err)
	}
	if next := s.nextLink([]string{`<https://elsewhere.example/api/v1/users?after=1>; rel="next"`}); next != "elsewhere" {
		t.Errorf("%q", next)
	}
	// Reading sends reads only, and the token request.
	before := open(t, f, nil)
	f.Requests = nil
	facts := accessFacts(t, before)
	for _, x := range f.Requests {
		if x.Method != http.MethodGet && x.Path != "/oauth2/v1/token" {
			t.Errorf("%s %s", x.Method, x.Path)
		}
	}
	b, _ := json.Marshal([]any{facts, before.Notes()})
	for _, secret := range []string{"PRIVATE KEY", "okta-" + scanClient, "client_assertion"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("%q is reported", secret)
		}
	}
}

func TestLeavingAndSettings(t *testing.T) {
	var out []string
	for _, s := range (&conn{}).Leaving(connector.Config{Settings: map[string]string{"change_user": "x"}}, "") {
		out = append(out, s.Title)
	}
	if v := strings.Join(out, "\n"); !strings.Contains(v, "for changes") || !strings.Contains(v, "API token that datactl used") {
		t.Errorf("%s", v)
	}
	for _, bad := range []string{"http://acme.okta.com", "https://acme.okta.com/path", "https://u@acme.okta.com", "acme.okta.com"} {
		if _, err := parse(connector.Config{Settings: map[string]string{"url": bad}}); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestPeopleWhoLeftAreListedWhateverThePlainListingHolds(t *testing.T) {
	for _, lists := range []bool{false, true} {
		f := world(t)
		f.ListsLeavers = lists
		seen := 0
		for _, x := range accessFacts(t, open(t, f, nil)) {
			if p := x.Principal; p != nil && p.Ref.ID == userID("u3") {
				seen++
				if *p.Enabled || p.Attributes["state"] != "DEPROVISIONED" || p.Email != "cleo@halden.example" {
					t.Errorf("listed with leavers %t: %+v", lists, p)
				}
			}
			if x.Gap != nil {
				t.Errorf("listed with leavers %t: a gap %+v", lists, x.Gap)
			}
		}
		if seen != 1 {
			t.Errorf("listed with leavers %t: the person who left appears %d times", lists, seen)
		}
	}
}

func TestWhenPeopleWhoLeftCannotBeAskedForThatIsAGap(t *testing.T) {
	for name, set := range map[string]func(*Fake){
		"the filter is not accepted": func(f *Fake) { f.RejectFilter = true },
		"the listing is refused": func(f *Fake) {
			f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Query().Get("filter") == "" {
					return false
				}
				reply(w, 403, js{})
				return true
			}
		},
	} {
		f := world(t)
		set(f)
		s := open(t, f, nil)
		var gaps []string
		for _, x := range accessFacts(t, s) {
			if x.Gap != nil {
				gaps = append(gaps, x.Gap.Group+" "+x.Gap.Reason)
			}
		}
		if len(gaps) != 1 || !strings.Contains(gaps[0], "left") {
			t.Errorf("%s: %q", name, gaps)
		}
		r, err := s.Check(context.Background())
		if err != nil || !strings.Contains(strings.Join(r.Missing, " "), "deactivated") {
			t.Errorf("%s: check %+v %v", name, r.Missing, err)
		}
	}
}

func TestInactiveApplicationsAreListed(t *testing.T) {
	f := world(t)
	v := look(t, open(t, f, nil))
	if v.objects[open(t, f, nil).appID("a2")] == nil || v.who["okta:client:a2"] == nil {
		t.Error("the inactive application is missing")
	}
}
