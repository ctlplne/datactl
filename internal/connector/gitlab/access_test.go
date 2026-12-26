package gitlab

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	ac "github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
)

// role is the highest role that GitLab's documentation gives a user on a
// project, from the stand-in's state alone: the own membership, those of the
// groups around it, and what invitations bring, each capped by the invitation.
// Members of a group invited into a project include inherited ones; a group
// invited into a group brings its direct members only.
func (f *Fake) role(u int, p *FProject) int {
	of := func(list []FMember) int {
		best := 0
		for _, m := range list {
			if m.User == u && m.Expires == "" {
				best = max(best, m.Level)
			}
		}
		return best
	}
	level := of(p.Members)
	for g := f.Group(p.Group); g != nil; g = f.Group(g.Parent) {
		level = max(level, of(g.Members))
		for _, x := range g.Shares {
			level = max(level, min(of(f.Group(x.Group).Members), x.Level))
		}
	}
	for _, x := range p.Shares {
		level = max(level, min(of(f.all(f.Group(x.Group))), x.Level))
	}
	return level
}

func random(t testing.TB, rng *rand.Rand) (*Fake, []int) {
	f := NewFake(t)
	f.PageSize = 1 + rng.IntN(4)
	users := []int{1, 2, 3, 4, 5}
	level := func() int { return []int{5, 10, 15, 20, 30, 40, 50}[rng.IntN(7)] }
	some := func() (out []FMember) {
		for _, u := range users {
			if rng.IntN(4) == 0 {
				out = append(out, FMember{User: u, Level: level()})
			}
		}
		return out
	}
	f.Groups = []*FGroup{{ID: 10, Path: "acme", Members: some()}, {ID: 11, Parent: 10, Path: "a", Members: some()},
		{ID: 12, Parent: 11, Path: "b", Members: some()}, {ID: 60, Path: "partner", Members: some()}, {ID: 61, Parent: 60, Path: "inner", Members: some()}}
	for _, g := range f.Groups[:3] {
		if rng.IntN(3) == 0 {
			g.Shares = []FShare{{Group: 60 + rng.IntN(2), Level: level()}}
		}
	}
	access := func() string { return []string{"enabled", "private", "disabled", "enabled"}[rng.IntN(4)] }
	for i := range 1 + rng.IntN(3) {
		p := &FProject{ID: 100 + i, Group: 10 + rng.IntN(3), Name: "p" + strconv.Itoa(i), Visibility: []string{"private", "private", "internal", "public"}[rng.IntN(4)],
			Members: some(), Activity: march, Access: map[string]string{code: access(), issues: access(), wiki: access(), packages: access()}}
		if rng.IntN(3) == 0 {
			p.Shares = []FShare{{Group: 60 + rng.IntN(2), Level: level()}}
		}
		f.Projects = append(f.Projects, p)
	}
	return f, users
}

func agree(t *testing.T, f *Fake, users []int, v *view, removed, what string) {
	t.Helper()
	sure := map[string]int{code: 20, issues: 10, merges: 20, wiki: 20, snippets: 20, packages: 20, artifacts: 20, uploads: 20, confidential: 15}
	for _, p := range f.Projects {
		for _, feature := range features {
			object := "gitlab://" + v.host + "/project/" + strconv.Itoa(p.ID) + "/" + strings.ReplaceAll(feature, " ", "%20")
			access := p.Access[feature]
			if access == "" {
				access = "enabled"
			}
			if feature == confidential {
				access = "private"
			}
			for _, u := range users {
				role := f.role(u, p)
				certainly := access != "disabled" && role >= sure[feature]
				at := access != "disabled" && role >= 10 && (feature != confidential || role >= 15)
				// Somebody that no membership names is not in the inventory at
				// all; what is public is shown for anyone, below.
				if v.who[userID(int64(u))] == nil {
					if role >= 10 {
						t.Fatalf("%s: user %d has role %d and is not listed", what, u, role)
					}
					continue
				}
				// What anybody on the internet reads, every user reads.
				if access == "enabled" && p.Visibility == "public" && feature != confidential {
					certainly, at = true, true
				}
				got := v.state(object, userID(int64(u)), "read", removed)
				if certainly != (got == ac.Allowed) || at != (got != ac.None) {
					t.Fatalf("%s: user %d (role %d) reading %s of a %s project (%s): the product says %s, the documentation certain %t possible %t",
						what, u, role, feature, p.Visibility, access, got, certainly, at)
				}
			}
			open := access == "enabled" && p.Visibility != "private" && feature != confidential && feature != uploads
			if feature == uploads {
				open = p.Visibility != "private"
			}
			if got := v.state(object, anyone, "read", removed) == ac.Allowed; got != (open && p.Visibility == "public") {
				t.Fatalf("%s: anyone reading %s of a %s project (%s): %t", what, feature, p.Visibility, access, got)
			}
		}
	}
}

func TestEffectiveAccessMatchesTheDocumentation(t *testing.T) {
	removals := map[string]int{}
	for seed := range uint64(60) {
		f, users := random(t, rand.New(rand.NewPCG(seed, 5)))
		s := open(t, f, nil)
		v := look(t, s)
		v.host = s.set.host
		agree(t, f, users, v, "", fmt.Sprintf("seed %d", seed))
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
			t.Fatalf("seed %d: %s: %v", seed, ref, err)
		}
		if err := c.Apply(context.Background(), ref, was); err != nil {
			t.Fatalf("seed %d: %s: %v", seed, ref, err)
		}
		r, _ := parseRef(ref)
		removals[r.Op]++
		// What the plan predicts is what the instance then is. A project made
		// private keeps its members' access, which the prediction shows too.
		agree(t, f, users, v, ref, fmt.Sprintf("seed %d, prediction of %s", seed, ref))
		after := look(t, open(t, f, nil))
		after.host = s.set.host
		agree(t, f, users, after, "", fmt.Sprintf("seed %d, after %s", seed, ref))
	}
	for _, op := range []string{"member", "share", "private"} {
		if removals[op] < 4 {
			t.Errorf("too few removals: %v", removals)
			break
		}
	}
}

func TestWhatCannotBeReadIsAGapNotNobody(t *testing.T) {
	for _, c := range []struct{ suffix, want string }{
		{"/groups/11/members", "gl:group:11:30"},
		{"/groups/60/members/all", "gl:invited-all:60:20:20"},
		{"/projects/100/members", "project/100"},
		{"/projects/100/deploy_keys", "project/100"},
		{"/projects/100/deploy_tokens", "project/100"},
	} {
		f := world(t)
		f.Refuse = func(path string) int {
			if strings.HasSuffix(path, c.suffix) {
				return 403
			}
			return 0
		}
		got := gapsOf(accessFacts(t, open(t, f, nil)))
		if !slices.ContainsFunc(got, func(g string) bool { return strings.HasSuffix(g, c.want) }) {
			t.Errorf("%s refused: gaps %v", c.suffix, got)
		}
	}
}

// A field that readers depend on, taken out of an answer, must end in an error
// or a gap.
func TestAMissingFieldThatReadersDependOnIsNeverSilent(t *testing.T) {
	for _, c := range []struct{ path, field string }{
		{"/groups/acme", "id"}, {"/groups/acme", "shared_with_groups"}, {"/descendant_groups", "*.id"}, {"/groups/11", "parent_id"},
		{"/groups/10/projects", "*.id"}, {"/projects/100", "visibility"}, {"/projects/100", "shared_with_groups"}, {"/projects/100", "namespace"},
		{"/projects/100", "repository_access_level"}, {"/projects/100", "issues_access_level"}, {"/projects/100", "merge_requests_access_level"},
		{"/projects/100", "wiki_access_level"}, {"/projects/100", "snippets_access_level"}, {"/projects/100", "builds_access_level"},
		{"/projects/100", "package_registry_access_level"}, {"/projects/100", "shared_with_groups.*.group_id"}, {"/projects/100", "shared_with_groups.*.group_access_level"},
		{"/groups/10/members", "*.id"}, {"/groups/10/members", "*.access_level"}, {"/groups/10/members", "*.state"},
		{"/projects/100/members", "*.access_level"}, {"/projects/100/deploy_keys", "*.can_push"}, {"/projects/100/deploy_tokens", "*.revoked"},
		{"/projects/100/deploy_tokens", "*.scopes"},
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
			t.Errorf("%s %s: the field was never in an answer", c.path, c.field)
		} else if err == nil && silent {
			t.Errorf("%s %s: went unnoticed", c.path, c.field)
		}
	}
}
