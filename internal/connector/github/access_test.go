package github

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

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

var rank = map[string]int{"": 0, "none": 0, "pull": 1, "read": 1, "triage": 1, "push": 2, "write": 2, "maintain": 2, "admin": 3}

// documented says what GitHub lets a person do with a repository, from the
// stand-in's state alone: the highest of what ownership, the base permission of
// members, teams (a child team has its parent's repositories), collaboration
// and visibility give. Outside collaborators have no base permission.
func documented(f *Fake, login string, x *FRepo) int {
	level := 0
	raise := func(v string) { level = max(level, rank[v]) }
	member := slices.Contains(f.Members, login)
	if slices.Contains(f.Owners, login) {
		raise("admin")
	}
	if member {
		raise(f.Base)
		if x.Visibility == "internal" {
			raise("pull")
		}
	}
	if x.Visibility == "public" {
		raise("pull")
	}
	for slug, permission := range x.Teams {
		if slices.Contains(f.teamMembers(slug), login) {
			raise(permission)
		}
	}
	raise(x.Collaborators[login])
	return level
}

func random(t testing.TB, rng *rand.Rand) *Fake {
	f := NewFake(t)
	f.PageSize = 1 + rng.IntN(4)
	f.Base = []string{"none", "read", "write", "admin"}[rng.IntN(4)]
	for i := range 3 + rng.IntN(5) {
		login := "u" + strconv.Itoa(i)
		f.Users = append(f.Users, FUser{ID: int64(10 + i), Login: login})
		switch rng.IntN(4) {
		case 0: // outside
		case 1:
			f.Owners, f.Members = append(f.Owners, login), append(f.Members, login)
		default:
			f.Members = append(f.Members, login)
		}
	}
	level := func() string { return []string{"pull", "triage", "push", "maintain", "admin"}[rng.IntN(5)] }
	for i := range 1 + rng.IntN(4) {
		team := &FTeam{ID: int64(50 + i), Slug: "t" + strconv.Itoa(i)}
		if i > 0 && rng.IntN(2) == 0 {
			team.Parent = "t" + strconv.Itoa(rng.IntN(i))
		}
		for _, m := range f.Members {
			if rng.IntN(3) == 0 {
				team.Members = append(team.Members, m)
			}
		}
		f.Teams = append(f.Teams, team)
	}
	for i := range 1 + rng.IntN(4) {
		x := &FRepo{ID: int64(100 + i), Name: "r" + strconv.Itoa(i), Visibility: []string{"public", "private", "private", "internal"}[rng.IntN(4)], Pushed: march,
			Teams: map[string]string{}, Collaborators: map[string]string{}, Branches: map[string]map[string]string{"main": {"f": "x"}}}
		for _, team := range f.Teams {
			if rng.IntN(3) == 0 {
				x.Teams[team.Slug] = level()
			}
		}
		for _, u := range f.Users {
			if rng.IntN(4) == 0 {
				x.Collaborators[u.Login] = level()
			}
		}
		if rng.IntN(3) == 0 {
			x.Keys = []FKey{{ID: int64(400 + i), Title: "k", Key: "ssh-ed25519 K" + strconv.Itoa(i), ReadOnly: rng.IntN(2) == 0}}
		}
		f.Repos = append(f.Repos, x)
	}
	return f
}

func agree(t *testing.T, f *Fake, v *view, s *session, removed ids.UUID, what string) {
	t.Helper()
	for _, x := range f.Repos {
		object := s.id("repo", strconv.FormatInt(x.ID, 10))
		for _, u := range f.Users {
			want := documented(f, u.Login, x)
			for action, needs := range map[string]int{"read": 1, "write": 2, "admin": 3} {
				got := v.can(object, userID(u.ID), action, removed)
				// A public repository is read by anyone, whom the product lists
				// as such and not account by account.
				if action == "read" && x.Visibility == "public" && !got {
					got = v.can(object, anyone, "read", removed)
				}
				if got != (want >= needs) {
					t.Fatalf("%s: %s %s on %s (%s): the product says %t, the documentation %t", what, u.Login, action, x.Name, x.Visibility, got, want >= needs)
				}
			}
		}
		for _, k := range x.Keys {
			key := "gh:key:" + strconv.FormatInt(k.ID, 10)
			if !v.can(object, key, "read", removed) || v.can(object, key, "write", removed) == k.ReadOnly {
				t.Fatalf("%s: deploy key of %s", what, x.Name)
			}
		}
		if got := v.can(object, anyone, "read", removed); got != (x.Visibility == "public") {
			t.Fatalf("%s: anyone reads %s: %t", what, x.Name, got)
		}
	}
}

func TestEffectiveAccessMatchesTheDocumentation(t *testing.T) {
	removals := map[string]int{}
	for seed := range uint64(60) {
		f := random(t, rand.New(rand.NewPCG(seed, 11)))
		s := open(t, f, nil)
		v := look(t, s)
		agree(t, f, v, s, ids.Nil, fmt.Sprintf("seed %d", seed))
		refs := slices.Sorted(maps.Keys(v.refs))
		if len(refs) == 0 {
			continue
		}
		ref := refs[int(seed*5)%len(refs)]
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
		r, _ := s.parseRef(ref)
		removals[r.Op]++
		// What the plan predicts is what the organisation then is. A repository
		// made private is judged as private.
		if r.Op != "private" {
			agree(t, f, v, s, v.refs[ref], fmt.Sprintf("seed %d, prediction of %s", seed, ref))
		}
		after := open(t, f, nil)
		agree(t, f, look(t, after), after, ids.Nil, fmt.Sprintf("seed %d, after %s", seed, ref))
	}
	for _, op := range []string{"team", "collaborator", "key", "private"} {
		if removals[op] < 4 {
			t.Errorf("too few removals: %v", removals)
			break
		}
	}
}

func TestWhatCannotBeReadIsAGapNotNobody(t *testing.T) {
	for _, c := range []struct{ suffix, want string }{
		{"/teams/core/members", "gh:team:50"},
		{"/payments/teams", "repo/100"},
		{"/payments/collaborators", "repo/100"},
		{"/payments/keys", "repo/100"},
		{"/orgs/acme/members", "gh:org:members"},
		{"/orgs/acme/teams", "org/acme"},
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

// A field that readers depend on, taken out of an answer, must end in an error,
// a gap or an object shown as not read.
func TestAMissingFieldThatReadersDependOnIsNeverSilent(t *testing.T) {
	for _, c := range []struct{ path, field string }{
		{"/installation/repositories", "repositories"},
		{"/installation/repositories", "repositories.*.visibility"},
		{"/installation/repositories", "repositories.*.id"},
		{"/installation/repositories", "repositories.*.full_name"},
		{"/orgs/acme", "default_repository_permission"},
		{"/orgs/acme/members", "*.id"},
		{"/orgs/acme/members", "*.login"},
		{"/orgs/acme/teams", "*.id"},
		{"/orgs/acme/teams", "*.slug"},
		{"/teams/core/members", "*.id"},
		{"/payments/teams", "*.permissions"},
		{"/payments/teams", "*.slug"},
		{"/payments/collaborators", "*.permissions"},
		{"/payments/collaborators", "*.id"},
		{"/payments/keys", "*.id"},
		{"/payments/keys", "*.read_only"},
		{"/orgs/acme/installations", "installations"},
		{"/orgs/acme/installations", "installations.*.permissions"},
		{"/orgs/acme/installations", "installations.*.repository_selection"},
	} {
		f := world(t)
		dropped := 0
		f.Drop = func(path, _ string) string {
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
