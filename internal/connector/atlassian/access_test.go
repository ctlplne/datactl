package atlassian

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

// The two evaluators below say who reads what from the stand-in's state alone,
// as Atlassian describes it: a page is read by whoever may read its space and
// is named by every view restriction on it and above it; an issue by whoever
// may browse its project and, if it has a security level, is in that level.

func (f *Fake) inGroup(g, u string) bool { return slices.Contains(f.Groups[g], u) }

func (f *Fake) pageReader(u string, p *FPage) bool {
	for _, s := range f.Spaces {
		if s.ID != p.Space {
			continue
		}
		for _, x := range s.Perms {
			if x.Key == "read" && x.Target == "space" && (x.Type == "user" && x.Who == u || x.Type == "group" && f.inGroup(x.Who, u)) {
				return f.visible(u, p)
			}
		}
	}
	return false
}

func (f *Fake) holds(h FHolder, p *FProject, i *FIssue, u string) bool {
	switch h.Type {
	case "group":
		return f.inGroup(h.Value, u)
	case "user":
		return h.Value == u
	case "projectLead":
		return p.Lead == u
	case "reporter":
		return i != nil && i.Reporter == u
	case "assignee":
		return i != nil && i.Assignee == u
	case "userCustomField":
		return i != nil && slices.Contains(i.Custom, u)
	case "projectRole":
		return slices.ContainsFunc(p.Roles[h.Parameter], func(a string) bool {
			kind, id, _ := strings.Cut(a, ":")
			return kind == "user" && id == u || kind == "group" && f.inGroup(id, u)
		})
	case "applicationRole":
		return slices.ContainsFunc(f.Apps[h.Parameter], func(g string) bool { return f.inGroup(g, u) })
	}
	return false
}

func (f *Fake) issueReader(u string, i *FIssue) bool {
	p := f.project(i.Project)
	browses := slices.ContainsFunc(p.Browse, func(h FHolder) bool { return f.holds(h, p, i, u) })
	if !browses || i.Level == "" {
		return browses
	}
	return slices.ContainsFunc(f.Levels[i.Level], func(h FHolder) bool { return f.holds(h, p, i, u) })
}

func random(t testing.TB, rng *rand.Rand) (*Fake, []string) {
	f := NewFake(t)
	f.PageSize = 1 + rng.IntN(4)
	users := []string{scanner, remover, "u1", "u2", "u3", "u4"}
	some := func(n int) (out []string) {
		for _, u := range users {
			if rng.IntN(n) == 0 {
				out = append(out, u)
			}
		}
		return out
	}
	for _, g := range []string{"g1", "g2", "g3"} {
		f.Groups[g] = some(3)
	}
	group := func() string { return "g" + strconv.Itoa(1+rng.IntN(3)) }
	for s := range 1 + rng.IntN(2) {
		sp := &FSpace{ID: strconv.Itoa(10 + s), Key: "S" + strconv.Itoa(s)}
		for k := range 1 + rng.IntN(4) {
			p := FPerm{ID: 100*s + k + 1, Type: "group", Who: group(), Key: "read", Target: "space"}
			if rng.IntN(2) == 0 {
				p.Type, p.Who = "user", users[rng.IntN(len(users))]
			}
			sp.Perms = append(sp.Perms, p)
		}
		// Both accounts of datactl read the space.
		sp.Perms = append(sp.Perms, FPerm{100*s + 50, "user", scanner, "read", "space"}, FPerm{100*s + 51, "user", remover, "read", "space"})
		f.Spaces = append(f.Spaces, sp)
		var ids []string
		for k := range 2 + rng.IntN(4) {
			p := &FPage{ID: strconv.Itoa(1000*(s+1) + k), Space: sp.ID, Title: "page " + strconv.Itoa(k), Version: 1, Modified: march}
			if len(ids) > 0 && rng.IntN(2) == 0 {
				p.Parent = ids[rng.IntN(len(ids))]
			}
			if rng.IntN(3) == 0 {
				p.Users = append([]string{scanner, remover}, some(4)...)
				p.Users = slices.Compact(p.Users)
				if rng.IntN(2) == 0 {
					p.Groups = []string{group()}
				}
			}
			ids = append(ids, p.ID)
			f.Pages = append(f.Pages, p)
		}
	}
	holder := func() FHolder {
		switch rng.IntN(8) {
		case 0:
			return FHolder{Type: "group", Value: group()}
		case 1:
			return FHolder{Type: "user", Value: users[rng.IntN(len(users))]}
		case 2:
			return FHolder{Type: "projectRole", Parameter: "7"}
		case 3:
			return FHolder{Type: "projectLead"}
		case 4:
			return FHolder{Type: "reporter"}
		case 5:
			return FHolder{Type: "assignee"}
		case 6:
			return FHolder{Type: "userCustomField", Parameter: "customfield_10001", Value: "customfield_10001"}
		}
		return FHolder{Type: "applicationRole", Parameter: "jira-software"}
	}
	f.Apps["jira-software"] = []string{group()}
	f.Levels["1"] = []FHolder{holder(), holder()}
	for n := range 1 + rng.IntN(2) {
		p := &FProject{ID: strconv.Itoa(500 + 10*n), Key: "P" + strconv.Itoa(n), Lead: users[rng.IntN(len(users))], Browse: []FHolder{holder(), holder()},
			Roles: map[string][]string{"7": {"user:" + users[rng.IntN(len(users))], "group:" + group()}}}
		f.Projects = append(f.Projects, p)
		for k := range 1 + rng.IntN(4) {
			i := &FIssue{ID: strconv.Itoa(100*(n+1) + k), Project: p.ID, Key: p.Key + "-" + strconv.Itoa(k), Updated: march,
				Reporter: users[rng.IntN(len(users))], Assignee: users[rng.IntN(len(users))], Custom: some(5)}
			if rng.IntN(3) == 0 {
				i.Level = "1"
			}
			if rng.IntN(3) == 0 {
				v := FVisibility{Type: "group", ID: group(), Name: "a group", Text: "for few"}
				if rng.IntN(2) == 0 {
					v = FVisibility{Type: "role", ID: "7", Name: "role 7", Text: "for the role"}
				}
				i.Restricted = []FVisibility{v}
			}
			if rng.IntN(3) == 0 {
				i.Files = map[string]string{"f" + i.ID: "x"}
			}
			f.Issues = append(f.Issues, i)
		}
	}
	return f, users
}

// compared counts what the comparisons found readable.
var compared = map[string]int{}

func agree(t *testing.T, f *Fake, users []string, v *view, removed ids.UUID, kind, what string) {
	t.Helper()
	for _, u := range users {
		if kind == Confluence {
			for _, p := range f.Pages {
				object := "confluence://" + cloud + "/page/" + p.ID
				if !f.visible(scanner, p) {
					continue
				}
				if got, want := v.reads(object, userID(u), removed), f.pageReader(u, p); got != want {
					t.Fatalf("%s: %s reading page %s: the product says %t, the documentation %t", what, u, p.ID, got, want)
				}
			}
			continue
		}
		for _, i := range f.Issues {
			for _, c := range i.Restricted {
				object := "jira://" + cloud + "/restricted/" + i.ID + "/" + url.PathEscape(c.Type+":"+c.ID)
				audience := c.Type == "group" && f.inGroup(c.ID, u) || c.Type == "role" && f.holds(FHolder{Type: "projectRole", Parameter: c.ID}, f.project(i.Project), i, u)
				if got, want := v.reads(object, userID(u), removed), f.issueReader(u, i) && audience; got != want {
					t.Fatalf("%s: %s reading a comment for %s %s of %s: the product says %t, the documentation %t", what, u, c.Type, c.ID, i.Key, got, want)
				}
				compared["restricted comment"] += map[bool]int{true: 1}[v.reads(object, userID(u), removed)]
			}
			objects := []string{"jira://" + cloud + "/issue/" + i.ID}
			for a := range i.Files {
				objects = append(objects, "jira://"+cloud+"/attachment/"+a)
			}
			for _, object := range objects {
				if got, want := v.reads(object, userID(u), removed), f.issueReader(u, i); got != want {
					t.Fatalf("%s: %s reading %s of %s: the product says %t, the documentation %t", what, u, object, i.Key, got, want)
				}
			}
		}
	}
}

func TestEffectiveReadersMatchTheDocumentation(t *testing.T) {
	removals := map[string]int{}
	for seed := range uint64(60) {
		f, users := random(t, rand.New(rand.NewPCG(seed, 9)))
		v := look(t, session(t, f, NewJira(), nil), Jira)
		agree(t, f, users, v, ids.Nil, Jira, fmt.Sprintf("jira seed %d", seed))
		v = look(t, session(t, f, NewConfluence(), nil), Confluence)
		agree(t, f, users, v, ids.Nil, Confluence, fmt.Sprintf("confluence seed %d", seed))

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
		// What the plan predicts is what the site then is, as far as the
		// scanning account can still see it.
		agree(t, f, users, v, v.refs[ref], Confluence, fmt.Sprintf("seed %d, prediction of %s", seed, ref))
	}
	if compared["restricted comment"] < 20 {
		t.Errorf("too few readers of restricted comments to say anything: %v", compared)
	}
	if removals["restriction"] < 8 || removals["space"] < 8 {
		t.Fatalf("too few removals: %v", removals)
	}
}

func TestWhatCannotBeReadIsAGapNotNobody(t *testing.T) {
	f := world(t)
	s := session(t, f, NewConfluence(), nil)
	discovered(t, s, "")
	f.Refuse = func(path string) int {
		if strings.HasSuffix(path, "/permissions") || strings.Contains(path, "/group/hr/") || strings.Contains(path, "/content/100/restriction") {
			return 403
		}
		return 0
	}
	got := gapsOf(accessFacts(t, session(t, f, NewConfluence(), nil)))
	want := []string{groupID("hr"), "confluence://" + cloud + "/page/100", "confluence://" + cloud + "/space/10"}
	if !slices.Equal(got, want) {
		t.Errorf("confluence gaps %v", got)
	}
	f.Refuse = func(path string) int {
		if strings.Contains(path, "permissionscheme") {
			return 403
		}
		return 0
	}
	if got := gapsOf(accessFacts(t, session(t, f, NewJira(), nil))); !slices.Equal(got, []string{"jira://" + cloud + "/project/500"}) {
		t.Errorf("jira gaps %v", got)
	}
	f.Refuse = func(path string) int {
		if strings.HasSuffix(path, "/role/10002") || strings.HasSuffix(path, "/level/member") {
			return 403
		}
		return 0
	}
	got = gapsOf(accessFacts(t, session(t, f, NewJira(), nil)))
	if !slices.Equal(got, []string{"atl:role:500:10002", "jira://" + cloud + "/issue/2"}) {
		t.Errorf("jira gaps %v", got)
	}
}

func TestAChangedIssueHasItsSecurityLevelReadAgain(t *testing.T) {
	f := world(t)
	f.Issues[0].Level, f.Issues[0].Assignee = "900", "alice"
	s := session(t, f, NewJira(), nil)
	var members []string
	err := s.(connector.ObjectAccessReader).ReadObjectAccess(context.Background(), []connector.Ref{{ID: "jira://" + cloud + "/issue/1"}}, func(a connector.AccessFact) error {
		if g := a.Grant; g != nil && g.Native == "security level 900" {
			members = append(members, g.Principal)
		}
		return nil
	})
	slices.Sort(members)
	if err != nil || !slices.Equal(members, []string{groupID("hr"), userID("alice")}) {
		t.Fatalf("%v %v", members, err)
	}
}
