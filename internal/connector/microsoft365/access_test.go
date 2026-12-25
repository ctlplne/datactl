package microsoft365

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	ac "github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

// view is what the product makes of the facts: the graph and the evaluator of
// internal/access, built as they would be from the inventory.
type view struct {
	graph   *ac.Graph
	who     map[string]*ac.Principal
	edges   []*ac.Edge
	objects map[string]*ac.Object // by provider ID
	grants  []*ac.Grant
	refs    map[string]*ac.Edge // removable memberships by change reference
}

func look(t testing.TB, s *session) *view {
	t.Helper()
	v := &view{who: map[string]*ac.Principal{}, objects: map[string]*ac.Object{}, refs: map[string]*ac.Edge{}}
	l := discovered(t, s, connector.Scope{}, "")
	for _, o := range l.objects {
		v.objects[o.Ref.ID] = &ac.Object{ID: ids.New(), Kind: o.Kind, Name: o.Name, Path: o.Ref.Path}
	}
	for _, o := range l.objects {
		x := v.objects[o.Ref.ID]
		for p, depth := o.Parent, 0; p != "" && depth < 20; depth++ {
			up, ok := v.objects[p]
			if !ok {
				t.Fatalf("%s has a parent that was not listed: %s", o.Ref.ID, p)
			}
			x.Within = append(x.Within, up)
			i := slices.IndexFunc(l.objects, func(o connector.Object) bool { return o.Ref.ID == p })
			p = l.objects[i].Parent
		}
	}
	var list []*ac.Principal
	for _, f := range access(t, s) {
		switch {
		case f.Principal != nil:
			p := f.Principal
			x := &ac.Principal{ID: ids.New(), ProviderID: p.Ref.ID, Kind: p.Kind, Name: p.Name, Attributes: p.Attributes, Enabled: p.Enabled}
			v.who[p.Ref.ID] = x
			list = append(list, x)
		case f.Membership != nil:
			m := f.Membership
			if v.who[m.Member] == nil || v.who[m.Group] == nil {
				t.Fatalf("a membership names somebody who was not emitted first: %+v", m)
			}
			e := &ac.Edge{ID: ids.New(), Member: v.who[m.Member].ID, Group: v.who[m.Group].ID, Inherits: m.Inherits, Condition: m.Condition, ExpiresAt: m.ExpiresAt, ChangeRef: m.ChangeRef}
			v.edges = append(v.edges, e)
			if m.ChangeRef != "" {
				v.refs[m.ChangeRef] = e
			}
		case f.Grant != nil:
			g := f.Grant
			if v.objects[g.Resource] == nil || v.who[g.Principal] == nil {
				t.Fatalf("a grant names something that was not emitted: %+v", g)
			}
			v.grants = append(v.grants, &ac.Grant{ID: ids.New(), Object: v.objects[g.Resource].ID, Principal: v.who[g.Principal].ID, Actions: g.Actions,
				Native: g.Native, Condition: g.Condition, ExpiresAt: g.ExpiresAt, Attributes: g.Attributes})
		}
	}
	v.graph = ac.NewGraph(ids.New(), Kind, time.Now(), list, v.edges)
	return v
}

func (v *view) state(g *ac.Graph, object, principal, action string) ac.State {
	o, p := v.objects[object], v.who[principal]
	if o == nil || p == nil {
		return ac.None
	}
	var on []*ac.Grant
	for _, x := range v.grants {
		if x.Object == o.ID || slices.ContainsFunc(o.Within, func(w *ac.Object) bool { return w.ID == x.Object }) {
			on = append(on, x)
		}
	}
	return ac.NewEvaluator(g, o, action, on).For(p).State
}

// documentedAnswer is what Microsoft's documentation says about who can read or
// write an item, computed from the tenant of the stand-in and from nothing of
// the connector:
//   - a permission is for its users, for the members of its groups, nested
//     ones included, or for the audience of its link; it ends at its expiry;
//   - "Everyone except external users" leaves guests out, "Everyone" does not;
//   - a link for the organisation or with a password is not enough by itself:
//     somebody has to have it;
//   - a link for anyone is for whoever has it, which is not a list of accounts;
//   - a role of read lets read, write also lets write.
func documentedAnswer(f *Fake, d *FDrive, it *FItem, u *FUser, action string) ac.State {
	var in func(group, id string, seen map[string]bool) bool
	in = func(group, id string, seen map[string]bool) bool {
		g := f.group(group)
		if g == nil || seen[group] || g.Denied || g.Hidden {
			return false
		}
		seen[group] = true
		for _, m := range g.Members {
			if m == id || in(m, id, seen) {
				return true
			}
		}
		return false
	}
	best := ac.None
	for _, p := range d.Effective(it) {
		if !p.Expires.IsZero() && p.Expires.Before(time.Now()) || p.Link == "existingAccess" {
			continue
		}
		if action == "write" && !slices.Contains(p.Roles, "write") && !slices.Contains(p.Roles, "owner") {
			continue
		}
		holds, conditional := false, p.Password
		switch {
		case u == nil: // anyone who has the link, signed in to nothing
			holds = p.Link == "anonymous"
		case p.Link == "anonymous":
		case p.Link == "organization":
			holds, conditional = true, true
		default:
			holds = slices.Contains(p.Users, u.ID) || slices.ContainsFunc(p.Groups, func(g string) bool { return in(g, u.ID, map[string]bool{}) })
			for _, c := range p.Claims {
				holds = holds || c == "c:0(.s|true" || !u.Guest
			}
		}
		switch {
		case holds && !conditional:
			return ac.Allowed
		case holds:
			best = ac.Possible
		}
	}
	return best
}

// random builds a tenant with nested groups, guests, unique permissions deep in
// the tree and every kind of permission.
func random(t testing.TB, rng *rand.Rand) *Fake {
	f := NewFake(t)
	f.PageSize = 1 + rng.IntN(5)
	var users []string
	for i := range 3 + rng.IntN(4) {
		u := &FUser{ID: fmt.Sprintf("11111111-0000-4000-8000-%012d", i), UPN: fmt.Sprintf("u%d@contoso.example", i), Guest: rng.IntN(4) == 0}
		f.Users = append(f.Users, u)
		users = append(users, u.ID)
	}
	var groups []string
	for i := range 1 + rng.IntN(4) {
		groups = append(groups, fmt.Sprintf("22222222-0000-4000-8000-%012d", i))
	}
	for _, id := range groups {
		g := &FGroup{ID: id, Denied: rng.IntN(12) == 0}
		for range rng.IntN(3) {
			g.Members = append(g.Members, users[rng.IntN(len(users))])
		}
		if rng.IntN(2) == 0 {
			g.Members = append(g.Members, groups[rng.IntN(len(groups))])
		}
		slices.Sort(g.Members)
		g.Members = slices.Compact(g.Members)
		f.Groups = append(f.Groups, g)
	}
	n := 0
	permission := func() *FPerm {
		n++
		p := &FPerm{ID: "p" + strconv.Itoa(n), Roles: []string{[]string{"read", "write"}[rng.IntN(2)]}}
		some := func(from []string) []string { return []string{from[rng.IntN(len(from))]} }
		switch rng.IntN(9) {
		case 0:
			p.Users = some(users)
		case 1:
			p.Groups = some(groups)
		case 2:
			p.Claims = []string{[]string{"c:0(.s|true", "c:0-.f|rolemanager|spo-grid-all-users/" + Tenant}[rng.IntN(2)]}
		case 3:
			p.Link, p.LinkType = "anonymous", "view"
		case 4:
			p.Link, p.LinkType = "organization", "view"
		case 5:
			p.Link, p.LinkType, p.Users, p.Groups = "users", "edit", some(users), some(groups)
			p.Roles = []string{"write"}
		case 6:
			p.Link, p.LinkType = "existingAccess", "view"
		case 7:
			p.Sites = []string{"5"}
		case 8:
			p.Users, p.Expires = some(users), time.Now().Add(time.Duration(rng.IntN(2)*2-1)*24*time.Hour).Truncate(time.Second)
		}
		if p.Link != "" && rng.IntN(5) == 0 {
			p.Password = true
		}
		return p
	}
	root := &FItem{ID: "root", Name: "root", Folder: true, Version: 1, Perms: []*FPerm{permission(), permission()}}
	d := &FDrive{ID: "b!r", Name: "Documents", Items: []*FItem{root}}
	folders := []*FItem{root}
	for i := range 4 + rng.IntN(8) {
		parent := folders[rng.IntN(len(folders))]
		it := file("i"+strconv.Itoa(i), "n"+strconv.Itoa(i), parent.ID, "text")
		if rng.IntN(2) == 0 {
			it.Folder = true
		}
		if rng.IntN(3) == 0 {
			// Unique permissions: copies of some of the folder's, and new ones.
			it.Perms = []*FPerm{permission()}
			for _, p := range d.Effective(parent) {
				if rng.IntN(2) == 0 {
					it.Perms = append(it.Perms, p)
				}
			}
		}
		d.Items = append(d.Items, it)
		if it.Folder {
			folders = append(folders, it)
		}
	}
	f.Sites = []*FSite{{ID: siteA, Name: "R", Drives: []*FDrive{d}}}
	return f
}

// agree compares the product's answer with the documented one for every
// account, every item and reading and writing.
func agree(t *testing.T, f *Fake, v *view, g *ac.Graph, s *session, what string) {
	t.Helper()
	d := f.Sites[0].Drives[0]
	for _, it := range d.Items {
		object := s.id("item", siteA, d.ID, it.ID)
		if it == d.Items[0] {
			object = s.id("drive", siteA, d.ID)
		}
		for _, u := range append([]*FUser{nil}, f.Users...) {
			principal := whoAnonymous
			if u != nil {
				principal = "m365:user:" + u.ID
			}
			for _, action := range []string{"read", "write"} {
				want, got := documentedAnswer(f, d, it, u, action), v.state(g, object, principal, action)
				if want != got {
					t.Fatalf("%s: %s can %s %s: the product says %s, the documentation %s; permissions %s", what, principal, action, it.ID, got, want, sprint(d.Effective(it)))
				}
			}
		}
	}
}

func TestEffectiveReadersMatchTheDocumentation(t *testing.T) {
	removed := 0
	for seed := range uint64(60) {
		f := random(t, rand.New(rand.NewPCG(seed, 7)))
		s := open(t, f, nil)
		v := look(t, s)
		agree(t, f, v, v.graph, s, fmt.Sprintf("seed %d", seed))
		// What a plan predicts for a removal is what happens.
		c, err := New().(connector.ChangeOpener).OpenChanger(context.Background(), f.Config(t, map[string]string{"change_user": ChangeApp}))
		if err != nil {
			t.Fatal(err)
		}
		var refs []string
		for r := range v.refs {
			refs = append(refs, r)
		}
		slices.Sort(refs)
		if len(refs) == 0 {
			continue
		}
		ref := refs[int(seed)%len(refs)]
		now, err := c.Inspect(context.Background(), ref)
		if err != nil {
			t.Fatalf("seed %d: a removal that was offered is refused: %v", seed, err)
		}
		predicted := v.graph.Without(v.refs[ref].ID)
		if err := c.Apply(context.Background(), ref, now); err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		removed++
		agree(t, f, v, predicted, s, fmt.Sprintf("seed %d, prediction of removing %s", seed, ref))
		after := look(t, s)
		agree(t, f, after, after.graph, s, fmt.Sprintf("seed %d, after removing %s", seed, ref))
		_ = c.Close()
	}
	if removed < 20 {
		t.Fatalf("only %d removals were tried", removed)
	}
}

func TestWhoIsNamedAndWhy(t *testing.T) {
	f := world(t)
	s := open(t, f, everything)
	v := look(t, s)
	o := func(path string) string {
		for id, x := range v.objects {
			if x.Path == path {
				return id
			}
		}
		t.Fatalf("no object %s", path)
		return ""
	}
	user := func(id string) string { return "m365:user:" + id }
	expect := func(path, principal, action string, want ac.State) {
		t.Helper()
		if got := v.state(v.graph, o(path), principal, action); got != want {
			t.Errorf("%s on %s by %s: %s, want %s", action, path, principal, got, want)
		}
	}
	expect("sites/Finance/Documents/HR/pay.txt", user(alice), "write", ac.Allowed)
	expect("sites/Finance/Documents/HR/pay.txt", user(bob), "read", ac.None) // unique permissions
	expect("sites/Finance/Documents/plan.txt", user(carol), "read", ac.Allowed)
	expect("sites/Finance/Documents/plan.txt", user(gina), "read", ac.Allowed) // nested group, cycle and all
	expect("sites/Finance/Documents/plan.txt", "m365:sitegroup:"+siteA+":3", "admin", ac.Allowed)
	expect("sites/Finance/Documents/Public/flyer.txt", whoAnonymous, "read", ac.Allowed)
	expect("teams/Staff/General/messages/20260203T040506Z-100.html", user(bob), "read", ac.Allowed)
	expect("teams/Staff/Deals", user(bob), "read", ac.None)
	expect("teams/Staff/Deals", "m365:user:33333333-0000-4000-8000-000000000001", "read", ac.Allowed)
	expect("mail/alice@contoso.example/Inbox/20260304T050607Z.eml", user(alice), "read", ac.Allowed)
	expect("mail/alice@contoso.example/Inbox/20260304T050607Z.eml", user(bob), "read", ac.None)
	if p := v.who["m365:user:33333333-0000-4000-8000-000000000001"]; !p.Outside() {
		t.Error("a member of another organisation is not outside")
	}
	if !v.who[user(gina)].Outside() || v.who[user(bob)].Outside() {
		t.Error("guests are outside and members are not")
	}
	if !v.who["m365:sitegroup:"+siteA+":3"].Opaque() {
		t.Error("a site group must have unknown members")
	}
	// Removable: the direct grant on HR and the anonymous link on Public.
	// Not removable: the site group, what is on the root, and what a folder
	// passes on.
	var refs []string
	for r := range v.refs {
		x, err := parseRef(r)
		if err != nil {
			t.Fatal(err)
		}
		if x.Drive == "b!driveA" {
			refs = append(refs, x.Item+" "+x.Link+strings.Join(x.To, ","))
		}
	}
	slices.Sort(refs)
	if want := []string{"hr user:" + alice, "pub p-anyone"}; !slices.Equal(refs, want) {
		t.Errorf("removable: %v", refs)
	}
}

func TestWhatCannotBeReadIsUnknownNotNobody(t *testing.T) {
	f := world(t)
	f.Groups[1].Denied = true
	f.Sites[0].Drives[0].Item("plan").Perms = []*FPerm{} // the answer lists nothing
	f.Groups = append(f.Groups, &FGroup{ID: "22222222-0000-4000-8000-000000000009", Hidden: true, Members: []string{bob}})
	f.Sites[0].Drives[0].Item("pay").Perms = []*FPerm{{ID: "h", Roles: []string{"read"}, Groups: []string{"22222222-0000-4000-8000-000000000009"}},
		{ID: "n", Roles: []string{"read"}}}
	s := open(t, f, nil)
	v := look(t, s)
	for _, id := range []string{"m365:group:" + inner, "m365:group:22222222-0000-4000-8000-000000000009", "m365:unknown:item", "m365:unnamed:n"} {
		if p := v.who[id]; p == nil || !p.Opaque() {
			t.Errorf("%s does not have unknown members", id)
		}
	}
	gaps := gapsOf(t, s)
	for _, want := range []string{"group m365:group:" + inner, "group m365:group:22222222-0000-4000-8000-000000000009",
		"object " + s.id("item", siteA, "b!driveA", "plan"), "object " + s.id("site", siteB)} {
		if !slices.Contains(gaps, want) {
			t.Errorf("no gap %s in %q", want, gaps)
		}
	}
	v = look(t, open(t, f, map[string]string{"max_permission_reads": "1"}))
	if p := v.who["m365:unknown:unread"]; p == nil || !p.Opaque() {
		t.Error("items past the bound look as if nobody could read them")
	}
}

// Whatever the scope leaves out, no permission names an object that the listing
// did not report: the inventory would count it as a gap.
func TestPermissionsStayWithinWhatIsListed(t *testing.T) {
	f := world(t)
	s := open(t, f, everything)
	for _, scope := range []connector.Scope{
		{Exclude: []string{"sites/Finance/Documents/HR/**"}},
		{Exclude: []string{"sites/Finance/Documents/HR", "teams/Staff/Deals/**"}},
		{Include: []string{"sites/Finance/Documents/Public/**"}},
		{Include: []string{"teams/Staff/General/**", "mail/alice@contoso.example/Inbox/**"}},
		{Include: []string{"onedrive/**"}},
	} {
		listed := map[string]bool{}
		for _, o := range discovered(t, s, scope, "").objects {
			listed[o.Ref.ID] = true
		}
		grants := 0
		err := s.ReadAccess(context.Background(), scope, func(a connector.AccessFact) error {
			if a.Grant != nil {
				grants++
				if !listed[a.Grant.Resource] {
					t.Errorf("%+v: a grant on %s, which is not listed", scope, a.Grant.Resource)
				}
			}
			return nil
		})
		if err != nil && !errors.Is(err, connector.ErrIncomplete) || grants == 0 {
			t.Fatalf("%+v: %d grants, %v", scope, grants, err)
		}
	}
}
