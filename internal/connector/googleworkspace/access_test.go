package googleworkspace

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

type collected struct {
	principals  map[string]connector.Principal
	memberships []connector.Membership
	grants      []connector.Grant
	gaps        []connector.Gap
}

// gap finds the reason given for an object or a group, or "".
func (c collected) gap(id string) string {
	for _, g := range c.gaps {
		if g.Object == id || g.Group == id {
			return g.Reason
		}
	}
	return ""
}

func readFacts(t *testing.T, s *session) (collected, error) {
	t.Helper()
	c := collected{principals: map[string]connector.Principal{}}
	err := s.ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error {
		switch {
		case a.Principal != nil:
			if _, dup := c.principals[a.Principal.Ref.ID]; dup {
				t.Errorf("principal %s reported twice", a.Principal.Ref.ID)
			}
			c.principals[a.Principal.Ref.ID] = *a.Principal
		case a.Membership != nil:
			c.memberships = append(c.memberships, *a.Membership)
		case a.Gap != nil:
			if a.Gap.Group != "" {
				if _, known := c.principals[a.Gap.Group]; !known {
					t.Errorf("a gap before its group %s", a.Gap.Group)
				}
			}
			c.gaps = append(c.gaps, *a.Gap)
		default:
			c.grants = append(c.grants, *a.Grant)
		}
		return nil
	})
	for _, m := range c.memberships {
		for _, id := range []string{m.Member, m.Group} {
			if _, ok := c.principals[id]; !ok {
				t.Errorf("membership names %s, which was not reported", id)
			}
		}
	}
	for _, g := range c.grants {
		if _, ok := c.principals[g.Principal]; !ok {
			t.Errorf("grant names %s, which was not reported", g.Principal)
		}
	}
	return c, err
}

// evaluate asks the product's evaluator whether a principal can read an item.
func evaluate(c collected, item, who string) bool {
	uid := map[string]ids.UUID{}
	var ps []*access.Principal
	for id, p := range c.principals {
		uid[id] = ids.New()
		ps = append(ps, &access.Principal{ID: uid[id], ProviderID: id, Kind: p.Kind, Name: p.Name, Enabled: p.Enabled, Attributes: p.Attributes})
	}
	var es []*access.Edge
	for _, m := range c.memberships {
		es = append(es, &access.Edge{ID: ids.New(), Member: uid[m.Member], Group: uid[m.Group], Inherits: true})
	}
	o := &access.Object{ID: ids.New(), Kind: "file", Attributes: map[string]string{}}
	var gs []*access.Grant
	for _, g := range c.grants {
		if g.Resource == item {
			gs = append(gs, &access.Grant{ID: ids.New(), Object: o.ID, Principal: uid[g.Principal], Actions: g.Actions, Condition: g.Condition, ExpiresAt: g.ExpiresAt, Attributes: g.Attributes})
		}
	}
	graph := access.NewGraph(ids.New(), Kind, time.Now(), ps, es)
	for _, p := range ps {
		if p.ProviderID == who {
			return access.NewEvaluator(graph, o, "read", gs).For(p).State == access.Allowed
		}
	}
	return false
}

// The evaluator of the product must agree with a second, much simpler one that
// works from the stand-in's own data: does any permission of the file name the
// person, directly, through groups, by domain or because it names anyone.
func TestAccessAgreesWithAnIndependentEvaluator(t *testing.T) {
	f := estate(t)
	f.files["f2"].perms = append(f.files["f2"].perms, grantee("group", "leads@example.test", "reader"))
	f.files["f4"].perms = append(f.files["f4"].perms, permission{ID: "exp", Type: "user", Role: "reader", EmailAddress: "ana@example.test", ExpirationTime: "2020-01-01T00:00:00Z"})
	s := open(t, f, map[string]string{"exclude_users": "eve@example.test"})
	c, err := readFacts(t, s)
	if err != nil {
		t.Fatal(err)
	}
	independent := func(x *gFile, email string) bool {
		if f.users[email] != nil && f.users[email].Suspended {
			return false
		}
		return slices.ContainsFunc(x.perms, func(p permission) bool {
			if e := parseTime(p.ExpirationTime); !e.IsZero() && e.Before(time.Now()) {
				return false
			}
			if p.Type == "anyone" {
				return true
			}
			return f.names(email, p)
		})
	}
	n, yes := 0, 0
	for id, x := range f.files {
		if id == "f9" {
			continue // owned by a person outside the scope: not listed
		}
		for _, email := range []string{admin, "ana@example.test", "ben@example.test", "eve@example.test", "partner@other.test"} {
			principal := userID(email)
			if _, ok := c.principals[principal]; !ok {
				t.Fatalf("no principal %s", principal)
			}
			want, got := independent(x, email), evaluate(c, "gws://C0test/file/"+id, principal)
			n++
			if want {
				yes++
			}
			if want != got {
				t.Errorf("%s reading %s: the evaluator says %v, the data says %v", email, x.name, got, want)
			}
		}
	}
	if n < 30 || yes < 8 || yes == n {
		t.Fatalf("the comparison proves little: %d questions, %d yes", n, yes)
	}
}

func TestReadersOwnersLinksDomainsAndOutsiders(t *testing.T) {
	f := estate(t)
	f.files["f2"].perms = append(f.files["f2"].perms, grantee("domain", "other.test", "reader"), grantee("domain", "abc123"+audienceDomain, "reader"),
		permission{ID: "disc", Type: "anyone", Role: "reader", AllowFileDiscovery: true}, grantee("group", "secret@example.test", "reader"),
		permission{ID: "gone", Type: "user", Role: "reader", EmailAddress: "left@example.test", Deleted: true})
	f.groups["all@example.test"] = []dirMember{{Type: "CUSTOMER", ID: "C0test"}}
	s := open(t, f, map[string]string{"mail": MailMetadata, "exclude_users": "eve@example.test"})
	c, err := readFacts(t, s)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][3]string{ // kind, members, outside
		"gws:user:ana@example.test":      {"user", "", ""},
		"gws:user:partner@other.test":    {"external", "", "true"},
		"gws:group:finance@example.test": {"group", "", ""},
		"gws:group:vendors@other.test":   {"group", "unknown", "true"},
		"gws:group:secret@example.test":  {"group", "unknown", ""},
		"gws:domain:example.test":        {"group", "", ""},
		"gws:domain:other.test":          {"group", "unknown", "true"},
		"gws:audience:abc123":            {"group", "unknown", ""},
		"gws:anyone:link":                {"anonymous", "", "true"},
		"gws:anyone:discoverable":        {"anonymous", "", "true"},
	}
	for id, w := range want {
		p, ok := c.principals[id]
		if !ok {
			t.Errorf("%s missing", id)
			continue
		}
		if got := [3]string{p.Kind, p.Attributes["members"], p.Attributes["outside"]}; got != w {
			t.Errorf("%s: %v, want %v", id, got, w)
		}
	}
	if p := c.principals["gws:user:eve@example.test"]; p.Enabled == nil || *p.Enabled {
		t.Fatal("suspended is not disabled")
	}
	if p := c.principals["gws:user:left@example.test"]; p.Enabled == nil || *p.Enabled {
		t.Fatalf("a deleted account: %+v", p)
	}
	member := func(m, g string) bool {
		return slices.ContainsFunc(c.memberships, func(x connector.Membership) bool { return x.Member == m && x.Group == g })
	}
	if !member("gws:group:leads@example.test", "gws:group:finance@example.test") || !member("gws:user:ana@example.test", "gws:customer:C0test") ||
		!member("gws:customer:C0test", "gws:group:all@example.test") || !member("gws:user:ben@example.test", "gws:domain:example.test") {
		t.Fatalf("memberships: %+v", c.memberships)
	}
	grant := func(resource, who string) *connector.Grant {
		for i := range c.grants {
			if c.grants[i].Resource == resource && c.grants[i].Principal == who {
				return &c.grants[i]
			}
		}
		return nil
	}
	// The member of the shared drive, what a file inherits from it, and what is set on the file.
	drive := grant("gws://C0test/drive/drv1", "gws:group:finance@example.test")
	inherited := grant("gws://C0test/file/s1", "gws:group:finance@example.test")
	own := grant("gws://C0test/file/s1", "gws:user:partner@other.test")
	if drive == nil || inherited == nil || own == nil {
		t.Fatalf("shared drive grants: %+v %+v %+v", drive, inherited, own)
	}
	if inherited.ChangeRef != "" || inherited.Attributes["inherited_from"] != "gws://C0test/file/drv1" || own.ChangeRef == "" || drive.ChangeRef == "" {
		t.Fatalf("only what is set on an item can be removed there: %+v %+v %+v", drive, inherited, own)
	}
	if g := grant("gws://C0test/file/f1", "gws:user:ana@example.test"); g == nil || g.ChangeRef != "" || !slices.Contains(g.Actions, "admin") {
		t.Fatalf("owner: %+v", g)
	}
	if g := grant("gws://C0test/file/f1", "gws:anyone:link"); g == nil || g.Attributes["link_only"] != "true" || g.ChangeRef == "" {
		t.Fatalf("link: %+v", g)
	}
	if g := grant("gws://C0test/mail/ana@example.test", "gws:user:ana@example.test"); g == nil || g.Attributes["source"] != "mailbox_owner" {
		t.Fatalf("mailbox: %+v", g)
	}
}

func TestGroupsAndPermissionsThatCannotBeReadAreReported(t *testing.T) {
	f := estate(t)
	f.delegated[scanSA] = slices.DeleteFunc(slices.Clone(readScopes), func(s string) bool { return s == scopeMembers })
	s := open(t, f, map[string]string{"shared_drives": "false"})
	c, err := readFacts(t, s)
	if err != nil || c.gap("gws:group:finance@example.test") == "" {
		t.Fatalf("%v %+v", err, c.gaps)
	}
	if p := c.principals["gws:group:finance@example.test"]; p.Attributes["members"] != connector.MembersUnknown {
		t.Fatalf("%+v", p)
	}
	f2 := estate(t)
	s2 := open(t, f2, map[string]string{"max_permission_reads": "0"})
	c, err = readFacts(t, s2)
	if err != nil || !slices.ContainsFunc(c.gaps, func(g connector.Gap) bool {
		return strings.Contains(g.Reason, "max_permission_reads") && strings.Contains(g.Object, "/file/")
	}) {
		t.Fatalf("%v %+v", err, c.gaps)
	}
}

// An account that cannot be read is a gap over what is its own: nothing of it
// is ended because it was not seen, and everything else is read as usual.
func TestASuspendedAccountIsAGapAndNotAnIncompleteCollection(t *testing.T) {
	f := estate(t)
	c, err := readFacts(t, open(t, f, nil))
	if err != nil || !slices.ContainsFunc(c.gaps, func(g connector.Gap) bool {
		return strings.Contains(g.Object, "eve@example.test") && strings.Contains(g.Reason, "suspended")
	}) {
		t.Fatalf("%v %+v", err, c.gaps)
	}
	if len(c.grants) == 0 {
		t.Fatal("the facts of everybody else are missing")
	}
	rep, err := open(t, f, nil).Check(context.Background())
	if err != nil || !slices.ContainsFunc(rep.Warnings, func(w string) bool { return strings.Contains(w, "exclude_users") }) {
		t.Fatalf("%v %v", rep.Warnings, err)
	}
}

// The permissions of single items: every one that is set, principals before the
// grants that name them, the same facts as a complete collection gives, and a
// gap for what cannot be read.
func TestReadObjectAccessReportsEveryPermissionOfTheItems(t *testing.T) {
	f := estate(t)
	s := open(t, f, map[string]string{"mail": MailMetadata, "exclude_users": "eve@example.test"})
	all, err := readFacts(t, s)
	if err != nil {
		t.Fatal(err)
	}
	items := []connector.Ref{
		{ID: "gws://C0test/file/f1", Account: "ana@example.test"},
		{ID: "gws://C0test/file/s1", Account: "ana@example.test"},
		{ID: "gws://C0test/drive/drv1", Account: "ana@example.test"},
		{ID: "gws://C0test/mail/ana@example.test", Account: "ana@example.test"},
		{ID: "gws://C0test/mail/ana@example.test/m1", Account: "ana@example.test"},
		{ID: "gws://C0test/mydrive/ana@example.test", Account: "ana@example.test"},
	}
	read := func(refs []connector.Ref) (collected, error) {
		c := collected{principals: map[string]connector.Principal{}}
		err := open(t, f, map[string]string{"mail": MailMetadata, "exclude_users": "eve@example.test"}).ReadObjectAccess(context.Background(), refs, func(a connector.AccessFact) error {
			switch {
			case a.Gap != nil:
				c.gaps = append(c.gaps, *a.Gap)
			case a.Principal != nil:
				c.principals[a.Principal.Ref.ID] = *a.Principal
			case a.Membership != nil:
				c.memberships = append(c.memberships, *a.Membership)
			default:
				if _, ok := c.principals[a.Grant.Principal]; !ok {
					t.Errorf("a grant before its principal %s", a.Grant.Principal)
				}
				c.grants = append(c.grants, *a.Grant)
			}
			return nil
		})
		return c, err
	}
	got, err := read(items)
	if err != nil {
		t.Fatal(err)
	}
	key := func(g connector.Grant) string {
		return fmt.Sprint(g.Resource, g.Principal, g.Actions, g.Native, g.Condition, g.ChangeRef, g.Attributes)
	}
	var want, have []string
	for _, g := range all.grants {
		if slices.ContainsFunc(items, func(r connector.Ref) bool { return r.ID == g.Resource }) {
			want = append(want, key(g))
		}
	}
	for _, g := range got.grants {
		have = append(have, key(g))
	}
	slices.Sort(want)
	slices.Sort(have)
	if len(want) < 8 || !slices.Equal(want, have) {
		t.Fatalf("grants differ:\n%v\n%v", want, have)
	}
	// Principals are described as a complete collection describes them, and a
	// group comes with its members, so that it does not look empty.
	for id, p := range got.principals {
		if a := all.principals[id]; a.Kind != p.Kind || !maps.Equal(a.Attributes, p.Attributes) {
			t.Errorf("%s: %+v, a complete collection says %+v", id, p, a)
		}
	}
	if !slices.ContainsFunc(got.memberships, func(m connector.Membership) bool { return m.Group == "gws:group:finance@example.test" }) {
		t.Errorf("the group on the file has no members: %+v", got.memberships)
	}
	rest, err := read([]connector.Ref{{ID: "gws://C0test/file/nothere", Account: "ana@example.test"}, items[0], {ID: "gws://C0test/file/f9", Account: "eve@example.test"}})
	if err != nil || len(rest.grants) == 0 || rest.gap("gws://C0test/file/f9") == "" {
		t.Fatalf("%v, %d grants, gaps %+v", err, len(rest.grants), rest.gaps)
	}
}
