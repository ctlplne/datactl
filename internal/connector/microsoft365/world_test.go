package microsoft365

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	alice = "11111111-0000-4000-8000-00000000000a"
	bob   = "11111111-0000-4000-8000-00000000000b"
	carol = "11111111-0000-4000-8000-00000000000c"
	gina  = "11111111-0000-4000-8000-0000000000ff" // a guest
	staff = "22222222-0000-4000-8000-000000000001"
	inner = "22222222-0000-4000-8000-000000000002"
	siteA = "contoso.sharepoint.com,aaaa,1111"
	siteB = "contoso.sharepoint.com,bbbb,2222"
)

// file and folder are items of the stand-in.
func file(id, name, parent, content string, perms ...*FPerm) *FItem {
	return &FItem{ID: id, Name: name, Parent: parent, Content: content, Version: 1, Perms: perms}
}

func folder(id, name, parent string, perms ...*FPerm) *FItem {
	return &FItem{ID: id, Name: name, Parent: parent, Folder: true, Version: 1, Perms: perms}
}

func direct(id, role string, users ...string) *FPerm {
	return &FPerm{ID: id, Roles: []string{role}, Users: users}
}

func link(id, scope, kind string) *FPerm {
	role := "read"
	if kind == "edit" {
		role = "write"
	}
	return &FPerm{ID: id, Roles: []string{role}, Link: scope, LinkType: kind}
}

// world is a small tenant: one site with a library and a list, a second site, a
// OneDrive, a team and a mailbox.
func world(t testing.TB) *Fake {
	f := NewFake(t)
	owners := &FPerm{ID: "p-owners", Roles: []string{"owner"}, Sites: []string{"3"}}
	staffRead := &FPerm{ID: "p-staff", Roles: []string{"read"}, Groups: []string{staff}}
	anyone := link("p-anyone", "anonymous", "view")
	root := &FItem{ID: "root", Name: "root", Folder: true, Version: 1, Perms: []*FPerm{owners, staffRead}}
	lib := &FDrive{ID: "b!driveA", Name: "Documents", Items: []*FItem{
		root,
		folder("hr", "HR", "root", owners, direct("p-alice", "write", alice)),
		file("pay", "pay.txt", "hr", "salary table of nobody in particular"),
		file("plan", "plan.txt", "root", "a plan"),
		folder("pub", "Public", "root", owners, staffRead, anyone),
		file("flyer", "flyer.txt", "pub", "open day"),
	}}
	f.Sites = []*FSite{
		{ID: siteA, Name: "Finance", Drives: []*FDrive{lib}, Lists: []*FList{
			{ID: "list-1", Name: "Contacts", Template: "genericList", Columns: []string{"Title", "Phone"}, Rows: []map[string]any{{"Title": "Pat Example", "Phone": "555-0100"}, {"Title": "Sam Example"}}},
			{ID: "list-docs", Name: "Documents", Template: "documentLibrary"},
		}},
		{ID: siteB, Name: "Locked", Denied: true},
	}
	f.Users = []*FUser{
		{ID: alice, UPN: "alice@contoso.example", Drives: []*FDrive{{ID: "b!oneA", Name: "OneDrive", Items: []*FItem{
			{ID: "root-a", Name: "root", Folder: true, Version: 1, Perms: []*FPerm{direct("p-me", "owner", alice)}},
			file("notes", "notes.txt", "root-a", "notes"),
		}}}, Folders: []*FFolder{
			{ID: "inbox", Name: "Inbox", Messages: []*FMail{{ID: "msg-1", Change: 1, MIME: "Subject: s\r\nContent-Type: text/plain\r\n\r\nbody of the message\r\n"}}},
			{ID: "sub", Name: "Old", Parent: "inbox", Messages: []*FMail{{ID: "msg-2", Change: 1, MIME: "Subject: t\r\n\r\nold\r\n"}}},
		}},
		{ID: bob, UPN: "bob@contoso.example", NoMail: true},
		{ID: carol, UPN: "carol@contoso.example", NoMail: true},
		{ID: gina, UPN: "gina_other.example#EXT#@contoso.example", Guest: true},
	}
	f.Groups = []*FGroup{{ID: staff, Members: []string{bob, inner}}, {ID: inner, Members: []string{carol, gina, staff}}}
	f.Teams = []*FTeam{{ID: staff, Name: "Staff", Channels: []*FChannel{
		{ID: "19:general@thread", Name: "General", Type: "standard", Messages: []*FMessage{
			{ID: "100", Body: "<p>hello</p>", Version: 1, Replies: []*FMessage{{ID: "101", Body: "reply", Version: 1}}},
			{ID: "102", Body: "gone", Version: 1, Deleted: true},
		}},
		{ID: "19:deals@thread", Name: "Deals", Type: "private", Members: []string{alice}, External: []string{"33333333-0000-4000-8000-000000000001"}},
	}}}
	return f
}

var everything = map[string]string{"onedrive": "true", "teams": "true", "teams_messages": "true", "mail": "true"}

func open(t testing.TB, f *Fake, extra map[string]string) *session {
	t.Helper()
	s, err := New().Open(context.Background(), f.Config(t, extra))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s.(*session)
}

type listing struct {
	objects []connector.Object
	byPath  map[string]connector.Object
	cursors []string
}

func discovered(t testing.TB, s *session, scope connector.Scope, cursor string) listing {
	t.Helper()
	l := listing{byPath: map[string]connector.Object{}}
	err := s.Discover(context.Background(), scope, cursor, func(o connector.Object) error {
		l.objects = append(l.objects, o)
		l.byPath[o.Ref.Path] = o
		return nil
	}, func(c string) error { l.cursors = append(l.cursors, c); return nil })
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func read(t testing.TB, s *session, o connector.Object, plan connector.ReadPlan) (string, error) {
	t.Helper()
	r, _, err := s.OpenObject(context.Background(), o.Ref, plan)
	if err != nil {
		return "", err
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	return string(b), err
}

func is(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func access(t testing.TB, s *session) []connector.AccessFact {
	t.Helper()
	var facts []connector.AccessFact
	err := s.ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error { facts = append(facts, a); return nil })
	if err != nil && !errors.Is(err, connector.ErrIncomplete) {
		t.Fatal(err)
	}
	return facts
}

func sprint(v ...any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// gapsOf are the objects and groups that a read says it could not look into. A
// read that names them does not call itself incomplete.
func gapsOf(t testing.TB, s *session) []string {
	t.Helper()
	var out []string
	named := map[string]bool{}
	err := s.ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error {
		switch {
		case a.Principal != nil:
			named[a.Principal.Ref.ID] = true
		case a.Gap != nil && a.Gap.Group != "":
			if !named[a.Gap.Group] {
				t.Errorf("a gap before its group: %s", a.Gap.Group)
			}
			out = append(out, "group "+a.Gap.Group)
		case a.Gap != nil:
			out = append(out, "object "+a.Gap.Object)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}
