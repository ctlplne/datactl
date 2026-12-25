package microsoft365

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func changerFor(t *testing.T, f *Fake) connector.Changer {
	t.Helper()
	c, err := New().(connector.ChangeOpener).OpenChanger(context.Background(), f.Config(t, map[string]string{"change_user": ChangeApp}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func reference(item string, to []string, link string) string {
	r := changeRef{Version: 1, Drive: "b!driveA", Item: item, Link: link, To: to}
	if link == "" {
		r.Roles = []string{"write"}
	}
	b, _ := json.Marshal(r)
	return string(b)
}

var (
	aliceOnHR    = reference("hr", []string{"user:" + alice}, "")
	anyoneOnPub  = reference("pub", nil, "p-anyone")
	unchangedErr = connector.ErrConflict
)

func writesOf(f *Fake) (out []string) {
	for _, r := range f.Seen() {
		if r.Method == http.MethodDelete || strings.HasSuffix(r.Path, "/invite") {
			out = append(out, r.Method+" "+r.Path)
		}
	}
	return out
}

func TestAColleagueWins(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	c := changerFor(t, f)
	was, err := c.Inspect(ctx, anyoneOnPub)
	if err != nil || was.Applied || was.Version == "" {
		t.Fatalf("%+v %v", was, err)
	}
	// Somebody turns the view link into an edit link after the review.
	f.Edit(func() { it := f.Sites[0].Drives[0].Item("pub"); it.Perms[2].Roles = []string{"write"}; f.Touch(it) })
	is(t, c.Apply(ctx, anyoneOnPub, was), unchangedErr)
	if len(writesOf(f)) != 0 {
		t.Fatalf("sent: %v", writesOf(f))
	}
	// The item changes between the last read and the deletion: If-Match.
	was, err = c.Inspect(ctx, anyoneOnPub)
	if err != nil {
		t.Fatal(err)
	}
	f.Hook = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete {
			f.Sites[0].Drives[0].Item("pub").Meta++
		}
		return false
	}
	is(t, c.Apply(ctx, anyoneOnPub, was), connector.ErrConflict)
	if len(f.Sites[0].Drives[0].Item("pub").Perms) != 3 {
		t.Fatal("removed although the item had changed")
	}
}

func TestInheritedSiteAndOwnerPermissionsAreRefused(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	d := f.Sites[0].Drives[0]
	d.Items = append(d.Items, folder("deep", "Deeper", "pub"), file("leaf", "leaf.txt", "deep", "x"),
		file("team", "team.txt", "root", "x", direct("p-boss", "owner", alice), &FPerm{ID: "p-members", Roles: []string{"write"}, Sites: []string{"8"}}))
	c := changerFor(t, f)
	for name, tc := range map[string]struct{ ref, want string }{
		"inherited through two folders": {reference("leaf", nil, "p-anyone"), "inherited from Public"},
		"from the root":                 {reference("root", []string{"group:" + staff}, ""), "root of the library"},
		"an owner":                      {`{"v":1,"d":"b!driveA","i":"team","to":["user:` + alice + `"],"r":["owner"]}`, "owner's permission"},
		"a site group":                  {`{"v":1,"d":"b!driveA","i":"team","to":["sitegroup::8"],"r":["write"]}`, "SharePoint group"},
		"not a reference":               {`{"v":2}`, "not valid"},
		"a gone item":                   {reference("nothing", nil, "p"), "no longer exists"},
	} {
		if tc.ref == reference("root", []string{"group:" + staff}, "") {
			tc.ref = strings.Replace(tc.ref, `["write"]`, `["read"]`, 1)
		}
		_, err := c.Inspect(ctx, tc.ref)
		is(t, err, connector.ErrImpossible)
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		is(t, c.Apply(ctx, tc.ref, connector.Target{Version: "x"}), connector.ErrImpossible)
	}
	// Not knowing what the folder above has is not a licence to remove.
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/items/root/permissions") {
			graphError(w, 403, "accessDenied", "")
			return true
		}
		return false
	}
	_, err := c.Inspect(ctx, anyoneOnPub)
	is(t, err, connector.ErrDenied)
	if len(writesOf(f)) != 0 {
		t.Fatalf("sent: %v", writesOf(f))
	}
}

// What Graph accepted and still lists is not called done.
func TestAnAnswerThatCannotBeConfirmedIsUncertain(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	f.StickyReads = 1
	c := changerFor(t, f)
	was, err := c.Inspect(ctx, aliceOnHR)
	if err != nil {
		t.Fatal(err)
	}
	is(t, c.Apply(ctx, aliceOnHR, was), connector.ErrUncertain)
	now, err := c.Inspect(ctx, aliceOnHR)
	if err != nil || !now.Applied {
		t.Fatalf("a later look: %+v %v", now, err)
	}
	// A server error after sending is uncertain too, and is not sent again.
	f = world(t)
	c = changerFor(t, f)
	was, _ = c.Inspect(ctx, anyoneOnPub)
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete {
			graphError(w, 500, "generalException", "")
			return true
		}
		return false
	}
	is(t, c.Apply(ctx, anyoneOnPub, was), connector.ErrUncertain)
	if len(writesOf(f)) != 1 {
		t.Fatalf("sent %d times", len(writesOf(f)))
	}
}

func TestADirectGrantComesBackAndALinkDoesNot(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	c := changerFor(t, f)
	was, err := c.Inspect(ctx, aliceOnHR)
	if err != nil || was.Detail[connector.NoWayBack] != "" || !strings.Contains(was.Undo, "/invite") {
		t.Fatalf("%+v %v", was, err)
	}
	if err := c.Apply(ctx, aliceOnHR, was); err != nil {
		t.Fatal(err)
	}
	if err := c.Revert(ctx, aliceOnHR, was); err != nil {
		t.Fatal(err)
	}
	var sent struct {
		Send   *bool `json:"sendInvitation"`
		SignIn bool  `json:"requireSignIn"`
		Retain bool  `json:"retainInheritedPermissions"`
	}
	all := f.Seen()
	i := slices.IndexFunc(all, func(r Seen) bool { return strings.HasSuffix(r.Path, "/invite") })
	if json.Unmarshal([]byte(all[i].Body), &sent) != nil || sent.Send == nil || *sent.Send || !sent.SignIn || !sent.Retain {
		t.Fatalf("invite: %s", all[i].Body)
	}
	now, err := c.Inspect(ctx, aliceOnHR)
	if err != nil || now.Applied {
		t.Fatalf("not back: %+v %v", now, err)
	}
	// Giving it back a second time would be a second grant.
	is(t, c.Revert(ctx, aliceOnHR, was), connector.ErrConflict)

	link, err := c.Inspect(ctx, anyoneOnPub)
	if err != nil || link.Detail[connector.NoWayBack] == "" || !strings.HasPrefix(link.Undo, "Nothing.") {
		t.Fatalf("%+v %v", link, err)
	}
	if strings.Contains(sprint(link), "secret-") {
		t.Error("the address of the link is in the plan")
	}
	if err := c.Apply(ctx, anyoneOnPub, link); err != nil {
		t.Fatal(err)
	}
	before := len(writesOf(f))
	is(t, c.Revert(ctx, anyoneOnPub, link), connector.ErrImpossible)
	if len(writesOf(f)) != before {
		t.Error("something was sent for a link that cannot come back")
	}
}

func TestChangesUseAnApplicationOfTheirOwn(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	if _, err := New().(connector.ChangeOpener).OpenChanger(ctx, f.Config(t, nil)); err == nil {
		t.Error("a change without an application for changes")
	}
	cfg := f.Config(t, nil)
	cfg.Settings["change_user"] = ScanApp
	if _, err := New().(connector.ChangeOpener).OpenChanger(ctx, cfg); err == nil {
		t.Error("the account that scans can make changes")
	}
	c := changerFor(t, f)
	if id, err := c.Identity(ctx); err != nil || id != "application "+ChangeApp+" in tenant "+Tenant {
		t.Fatal(id, err)
	}
	// An application that may only read is refused by the provider.
	f.Apps[ChangeApp].Roles = []string{"Files.Read.All"}
	c = changerFor(t, f)
	was, err := c.Inspect(ctx, anyoneOnPub)
	if err != nil {
		t.Fatal(err)
	}
	is(t, c.Apply(ctx, anyoneOnPub, was), connector.ErrDenied)
}
