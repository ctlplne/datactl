package googleworkspace

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

func changerFor(t *testing.T, f *fake, set map[string]string) connector.Changer {
	t.Helper()
	all := map[string]string{"change_user": admin}
	for k, v := range set {
		all[k] = v
	}
	c, err := New().(connector.ChangeOpener).OpenChanger(context.Background(), config(t, f, all, nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func refsOf(t *testing.T, f *fake) map[string]string {
	t.Helper()
	c, err := readFacts(t, open(t, f, map[string]string{"exclude_users": "eve@example.test"}))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, g := range c.grants {
		if g.ChangeRef != "" {
			out[g.Resource+" "+g.Principal] = g.ChangeRef
		}
	}
	return out
}

func has(f *fake, file, perm string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.files[file].perms, func(p permission) bool { return p.ID == perm })
}

func TestRemovingAPermissionAndStoppingLinkSharingAndPuttingThemBack(t *testing.T) {
	f := estate(t)
	refs := refsOf(t, f)
	c := changerFor(t, f, nil)
	if who, _ := c.Identity(context.Background()); who != changeSA {
		t.Fatal(who)
	}
	for _, x := range []struct{ key, file, perm string }{
		{"gws://C0test/file/f1 gws:user:ben@example.test", "f1", "id-ben@example.test"},
		{"gws://C0test/file/f1 gws:anyone:link", "f1", "anyoneWithLink"},
	} {
		ctx := context.Background()
		before, err := c.Inspect(ctx, refs[x.key])
		if err != nil || before.Applied || before.Version == "" || before.Statement == "" || before.Undo == "" {
			t.Fatalf("%s: %+v %v", x.key, before, err)
		}
		others := len(f.files["f1"].perms)
		if err := c.Apply(ctx, refs[x.key], before); err != nil {
			t.Fatal(err)
		}
		if has(f, x.file, x.perm) || len(f.files["f1"].perms) != others-1 {
			t.Fatalf("%s: not exactly the permission was removed", x.key)
		}
		if after, err := c.Inspect(ctx, refs[x.key]); err != nil || !after.Applied {
			t.Fatalf("observation: %+v %v", after, err)
		}
		if err := c.Apply(ctx, refs[x.key], before); !errors.Is(err, connector.ErrConflict) {
			t.Fatalf("second apply: %v", err)
		}
		if err := c.Revert(ctx, refs[x.key], before); err != nil {
			t.Fatal(err)
		}
		if !has(f, x.file, x.perm) {
			t.Fatal("not put back")
		}
		if now, _ := c.Inspect(ctx, refs[x.key]); now.Version != before.Version {
			t.Fatalf("put back differently: %+v %+v", now, before)
		}
		if err := c.Revert(ctx, refs[x.key], before); !errors.Is(err, connector.ErrConflict) {
			t.Fatalf("second revert: %v", err)
		}
	}
	// Every change ran with the change account, the drive scope and a person in scope.
	for _, r := range f.log {
		if r.method != http.MethodGet && (r.iss != changeSA || r.scope != scopeDriveWrite || r.sub != "ana@example.test") {
			t.Errorf("%+v", r)
		}
		if r.method == http.MethodGet && r.iss == changeSA && r.scope != scopeDriveWrite {
			t.Errorf("%+v", r)
		}
	}
}

func TestSharedDriveMembershipIsChangedByTheAdministrator(t *testing.T) {
	f := estate(t)
	ref := refsOf(t, f)["gws://C0test/drive/drv1 gws:group:finance@example.test"]
	c := changerFor(t, f, nil)
	before, err := c.Inspect(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(context.Background(), ref, before); err != nil {
		t.Fatal(err)
	}
	if len(f.members["drv1"]) != 0 {
		t.Fatalf("%+v", f.members["drv1"])
	}
	if err := c.Revert(context.Background(), ref, before); err != nil || len(f.members["drv1"]) != 1 {
		t.Fatalf("%v %+v", err, f.members["drv1"])
	}
	for _, r := range f.log {
		if r.method != http.MethodGet && r.sub != admin {
			t.Errorf("%+v", r)
		}
	}
}

func TestSettingAnExpiryAndItsWayBack(t *testing.T) {
	f := estate(t)
	until := time.Now().Add(30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	ref := changeRef{V: 1, Op: "expire", File: "f1", Perm: "id-ben@example.test", Subject: "ana@example.test", Until: until}.String()
	c := changerFor(t, f, nil)
	ctx := context.Background()
	before, err := c.Inspect(ctx, ref)
	if err != nil || before.Applied {
		t.Fatalf("%+v %v", before, err)
	}
	if err := c.Apply(ctx, ref, before); err != nil {
		t.Fatal(err)
	}
	after, _ := c.Inspect(ctx, ref)
	if !after.Applied || after.Expires == nil || !has(f, "f1", "id-ben@example.test") {
		t.Fatalf("%+v", after)
	}
	if err := c.Revert(ctx, ref, before); err != nil {
		t.Fatal(err)
	}
	if now, _ := c.Inspect(ctx, ref); now.Version != before.Version {
		t.Fatalf("%+v", now)
	}
	link := changeRef{V: 1, Op: "expire", File: "f1", Perm: "anyoneWithLink", Subject: "ana@example.test", Until: until}.String()
	st, _ := c.Inspect(ctx, link)
	if err := c.Apply(ctx, link, st); !errors.Is(err, connector.ErrImpossible) {
		t.Fatalf("a link cannot expire: %v", err)
	}
}

func TestChangesRefuseWhatTheyShould(t *testing.T) {
	f := estate(t)
	refs := refsOf(t, f)
	ref := refs["gws://C0test/file/f1 gws:user:ben@example.test"]
	ctx := context.Background()
	c := changerFor(t, f, nil)
	before, _ := c.Inspect(ctx, ref)
	// Somebody else edits the permission after the review.
	for i := range f.files["f1"].perms {
		if f.files["f1"].perms[i].ID == "id-ben@example.test" {
			f.files["f1"].perms[i].Role = "reader"
		}
	}
	if err := c.Apply(ctx, ref, before); !errors.Is(err, connector.ErrConflict) || !has(f, "f1", "id-ben@example.test") {
		t.Fatalf("%v", err)
	}
	// The answer is lost after the change was sent.
	now, _ := c.Inspect(ctx, ref)
	f.setHook(func(w http.ResponseWriter, r *http.Request, _ tokenInfo) bool {
		if r.Method == http.MethodDelete {
			panic(http.ErrAbortHandler)
		}
		return false
	})
	if err := c.Apply(ctx, ref, now); !errors.Is(err, connector.ErrUncertain) {
		t.Fatalf("%v", err)
	}
	f.setHook(nil)
	// A person outside the scope, a junk reference and the scanning account.
	outside := changeRef{V: 1, Op: "remove", File: "f9", Perm: "x", Subject: "eve@example.test"}.String()
	if _, err := c.Inspect(ctx, outside); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("%v", err)
	}
	if _, err := c.Inspect(ctx, "junk"); !errors.Is(err, connector.ErrImpossible) {
		t.Fatal(err)
	}
	cfg := config(t, f, map[string]string{"change_user": admin}, map[string]string{"change_service_account_key": keyFile(scanSA)})
	if _, err := New().(connector.ChangeOpener).OpenChanger(ctx, cfg); !errors.Is(err, connector.ErrImpossible) {
		t.Fatalf("the scanning account was accepted for changes: %v", err)
	}
	if _, err := New().(connector.ChangeOpener).OpenChanger(ctx, config(t, f, nil, nil)); err == nil {
		t.Fatal("a source without an account for changes opened one")
	}
}
