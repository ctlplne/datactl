package gitlab

import (
	"context"
	"slices"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func changerFor(t testing.TB, f *Fake) connector.Changer {
	t.Helper()
	c, err := New().(connector.ChangeOpener).OpenChanger(context.Background(), f.Config(t, map[string]string{"change_user": "901"}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestEachChangeAndWhatCanBeTakenBack(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	c := changerFor(t, f)
	for ref, back := range map[string]bool{
		changeRef{Op: "member", Group: 11, User: 2}.String():         true,
		changeRef{Op: "member", Project: 100, User: 4}.String():      true,
		changeRef{Op: "share", Project: 100, Invited: 60}.String():   true,
		changeRef{Op: "deploy-key", Project: 100, ID: 400}.String():  true,
		changeRef{Op: "deploy-token", Project: 100, ID: 71}.String(): false,
		changeRef{Op: "deploy-token", Group: 10, ID: 70}.String():    false,
		changeRef{Op: "private", Project: 101}.String():              false,
	} {
		was, err := c.Inspect(ctx, ref)
		if err != nil || was.Applied || (was.Detail[connector.NoWayBack] == "") != back {
			t.Fatalf("%s: %+v %v", ref, was, err)
		}
		if err := c.Apply(ctx, ref, was); err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
		is(t, c.Apply(ctx, ref, was), connector.ErrConflict)
		err = c.Revert(ctx, ref, was)
		if !back {
			is(t, err, connector.ErrImpossible)
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
	}
	p := f.Project(100)
	if len(f.Group(11).Members) != 2 || len(p.Members) != 1 || len(p.Shares) != 1 || len(p.Keys) != 1 || p.Keys[0].Key != "ssh-ed25519 AAAAexample" ||
		!p.Tokens[0].Revoked || f.Project(101).Visibility != "private" {
		t.Errorf("%+v", p)
	}
}

func TestWhatIsNotChanged(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	c := changerFor(t, f)
	for _, bad := range []string{"", "{}", `{"Version":1,"op":"member","user":1}`, `{"v":1,"op":"member","group":1,"project":2,"user":3}`, `{"v":1,"op":"private","group":1}`, `{"v":1,"op":"delete","project":1}`} {
		_, err := c.Inspect(ctx, bad)
		is(t, err, connector.ErrImpossible)
	}
	_, err := c.Inspect(ctx, changeRef{Op: "member", Group: 999, User: 2}.String())
	is(t, err, connector.ErrImpossible)
	ref := changeRef{Op: "member", Group: 11, User: 2}.String()
	was, err := c.Inspect(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	f.Group(11).Members[0].Level = 40
	is(t, c.Apply(ctx, ref, was), connector.ErrConflict)
	f.Group(11).Members[0].Level = 30
	f.Ignore = true
	is(t, c.Apply(ctx, ref, was), connector.ErrUncertain)
}

func TestChangesNeedAnAccountOfTheirOwn(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	if _, err := New().(connector.ChangeOpener).OpenChanger(ctx, f.Config(t, nil)); err == nil {
		t.Error("a change without an account for changes")
	}
	for _, user := range []string{"900", "555"} {
		c, err := New().(connector.ChangeOpener).OpenChanger(ctx, f.Config(t, map[string]string{"change_user": user}))
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Identity(ctx)
		is(t, err, connector.ErrDenied)
	}
}

func TestEndingAGroupMembershipEndsThatOneAlone(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	f.Group(11).Members = append(f.Group(11).Members, FMember{User: 1, Level: 30})
	f.Project(100).Members = append(f.Project(100).Members, FMember{User: 1, Level: 20})
	c := changerFor(t, f)
	ref := changeRef{Op: "member", Group: 10, User: 1}.String()
	was, err := c.Inspect(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, ref, was); err != nil {
		t.Fatal(err)
	}
	has := func(list []FMember) bool {
		return slices.ContainsFunc(list, func(m FMember) bool { return m.User == 1 })
	}
	if has(f.Group(10).Members) || !has(f.Group(11).Members) || !has(f.Project(100).Members) {
		t.Errorf("memberships below were ended too: %v %v", f.Group(11).Members, f.Project(100).Members)
	}
}
