package atlassian

import (
	"context"
	"slices"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func changerFor(t testing.TB, f *Fake) connector.Changer {
	t.Helper()
	c, err := NewConfluence().(connector.ChangeOpener).OpenChanger(context.Background(), f.Config(t, NewConfluence(), map[string]string{"change_user": remover}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

var (
	exception = changeRef{Version: 1, Op: "restriction", Page: "101", User: "alice"}.String()
	ofGroup   = changeRef{Version: 1, Op: "restriction", Page: "101", Group: "hr"}.String()
	permitted = changeRef{Version: 1, Op: "space", Space: "ENG", SpaceID: "10", Permission: "2"}.String()
)

func TestOneExceptionOrOnePermissionIsRemoved(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	c := changerFor(t, f)
	for _, ref := range []string{exception, ofGroup} {
		was, err := c.Inspect(ctx, ref)
		if err != nil || was.Applied || was.Detail[connector.NoWayBack] != "" {
			t.Fatalf("%+v %v", was, err)
		}
		if err := c.Apply(ctx, ref, was); err != nil {
			t.Fatal(err)
		}
		is(t, c.Apply(ctx, ref, was), connector.ErrConflict)
		if err := c.Revert(ctx, ref, was); err != nil {
			t.Fatal(err)
		}
		if now, err := c.Inspect(ctx, ref); err != nil || now.Applied {
			t.Fatalf("%+v %v", now, err)
		}
	}
	p := f.Page("101")
	if !slices.Contains(p.Users, "alice") || !slices.Contains(p.Groups, "hr") {
		t.Fatalf("not back: %v %v", p.Users, p.Groups)
	}
	was, err := c.Inspect(ctx, permitted)
	if err != nil || was.Detail[connector.NoWayBack] == "" {
		t.Fatalf("%+v %v", was, err)
	}
	if err := c.Apply(ctx, permitted, was); err != nil {
		t.Fatal(err)
	}
	is(t, c.Revert(ctx, permitted, was), connector.ErrImpossible)
	if len(f.Spaces[0].Perms) != 3 {
		t.Error("not removed")
	}
}

func TestTheLastEntryStaysAndUnconfirmedIsNotDone(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	c := changerFor(t, f)
	f.Page("103").Users = []string{remover}
	_, err := c.Inspect(ctx, changeRef{Version: 1, Op: "restriction", Page: "103", User: remover}.String())
	is(t, err, connector.ErrImpossible)
	for _, bad := range []string{"", "{}", `{"v":1,"op":"restriction","page":"101"}`, `{"v":1,"op":"restriction","page":"101","user":"a","group":"b"}`, `{"v":1,"op":"space","space":"ENG"}`} {
		_, err := c.Inspect(ctx, bad)
		is(t, err, connector.ErrImpossible)
	}
	was, err := c.Inspect(ctx, exception)
	if err != nil {
		t.Fatal(err)
	}
	f.Ignore = true
	is(t, c.Apply(ctx, exception, was), connector.ErrUncertain)
}

func TestChangesNeedAnAccountOfTheirOwn(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	if _, err := NewConfluence().(connector.ChangeOpener).OpenChanger(ctx, f.Config(t, NewConfluence(), nil)); err == nil {
		t.Error("a change without an account for changes")
	}
	for _, user := range []string{scanner, "somebody-else"} {
		c, err := NewConfluence().(connector.ChangeOpener).OpenChanger(ctx, f.Config(t, NewConfluence(), map[string]string{"change_user": user}))
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Identity(ctx)
		is(t, err, connector.ErrDenied)
		_, err = c.Inspect(ctx, exception)
		is(t, err, connector.ErrDenied)
	}
	if _, ok := NewJira().(connector.ChangeOpener); ok {
		t.Error("Jira has no changes")
	}
}
