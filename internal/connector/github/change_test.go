package github

import (
	"context"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func changerFor(t testing.TB, f *Fake) connector.Changer {
	t.Helper()
	c, err := New().(connector.ChangeOpener).OpenChanger(context.Background(), f.Config(t, changeSettings))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

var (
	ofTeam   = changeRef{Version: 1, Op: "team", Repo: 100, Name: "acme/payments", Team: "core"}.String()
	ofKey    = changeRef{Version: 1, Op: "key", Repo: 100, Name: "acme/payments", Key: 400}.String()
	ofPerson = changeRef{Version: 1, Op: "collaborator", Repo: 100, Name: "acme/payments", User: "otto"}.String()
	ofPublic = changeRef{Version: 1, Op: "private", Repo: 200, Name: "acme/site"}.String()
)

func TestEachChangeAndWhatCanBeTakenBack(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	c := changerFor(t, f)
	for ref, back := range map[string]bool{ofTeam: true, ofKey: true, ofPerson: false, ofPublic: false} {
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
	x := f.Repo("payments")
	if x.Teams["core"] != "push" || len(x.Keys) != 1 || x.Keys[0].Key != "ssh-ed25519 AAAAexample" || !x.Keys[0].ReadOnly || x.Collaborators["otto"] != "" || f.Repo("site").Visibility != "private" {
		t.Errorf("%+v %q", x, f.Repo("site").Visibility)
	}
	// The reviewer of a repository made private is told what breaks.
	f.Repo("site").Visibility = "public"
	was, err := c.Inspect(ctx, ofPublic)
	if err != nil {
		t.Fatal(err)
	}
	for _, warning := range []string{"forks", "stars", "Pages"} {
		if !strings.Contains(was.Text, warning) {
			t.Errorf("the text lacks %q: %s", warning, was.Text)
		}
	}
}

func TestWhatIsNotChanged(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	c := changerFor(t, f)
	// Another repository has taken the name since the review.
	_, err := c.Inspect(ctx, changeRef{Version: 1, Op: "private", Repo: 999, Name: "acme/site"}.String())
	is(t, err, connector.ErrImpossible)
	// A member is not an outside collaborator.
	_, err = c.Inspect(ctx, changeRef{Version: 1, Op: "collaborator", Repo: 100, Name: "acme/payments", User: "cleo"}.String())
	is(t, err, connector.ErrImpossible)
	for _, bad := range []string{"", "{}", `{"v":1,"op":"team","repo":100,"name":"acme/payments"}`, `{"v":1,"op":"private","repo":200,"name":"other/site"}`, `{"v":1,"op":"delete","repo":1,"name":"acme/x"}`} {
		_, err := c.Inspect(ctx, bad)
		is(t, err, connector.ErrImpossible)
	}
	was, err := c.Inspect(ctx, ofTeam)
	if err != nil {
		t.Fatal(err)
	}
	f.Repo("payments").Teams["core"] = "admin"
	is(t, c.Apply(ctx, ofTeam, was), connector.ErrConflict)
	f.Repo("payments").Teams["core"] = "push"
	f.Ignore = true
	is(t, c.Apply(ctx, ofTeam, was), connector.ErrUncertain)
}

func TestChangesNeedAnAccountOfTheirOwn(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	if _, err := New().(connector.ChangeOpener).OpenChanger(ctx, f.Config(t, nil)); err == nil {
		t.Error("a change without an account for changes")
	}
	c, err := New().(connector.ChangeOpener).OpenChanger(ctx, f.Config(t, map[string]string{"change_user": scanApp, "change_installation_id": scanInstall}))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Identity(ctx)
	is(t, err, connector.ErrDenied)
	_, err = c.Inspect(ctx, ofTeam)
	is(t, err, connector.ErrDenied)
}
