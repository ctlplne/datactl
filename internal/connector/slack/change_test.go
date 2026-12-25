package slack

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

var (
	link  = changeRef{Version: 1, Op: "unshare", File: "F2"}.String()
	guest = changeRef{Version: 1, Op: "kick", Channel: "G0SEC", User: gina}.String()
)

func changerFor(t *testing.T, f *Fake) connector.Changer {
	t.Helper()
	c, err := New().(connector.ChangeOpener).OpenChanger(context.Background(), f.Config(t, map[string]string{"change_user": chgUser}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func writes(f *Fake) (out []string) {
	for _, r := range f.Seen() {
		if r.Path == "/api/conversations.kick" || r.Path == "/api/files.revokePublicURL" {
			out = append(out, r.Path+" "+r.Auth+" "+r.Body)
		}
	}
	return out
}

func TestOneLinkAndOneGuestAreRemoved(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	c := changerFor(t, f)
	for _, ref := range []string{link, guest} {
		was, err := c.Inspect(ctx, ref)
		if err != nil || was.Applied || was.Detail[connector.NoWayBack] == "" || !strings.HasPrefix(was.Undo, "Nothing") {
			t.Fatalf("%+v %v", was, err)
		}
		if strings.Contains(sprint(was), "secret-public") {
			t.Error("the address of the link is in the plan")
		}
		if err := c.Apply(ctx, ref, was); err != nil {
			t.Fatal(err)
		}
		now, err := c.Inspect(ctx, ref)
		if err != nil || !now.Applied {
			t.Fatalf("%+v %v", now, err)
		}
		is(t, c.Apply(ctx, ref, was), connector.ErrConflict)
		is(t, c.Revert(ctx, ref, was), connector.ErrImpossible)
	}
	w := writes(f)
	if len(w) != 2 || !strings.Contains(w[0], chgToken) || !strings.Contains(w[1], "channel=G0SEC") || !strings.Contains(w[1], "user="+gina) {
		t.Fatalf("writes: %q", w)
	}
	if f.File("F2").Link || len(f.Channel("G0SEC").Members) != 3 {
		t.Error("the workspace is not as planned")
	}
}

func TestWhatIsNotRemoved(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	c := changerFor(t, f)
	// A full member is not a guest.
	_, err := c.Inspect(ctx, changeRef{Version: 1, Op: "kick", Channel: "G0SEC", User: alice}.String())
	is(t, err, connector.ErrImpossible)
	// A channel that the account for changes is not in.
	f.Channel("C0OPS").Members = []string{scanUser, gina}
	_, err = c.Inspect(ctx, changeRef{Version: 1, Op: "kick", Channel: "C0OPS", User: gina}.String())
	is(t, err, connector.ErrImpossible)
	for _, bad := range []string{"", "{}", `{"v":1,"op":"kick","c":"C0GEN"}`, `{"v":2,"op":"unshare","f":"F2"}`} {
		_, err := c.Inspect(ctx, bad)
		is(t, err, connector.ErrImpossible)
	}
	// The general channel cannot lose members.
	f.Channel("C0GEN").Members = append(f.Channel("C0GEN").Members, gina)
	general := changeRef{Version: 1, Op: "kick", Channel: "C0GEN", User: gina}.String()
	was, err := c.Inspect(ctx, general)
	if err != nil {
		t.Fatal(err)
	}
	is(t, c.Apply(ctx, general, was), connector.ErrImpossible)
}

func TestColleaguesAndLostAnswers(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	c := changerFor(t, f)
	was, err := c.Inspect(ctx, guest)
	if err != nil {
		t.Fatal(err)
	}
	// Somebody made the guest a member after the review.
	f.Edit(func() { f.user(gina).Guest = false })
	is(t, c.Apply(ctx, guest, was), connector.ErrImpossible)
	f.Edit(func() { f.user(gina).Guest = true })
	// Slack says yes and nothing changes.
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/api/conversations.kick" {
			reply(w, js{})
			return true
		}
		return false
	}
	is(t, c.Apply(ctx, guest, was), connector.ErrUncertain)
	// A server error after sending is uncertain, and nothing is sent again.
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/api/conversations.kick" {
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}
		return false
	}
	before := len(writes(f))
	is(t, c.Apply(ctx, guest, was), connector.ErrUncertain)
	if len(writes(f)) != before+1 {
		t.Fatalf("sent %d times", len(writes(f))-before)
	}
}

func TestChangesNeedAnAccountOfTheirOwn(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	if _, err := New().(connector.ChangeOpener).OpenChanger(ctx, f.Config(t, nil)); err == nil {
		t.Error("a change without an account for changes")
	}
	f.Tokens[chgToken].User = scanUser
	cfg := f.Config(t, map[string]string{"change_user": scanUser})
	c, err := New().(connector.ChangeOpener).OpenChanger(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Identity(ctx)
	is(t, err, connector.ErrDenied)
	_, err = c.Inspect(ctx, link)
	is(t, err, connector.ErrDenied)
	f.Tokens[chgToken].User = bob
	c = changerFor(t, f) // the token belongs to another member than change_user
	_, err = c.Identity(ctx)
	is(t, err, connector.ErrDenied)
}
