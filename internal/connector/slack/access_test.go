package slack

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	ac "github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

// view is what the product makes of the facts, built as it would be from the
// inventory.
type view struct {
	graph   *ac.Graph
	who     map[string]*ac.Principal
	objects map[string]*ac.Object
	grants  []*ac.Grant
	edges   []*ac.Edge
	refs    map[string]ids.UUID // change reference to the membership or grant
}

func look(t testing.TB, s *session) *view {
	t.Helper()
	v := &view{who: map[string]*ac.Principal{}, objects: map[string]*ac.Object{}, refs: map[string]ids.UUID{}}
	l := discovered(t, s, connector.Scope{}, "")
	for _, o := range l.objects {
		v.objects[o.Ref.ID] = &ac.Object{ID: ids.New(), Kind: o.Kind, Name: o.Name, Path: o.Ref.Path}
	}
	for _, o := range l.objects {
		for p := o.Parent; p != ""; {
			up, ok := v.objects[p]
			if !ok {
				t.Fatalf("%s has a parent that was not listed: %s", o.Ref.ID, p)
			}
			v.objects[o.Ref.ID].Within = append(v.objects[o.Ref.ID].Within, up)
			p = l.objects[slices.IndexFunc(l.objects, func(x connector.Object) bool { return x.Ref.ID == p })].Parent
		}
	}
	var list []*ac.Principal
	for _, f := range accessFacts(t, s) {
		switch {
		case f.Principal != nil:
			p := f.Principal
			x := &ac.Principal{ID: ids.New(), ProviderID: p.Ref.ID, Kind: p.Kind, Name: p.Name, Attributes: p.Attributes, Enabled: p.Enabled}
			v.who[p.Ref.ID], list = x, append(list, x)
		case f.Membership != nil:
			m := f.Membership
			if v.who[m.Member] == nil || v.who[m.Group] == nil {
				t.Fatalf("a membership before its principals: %+v", m)
			}
			e := &ac.Edge{ID: ids.New(), Member: v.who[m.Member].ID, Group: v.who[m.Group].ID, Inherits: true, ChangeRef: m.ChangeRef}
			v.edges = append(v.edges, e)
			if m.ChangeRef != "" {
				v.refs[m.ChangeRef] = e.ID
			}
		case f.Grant != nil:
			g := f.Grant
			if v.objects[g.Resource] == nil || v.who[g.Principal] == nil {
				t.Fatalf("a grant names something that was not emitted: %+v", g)
			}
			x := &ac.Grant{ID: ids.New(), Object: v.objects[g.Resource].ID, Principal: v.who[g.Principal].ID, Actions: g.Actions, Condition: g.Condition, Attributes: g.Attributes, ChangeRef: g.ChangeRef}
			v.grants = append(v.grants, x)
			if g.ChangeRef != "" {
				v.refs[g.ChangeRef] = x.ID
			}
		}
	}
	v.graph = ac.NewGraph(ids.New(), Kind, time.Now(), list, v.edges)
	return v
}

// state answers as the product would, without the removed fact.
func (v *view) state(object, principal, action string, removed ids.UUID) ac.State {
	o, p := v.objects[object], v.who[principal]
	if o == nil || p == nil {
		return ac.None
	}
	var on []*ac.Grant
	for _, x := range v.grants {
		if x.ID != removed && (x.Object == o.ID || slices.ContainsFunc(o.Within, func(w *ac.Object) bool { return w.ID == x.Object })) {
			on = append(on, x)
		}
	}
	return ac.NewEvaluator(v.graph.Without(removed), o, action, on).For(p).State
}

// documented says who can read what according to Slack's help centre and
// reference, computed from the workspace of the stand-in alone:
//   - a conversation is read by its members;
//   - a public channel is also found, read and joined by every full member of
//     the workspace; guests, single or multi channel, only by being in it;
//   - somebody of another organisation is only in what they were added to;
//   - a deactivated account reads nothing;
//   - a file is read by who uploaded it and by whoever reads a conversation that
//     it is shared in; a public link is for whoever has it, not for accounts.
func documented(f *Fake, u *FUser, channels []*FChannel, uploader string) bool {
	if u.Deleted {
		return false
	}
	if u.ID == uploader {
		return true
	}
	for _, c := range channels {
		if slices.Contains(c.Members, u.ID) {
			return true
		}
		if !c.Private && !c.IM && !c.MPIM && !u.Guest && !u.SingleGuest && !u.Stranger && !u.Bot {
			return true
		}
	}
	return false
}

func random(t testing.TB, rng *rand.Rand) *Fake {
	f := NewFake(t)
	f.PageSize = 1 + rng.IntN(4)
	f.Users = []*FUser{{ID: scanUser, Name: "scan"}, {ID: chgUser, Name: "change"}}
	for i := range 3 + rng.IntN(5) {
		u := &FUser{ID: fmt.Sprintf("U%04d", i), Name: fmt.Sprintf("p%d", i)}
		switch rng.IntN(8) {
		case 0:
			u.Guest = true
		case 1:
			u.SingleGuest = true
		case 2:
			u.Stranger, u.Team = true, "T0PARTNER"
		case 3:
			u.Deleted = true
		case 4:
			u.Bot = true
		}
		f.Users = append(f.Users, u)
	}
	some := func() (out []string) {
		for _, u := range f.Users[2:] {
			if rng.IntN(3) == 0 {
				out = append(out, u.ID)
			}
		}
		return out
	}
	for i := range 2 + rng.IntN(5) {
		c := &FChannel{ID: fmt.Sprintf("C%04d", i), Name: fmt.Sprintf("c%d", i), Members: append([]string{scanUser, chgUser}, some()...),
			Messages: []*FMessage{{TS: day2, User: scanUser, Text: "x"}}}
		switch rng.IntN(4) {
		case 0:
			c.Private = true
		case 1:
			c.IM = true
		}
		f.Channels = append(f.Channels, c)
	}
	// A public channel that the scanning account is not in is visible too.
	f.Channels = append(f.Channels, &FChannel{ID: "C9999", Name: "open", Members: some()})
	for i := range 1 + rng.IntN(5) {
		x := &FFile{ID: fmt.Sprintf("F%d", i), Name: "f", User: f.Users[rng.IntN(len(f.Users))].ID, Content: "x", Link: rng.IntN(4) == 0, Created: 1773140000}
		for _, c := range f.Channels {
			if rng.IntN(4) == 0 {
				x.Channels = append(x.Channels, c.ID)
			}
		}
		// The scanning account sees it.
		if len(x.Channels) == 0 {
			x.Channels = []string{f.Channels[0].ID}
		}
		f.Files = append(f.Files, x)
	}
	return f
}

func agree(t *testing.T, f *Fake, v *view, removed ids.UUID, what string) {
	t.Helper()
	compare := func(object string, u *FUser, channels []*FChannel, uploader string) {
		t.Helper()
		got := v.state(object, userID(u.ID), "read", removed)
		if want := documented(f, u, channels, uploader); want != (got == ac.Allowed) {
			t.Fatalf("%s: %+v reading %s: the product says %s, the documentation %t", what, *u, object, got, want)
		}
	}
	for _, u := range f.Users {
		for _, c := range f.Channels {
			if c.IM && !slices.Contains(c.Members, scanUser) {
				continue
			}
			compare("slack://"+team+"/channel/"+c.ID, u, []*FChannel{c}, "")
		}
		for _, x := range f.Files {
			var in []*FChannel
			for _, id := range x.Channels {
				in = append(in, f.Channel(id))
			}
			compare("slack://"+team+"/file/"+x.ID, u, in, x.User)
		}
	}
	for _, x := range f.Files {
		link := v.state("slack://"+team+"/file/"+x.ID, anyone, "read", removed) == ac.Allowed
		if link != x.Link {
			t.Fatalf("%s: the public link of %s: %t, want %t", what, x.ID, link, x.Link)
		}
	}
}

func TestEffectiveReadersMatchTheDocumentation(t *testing.T) {
	removals := 0
	for seed := range uint64(60) {
		f := random(t, rand.New(rand.NewPCG(seed, 3)))
		s := open(t, f, map[string]string{"direct_messages": "true"})
		v := look(t, s)
		agree(t, f, v, ids.Nil, fmt.Sprintf("seed %d", seed))
		var refs []string
		for r := range v.refs {
			refs = append(refs, r)
		}
		if len(refs) == 0 {
			continue
		}
		slices.Sort(refs)
		ref := refs[int(seed)%len(refs)]
		c, err := New().(connector.ChangeOpener).OpenChanger(context.Background(), f.Config(t, map[string]string{"change_user": chgUser}))
		if err != nil {
			t.Fatal(err)
		}
		now, err := c.Inspect(context.Background(), ref)
		if errors.Is(err, connector.ErrImpossible) && strings.Contains(err.Error(), "add it first") {
			continue // the account for changes is not in that channel
		}
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if err := c.Apply(context.Background(), ref, now); err != nil {
			t.Fatalf("seed %d: %s: %v", seed, ref, err)
		}
		removals++
		// What the plan predicts is what the workspace then is.
		agree(t, f, v, v.refs[ref], fmt.Sprintf("seed %d, prediction of %s", seed, ref))
		after := look(t, open(t, f, map[string]string{"direct_messages": "true"}))
		agree(t, f, after, ids.Nil, fmt.Sprintf("seed %d, after %s", seed, ref))
		_ = c.Close()
	}
	if removals < 30 {
		t.Fatalf("only %d removals", removals)
	}
}

func TestWhoIsOutsideAndWhatCannotBeKnown(t *testing.T) {
	f := world(t)
	v := look(t, open(t, f, nil))
	if !v.who[userID(ext)].Outside() || v.who[userID(bob)].Outside() {
		t.Error("people of other organisations are outside")
	}
	if v.who[userID(gina)].Attributes["guest"] != "multi channel" || v.who[userID(solo)].Attributes["guest"] != "single channel" {
		t.Error("guests are told apart")
	}
	if v.who["slack:usergroup:S01"] == nil {
		t.Error("the user group is missing")
	}
	// Only guests can be removed from channels, and public links revoked.
	var refs []string
	for r := range v.refs {
		refs = append(refs, r)
	}
	slices.Sort(refs)
	want := []string{`{"v":1,"op":"kick","c":"C0OPS","u":"U0GINA"}`, `{"v":1,"op":"kick","c":"C0OPS","u":"U0SOLO"}`, `{"v":1,"op":"kick","c":"G0SEC","u":"U0GINA"}`, `{"v":1,"op":"unshare","f":"F2"}`}
	if !slices.Equal(refs, want) {
		t.Errorf("removable: %v", refs)
	}
	// A share into a conversation that the token cannot see is somebody who
	// reads with unknown members.
	f.Files[0].Channels = append(f.Files[0].Channels, "C0MYSTERY")
	f.Channels = append(f.Channels, &FChannel{ID: "C0MYSTERY", Private: true, Members: []string{bob}})
	f.Files[0].Link = true
	f.Channel("C0OPS").Members = append(f.Channel("C0OPS").Members, "U0NOBODY")
	v = look(t, open(t, f, nil))
	if p := v.who[userID("U0NOBODY")]; p == nil || !p.Outside() || p.Kind != "external" {
		t.Errorf("somebody the directory does not have: %+v", p)
	}
}

func TestMembersThatCannotBeListedAreUnknownAndAGap(t *testing.T) {
	f := world(t)
	s := open(t, f, nil)
	discovered(t, s, connector.Scope{}, "")
	f.Channel("C0OPS").Broken = "access_denied"
	facts := accessFacts(t, open(t, f, nil))
	if got := gapsOf(facts); !slices.Equal(got, []string{groupID("C0OPS")}) {
		t.Fatalf("gaps %v", got)
	}
	for _, x := range facts {
		if p := x.Principal; p != nil && p.Ref.ID == groupID("C0OPS") && p.Attributes["members"] != connector.MembersUnknown {
			t.Errorf("%+v", p)
		}
		if m := x.Membership; m != nil && strings.HasSuffix(m.Group, "C0OPS") {
			t.Errorf("a member of an unlisted channel: %+v", m)
		}
	}
}

func TestEnterpriseGridListsWhatTheTokenCannotRead(t *testing.T) {
	f := world(t)
	f.Teams = []string{team, "T0002"}
	f.Channels = append(f.Channels, &FChannel{ID: "C0T2", Name: "second", Team: "T0002", Members: []string{bob}})
	set := map[string]string{"enterprise": "true"}
	s := open(t, f, set)
	l := discovered(t, s, connector.Scope{}, "")
	o, ok := l.byPath["slack/Acme T0001/hidden"]
	if !ok || o.State != connector.StateDenied {
		t.Fatalf("a private channel that the token is not in: %+v %v", o, ok)
	}
	if _, ok := l.byPath["slack/Acme T0002/second"]; !ok {
		t.Error("the second workspace is missing")
	}
	if !strings.HasPrefix(o.Ref.ID, "slack://"+enterprise+"/") {
		t.Errorf("IDs are under the organisation: %s", o.Ref.ID)
	}
	gaps := gapsOf(accessFacts(t, s))
	if !slices.Contains(gaps, o.Ref.ID) || !slices.Contains(gaps, groupID("G0HID")) {
		t.Errorf("gaps %v", gaps)
	}
}

func TestAPublicChannelSharedAcrossWorkspacesIsReadByTheFullMembersOfEach(t *testing.T) {
	f := world(t)
	f.Teams = []string{team, "T0002"}
	f.Users = append(f.Users, &FUser{ID: "U0TWO", Name: "two", Team: "T0002"})
	f.Channels = append(f.Channels, &FChannel{ID: "C0ALL", Name: "all-hands", Team: "*", Members: []string{scanUser}})
	v := look(t, open(t, f, map[string]string{"enterprise": "true"}))
	for _, u := range []string{alice, "U0TWO"} {
		if got := v.state("slack://"+enterprise+"/channel/C0ALL", userID(u), "read", ids.Nil); got != ac.Allowed {
			t.Errorf("%s: %s", u, got)
		}
	}
}

func TestAppsOfTheOrganisationAreListedWithTheirScopes(t *testing.T) {
	f := world(t)
	f.Teams = []string{team, "T0002"}
	f.Apps = map[string][]string{"A0001": {"files:read", "channels:history"}}
	f.PageSize = 1
	v := look(t, open(t, f, map[string]string{"enterprise": "true"}))
	p := v.who["slack:app:A0001"]
	if p == nil || p.Kind != "application" || p.Attributes["scopes"] != "channels:history files:read" || p.Attributes["approved"] != "organisation" {
		t.Fatalf("%+v", p)
	}
}

func TestMissingOptionalListingsAreNotedAndTheReadIsComplete(t *testing.T) {
	f := world(t)
	f.Teams = []string{team, "T0002"}
	f.Apps = map[string][]string{"A0001": {"files:read"}}
	f.Tokens[scanToken].Scopes = slices.DeleteFunc(f.Tokens[scanToken].Scopes, func(s string) bool { return s == "usergroups:read" || s == "admin.apps:read" })
	s := open(t, f, map[string]string{"enterprise": "true"})
	for _, x := range accessFacts(t, s) { // fails on any error, ErrIncomplete included
		if p := x.Principal; p != nil && (strings.HasPrefix(p.Ref.ID, "slack:usergroup:") || strings.HasPrefix(p.Ref.ID, "slack:app:")) {
			t.Errorf("shown: %+v", p)
		}
	}
	if n := strings.Join(s.Notes(), "\n"); !strings.Contains(n, "usergroups:read") || !strings.Contains(n, "admin.apps:read") {
		t.Errorf("notes: %q", n)
	}
	r, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if m := strings.Join(r.Missing, "\n"); !strings.Contains(m, "usergroups:read") || !strings.Contains(m, "admin.apps:read") {
		t.Errorf("missing: %q", m)
	}
}
