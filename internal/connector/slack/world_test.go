package slack

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	alice = "U0ALICE"
	bob   = "U0BOB"
	gina  = "U0GINA" // multi channel guest
	solo  = "U0SOLO" // single channel guest
	ext   = "U0EXT"  // another organisation
	gone  = "U0GONE"
)

// day1 is 2026-03-10 and day2 2026-03-19, within the history of the tests.
const (
	day1 = "1773140000.000100"
	day2 = "1773920000.000100"
)

func world(t testing.TB) *Fake {
	f := NewFake(t)
	f.Users = []*FUser{{ID: scanUser, Name: "scan"}, {ID: chgUser, Name: "change"}, {ID: alice, Name: "alice"}, {ID: bob, Name: "bob"},
		{ID: gina, Name: "gina", Guest: true}, {ID: solo, Name: "solo", SingleGuest: true}, {ID: ext, Name: "ext", Team: "T0PARTNER", Stranger: true},
		{ID: gone, Name: "gone", Deleted: true}}
	f.Channels = []*FChannel{
		{ID: "C0GEN", Name: "general", Members: []string{scanUser, chgUser, alice, bob}, Messages: []*FMessage{
			{TS: day1, User: alice, Text: "first words", Replies: []*FMessage{{TS: "1773140100.000100", User: bob, Text: "a reply"}}},
			{TS: day2, User: bob, Text: "later words"},
		}},
		{ID: "C0OPS", Name: "ops", Members: []string{scanUser, chgUser, bob, gina, solo}},
		{ID: "G0SEC", Name: "secret", Private: true, Members: []string{scanUser, chgUser, alice, gina}, Messages: []*FMessage{{TS: day2, User: alice, Text: "code MARK-123"}}},
		{ID: "C0EXT", Name: "partners", Private: true, External: true, Members: []string{scanUser, alice, ext}},
		{ID: "D0DM", Name: "", IM: true, Members: []string{scanUser, alice}},
		{ID: "G0HID", Name: "hidden", Private: true, Members: []string{bob}},
	}
	f.Files = []*FFile{
		{ID: "F1", Name: "plan.txt", User: alice, Content: "the plan", Channels: []string{"G0SEC"}, Created: 1773140000},
		{ID: "F2", Name: "flyer.txt", User: bob, Content: "open day", Channels: []string{"C0GEN"}, Link: true, Created: 1773140000},
		{ID: "F3", Name: "sheet", User: bob, Remote: true, Channels: []string{"C0GEN"}, Created: 1773140000},
		{ID: "F4", Name: "mine.txt", User: scanUser, Content: "note", Created: 1773140000},
	}
	f.Groups["S01"] = []string{alice, bob}
	return f
}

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

func accessFacts(t testing.TB, s *session) []connector.AccessFact {
	t.Helper()
	var out []connector.AccessFact
	if err := s.ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error { out = append(out, a); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func gapsOf(facts []connector.AccessFact) []string {
	var out []string
	for _, f := range facts {
		if f.Gap != nil {
			out = append(out, f.Gap.Object+f.Gap.Group)
		}
	}
	slices.Sort(out)
	return out
}

func zeroTime() time.Time { return time.Time{} }

func sprint(v ...any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func is(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}
