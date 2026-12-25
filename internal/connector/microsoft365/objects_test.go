package microsoft365

import (
	"context"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// grantLines are the grants on the named objects, with everything that makes a
// grant the same grant in the inventory.
func grantLines(facts []connector.AccessFact, objects map[string]bool) []string {
	var out []string
	for _, f := range facts {
		if g := f.Grant; g != nil && objects[g.Resource] {
			out = append(out, sprint(g.Resource, g.Principal, g.Actions, g.Native, g.Condition, g.Inherited, g.ChangeRef, g.ExpiresAt))
		}
	}
	slices.Sort(out)
	return out
}

// TestReadingObjectsSaysWhatAFullReadSays: the pipeline ends every grant on a
// named object that the object read does not report again, so both reads have
// to produce the very same grants, groups and memberships.
func TestReadingObjectsSaysWhatAFullReadSays(t *testing.T) {
	for seed := range uint64(40) {
		f := random(t, rand.New(rand.NewPCG(seed, 11)))
		s := open(t, f, nil)
		full := access(t, s)
		var refs []connector.Ref
		objects := map[string]bool{}
		for _, o := range discovered(t, s, connector.Scope{}, "").objects {
			if strings.Contains(o.Ref.ID, "/item/") {
				refs = append(refs, o.Ref)
				objects[o.Ref.ID] = true
			}
		}
		var some []connector.AccessFact
		if err := s.ReadObjectAccess(context.Background(), refs, func(a connector.AccessFact) error { some = append(some, a); return nil }); err != nil {
			t.Fatal(err)
		}
		if a, b := grantLines(full, objects), grantLines(some, objects); !slices.Equal(a, b) {
			t.Fatalf("seed %d:\nfull  %q\nitems %q", seed, a, b)
		}
		// Whatever it names is as the full read names it.
		known := map[string]bool{}
		for _, x := range full {
			x.Gap = nil
			known[sprint(x)] = true
		}
		emitted := map[string]bool{}
		for _, x := range some {
			switch {
			case x.Principal != nil:
				emitted[x.Principal.Ref.ID] = true
			case x.Membership != nil:
				if !emitted[x.Membership.Member] || !emitted[x.Membership.Group] {
					t.Fatalf("seed %d: a membership before its principals: %+v", seed, x.Membership)
				}
			case x.Grant != nil && !emitted[x.Grant.Principal]:
				t.Fatalf("seed %d: a grant before its principal", seed)
			}
			if x.Gap == nil && x.Grant == nil && !known[sprint(x)] {
				t.Fatalf("seed %d: the object read says something else: %s", seed, sprint(x))
			}
		}
	}
}

// TestChangedRecipientsAreAnotherGroup: a read of the objects alone ends what a
// recipient had through a link once the recipient was taken off it.
func TestChangedRecipientsAreAnotherGroup(t *testing.T) {
	f := world(t)
	s := open(t, f, nil)
	pay := s.id("item", siteA, "b!driveA", "pay")
	groupOf := func() string {
		var out string
		err := s.ReadObjectAccess(context.Background(), []connector.Ref{{ID: pay}}, func(a connector.AccessFact) error {
			if g := a.Grant; g != nil && strings.Contains(g.Principal, ":p-alice:") {
				out = g.Principal
			}
			return nil
		})
		if err != nil || out == "" {
			t.Fatal(out, err)
		}
		return out
	}
	before := groupOf()
	f.Edit(func() { f.Sites[0].Drives[0].Item("hr").Perms[1].Users = []string{alice, bob} })
	if groupOf() == before {
		t.Fatal("the group stayed although its holders changed")
	}
}
