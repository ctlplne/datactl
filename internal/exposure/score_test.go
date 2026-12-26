package exposure_test

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/exposure"
)

func randomFacts(r *rand.Rand) exposure.Facts {
	pick := func(list ...string) string { return list[r.IntN(len(list))] }
	f := exposure.Facts{Tier: pick("", "public", "internal", "confidential", "restricted"), Content: pick("complete", "sampled", "partial", "denied", "not_inspected"),
		Stale: r.IntN(5) == 0, Occurrences: r.Int64N(10000), People: r.IntN(2000), Outsiders: r.IntN(5), Machines: r.IntN(5), Agents: r.IntN(3),
		Everybody: r.IntN(5) == 0, Public: r.IntN(8) == 0, Approved: r.IntN(4), Unapproved: r.IntN(50), Owned: r.IntN(2) == 0, UsageKnown: r.IntN(2) == 0, UnusedCount: r.IntN(10)}
	if r.IntN(6) == 0 {
		f.ReachUnknown = "its permissions were never read"
	}
	return f
}

func randomWeights(r *rand.Rand) exposure.Weights {
	w := exposure.Weights{}
	for k := range exposure.DefaultWeights() {
		w[k] = r.IntN(1001)
	}
	w[exposure.Sensitivity]++
	return w
}

// More reach never ranks lower, an approval never ranks higher, and losing
// knowledge never ranks lower. With default and with arbitrary weights.
func TestTheRankOnlyMovesTheRightWay(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	more := map[string]func(*exposure.Facts){
		"a person":           func(f *exposure.Facts) { f.People++; f.Unapproved++ },
		"an outsider":        func(f *exposure.Facts) { f.Outsiders++; f.People++; f.Unapproved++ },
		"a machine":          func(f *exposure.Facts) { f.Machines++ },
		"an agent":           func(f *exposure.Facts) { f.Agents++ },
		"everybody":          func(f *exposure.Facts) { f.Everybody = true },
		"the public":         func(f *exposure.Facts) { f.Public = true },
		"nobody accepts it":  func(f *exposure.Facts) { f.Owned = false },
		"more findings":      func(f *exposure.Facts) { f.Occurrences += 100 },
		"an unused access":   func(f *exposure.Facts) { f.UnusedCount++ },
		"reach unknown":      func(f *exposure.Facts) { f.ReachUnknown = "cannot be read" },
		"a group in shadow":  func(f *exposure.Facts) { f.Opaque++ },
		"content unreadable": func(f *exposure.Facts) { f.Content = "denied" },
		"use not collected":  func(f *exposure.Facts) { f.UsageKnown = false },
		"changed since read": func(f *exposure.Facts) { f.Stale = true },
	}
	for i := range 2000 {
		f := randomFacts(r)
		w := exposure.DefaultWeights()
		if i%2 == 1 {
			w = randomWeights(r)
		}
		before := exposure.Rank(f, w, nil)
		for name, change := range more {
			g := f
			change(&g)
			// Coverage and content state move both ways: stale after denied
			// reads as less unread. The data multiplier must still not fall.
			if name == "changed since read" && f.Content != "complete" && f.Content != "sampled" {
				continue
			}
			if after := exposure.Rank(g, w, nil); after.Score < before.Score {
				t.Fatalf("%s lowered the rank from %d to %d: %+v", name, before.Score, after.Score, f)
			}
		}
		if f.Unapproved > 0 {
			g := f
			g.Unapproved--
			g.Approved++
			if after := exposure.Rank(g, w, nil); after.Score > before.Score {
				t.Fatalf("an approval raised the rank from %d to %d: %+v", before.Score, after.Score, f)
			}
		}
		if before.KnownScore > before.Score {
			t.Fatalf("the known rank %d is above the rank %d: %+v", before.KnownScore, before.Score, f)
		}
		// Setting a factor aside never raises, and growth ends the setting aside.
		for _, x := range before.Factors {
			aside := map[string]exposure.SetAside{x.Name: {Value: x.Value, ID: "x"}}
			if got := exposure.Rank(f, w, aside); got.Score > before.Score {
				t.Fatalf("setting %s aside raised the rank: %+v", x.Name, f)
			}
			for name, change := range more {
				g := f
				change(&g)
				if name == "changed since read" || name == "content unreadable" {
					continue
				}
				if a, b := exposure.Rank(f, w, aside), exposure.Rank(g, w, aside); b.Score < a.Score {
					t.Fatalf("with %s set aside, %s lowered the rank from %d to %d: %+v", x.Name, name, a.Score, b.Score, f)
				}
			}
		}
	}
}

func TestWhatIsNotKnownCountsAsTheWorst(t *testing.T) {
	w := exposure.DefaultWeights()
	clean := exposure.Facts{Content: "complete", Tier: "internal", People: 1, Unapproved: 1, Owned: true}
	unread := clean
	unread.Content, unread.Tier = "not_inspected", ""
	a, b := exposure.Rank(clean, w, nil), exposure.Rank(unread, w, nil)
	restricted := clean
	restricted.Tier = "restricted"
	restricted.Occurrences = 1 << 40
	c := exposure.Rank(restricted, w, nil)
	if !b.Uncertain || a.Uncertain || b.Score <= a.Score || b.Score < c.Score {
		t.Fatalf("clean %d, unread %d (uncertain %t), full of restricted data %d", a.Score, b.Score, b.Uncertain, c.Score)
	}
	sum := 0.0
	for _, f := range c.Factors {
		if f.Name != exposure.Sensitivity && f.Name != exposure.Volume {
			sum += f.Points
		}
	}
	if d := sum - float64(c.Score); d > 0.6 || d < -0.6 {
		t.Fatalf("the points add up to %.2f and the rank is %d", sum, c.Score)
	}
}

func TestWeightsAreChecked(t *testing.T) {
	for name, change := range map[string]func(exposure.Weights){
		"a negative weight": func(w exposure.Weights) { w["people"] = -1 },
		"a missing factor":  func(w exposure.Weights) { delete(w, "public") },
		"an unknown factor": func(w exposure.Weights) { w["luck"] = 1 },
		"no data at all":    func(w exposure.Weights) { w["sensitivity"], w["volume"] = 0, 0 },
	} {
		w := exposure.DefaultWeights()
		change(w)
		if w.Check() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := exposure.DefaultWeights().Check(); err != nil {
		t.Fatal(err)
	}
}

func TestUnknownContentIsNeverExplainedAsClean(t *testing.T) {
	for _, f := range []exposure.Facts{
		{Content: "denied"}, {Content: "not_inspected"}, {Content: "partial"},
		{Content: "complete", Stale: true}, {Content: "sampled"},
	} {
		r := exposure.Rank(f, exposure.DefaultWeights(), nil)
		seen := 0
		for _, factor := range r.Factors {
			if factor.Name == exposure.Sensitivity || factor.Name == exposure.Volume {
				seen++
				if !factor.Unknown || !strings.Contains(factor.Why, "unknown") || strings.Contains(factor.Why, "0 occurrences") || strings.Contains(factor.Why, "no sensitive data") {
					t.Errorf("%s stale=%t, %s gave false assurance", f.Content, f.Stale, factor.Name)
				}
			}
		}
		if seen != 2 || !r.Uncertain {
			t.Error("incomplete inspection must retain uncertainty")
		}
	}
	observed := exposure.Facts{Content: "sampled", Tier: "restricted", Occurrences: 3, Classes: []exposure.Class{{Class: "personal.email", Tier: "restricted", Count: 3}}}
	for _, factor := range exposure.Rank(observed, exposure.DefaultWeights(), nil).Factors {
		if factor.Name == exposure.Sensitivity && (factor.Unknown || !strings.Contains(factor.Why, "restricted")) {
			t.Error("the sample established the highest sensitivity")
		}
		if factor.Name == exposure.Volume && (!factor.Unknown || !strings.Contains(factor.Why, "3 occurrences") || !strings.Contains(factor.Why, "unknown")) {
			t.Error("observed occurrences do not establish a total")
		}
	}
}

func TestFactorExplanationsUseSingularCounts(t *testing.T) {
	facts := exposure.Facts{
		Content: "complete", Tier: "restricted", Classes: []exposure.Class{{}}, Occurrences: 1,
		People: 1, Machines: 1, Agents: 1, Outsiders: 1, Unapproved: 1,
		UsageKnown: true, UnusedCount: 1,
	}
	want := map[string]string{
		exposure.Volume:     "1 occurrence in 1 class",
		exposure.People:     "1 person",
		exposure.Machines:   "1 service or application",
		exposure.Agents:     "1 AI agent",
		exposure.Outside:    "1 identity from another organisation",
		exposure.Unapproved: "1 reader without approval, 0 with approval",
		exposure.Unused:     "1 reader did not use it for 90 days",
	}
	for _, f := range exposure.Rank(facts, exposure.DefaultWeights(), nil).Factors {
		if s, ok := want[f.Name]; ok {
			if f.Why != s {
				t.Errorf("unexpected singular explanation for %s", f.Name)
			}
			delete(want, f.Name)
		}
	}
	if len(want) > 0 {
		t.Fatal("expected factors missing from the rank")
	}
}
