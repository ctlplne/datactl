package changes_test

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/connector"
)

// TestRecordsTellTheTruth runs random changes while answers get lost, workers
// die, the provider refuses, colleagues edit and operators change their mind.
// Whatever happened, the record of every step must match what the provider saw.
func TestRecordsTellTheTruth(t *testing.T) {
	var lines []string
	for i := range 8 {
		lines = append(lines, fmt.Sprintf("p%d in g%d", i, i%3))
	}
	lines = append(lines, "g0 in g1", "g1 on a.csv", "g2 on a.csv", "g0 on b.csv", "p7 on b.csv")
	w := newWorld(t, lines...)
	rounds := 60
	if testing.Short() {
		rounds = 15
	}
	seen := map[string]int{}
	for round := range rounds {
		rng := rand.New(rand.NewPCG(uint64(round+1), 0xC4A6E)) //nolint:gosec // reproducible rounds
		w.fresh(lines...)
		var chosen []string
		for _, i := range rng.Perm(len(lines))[:1+rng.IntN(4)] {
			chosen = append(chosen, lines[i])
		}
		// The service sorts memberships before grants.
		slices.SortStableFunc(chosen, func(a, b string) int { return strings.Count(a, " on ") - strings.Count(b, " on ") })
		id := w.approved(w.proposal(rng.IntN(3), chosen...))
		var story []string
		note := func(format string, a ...any) { story = append(story, fmt.Sprintf(format, a...)) }
		faults := 0
		estate.SetHook(func(op, ref, phase string) error {
			if faults > 6 || rng.IntN(4) > 0 {
				return nil
			}
			faults++
			switch k := rng.IntN(6); {
			case k == 0:
				note("the worker dies %s %s %s", phase, op, ref)
				runtime.Goexit()
			case k == 1 && (op == "apply" || op == "revert"):
				note("the answer to %s %s is lost %s the effect", op, ref, phase)
				return connector.ErrUncertain
			case k == 2 && phase == "before":
				note("%s %s fails", op, ref)
				return errors.New("connection reset")
			case k == 3 && op == "apply" && phase == "before":
				note("%s %s is refused", op, ref)
				if rng.IntN(2) == 0 {
					return connector.ErrImpossible
				}
				return connector.ErrDenied
			case k == 4:
				x := chosen[rng.IntN(len(chosen))]
				if rng.IntN(3) == 0 {
					x = "no " + x
				}
				note("a colleague edits %q %s %s %s", x, phase, op, ref)
				estate.Edit(x)
			}
			return nil
		})
		w.start(id)
		for turn := 0; ; turn++ {
			if turn > 80 {
				t.Fatalf("round %d never ends: %s\n%v", round, w.get(id).State, story)
			}
			if o := w.step(); o != nil {
				if o.crashed {
					w.takeover()
				}
				if rng.IntN(8) == 0 {
					if status, _ := w.operator.Do("POST", "/api/v1/changes/"+id+"/pause", map[string]any{"reason": "a second look"}, nil); status < 300 {
						note("the operator pauses")
					}
				}
				continue
			}
			c := w.get(id)
			if c.State != "paused" {
				break
			}
			if rng.IntN(4) == 0 {
				note("the operator gives up")
				w.analyst.Must("POST", "/api/v1/changes/"+id+"/cancel", map[string]any{"reason": "enough"}, nil)
				continue
			}
			note("the operator continues")
			if status, code := w.operator.Do("POST", "/api/v1/changes/"+id+"/execute", map[string]any{}, nil); status >= 300 {
				note("which is refused: %s", code)
				w.analyst.Must("POST", "/api/v1/changes/"+id+"/cancel", map[string]any{"reason": "refused"}, nil)
			}
		}
		estate.SetHook(nil)
		c := w.get(id)
		seen[c.State]++
		effects := estate.Effects()
		fail := func(format string, a ...any) {
			t.Helper()
			t.Errorf("round %d: %s\nstate %s: %s\nitems:\n%s\nstory:\n%s\neffects:\n%s", round, fmt.Sprintf(format, a...), c.State, c.Outcome, steps(c), strings.Join(story, "\n"), strings.Join(effects, "\n"))
		}
		if !slices.Contains([]string{"verified", "unverified", "partial", "failed", "cancelled"}, c.State) {
			fail("the change ended as %s", c.State)
		}
		for i, line := range chosen {
			removals, edited, ranOver := 0, false, false
			for _, e := range effects {
				switch e {
				case "colleague: " + line, "colleague: no " + line:
					edited = true
				case "datactl: no " + line:
					removals++
					ranOver = ranOver || edited
				}
			}
			it := c.Items[i]
			if it.Text != "permission "+line {
				t.Fatalf("round %d: step %d is %q, want %q", round, i, it.Text, line)
			}
			seen["step "+it.State]++
			switch {
			case removals > 1:
				fail("%q was removed %d times", line, removals)
			case ranOver:
				fail("%q was removed after a colleague had changed it", line)
			case it.State == "done" && removals != 1:
				// A colleague may have removed it while the answer was lost. Then
				// nobody can tell who did it.
				if !slices.Contains(effects, "colleague: no "+line) {
					fail("%q is recorded as done and never happened", line)
				}
			case it.State != "done" && removals == 1:
				fail("%q happened and is recorded as %s", line, it.State)
			case !slices.Contains([]string{"done", "already", "conflict", "refused", "failed", "cancelled"}, it.State):
				fail("%q ended as %s", line, it.State)
			}
		}
		for _, e := range effects {
			if ref, ok := strings.CutPrefix(e, "datactl: no "); ok && !slices.Contains(chosen, ref) {
				fail("something outside the plan was changed: %s", ref)
			}
		}
		if t.Failed() {
			return
		}
	}
	t.Logf("%d rounds: %v", rounds, seen)
	for _, k := range []string{"verified", "partial", "failed", "step conflict", "step refused", "step failed", "step cancelled"} {
		if seen[k] == 0 && !testing.Short() {
			t.Errorf("no round ended with %s; the rounds prove little", k)
		}
	}
}

func steps(c changes.Change) string {
	var b strings.Builder
	for _, it := range c.Items {
		fmt.Fprintf(&b, "  %s: %s %s (%d attempts) %s\n", it.Text, it.State, it.Observed, it.Attempts, it.Note)
	}
	return b.String()
}
