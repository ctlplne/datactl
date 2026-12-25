package classify

import (
	"strings"
	"testing"
)

func bluefin(t *testing.T) Detector {
	t.Helper()
	pos := []string{
		"The board approved the valuation for Bluefin and the merger team will send the term sheet to the target.",
		"Bluefin diligence starts Monday; keep the acquisition price confidential until signing.",
		"Legal reviewed the Bluefin merger agreement and the target's disclosure schedule.",
	}
	neg := []string{
		"The bluefin tuna is among the fastest fish in the ocean and migrates across the Atlantic.",
		"Fishing quotas for bluefin were reduced after the ocean survey counted fewer fish.",
		"A bluefin tuna can weigh several hundred kilograms.",
	}
	def := TermDefinition{Terms: []string{"Bluefin"}, Bias: DefaultTermBias, Context: LearnContext([]string{"Bluefin"}, pos, neg)}
	d, err := NewTermDetector("r1", "1", "custom.project_bluefin", def)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func score(d Detector, text string) (float64, []Match) {
	var ms []Match
	best := 0.0
	d.Find(&Input{Text: text}, func(m Match) { ms = append(ms, m); best = max(best, m.Confidence) })
	return best, ms
}

// The code name is sensitive in deal material and harmless in a nature article.
func TestCodeNameNeedsItsContext(t *testing.T) {
	d := bluefin(t)
	deal, ms := score(d, "Agenda: Bluefin valuation update and next steps for the merger.")
	if deal < 0.6 || len(ms) != 1 || ms[0].Start != 8 || ms[0].End != 15 {
		t.Fatalf("deal material: %.2f %+v", deal, ms)
	}
	if fish, _ := score(d, "Bluefin tuna season opens; the ocean is warm and the fish are close to shore."); fish > 0.3 {
		t.Fatalf("nature article: %.2f", fish)
	}
	if bare, _ := score(d, "Bluefin."); bare >= DefaultFloor {
		t.Fatalf("a bare mention must stay below the threshold: %.2f", bare)
	}
	for _, s := range ms[0].Signals {
		if strings.Contains(s.Detail, "Agenda") {
			t.Fatal("signals must not quote the document")
		}
	}
}

func TestTermBoundariesAndSpacing(t *testing.T) {
	d, err := NewTermDetector("r", "1", "custom.x", TermDefinition{Terms: []string{"Project Heron"}, Bias: 2})
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]int{"project   heron": 1, "PROJECT\nHERON kicks off": 1, "project heronry": 0, "subproject heron": 0, "Straße Project Heron İstanbul Project-Heron": 2} {
		if _, ms := score(d, text); len(ms) != want {
			t.Errorf("%q: %d matches, want %d", text, len(ms), want)
		} else {
			for _, m := range ms {
				if !strings.EqualFold(strings.Join(strings.FieldsFunc(text[m.Start:m.End], func(r rune) bool { return r == ' ' || r == '\n' || r == '-' }), " "), "project heron") {
					t.Errorf("%q: offsets select %q", text, text[m.Start:m.End])
				}
			}
		}
	}
}

func TestDefinitionValidation(t *testing.T) {
	for _, d := range []TermDefinition{{}, {Terms: []string{"ab"}}, {Terms: []string{"abc"}, Context: []ContextWeight{{Word: "x", Weight: 9}}}} {
		if d.Validate() == nil {
			t.Errorf("accepted %+v", d)
		}
	}
}

type setOf map[string]bool

func (s setOf) Contains(v string) bool { return s[v] }
func (s setOf) MaxLength() int         { return 16 }

func TestExactValues(t *testing.T) {
	d := NewExactDetector("r", "1", "custom.badge", setOf{"ab1234": true})
	_, ms := score(d, "badge AB-1234 and ab1235, also ab1234.")
	if len(ms) != 2 {
		t.Fatalf("matches: %+v", ms)
	}
}
