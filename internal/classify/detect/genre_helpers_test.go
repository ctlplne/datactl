package detect

import (
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
)

// genreCase is one invented document for a whole-document class.
type genreCase struct {
	lang, text string
}

// runGenre checks that every positive reaches the default threshold for the
// class and that no negative does, and that the explanation of a positive
// names evidence of more than one kind.
func runGenre(t *testing.T, class string, pos, neg []genreCase) {
	t.Helper()
	if len(pos) < 15 || len(neg) < 15 {
		t.Fatalf("%s: %d positives and %d negatives, want at least 15 of each", class, len(pos), len(neg))
	}
	langs := map[string]bool{}
	for i, c := range pos {
		langs[c.lang] = true
		ms := findGenre(classify.Input{Text: c.text})
		m, ok := best(ms, class)
		if !ok || m.Confidence < DefaultThreshold {
			t.Errorf("%s positive %d (%s) not found: %.2f %v", class, i, c.lang, m.Confidence, summarize(ms))
			continue
		}
		if len(m.Signals) < 2 {
			t.Errorf("%s positive %d (%s): fewer than two signals explain the match: %v", class, i, c.lang, m.Signals)
		}
	}
	if len(langs) < 5 {
		t.Errorf("%s: positives cover %d languages, want at least 5", class, len(langs))
	}
	for i, c := range neg {
		for _, m := range findGenre(classify.Input{Text: c.text}) {
			if m.Class == class && m.Confidence >= DefaultThreshold && m.State != classify.StateTest {
				t.Errorf("%s negative %d (%s) reported at %.2f; signals %v contrary %v", class, i, c.lang, m.Confidence, m.Signals, m.Contrary)
			}
		}
	}
}

// findGenre runs only the whole-document detectors, so that a key-value line
// matched by a field detector does not stand in for the document judgement.
func findGenre(in classify.Input) []classify.Match {
	var out []classify.Match
	for _, d := range Builtin() {
		id := d.Info().ID
		if !strings.HasSuffix(id, "/terms") && !strings.HasSuffix(id, "/document") && !strings.HasSuffix(id, "/tokens") {
			continue
		}
		d.Find(&in, func(m classify.Match) { out = append(out, m) })
	}
	return out
}

func inputOf(text string) classify.Input { return classify.Input{Text: text} }
