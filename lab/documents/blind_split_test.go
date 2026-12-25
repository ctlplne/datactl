package documents

import (
	"os"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/lab/documents/check"
)

// The blind split is a third, larger measure written after the dev and test
// splits were closed. These tests fix its size and its separation from them.
func TestBlindSizeAndCoverage(t *testing.T) {
	files, err := Build(1, "blind")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 1000 {
		t.Errorf("%d files, want at least 1000", len(files))
	}
	types, formats := map[string]bool{}, map[string]bool{}
	perLang := map[string]int{}
	clean, reserved := 0, 0
	for _, f := range files {
		types[f.Label.DocType], formats[f.Label.Format] = true, true
		perLang[f.Label.Language]++
		if len(f.Label.Expected) == 0 {
			clean++
		}
		if f.Label.ReservedUsed {
			reserved++
		}
	}
	if len(types) < 120 {
		t.Errorf("%d document types, want at least 120", len(types))
	}
	if clean < 180 {
		t.Errorf("%d files with nothing sensitive, want at least 180", clean)
	}
	for _, tag := range Tags {
		min := 1
		if !strings.HasPrefix(tag, "en-") {
			min = 40
		}
		if perLang[tag] < min {
			t.Errorf("language %s has %d files, want at least %d", tag, perLang[tag], min)
		}
	}
	for _, f := range []string{"txt", "md", "html", "csv", "tsv", "json", "ndjson", "yaml", "env", "log", "eml", "mbox", "docx", "odt", "xlsx", "ods", "pptx", "pdf", "rtf", "sql", "py", "tf", "sh", "ipynb"} {
		if !formats[f] {
			t.Errorf("no file of format %s", f)
		}
	}
	if share := float64(reserved) / float64(len(files)); share < 0.4 || share > 0.6 {
		t.Errorf("%.2f of files use reserved values, want about half", share)
	}
}

// hashes of the six word runs of every file of a split: the text itself is
// never kept or printed, so the test teaches nothing about the other splits.
func runHashes(t *testing.T, split string, onlyProse bool) map[uint64]bool {
	t.Helper()
	files, err := Build(1, split)
	if err != nil {
		t.Fatal(err)
	}
	prose := map[string]bool{}
	for _, s := range registry[split] {
		if s.Prose {
			prose[s.ID] = true
		}
	}
	out := map[uint64]bool{}
	for _, f := range files {
		if onlyProse && !prose[f.Label.DocType] {
			continue
		}
		for k := range shingles(strings.Join(check.Extract(f.Path, f.Data, 0), "\n")) {
			var h uint64 = 14695981039346656037
			for i := 0; i < len(k); i++ {
				h = (h ^ uint64(k[i])) * 1099511628211
			}
			out[h] = true
		}
	}
	return out
}

// Less than two percent of the six word runs of the blind split's prose occur
// anywhere in either other split. The other splits are compared in full, so
// that a data type of theirs cannot hide shared wording.
func TestBlindSharesNoProseWithOtherSplits(t *testing.T) {
	blind := runHashes(t, "blind", true)
	for _, other := range []string{"dev", "test"} {
		oh := runHashes(t, other, false)
		shared := 0
		for h := range blind {
			if oh[h] {
				shared++
			}
		}
		share := float64(shared) / float64(len(blind))
		t.Logf("blind prose runs shared with %s: %d of %d", other, shared, len(blind))
		if share > 0.02 {
			t.Errorf("%d of %d six-word runs of the blind split also occur in the %s split", shared, len(blind), other)
		}
	}
}

// Blind split prose lives in files whose names start with blind_ and say so,
// and nothing outside them registers a blind type.
func TestBlindSourcesAreMarked(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	registers := []string{"blind(", "bltab(", "bcustom(", `registerPacks("blind"`, `Split: "blind"`, "bt{ID:"}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		b, _ := os.ReadFile(e.Name())
		src := string(b)
		if strings.HasPrefix(e.Name(), "blind_") {
			if !strings.Contains(src[:min(len(src), 600)], "Do not read") {
				t.Errorf("%s does not warn detector authors off in its header", e.Name())
			}
			continue
		}
		for _, r := range registers {
			if strings.Contains(src, r) {
				t.Errorf("%s registers or writes blind split content (%s) but is not named blind_*.go", e.Name(), r)
			}
		}
	}
}

func TestBlindDeterministic(t *testing.T) {
	a, err := Build(3, "blind")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Build(3, "blind")
	if len(a) != len(b) {
		t.Fatal("different number of files")
	}
	for i := range a {
		if a[i].Path != b[i].Path || a[i].Label.SHA256 != b[i].Label.SHA256 {
			t.Fatalf("file %d differs between runs: %s", i, a[i].Path)
		}
	}
}

func TestBlindLabelsHold(t *testing.T) {
	out, labels := generated(t, "blind", 1)
	ls, err := check.ReadLabels(labels + "/labels.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	problems := check.Verify(out, ls)
	for i, p := range problems {
		if i > 40 {
			break
		}
		t.Error(p)
	}
	t.Logf("blind: %d files, %d problems", len(ls), len(problems))
}

// Look-alikes are never also expected, in this split as in the others.
func TestBlindLookalikesAreNeverExpected(t *testing.T) {
	files, err := Build(1, "blind")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		exp := map[string]map[string]bool{}
		for _, e := range f.Label.Expected {
			exp[e.Class] = map[string]bool{}
			for _, v := range e.Values {
				exp[e.Class][v.Value] = true
			}
		}
		for _, m := range f.Label.MustNot {
			for _, v := range m.Values {
				if exp[m.Class][v] {
					t.Errorf("%s: %q is both expected and must-not for %s", f.Path, v, m.Class)
				}
			}
		}
	}
}
