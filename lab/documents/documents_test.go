package documents

import (
	"bytes"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/lab/documents/check"
)

func generated(t *testing.T, split string, seed uint64) (out, labels string) {
	t.Helper()
	dir := t.TempDir()
	out, labels = filepath.Join(dir, "out"), filepath.Join(dir, "labels")
	if err := Generate(out, labels, seed, split); err != nil {
		t.Fatal(err)
	}
	return out, labels
}

// Every label is re-checked against the files by the independent checker.
func TestLabelsHold(t *testing.T) {
	for _, split := range []string{"dev", "test"} {
		out, labels := generated(t, split, 1)
		ls, err := check.ReadLabels(filepath.Join(labels, "labels.jsonl"))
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
		t.Logf("%s: %d files, %d problems", split, len(ls), len(problems))
	}
}

func TestSizeAndCoverage(t *testing.T) {
	for _, split := range []string{"dev", "test"} {
		files, err := Build(1, split)
		if err != nil {
			t.Fatal(err)
		}
		if len(files) < 700 {
			t.Errorf("%s: %d files, want at least 700", split, len(files))
		}
		types, langs, formats := map[string]bool{}, map[string]bool{}, map[string]bool{}
		reserved := 0
		for _, f := range files {
			types[f.Label.DocType], langs[f.Label.Language], formats[f.Label.Format] = true, true, true
			if f.Label.ReservedUsed {
				reserved++
			}
		}
		if len(types) < 60 {
			t.Errorf("%s: %d document types, want at least 60", split, len(types))
		}
		if len(langs) != len(Tags) {
			t.Errorf("%s: %d languages, want %d", split, len(langs), len(Tags))
		}
		for _, f := range []string{"txt", "md", "html", "csv", "tsv", "json", "ndjson", "yaml", "xml", "ini", "env", "log", "eml", "mbox", "docx", "odt", "xlsx", "ods", "pptx", "pdf", "rtf", "sql", "py", "zip"} {
			if !formats[f] {
				t.Errorf("%s: no file of format %s", split, f)
			}
		}
		if share := float64(reserved) / float64(len(files)); share < 0.4 || share > 0.6 {
			t.Errorf("%s: %.2f of files use reserved values, want about half", split, share)
		}
	}
}

func TestSplitsCoverTheSameTypes(t *testing.T) {
	ids := func(split string) []string {
		var out []string
		for _, s := range registry[split] {
			out = append(out, s.ID)
		}
		sort.Strings(out)
		return out
	}
	if a, b := strings.Join(ids("dev"), ","), strings.Join(ids("test"), ","); a != b {
		t.Errorf("dev and test register different document types:\n%s\n%s", a, b)
	}
}

func TestDeterministic(t *testing.T) {
	a, err := Build(7, "test")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Build(7, "test")
	if len(a) != len(b) {
		t.Fatal("different number of files")
	}
	for i := range a {
		if a[i].Path != b[i].Path || !bytes.Equal(a[i].Data, b[i].Data) || a[i].Label.SHA256 != b[i].Label.SHA256 {
			t.Fatalf("file %d differs between runs: %s", i, a[i].Path)
		}
	}
	c, _ := Build(8, "test")
	same := 0
	for i := range a {
		if i < len(c) && a[i].Label.SHA256 == c[i].Label.SHA256 {
			same++
		}
	}
	if same > len(a)/20 {
		t.Errorf("%d of %d files are identical under another seed", same, len(a))
	}
}

func TestOutputAndLabelsMustBeSeparate(t *testing.T) {
	dir := t.TempDir()
	if err := Generate(dir, filepath.Join(dir, "labels"), 1, "dev"); err == nil {
		t.Error("labels inside the output directory were accepted")
	}
	if err := Generate(filepath.Join(dir, "out"), dir, 1, "dev"); err == nil {
		t.Error("output inside the labels directory was accepted")
	}
	if err := Generate(filepath.Join(dir, "out"), filepath.Join(dir, "lab"), 1, "other"); err == nil {
		t.Error("an unknown split was accepted")
	}
}

var shingleWord = regexp.MustCompile(`[\p{L}]+`)

// shingles returns the six word runs of the prose of a document, with digits
// removed, so that wording shared between splits shows up.
func shingles(text string) map[string]bool {
	words := shingleWord.FindAllString(strings.ToLower(text), -1)
	out := map[string]bool{}
	for i := 0; i+6 <= len(words); i++ {
		out[strings.Join(words[i:i+6], " ")] = true
	}
	return out
}

// The test split must not reuse the dev split's prose. Prose types are the
// ones registered as prose; every other type is code or data whose structure
// shares keywords by nature.
func TestSplitsShareNoProse(t *testing.T) {
	proseTypes := map[string]bool{}
	for _, s := range registry["dev"] {
		if s.Prose {
			proseTypes[s.ID] = true
		}
	}
	texts := func(split string) map[string]map[string]bool {
		files, err := Build(1, split)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]map[string]bool{}
		for _, f := range files {
			if !proseTypes[f.Label.DocType] {
				continue
			}
			sh := shingles(strings.Join(check.Extract(f.Path, f.Data, 0), "\n"))
			if out[f.Label.DocType] == nil {
				out[f.Label.DocType] = map[string]bool{}
			}
			for k := range sh {
				out[f.Label.DocType][k] = true
			}
		}
		return out
	}
	dev, test := texts("dev"), texts("test")
	total, shared := 0, 0
	var sample []string
	for typ, ts := range test {
		for k := range ts {
			total++
			for _, ds := range dev {
				if ds[k] {
					shared++
					if len(sample) < 8 {
						sample = append(sample, typ+": "+k)
					}
					break
				}
			}
		}
	}
	// Short stock phrases ("best regards", "for the named recipient") may
	// coincide; anything above a small share means the wording was reused.
	if total == 0 || float64(shared)/float64(total) > 0.02 {
		t.Errorf("%d of %d six-word runs of the test split also occur in the dev split, e.g. %v", shared, total, sample)
	}
	t.Logf("test prose runs shared with dev: %d of %d", shared, total)
}

// Test split prose lives in files whose names start with test_ and say so.
func TestTestSourcesAreMarked(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		b, _ := os.ReadFile(e.Name())
		src := string(b)
		if strings.HasPrefix(e.Name(), "test_") {
			if !strings.Contains(src[:min(len(src), 600)], "Do not read") && !strings.Contains(src[:min(len(src), 900)], "MUST NOT READ") {
				t.Errorf("%s does not warn detector authors off in its header", e.Name())
			}
			continue
		}
		if strings.Contains(src, `const split = "test"`) || strings.Contains(src, `registerPacks("test"`) {
			t.Errorf("%s holds test split prose but is not named test_*.go", e.Name())
		}
	}
}

var secretShapes = []*regexp.Regexp{
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{30,}`),
	regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`),
	regexp.MustCompile(`sk_live_[0-9A-Za-z]{16,}`),
	regexp.MustCompile(`sk-(ant|proj)-[0-9A-Za-z_-]{20,}`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.`),
	regexp.MustCompile(`glpat-[0-9A-Za-z_-]{20}`),
	regexp.MustCompile(`https://hooks\.slack\.com/services/T[0-9A-Z]+/`),
	regexp.MustCompile(`\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b`),
	regexp.MustCompile(`\b4[0-9]{15}\b`),
}

// No source file of the package contains a literal that looks like a live
// secret or a real identifier; every such value is assembled at run time.
func TestNoSecretShapedLiteralInSources(t *testing.T) {
	err := filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") {
			return err
		}
		b, _ := os.ReadFile(p)
		if _, perr := parser.ParseFile(token.NewFileSet(), p, b, parser.SkipObjectResolution); perr != nil {
			t.Errorf("%s: %v", p, perr)
		}
		for _, re := range secretShapes {
			if loc := re.FindIndex(b); loc != nil {
				t.Errorf("%s: a literal matches a secret or identifier shape (%s)", p, re)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Look-alike values really are not findable as the class they imitate: the
// checker validates every expected value of a check-digit class and the
// generator must never list a look-alike as an expected value.
func TestLookalikesAreNeverExpected(t *testing.T) {
	for _, split := range []string{"dev", "test"} {
		files, err := Build(1, split)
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
}
