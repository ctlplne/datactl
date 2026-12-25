package documents

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/taxonomy"
	"github.com/ctlplne/datactl/lab/documents/check"
)

// Every label of the practice split is re-checked by the independent checker.
func TestPracticeLabelsHold(t *testing.T) {
	for seed := uint64(1); seed <= 3; seed++ {
		out, labels := generated(t, prSplit, seed)
		ls, err := check.ReadLabels(filepath.Join(labels, "labels.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		problems := check.Verify(out, ls)
		for i, p := range problems {
			if i > 60 {
				break
			}
			t.Error(p)
		}
		t.Logf("seed %d: %d files, %d problems", seed, len(ls), len(problems))
	}
}

func TestPracticeSizeAndShare(t *testing.T) {
	files, err := Build(1, prSplit)
	if err != nil {
		t.Fatal(err)
	}
	types, langs, formats := map[string]bool{}, map[string]bool{}, map[string]bool{}
	clean := 0
	for _, f := range files {
		types[f.Label.DocType], langs[f.Label.Language], formats[f.Label.Format] = true, true, true
		if len(f.Label.Expected) == 0 {
			clean++
		}
		for _, e := range f.Label.Expected {
			if _, ok := taxonomy.Lookup(e.Class); !ok {
				t.Errorf("%s: unknown class %s", f.Path, e.Class)
			}
		}
		for _, m := range f.Label.MustNot {
			if _, ok := taxonomy.Lookup(m.Class); !ok {
				t.Errorf("%s: unknown look-alike class %s", f.Path, m.Class)
			}
		}
	}
	if len(files) < 1500 {
		t.Errorf("%d files, want at least 1500", len(files))
	}
	if len(types) < 160 {
		t.Errorf("%d document types, want at least 160", len(types))
	}
	if len(langs) != len(Tags) {
		t.Errorf("%d languages, want %d", len(langs), len(Tags))
	}
	for _, f := range []string{"txt", "md", "html", "csv", "tsv", "json", "ndjson", "yaml", "xml", "ini", "env", "log", "eml", "mbox", "docx", "odt", "xlsx", "ods", "pptx", "pdf", "rtf", "sql", "py", "zip"} {
		if !formats[f] {
			t.Errorf("no file of format %s", f)
		}
	}
	if share := float64(clean) / float64(len(files)); share < 0.4 {
		t.Errorf("%.2f of files are clean, want at least 0.40", share)
	}
	t.Logf("%d files, %d types, %d formats, %d clean", len(files), len(types), len(formats), clean)
}

// A class that is common in real files must appear in at least twelve ways,
// and every way written down must reach a document.
func TestPracticeWays(t *testing.T) {
	files, err := Build(1, prSplit)
	if err != nil {
		t.Fatal(err)
	}
	for class, ways := range prWays {
		if _, ok := taxonomy.Lookup(class); !ok {
			t.Errorf("ways are written for unknown class %s", class)
		}
		if len(ways) < 12 {
			t.Errorf("%s has %d ways, want at least 12", class, len(ways))
		}
	}
	// Source code and device configurations vary by dialect, not by label:
	// each dialect is its own document type.
	dialects := map[string]map[string]bool{"ip.source_code": {}, "network.device_config": {}}
	for _, f := range files {
		for _, e := range f.Label.Expected {
			if m, ok := dialects[e.Class]; ok {
				m[f.Label.DocType] = true
			}
		}
	}
	for class, m := range dialects {
		if len(m) < 12 {
			t.Errorf("%s appears in %d document types, want at least 12", class, len(m))
		}
	}
	// The classes without ways of their own must be the known rare ones.
	rare := map[string]bool{"personal.gov_id.br_cnpj": true, "personal.gov_id.mx_curp": true, "personal.gov_id.za_id": true,
		"personal.gov_id.jp_my_number": true, "personal.gov_id.kr_rrn": true, "personal.gov_id.cn_resident_id": true,
		"ip.source_code": true, "network.device_config": true}
	for _, c := range taxonomy.Builtin() {
		if len(prWays[c.ID]) == 0 && !rare[c.ID] {
			t.Errorf("no ways for %s", c.ID)
		}
	}
	// A way is in use when a carrier has planned it.
	planned := map[string]bool{}
	for _, c := range prCarrierList {
		for _, entries := range c.plan {
			for _, w := range entries {
				planned[w] = true
			}
		}
	}
	for class, ways := range prWays {
		for _, w := range ways {
			if _, text, tagged := strings.Cut(w, "\t"); tagged {
				w = text
			}
			if !planned[w] {
				t.Errorf("%s: a way is never written: %.40q", class, w)
			}
		}
	}
}

func TestPracticeDeterministic(t *testing.T) {
	a, err := Build(5, prSplit)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Build(5, prSplit)
	c, _ := Build(6, prSplit)
	if len(a) != len(b) {
		t.Fatal("different number of files")
	}
	same, data := 0, map[string]bool{}
	for _, f := range c {
		data[f.Label.SHA256] = true
	}
	for i := range a {
		if a[i].Path != b[i].Path || !bytes.Equal(a[i].Data, b[i].Data) {
			t.Fatalf("file %d differs between runs: %s", i, a[i].Path)
		}
		if data[a[i].Label.SHA256] {
			same++
		}
	}
	if same > len(a)/20 {
		t.Errorf("%d of %d files are identical under another seed", same, len(a))
	}
}

// The practice prose is new wording: it must not repeat the dev or test split.
// Only counts are printed, so that the test split stays unread.
func TestPracticeSharesNoProse(t *testing.T) {
	mine := map[string]bool{}
	for _, s := range registry[prSplit] {
		if s.Prose {
			mine[s.ID] = true
		}
	}
	runs := func(split string, keep map[string]bool) map[string]bool {
		files, err := Build(1, split)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, f := range files {
			if keep != nil && !keep[f.Label.DocType] {
				continue
			}
			for k := range shingles(strings.Join(check.Extract(f.Path, f.Data, 0), "\n")) {
				out[k] = true
			}
		}
		return out
	}
	own := runs(prSplit, mine)
	for _, other := range []string{"dev", "test"} {
		theirs, shared := runs(other, nil), 0
		for k := range own {
			if theirs[k] {
				shared++
			}
		}
		if len(own) == 0 || float64(shared)/float64(len(own)) > 0.02 {
			t.Errorf("%d of %d six-word runs of the practice split also occur in %s", shared, len(own), other)
		}
		t.Logf("practice prose runs shared with %s: %d of %d", other, shared, len(own))
	}
}
