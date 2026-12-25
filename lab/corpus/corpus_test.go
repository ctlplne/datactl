package corpus

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/taxonomy"
	"github.com/ctlplne/datactl/lab/dataset/synth"
	"github.com/ctlplne/datactl/lab/dataset/synth/verify"
)

func TestRegistryCoversTheTaxonomy(t *testing.T) {
	have := map[string]bool{}
	for _, s := range registry() {
		if have[s.id] {
			t.Errorf("duplicate generator for %s", s.id)
		}
		have[s.id] = true
	}
	for _, c := range taxonomy.Builtin() {
		if !have[c.ID] {
			t.Errorf("no generator for %s", c.ID)
		}
	}
	for id := range have {
		if _, ok := taxonomy.Lookup(id); !ok {
			t.Errorf("%s is not a taxonomy class", id)
		}
	}
}

func spanText(r Record, s Span) string { return r.Text[s.Start:s.End] }

func TestSpansAreSound(t *testing.T) {
	recs, _ := Build(5, 24)
	langsSeen := map[string]bool{}
	checked := map[string]int{}
	for _, r := range recs {
		if !slices.Contains(Families, r.Family) {
			t.Fatalf("%s: unknown family %q", r.ID, r.Family)
		}
		if !utf8.ValidString(r.Text) {
			t.Fatalf("%s: text is not valid UTF-8", r.ID)
		}
		if r.Environment != "production" && r.Environment != "test" {
			t.Errorf("%s: environment %q", r.ID, r.Environment)
		}
		if r.Spans == nil || r.NegativesFor == nil {
			t.Errorf("%s: spans and negatives_for must be arrays", r.ID)
		}
		langsSeen[r.Language] = true
		for _, n := range r.NegativesFor {
			if _, ok := taxonomy.Lookup(n); !ok {
				t.Errorf("%s: negatives_for %s is not a class", r.ID, n)
			}
		}
		for _, s := range r.Spans {
			if s.Start < 0 || s.End > len(r.Text) || s.Start >= s.End && !strings.Contains(r.Text, "|\n") {
				t.Fatalf("%s: span out of range %+v (len %d)", r.ID, s, len(r.Text))
			}
			txt := spanText(r, s)
			if !utf8.ValidString(txt) {
				t.Fatalf("%s: span %s cuts a multi-byte character", r.ID, s.Class)
			}
			if _, ok := taxonomy.Lookup(s.Class); !ok {
				t.Errorf("%s: span class %s", r.ID, s.Class)
			}
			if slices.Contains(r.NegativesFor, s.Class) {
				t.Errorf("%s: %s is both a span and a hard negative", r.ID, s.Class)
			}
			v := txt
			if s.Class == "personal.gov_id.passport" && strings.Contains(v, "\n") {
				v = strings.TrimSpace(v[strings.LastIndex(v, "\n")+1:])
			}
			if s.Class == "personal.gov_id.passport" && !strings.Contains(r.Text[s.Start:s.End], "\n") {
				continue // a plain passport number has no check digit
			}
			if ok, known := verify.Check(s.Class, v); known {
				checked[s.Class]++
				if !ok {
					t.Errorf("%s: %s span fails its independent check", r.ID, s.Class)
				}
			}
		}
		if r.Format == "json" {
			var m map[string]any
			if err := json.Unmarshal([]byte(r.Text), &m); err != nil {
				t.Errorf("%s: json record does not parse: %v", r.ID, err)
				continue
			}
			want, _ := m[r.Field].(string)
			found := false
			for _, s := range r.Spans {
				found = found || spanText(r, s) == want
			}
			if len(r.Spans) > 0 && want != "" && !found && len(r.NegativesFor) == 0 {
				t.Errorf("%s: no span equals the %q field", r.ID, r.Field)
			}
		}
		if r.Format == "csv" || r.Format == "json" || r.Format == "log" || r.Format == "env" || r.Format == "yaml" || r.Format == "ini" {
			if r.Field == "" {
				t.Errorf("%s: structured record without a field", r.ID)
			}
		}
	}
	for _, l := range synth.Languages {
		if !langsSeen[l] {
			t.Errorf("no record in %s", l)
		}
	}
	for _, class := range []string{"payment.pan", "financial.iban", "personal.gov_id.de_tax_id", "personal.gov_id.jp_my_number", "financial.crypto_wallet", "personal.gov_id.passport"} {
		if checked[class] == 0 {
			t.Errorf("no %s span was independently checked", class)
		}
	}
}

func TestHardNegativeValues(t *testing.T) {
	byID := map[string]*spec{}
	for _, s := range registry() {
		byID[s.id] = s
	}
	for _, class := range failingClasses {
		for i := 0; i < 30; i++ {
			c := &gctx{r: synth.New(1, "fail/"+class+string(rune('a'+i))), lang: "en", org: orgList()[0]}
			v := byID[class].val(c)
			if class == "financial.crypto_wallet" {
				v = synth.BitcoinBech32(c.r)
			}
			bad, ok := mutate(c, class, v)
			if !ok {
				t.Fatalf("%s: no failing value", class)
			}
			if good, known := verify.Check(class, bad); !known || good {
				t.Errorf("%s: value meant to fail passes", class)
			}
		}
	}
	for _, class := range passingClasses {
		for i := 0; i < 30; i++ {
			c := &gctx{r: synth.New(1, "pass/"+class+string(rune('a'+i))), lang: "en", org: orgList()[0]}
			v := valueNoContext(c, byID[class])
			if class == "payment.pan" {
				if !verify.Luhn(v) || (v[0] != '9' && v[0] != '0') {
					t.Errorf("pan lookalike %q must pass Luhn and use no issuer prefix", v)
				}
				continue
			}
			if ok, known := verify.Check(class, v); !known || !ok {
				t.Errorf("%s: no-context value should pass the check", class)
			}
		}
	}
}

func TestDeterministicAndSplitsAreDisjoint(t *testing.T) {
	d1, d2 := t.TempDir(), t.TempDir()
	for _, d := range []string{d1, d2} {
		for _, s := range []string{"dev", "test"} {
			if err := Generate(d, 9, s, 20); err != nil {
				t.Fatal(err)
			}
		}
	}
	read := func(d, s string) []Record {
		b, err := os.ReadFile(filepath.Join(d, "corpus-"+s+".jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		var out []Record
		for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
			var r Record
			if err := json.Unmarshal(l, &r); err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		return out
	}
	for _, s := range []string{"dev", "test"} {
		a, _ := os.ReadFile(filepath.Join(d1, "corpus-"+s+".jsonl"))
		b, _ := os.ReadFile(filepath.Join(d2, "corpus-"+s+".jsonl"))
		if !bytes.Equal(a, b) || len(a) == 0 {
			t.Errorf("%s differs between runs or is empty", s)
		}
	}
	dev, test := read(d1, "dev"), read(d1, "test")
	orgs, groups, texts, ids := map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}
	for name, rs := range map[string][]Record{"dev": dev, "test": test} {
		for _, r := range rs {
			if o, ok := orgs[r.Organisation]; ok && o != name {
				t.Errorf("organisation %s is in both splits", r.Organisation)
			}
			orgs[r.Organisation] = name
			g := r.Family + "|" + r.Organisation
			if o, ok := groups[g]; ok && o != name {
				t.Errorf("group %s crosses splits", g)
			}
			groups[g] = name
			if o, ok := texts[r.Text]; ok && o != name {
				t.Errorf("identical text in both splits")
			}
			texts[r.Text] = name
			if o, ok := ids[r.ID]; ok && o != name {
				t.Errorf("id %s in both splits", r.ID)
			}
			ids[r.ID] = name
		}
	}
	covered := map[string]map[string]int{"dev": {}, "test": {}}
	for name, rs := range map[string][]Record{"dev": dev, "test": test} {
		for _, r := range rs {
			for _, s := range r.Spans {
				covered[name][s.Class]++
			}
		}
	}
	for _, c := range taxonomy.Builtin() {
		for _, name := range []string{"dev", "test"} {
			if covered[name][c.ID] < 2 {
				t.Errorf("%s has %d spans in %s", c.ID, covered[name][c.ID], name)
			}
		}
	}
	if err := Generate(d1, 9, "all", 20); err == nil {
		t.Error("only dev and test are valid splits")
	}
}

func TestStripeTestKeysAreNegativesInTestEnvironments(t *testing.T) {
	recs, _ := Build(2, 8)
	n := 0
	for _, r := range recs {
		if strings.Contains(r.Text, "sk_test_") {
			n++
			if r.Environment != "test" || !slices.Contains(r.NegativesFor, "credential.stripe_key") {
				t.Errorf("%s: a test key must be a test-environment negative", r.ID)
			}
			for _, s := range r.Spans {
				if s.Class == "credential.stripe_key" {
					t.Errorf("%s: a test key must not be labelled as a stripe key", r.ID)
				}
			}
		}
	}
	if n == 0 {
		t.Error("no test key negatives")
	}
}

func TestNoSecretShapedLiteralsInSource(t *testing.T) {
	pats := regexp.MustCompile(`AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{36}|sk_(live|test)_[A-Za-z0-9]{16,}|xox[bpas]-[0-9A-Za-z-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.eyJ|glpat-[A-Za-z0-9_-]{20}|sk-ant-[A-Za-z0-9_-]{20,}`)
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := os.ReadFile(p)
		if pats.Match(b) {
			t.Errorf("%s holds a secret-shaped literal", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A record that holds a name and a date of birth, or a name and a national
// number, holds an identifying combination, and the key says so once.
func TestIdentifyingCombinationsAreLabelled(t *testing.T) {
	text := "order,customer,dob,ssn\nA1,Anna Berger,1980-01-02,123456789\n\nB2,Ben Okafor,,987654321\n"
	at := func(v string) Span {
		i := strings.Index(text, v)
		return Span{Start: i, End: i + len(v)}
	}
	mk := func(class, v string) Span { s := at(v); s.Class = class; return s }
	spans := []Span{mk("personal.name", "Anna Berger"), mk("personal.dob", "1980-01-02"), mk("personal.gov_id.us_ssn", "123456789"), mk("personal.name", "Ben Okafor"), mk("personal.gov_id.us_ssn", "987654321")}
	got, implied := withBundles(text, spans)
	var bundles []Span
	for _, s := range got {
		if s.Class == "personal.identity_bundle" {
			bundles = append(bundles, s)
		}
	}
	if len(bundles) != 1 || text[bundles[0].Start:bundles[0].End] != "Anna Berger,1980-01-02" {
		t.Errorf("name and date of birth: %v", bundles)
	}
	if implied {
		t.Error("a record with a labelled bundle span needs no implied class")
	}
	// The name beside a bare number counts for a scan of the whole document.
	_, implied = withBundles(text, spans[3:])
	if !implied {
		t.Error("a name beside a national number is implied")
	}
	// Two paragraphs apart is not one record, and a lone name is no bundle.
	if _, implied = withBundles(text, []Span{mk("personal.name", "Anna Berger"), mk("personal.gov_id.us_ssn", "987654321")}); implied {
		t.Error("values separated by a blank line are not one record")
	}
	if got, implied = withBundles(text, spans[:1]); implied || len(got) != 1 {
		t.Error("a name alone is not a bundle")
	}
	// A labelled bundle is not labelled twice.
	both := append([]Span{{Start: at("Anna Berger").Start, End: at("1980-01-02").End, Class: "personal.identity_bundle"}}, spans[:2]...)
	if got, _ = withBundles(text, both); len(got) != 3 {
		t.Errorf("the bundle was labelled twice: %v", got)
	}
}
