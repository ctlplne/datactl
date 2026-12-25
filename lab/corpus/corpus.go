// Package corpus builds the held-out, labelled classification corpus. Labels
// come from how each document is generated: every value is written by a
// generator that knows its class, and its byte offsets are recorded as it is
// written. Nothing here runs or imports product code.
package corpus

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/ctlplne/datactl/lab/cli"
	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// Commands returns the corpus commands.
func Commands() []cli.Command {
	var out, split string
	var seed uint64
	var per int
	return []cli.Command{
		{Name: "corpus generate", Summary: "write the labelled classification corpus (JSONL) for one split", Flags: func(fs *flag.FlagSet) {
			fs.StringVar(&out, "out", "", "output directory")
			fs.Uint64Var(&seed, "seed", 1, "seed; the same seed gives byte-identical output")
			fs.StringVar(&split, "split", "dev", "dev (for anyone) or test (for final measurement)")
			fs.IntVar(&per, "per-class", DefaultPerClass, "positive records per class before the split")
		}, Run: func(_ context.Context, _ []string) error { return Generate(out, seed, split, per) }},
		{Name: "corpus describe", Summary: "print counts per class, language, family and split for corpus files", Run: func(_ context.Context, args []string) error {
			return Describe(os.Stdout, args)
		}},
	}
}

// DefaultPerClass is the number of positive records generated per class
// before the split; roughly 70 percent land in dev.
const DefaultPerClass = 80

// Build returns every record of the corpus for a seed, each tagged with its split.
func Build(seed uint64, perClass int) (recs []Record, split map[string]string) {
	orgs := orgList()
	split = splitOrgs(seed, orgs)
	seen := map[[32]byte]bool{}
	next := 0
	add := func(r Record) {
		h := sha256.Sum256([]byte(r.Text))
		if seen[h] {
			return
		}
		seen[h] = true
		next++
		r.ID = fmt.Sprintf("r%06d", next)
		recs = append(recs, r)
	}
	// Positives: every class, every language in rotation, every family in rotation.
	for ci, sp := range registry() {
		for i := 0; i < perClass; i++ {
			rng := synth.New(seed, fmt.Sprintf("pos/%s/%d", sp.id, i))
			lang := synth.Languages[(i+ci)%len(synth.Languages)]
			o := orgs[(i*7+ci*11)%len(orgs)] // rotation keeps every class in both splits
			c := &gctx{r: rng, lang: lang, org: o}
			it := itemFor(c, sp)
			fams := familiesFor(it)
			family := fams[(i/len(synth.Languages)+i)%len(fams)]
			c.test = testable(family) && rng.Chance(1, 8)
			if c.test && sp.id == "payment.pan" {
				it = itemFor(c, sp)
			}
			add(buildRecord(rng, lang, o, family, it, c.test, true, nil))
		}
	}
	// Hard negatives.
	perKind := max(perClass/4, 2)
	byID := map[string]*spec{}
	for _, sp := range registry() {
		byID[sp.id] = sp
	}
	for ki, k := range genericNegatives() {
		for i := 0; i < perKind*2; i++ {
			rng := synth.New(seed, fmt.Sprintf("neg/%s/%d", k.name, i))
			lang := synth.Languages[(i+ki)%len(synth.Languages)]
			o := orgs[(i*7+ki*11)%len(orgs)]
			c := &gctx{r: rng, lang: lang, org: o}
			it := item{value: k.val(c), key: k.key, field: k.key}
			fams := familiesFor(it)
			if k.testEnv {
				fams = []string{"log_file", "config_file", "csv_rows", "json_records", "wiki_page"}
			}
			family := fams[rng.Intn(len(fams))]
			it.field = map[string]string{"order": "order_number", "tracking": "tracking_number", "isbn": "isbn", "version": "version", "ref": "reference", "checksum": "checksum", "date": "invoice_date", "site": "depot_location", "ext": "extension", "name": "site_name", "key": "stripe_key"}[k.key]
			add(buildRecord(rng, lang, o, family, it, k.testEnv, false, k.classes))
		}
	}
	semKeys := make([]string, 0, len(semNegatives))
	for k := range semNegatives {
		semKeys = append(semKeys, k)
	}
	slices.Sort(semKeys)
	for ki, key := range semKeys {
		for i := 0; i < perKind*2; i++ {
			rng := synth.New(seed, fmt.Sprintf("neg/sem/%s/%d", key, i))
			lang := synth.Languages[(i+ki)%len(synth.Languages)]
			o := orgs[(i*7+ki*11)%len(orgs)]
			li := langs[lang]
			it := item{value: li.pick(rng, li.neg, key), semantic: true, field: "notes"}
			family := synth.Pick(rng, familiesFor(it))
			add(buildRecord(rng, lang, o, family, it, false, false, []string{semNegatives[key]}))
		}
	}
	for ci, class := range failingClasses {
		sp := byID[class]
		for i := 0; i < perKind; i++ {
			rng := synth.New(seed, fmt.Sprintf("neg/fail/%s/%d", class, i))
			lang := synth.Languages[(i+ci)%len(synth.Languages)]
			o := orgs[(i*7+ci*11)%len(orgs)]
			c := &gctx{r: rng, lang: lang, org: o}
			var bad string
			for try := 0; try < 50 && bad == ""; try++ {
				c.label, c.field = "", ""
				v := sp.val(c)
				if class == "financial.crypto_wallet" {
					v = synth.Pick(rng, []func(*synth.Rand) string{synth.BitcoinLegacy, synth.BitcoinBech32})(rng)
				}
				bad, _ = mutate(c, class, v)
			}
			if bad == "" {
				panic("corpus: cannot build a failing value for " + class)
			}
			it := item{value: bad, key: sp.key, native: sp.native, field: synth.Pick(rng, sp.fields), bare: false}
			family := synth.Pick(rng, familiesFor(it))
			add(buildRecord(rng, lang, o, family, it, false, false, []string{class}))
		}
	}
	for ci, class := range passingClasses {
		sp := byID[class]
		for i := 0; i < perKind; i++ {
			rng := synth.New(seed, fmt.Sprintf("neg/pass/%s/%d", class, i))
			lang := synth.Languages[(i+ci)%len(synth.Languages)]
			o := orgs[(i*7+ci*11)%len(orgs)]
			c := &gctx{r: rng, lang: lang, org: o}
			key := synth.Pick(rng, plainKeys)
			it := item{value: valueNoContext(c, sp), key: key, field: map[string]string{"serial": "serial_number", "sku": "sku", "ref": "reference", "order": "order_number", "version": "build", "tracking": "tracking_number"}[key]}
			family := synth.Pick(rng, familiesFor(it))
			add(buildRecord(rng, lang, o, family, it, false, false, []string{class}))
		}
	}
	return recs, split
}

func testable(family string) bool {
	return slices.Contains([]string{"log_file", "config_file", "csv_rows", "json_records", "wiki_page"}, family)
}

func buildRecord(rng *synth.Rand, lang string, o *org, family string, it item, test, people bool, negFor []string) Record {
	f := &fam{r: rng, lang: lang, li: langs[lang], org: o, people: people, test: test}
	res := f.render(family, it)
	rec := Record{Family: family, Organisation: o.name, Format: res.format, Text: res.b.sb.String(), Field: res.field, Spans: res.b.spans, NegativesFor: negFor, Environment: "production", Language: lang}
	if test {
		rec.Environment = "test"
	}
	if rec.Spans == nil {
		rec.Spans = []Span{}
	}
	var implied bool
	rec.Spans, implied = withBundles(rec.Text, rec.Spans)
	if implied {
		rec.Implied = []string{"personal.identity_bundle"}
	}
	if rec.NegativesFor == nil {
		rec.NegativesFor = []string{}
	}
	if !slices.Contains([]string{"support_chat", "email", "hr_letter", "invoice", "contract", "wiki_page"}, family) && !it.semantic && !localized[it.class] && negFor == nil {
		rec.Language = "und"
	}
	if !slices.Contains([]string{"csv_rows", "json_records", "log_file", "config_file"}, family) {
		rec.Field = ""
	}
	return rec
}

var localized = map[string]bool{"personal.name": true, "personal.address": true, "personal.dob": true, "employment.compensation": true, "personal.identity_bundle": true}

// splitOrgs assigns each organisation to one split. The unit is the
// organisation, so no organisation, and therefore no (family, organisation)
// pair, appears in both splits.
func splitOrgs(seed uint64, orgs []*org) map[string]string {
	type ranked struct {
		name string
		h    uint64
	}
	var rs []ranked
	for _, o := range orgs {
		h := fnv.New64a()
		fmt.Fprintf(h, "%d|%s", seed, o.name)
		rs = append(rs, ranked{o.name, h.Sum64()})
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].h < rs[j].h })
	out := map[string]string{}
	for i, r := range rs {
		out[r.name] = "dev"
		if i >= len(rs)*7/10 {
			out[r.name] = "test"
		}
	}
	return out
}

// Generate writes corpus-<split>.jsonl to out.
func Generate(out string, seed uint64, split string, perClass int) error {
	if out == "" {
		return errors.New("--out is required")
	}
	if split != "dev" && split != "test" {
		return errors.New("--split must be dev or test")
	}
	if perClass < 1 {
		return errors.New("--per-class must be positive")
	}
	recs, assign := Build(seed, perClass)
	if err := os.MkdirAll(out, 0o755); err != nil { //nolint:gosec // corpus files are shared with evaluators
		return err
	}
	f, err := os.Create(filepath.Join(out, "corpus-"+split+".jsonl"))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, r := range recs {
		if assign[r.Organisation] != split {
			continue
		}
		if err := enc.Encode(r); err != nil {
			return errors.Join(err, f.Close())
		}
	}
	if err := w.Flush(); err != nil {
		return errors.Join(err, f.Close())
	}
	return f.Close()
}

// Describe prints counts per class, language, family, format and environment
// for each file. The split is taken from the file name corpus-<split>.jsonl.
func Describe(w io.Writer, files []string) error {
	if len(files) == 0 {
		return errors.New("usage: datactl-lab corpus describe corpus-dev.jsonl [corpus-test.jsonl ...]")
	}
	type counts struct{ pos, spans, neg int }
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "corpus-"), ".jsonl")
		byClass := map[string]*counts{}
		dims := map[string]map[string]int{"language": {}, "family": {}, "format": {}, "environment": {}}
		total := 0
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<26)
		for sc.Scan() {
			var r Record
			if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
				return errors.Join(fmt.Errorf("%s: %w", path, err), f.Close())
			}
			total++
			dims["language"][r.Language]++
			dims["family"][r.Family]++
			dims["format"][r.Format]++
			dims["environment"][r.Environment]++
			seen := map[string]bool{}
			for _, s := range r.Spans {
				c := byClass[s.Class]
				if c == nil {
					c = &counts{}
					byClass[s.Class] = c
				}
				c.spans++
				if !seen[s.Class] {
					c.pos++
					seen[s.Class] = true
				}
			}
			for _, n := range r.NegativesFor {
				c := byClass[n]
				if c == nil {
					c = &counts{}
					byClass[n] = c
				}
				c.neg++
			}
		}
		if err := errors.Join(sc.Err(), f.Close()); err != nil {
			return err
		}
		fmt.Fprintf(w, "split %s: %d records (%s)\n\n", name, total, path)
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "class\tpositive records\tspans\thard negative records")
		classes := make([]string, 0, len(byClass))
		for c := range byClass {
			classes = append(classes, c)
		}
		slices.Sort(classes)
		for _, c := range classes {
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\n", c, byClass[c].pos, byClass[c].spans, byClass[c].neg)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		for _, d := range []string{"language", "family", "format", "environment"} {
			keys := make([]string, 0, len(dims[d]))
			for k := range dims[d] {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			fmt.Fprintf(w, "\n%s:", d)
			for _, k := range keys {
				fmt.Fprintf(w, " %s=%d", k, dims[d][k])
			}
		}
		fmt.Fprint(w, "\n\n")
	}
	return nil
}

// bundleRules are the combinations that the taxonomy calls an identifying
// combination: fields that are ordinary alone and identify a person together.
// Those whose parts can be recognised in a piece of text on their own are
// labelled as spans; the others are implied for a scan of the whole document.
var bundleRules = []struct {
	a, b string
	span bool
}{
	{"personal.name", "personal.dob", true},
	{"personal.name", "personal.gov_id.", false},
	{"personal.dob", "personal.gov_id.", false},
	{"personal.dob", "personal.address", false},
}

// withBundles adds the identifying combination that the labelled values of a
// record already make. A name and a date of birth, or a name and a national
// identifier, that stand together in a record (a row of a table, an object of a
// list, a few lines of a letter) are an identity bundle by the taxonomy's own
// definition, so the labels of the parts imply it. Leaving it out of the key
// made every such record count against the detector as a false report. Spans
// that touch are merged into one.
func withBundles(text string, spans []Span) ([]Span, bool) {
	var found []Span
	implied := false
	for _, rule := range bundleRules {
		for _, a := range spans {
			if a.Class != rule.a {
				continue
			}
			for _, b := range spans {
				if !strings.HasPrefix(b.Class, rule.b) || b.Start < a.End && a.Start < b.End {
					continue
				}
				lo, hi := a, b
				if b.Start < a.Start {
					lo, hi = b, a
				}
				if hi.Start-lo.End > 120 || strings.Contains(text[lo.End:hi.Start], "\n\n") {
					continue
				}
				if !rule.span {
					implied = true
					continue
				}
				found = append(found, Span{Start: lo.Start, End: hi.End, Class: "personal.identity_bundle"})
			}
		}
	}
	slices.SortFunc(found, func(x, y Span) int { return x.Start - y.Start })
	covered := func(f Span) bool {
		return slices.ContainsFunc(spans, func(b Span) bool {
			return b.Class == "personal.identity_bundle" && b.Start <= f.Start && b.End >= f.End
		})
	}
	var out []Span
	for _, f := range found {
		if covered(f) {
			continue // the record already labels this bundle
		}
		if n := len(out); n > 0 && f.Start <= out[n-1].End {
			out[n-1].End = max(out[n-1].End, f.End)
			continue
		}
		out = append(out, f)
	}
	has := slices.ContainsFunc(spans, func(b Span) bool { return b.Class == "personal.identity_bundle" }) || len(out) > 0
	return append(spans, out...), implied && !has
}
