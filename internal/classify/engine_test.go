package classify

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

type fake struct {
	id, class string
	re        *regexp.Regexp
	conf      float64
	span      int
	named     string
	state     State
	cue       bool // the match carries a context term of its own
}

func (f fake) Info() DetectorInfo {
	return DetectorInfo{ID: f.id, Classes: []string{f.class}, Version: "1", Kind: "pattern", MaxSpan: f.span}
}

func (f fake) Find(in *Input, emit func(Match)) {
	for _, loc := range f.re.FindAllStringIndex(in.Text, -1) {
		m := Match{Class: f.class, Start: loc[0], End: loc[1], Confidence: f.conf, Signals: []Signal{{Kind: "format", Detail: "matches", Weight: 1}}}
		if f.state != "" {
			m.State = f.state
		}
		if f.cue {
			m.Signals = append(m.Signals, Signal{Kind: "context_term", Detail: "context term \"call\" near the value", Weight: 2.4})
		}
		if f.named != "" && strings.Contains(in.Field, f.named) {
			m.Signals = append(m.Signals, Signal{Kind: "field_name", Detail: "name", Weight: 2})
		}
		emit(m)
	}
}

func engine(ds ...Detector) *Engine { return NewEngine(Options{Detectors: ds}) }

func column(values ...string) []parse.Segment {
	var out []parse.Segment
	for i, v := range values {
		out = append(out, parse.Segment{Kind: parse.KindCell, Field: "Ref No", Text: v, Record: int64(i + 1), Loc: parse.Location{Row: int64(i + 1)}})
	}
	return out
}

func TestColumnConsistencyDecides(t *testing.T) {
	digits := fake{id: "d", class: "payment.pan", re: regexp.MustCompile(`7\d{3}`), conf: 0.6, span: 4}
	e := engine(digits)
	run := func(segs []parse.Segment) Report {
		in := e.Inspect("orders", []string{"Ref No"})
		for _, s := range segs {
			in.Segment(s)
		}
		return in.Report()
	}
	var rare, steady []string
	for i := range 100 {
		if i%10 == 0 {
			rare = append(rare, "7123")
		} else {
			rare = append(rare, "1123")
		}
		steady = append(steady, fmt.Sprintf("7%03d", i))
	}
	if r := run(column(rare...)); len(r.Findings) != 0 || r.Possible["payment.pan"] != 10 {
		t.Fatalf("a random 10%% hit rate became a finding: %+v", r)
	}
	r := run(column(steady...))
	if len(r.Findings) != 1 || r.Findings[0].Confidence < 0.85 || r.Findings[0].Distinct != 100 || !r.Findings[0].DistinctExact {
		t.Fatalf("a consistent column was not recognised: %+v", r.Findings)
	}
	if f := r.Findings[0]; f.Field != "ref_no" || f.Examined != 100 || len(f.Locations) != maxLocations || f.Locations[0].Row != 1 {
		t.Fatalf("finding details: %+v", f)
	}
}

func TestOverlapsKeepTheStrongerMatch(t *testing.T) {
	long := fake{id: "iban", class: "financial.iban", re: regexp.MustCompile(`DE\d{8}`), conf: 0.9, span: 10}
	short := fake{id: "num", class: "personal.phone", re: regexp.MustCompile(`\d{6}`), conf: 0.6, span: 6}
	ms := engine(long, short).Scan(&Input{Text: "x DE12345678 and 555555"})
	if len(ms) != 2 || ms[0].Class != "financial.iban" || ms[1].Class != "personal.phone" {
		t.Fatalf("matches: %+v", ms)
	}
}

func TestReportsNeverContainValues(t *testing.T) {
	secret := "SECRETVALUE42"
	e := engine(fake{id: "s", class: "credential.generic_secret", re: regexp.MustCompile(`SECRET\w+`), conf: 0.95, span: 32})
	in := e.Inspect("config", nil)
	in.Segment(parse.Segment{Kind: parse.KindText, Text: "token = " + secret, Loc: parse.Location{Part: "body", Line: 3}})
	if s := fmt.Sprintf("%+v", in.Report()); strings.Contains(s, secret) {
		t.Fatalf("the report quotes the value: %s", s)
	}
}

func TestRemapSuppressesAndReclassifies(t *testing.T) {
	d := fake{id: "s", class: "personal.phone", re: regexp.MustCompile(`\d{5}`), conf: 0.9, span: 5}
	e := NewEngine(Options{Detectors: []Detector{d}, Tier: func(c string) (taxonomy.Tier, bool) { return taxonomy.TierRestricted, c == "custom.badge" },
		Remap: func(class, field, _ string) (string, string, bool) {
			switch field {
			case "sku":
				return "", "rule-1", true
			case "badge":
				return "custom.badge", "rule-2", true
			}
			return class, "", false
		}})
	for field, want := range map[string]string{"sku": "", "badge": "custom.badge", "tel": "personal.phone"} {
		in := e.Inspect("t", []string{"sku", "badge", "tel"})
		for i := range 30 {
			in.Segment(parse.Segment{Kind: parse.KindCell, Field: field, Text: fmt.Sprintf("1%04d", i)})
		}
		r := in.Report()
		got := ""
		if len(r.Findings) > 0 {
			got = r.Findings[0].Class
		}
		if got != want {
			t.Errorf("%s: got %q want %q", field, got, want)
		}
		if want == "custom.badge" && r.Findings[0].Tier != taxonomy.TierRestricted {
			t.Error("the tenant tier was not applied")
		}
	}
}

func TestBundlesAcrossARecord(t *testing.T) {
	name := fake{id: "n", class: "personal.name", re: regexp.MustCompile(`^N\w+`), conf: 0.55, span: 40}
	dob := fake{id: "b", class: "personal.dob", re: regexp.MustCompile(`^\d{4}-`), conf: 0.55, span: 10}
	e := NewEngine(Options{Detectors: []Detector{name, dob}, Bundle: func(c map[string]float64) (float64, []Signal) {
		if c["personal.name"] > 0 && c["personal.dob"] > 0 {
			return 0.9, []Signal{{Kind: "combination", Detail: "name with date of birth"}}
		}
		return 0, nil
	}})
	in := e.Inspect("people", []string{"a", "b"})
	for i := range 5000 {
		rec := int64(i + 1)
		in.Segment(parse.Segment{Kind: parse.KindCell, Field: "a", Text: "Nora", Record: rec})
		if i%2 == 0 {
			in.Segment(parse.Segment{Kind: parse.KindCell, Field: "b", Text: "1980-01-01", Record: rec})
		}
	}
	for _, f := range in.Report().Findings {
		if f.Class == "personal.identity_bundle" {
			if f.Occurrences != 2500 {
				t.Fatalf("bundles: %d", f.Occurrences)
			}
			return
		}
	}
	t.Fatal("no identity bundle was reported")
}

func TestDistinctEstimate(t *testing.T) {
	for _, n := range []int{10, 1024, 5000, 200000} {
		var d distinct
		for i := range n {
			d.add(fmt.Sprintf("v%d", i))
			d.add(fmt.Sprintf("v%d", i))
		}
		got, exact := d.count()
		if exact != (n <= exactLimit) || math.Abs(float64(got)-float64(n))/float64(n) > 0.06 {
			t.Errorf("n=%d: got %d exact %v", n, got, exact)
		}
	}
}

func TestNormalizeField(t *testing.T) {
	cases := map[string]string{"Kunden-Nr.": "kunden_nr", "customerID": "customer_id", "SSN": "ssn", "HTTPStatusCode": "http_status_code",
		"customer.Billing Address": "customer.billing_address", "  E-Mail  ": "e_mail", "": "", "Straße": "straße", "a__b": "a_b"}
	for in, want := range cases {
		if got := NormalizeField(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestVersionTracksDetectorsAndRules(t *testing.T) {
	d := fake{id: "a", class: "x.y", re: regexp.MustCompile(`a`), conf: 0.9, span: 1}
	a := NewEngine(Options{Detectors: []Detector{d}, Revision: "1"})
	b := NewEngine(Options{Detectors: []Detector{d}, Revision: "2"})
	if a.Version() == b.Version() {
		t.Fatal("a rule change must change the engine version")
	}
}

func TestPlaceholderRowsAreNoBundle(t *testing.T) {
	name := fake{id: "n", class: "personal.name", re: regexp.MustCompile(`^N\w+`), conf: 0.8, span: 40}
	dob := fake{id: "b", class: "personal.dob", re: regexp.MustCompile(`^\d{4}-`), conf: 0.8, span: 10}
	bundle := func(c map[string]float64) (float64, []Signal) {
		if c["personal.name"] > 0 && c["personal.dob"] > 0 {
			return 0.9, []Signal{{Kind: "combination", Detail: "name with date of birth"}}
		}
		return 0, nil
	}
	count := func(nameState State) int64 {
		name.state = nameState
		e := NewEngine(Options{Detectors: []Detector{name, dob}, Bundle: bundle})
		in := e.Inspect("people", []string{"a", "b"})
		for i := range 6 {
			rec := int64(i + 1)
			in.Segment(parse.Segment{Kind: parse.KindCell, Field: "a", Text: "Nora", Record: rec})
			in.Segment(parse.Segment{Kind: parse.KindCell, Field: "b", Text: "1980-01-01", Record: rec})
		}
		for _, f := range in.Report().Findings {
			if f.Class == "personal.identity_bundle" {
				return f.Occurrences
			}
		}
		return 0
	}
	if got := count(StateUnknown); got != 6 {
		t.Fatalf("rows of real values: %d bundles, want 6", got)
	}
	for _, st := range Harmless {
		if got := count(st); got != 0 {
			t.Errorf("rows whose name is in state %q formed %d bundles", st, got)
		}
	}
}

func TestValueWithItsOwnLabelIsNotJudgedByItsColumn(t *testing.T) {
	phone := fake{id: "p", class: "personal.phone", re: regexp.MustCompile(`\d{3}-\d{3}-\d{4}`), conf: 0.7, span: 12, cue: true}
	plain := phone
	plain.cue = false
	run := func(d fake) Report {
		in := engine(d).Inspect("tickets", []string{"body"})
		for i := range 40 {
			text := "Thanks, closed."
			if i%10 == 0 {
				text = "Call me back on 859-005-8775 please."
			}
			in.Segment(parse.Segment{Kind: parse.KindCell, Field: "body", Text: text, Record: int64(i + 1)})
		}
		return in.Report()
	}
	if r := run(phone); len(r.Findings) != 1 || r.Findings[0].Confidence < 0.5 {
		t.Errorf("a number with its own context term in a free-text column: %+v", r.Findings)
	}
	if r := run(plain); len(r.Findings) != 0 {
		t.Errorf("a bare number in a sparse column is still doubted: %+v", r.Findings)
	}
}

func TestMatchesInsideLongTextAreNotJudgedByTheColumn(t *testing.T) {
	addr := fake{id: "a", class: "personal.address", re: regexp.MustCompile(`\d+ [A-Z][a-z]+ (?:Street|Lane)`), conf: 0.8, span: 30}
	run := func(texts func(i int) string) Report {
		in := engine(addr).Inspect("tickets", []string{"remarks"})
		for i := range 40 {
			in.Segment(parse.Segment{Kind: parse.KindCell, Field: "remarks", Text: texts(i), Record: int64(i + 1)})
		}
		return in.Report()
	}
	embedded := run(func(i int) string {
		if i%10 == 0 {
			return "Sent the printed brochure and the price list to 12 Mill Lane, please confirm receipt."
		}
		return "Thanks for the call today, nothing further is needed from the customer."
	})
	if len(embedded.Findings) != 1 {
		t.Errorf("an address inside a long note in a column of notes: %+v", embedded.Findings)
	}
	whole := run(func(i int) string {
		if i%10 == 0 {
			return "12 Mill Lane"
		}
		return "closed"
	})
	if len(whole.Findings) != 0 {
		t.Errorf("a column in which one value in ten has the layout is still doubted: %+v", whole.Findings)
	}
}

func TestAStrongValueInsideASentenceKeepsBothFindings(t *testing.T) {
	sentence := fake{id: "s", class: "health.condition", re: regexp.MustCompile(`Medication: [a-z]+ \d+ mg\. Call him on \+\d+`), conf: 0.7, span: 80}
	phone := fake{id: "p", class: "personal.phone", re: regexp.MustCompile(`\+\d{9,}`), conf: 0.95, span: 16}
	other := fake{id: "o", class: "payment.pan", re: regexp.MustCompile(`Medication: [a-z]+ \d+ mg\. Call him on \+4\d+`), conf: 0.9, span: 80}
	classes := func(ds ...Detector) map[string]bool {
		got := map[string]bool{}
		for _, m := range engine(ds...).Scan(&Input{Text: "Medication: ramipril 5 mg. Call him on +447700900524"}) {
			got[m.Class] = true
		}
		return got
	}
	if got := classes(sentence, phone); !got["health.condition"] || !got["personal.phone"] {
		t.Errorf("a long span that holds a stronger value of another class: %v", got)
	}
	if got := classes(sentence, other); got["health.condition"] && got["payment.pan"] {
		t.Errorf("two spans of nearly the same length still compete: %v", got)
	}
}

func TestGuessesDoNotDiluteAFreeText(t *testing.T) {
	name := fake{id: "n", class: "personal.name", re: regexp.MustCompile(`Anna Berger`), conf: 0.62, span: 20}
	weak := fake{id: "w", class: "personal.name", re: regexp.MustCompile(`Ben Okafor`), conf: 0.2, span: 20}
	in := engine(name, weak).Inspect("note", nil)
	in.Segment(parse.Segment{Kind: parse.KindText, Text: "Requested by Anna Berger, with Ben Okafor, Ben Okafor and Ben Okafor in copy."})
	r := in.Report()
	if len(r.Findings) != 1 || r.Findings[0].Confidence < 0.55 {
		t.Errorf("the strong match is held back by weak ones: %+v", r.Findings)
	}
}
