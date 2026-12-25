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
}

func (f fake) Info() DetectorInfo {
	return DetectorInfo{ID: f.id, Classes: []string{f.class}, Version: "1", Kind: "pattern", MaxSpan: f.span}
}

func (f fake) Find(in *Input, emit func(Match)) {
	for _, loc := range f.re.FindAllStringIndex(in.Text, -1) {
		m := Match{Class: f.class, Start: loc[0], End: loc[1], Confidence: f.conf, Signals: []Signal{{Kind: "format", Detail: "matches", Weight: 1}}}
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
