package detect

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/parse"
)

// report inspects a whole document given as segments.
func report(t *testing.T, name string, segs []parse.Segment) classify.Report {
	t.Helper()
	in := classify.NewEngine(classify.Options{Detectors: Builtin(), Bundle: BundleEvidence}).Inspect(name, nil)
	for _, s := range segs {
		in.Segment(s)
	}
	return in.Report()
}

func findingsOf(r classify.Report, class string) (out []classify.Finding) {
	for _, f := range r.Findings {
		if f.Class == class {
			out = append(out, f)
		}
	}
	return out
}

func number(i int) string { return fmt.Sprintf("+44 161 %03d %04d", 200+i/10000, i%10000) }

// The worst case of leaving things out: a file of telephone numbers, one per
// line, with no name and nothing said about them.
func TestAListOfManyNumbersIsNeverClean(t *testing.T) {
	var b strings.Builder
	for i := range 5000 {
		b.WriteString(number(i) + "\n")
	}
	r := report(t, "numbers.txt", []parse.Segment{{Kind: parse.KindText, Text: b.String()}})
	f := findingsOf(r, "personal.phone")
	if len(f) != 1 || f[0].State == classify.StateUnattributed || f[0].Occurrences < 4900 {
		t.Fatalf("5,000 numbers: %+v", f)
	}
	bulk := false
	for _, s := range f[0].Signals {
		bulk = bulk || s.Kind == "bulk"
	}
	if !bulk {
		t.Errorf("the evidence does not say why: %+v", f[0].Signals)
	}
}

func TestAHandfulOfUntiedNumbersIsKeptAndShownAsSuch(t *testing.T) {
	text := strings.Repeat("The programme for the season is printed below for everyone who is interested in it. ", 3) +
		"\n" + number(1) + "\n" + number(2) + "\n"
	r := report(t, "note.txt", []parse.Segment{{Kind: parse.KindText, Text: text}})
	f := findingsOf(r, "personal.phone")
	if len(f) != 1 || f[0].State != classify.StateUnattributed || f[0].Occurrences != 2 || f[0].Untied != 2 {
		t.Fatalf("two untied numbers: %+v", f)
	}
	why := false
	for _, s := range f[0].Contrary {
		why = why || s.Kind == classify.SignalUntied
	}
	if !why {
		t.Errorf("the evidence does not say why: %+v", f[0].Contrary)
	}
	if r.Tier().Rank() > 1 {
		t.Errorf("unattributed values raised the level to %s", r.Tier())
	}
}

// The count that makes a list is over the whole document, however it is cut.
func TestUntiedValuesAddUpOverTheParts(t *testing.T) {
	lead := strings.Repeat("The programme for the season is printed below for everyone who is interested in it. ", 3)
	var segs []parse.Segment
	for i := range classify.BulkUntied {
		segs = append(segs, parse.Segment{Kind: parse.KindText, Text: lead + "\n" + number(i) + "\n"})
	}
	if f := findingsOf(report(t, "parts.pdf", segs), "personal.phone"); len(f) != 1 || f[0].State == classify.StateUnattributed {
		t.Errorf("%d parts with one number each: %+v", classify.BulkUntied, f)
	}
	if f := findingsOf(report(t, "parts.pdf", segs[1:]), "personal.phone"); len(f) != 1 || f[0].State != classify.StateUnattributed {
		t.Errorf("one fewer: %+v", f)
	}
}

func TestATableOfNumbersWithoutAHeader(t *testing.T) {
	var segs []parse.Segment
	for i := range 200 {
		segs = append(segs, parse.Segment{Kind: parse.KindCell, Field: "column_1", Text: number(i), Record: int64(i + 1)})
	}
	f := findingsOf(report(t, "export.csv", segs), "personal.phone")
	if len(f) != 1 || f[0].State == classify.StateUnattributed || f[0].Occurrences != 200 {
		t.Errorf("a headerless column of numbers: %+v", f)
	}
}

// Forty branch offices are organisations' numbers because the header says so,
// however many they are.
func TestABranchListStaysUnattributed(t *testing.T) {
	var segs []parse.Segment
	for _, h := range []string{"branch", "phone"} {
		segs = append(segs, parse.Segment{Kind: parse.KindHeader, Field: h, Text: h})
	}
	for i := range 40 {
		rec := int64(i + 1)
		segs = append(segs,
			parse.Segment{Kind: parse.KindCell, Field: "branch", Text: fmt.Sprintf("Branch %d", i), Record: rec},
			parse.Segment{Kind: parse.KindCell, Field: "phone", Text: number(i), Record: rec})
	}
	f := findingsOf(report(t, "branches.csv", segs), "personal.phone")
	if len(f) != 1 || f[0].State != classify.StateUnattributed || f[0].Occurrences != 40 {
		t.Errorf("forty branch numbers: %+v", f)
	}
}

func TestAPriceListWithOneHotline(t *testing.T) {
	var b strings.Builder
	b.WriteString("Price list\nOur hotline: " + number(1) + "\n")
	for i := range 60 {
		fmt.Fprintf(&b, "Item %d  Oak shelf  %d.00 EUR\n", i, 20+i)
	}
	r := report(t, "prices.txt", []parse.Segment{{Kind: parse.KindText, Text: b.String()}})
	f := findingsOf(r, "personal.phone")
	if len(f) != 1 || f[0].State != classify.StateUnattributed || r.Tier().Rank() > 1 {
		t.Errorf("a hotline: %+v, level %s", f, r.Tier())
	}
}

func TestRoleMailboxesAndPlaceholdersHaveStates(t *testing.T) {
	cases := []struct {
		text  string
		state classify.State
	}{
		{"Write to info@brightmill-9x2k.com", classify.StateUnattributed},
		{"Send invoices to accounts.payable@brightmill-9x2k.com", classify.StateUnattributed},
		{"Use your.name@brightmill-9x2k.com as in the sample", classify.StateTest},
		{"Write to anna.berger@brightmill-9x2k.com", classify.StateUnknown},
	}
	for _, c := range cases {
		m, ok := best(findAll(classify.Input{Text: c.text}), "personal.email")
		if !ok || m.State != c.state {
			t.Errorf("%q: %v state %q, want %q", c.text, ok, m.State, c.state)
		}
	}
}

// An unattributed value does not raise the level of a file; a list of them
// does.
func TestUnattributedAddressesAndTheLevelOfAFile(t *testing.T) {
	lead := strings.Repeat("The programme for the season is printed below for everyone who is interested in it. ", 3)
	list := func(n int) classify.Report {
		var b strings.Builder
		b.WriteString(lead + "\n")
		for i := range n {
			fmt.Fprintf(&b, "\n%d Station Road, Leeds LS%d 4AB\n", 10+i, 1+i%9)
		}
		return report(t, "note.txt", []parse.Segment{{Kind: parse.KindText, Text: b.String()}})
	}
	if r := list(2); len(findingsOf(r, "personal.address")) != 1 || findingsOf(r, "personal.address")[0].State != classify.StateUnattributed || r.Tier() != "internal" {
		t.Errorf("two addresses: level %s, %+v", r.Tier(), r.Findings)
	}
	if r := list(40); r.Tier() != "confidential" {
		t.Errorf("forty addresses: level %s, %+v", r.Tier(), r.Findings)
	}
}
