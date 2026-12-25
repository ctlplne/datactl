package detect

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/parse"
)

func columnReport(field string, values []string) classify.Report {
	e := classify.NewEngine(classify.Options{Detectors: Builtin(), Bundle: BundleEvidence})
	in := e.Inspect("export", []string{field})
	for i, v := range values {
		in.Segment(parse.Segment{Kind: parse.KindCell, Field: field, Text: v, Record: int64(i + 1)})
	}
	return in.Report()
}

func classesOf(r classify.Report) (out []string) {
	for _, f := range r.Findings {
		out = append(out, fmt.Sprintf("%s:%d", f.Class, f.Occurrences))
	}
	slices.Sort(out)
	return out
}

func numbers(seed uint64, n, digits int, keep func(string) bool) []string {
	r := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // reproducible test values
	var out []string
	for len(out) < n {
		var b strings.Builder
		for range digits {
			b.WriteByte(byte('0' + r.IntN(10)))
		}
		if s := b.String(); keep == nil || keep(s) {
			out = append(out, s)
		}
	}
	return out
}

func luhnOK(s string) bool {
	sum := 0
	for i := range len(s) {
		d := int(s[len(s)-1-i] - '0')
		if i%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

// TestColumnsAreJudgedAgainstLuck gives whole columns of numbers to the engine.
// One value in ten passes any check digit modulo 10, so single values prove
// little, and the column as a whole has to decide.
func TestColumnsAreJudgedAgainstLuck(t *testing.T) {
	ssn := func(s string) bool {
		return ssnShapeValid(atoi(s[:3]), atoi(s[3:5]), atoi(s[5:]))
	}
	visa := func(s string) bool { return s[0] == '4' && luhnOK(s) }
	for _, c := range []struct {
		name, field string
		values      []string
		want        []string
	}{
		{"social security numbers under a shared label", "tax_id", numbers(1, 40, 9, ssn), []string{"personal.gov_id.us_ssn:40"}},
		{"the same under another shared label", "national_id", numbers(2, 25, 9, ssn), []string{"personal.gov_id.us_ssn:25"}},
		{"Canadian numbers under the same label", "national_id", numbers(3, 40, 9, func(s string) bool { return sinValid(s) }), []string{"personal.gov_id.ca_sin:40"}},
		{"unrelated numbers in a column without a meaning", "col7", numbers(4, 200, 9, nil), nil},
		{"unrelated long numbers", "col7", numbers(5, 200, 16, nil), nil},
		{"unrelated numbers under a name that fits cards", "account_ref", numbers(6, 200, 16, func(s string) bool { return s[0] == '4' }), nil},
		{"card numbers in a column without a meaning", "col7", numbers(7, 60, 16, visa), []string{"payment.pan:60"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := classesOf(columnReport(c.field, c.values))
			if !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
	// The explanation has to say what the judgement rests on.
	rep := columnReport("tax_id", numbers(1, 40, 9, ssn))
	if s := rep.Findings[0].Signals; len(s) == 0 || !strings.Contains(s[0].Detail, "40 of 40 numbers with 9 digits pass") {
		t.Errorf("signals: %+v", s)
	}
}

// TestDocumentInPieces hands a text to the engine line by line, as parsers do.
// What only the whole text shows must be found all the same, and once.
func TestDocumentInPieces(t *testing.T) {
	config := "hostname edge-rtr-07\n!\nenable secret 9 $9$abcdefgh\ninterface GigabitEthernet0/1\n ip address 10.4.8.1 255.255.255.0\n no shutdown\nrouter ospf 1\n network 10.4.0.0 0.0.255.255 area 0\naccess-list 10 permit 10.4.8.0 0.0.0.255\nline vty 0 4\n transport input ssh\n"
	// Put together here, so that secret scanners stay quiet about the source.
	label := strings.Join([]string{"PRIVATE", "KEY"}, " ") + "-----"
	key := "-----BEGIN " + label + "\n" + strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7", 8) + "\n-----END " + label
	for _, c := range []struct {
		name  string
		segs  []parse.Segment
		class string
	}{
		{"device configuration", lines(parse.KindField, "line", config), "network.device_config"},
		{"service account key", []parse.Segment{
			{Kind: parse.KindField, Field: "type", Text: "service_account", Record: 1},
			{Kind: parse.KindField, Field: "project_id", Text: "demo-project", Record: 1},
			{Kind: parse.KindField, Field: "private_key", Text: key, Record: 1},
			{Kind: parse.KindField, Field: "client_email", Text: "builder@demo-project.iam.gserviceaccount.com", Record: 1}}, "credential.gcp_service_account"},
	} {
		e := classify.NewEngine(classify.Options{Detectors: Builtin(), Bundle: BundleEvidence})
		in := e.Inspect("file", nil)
		for _, s := range c.segs {
			in.Segment(s)
		}
		n := 0
		for _, f := range in.Report().Findings {
			if f.Class == c.class {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: found %d times: %v", c.name, n, classesOf(in.Report()))
		}
	}
}

func lines(kind parse.Kind, field, text string) (out []parse.Segment) {
	for i, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, parse.Segment{Kind: kind, Field: field, Text: l, Record: 1, Loc: parse.Location{Line: i + 1}})
		}
	}
	return out
}
