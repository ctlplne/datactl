package qual

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepositoryLedgersAreConsistent(t *testing.T) {
	problems, err := CheckDir(filepath.Join("..", "..", "qualification"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

const goodBaseline = `
baseline_version: "2026-01-01"
generated_on: "2026-01-01"
competitor: Example
sources:
  - {id: S001, url: "https://example.com", title: x, type: vendor_page, retrieved_on: "2026-01-01", published_on: null, fetch_status: ok}
families:
FAMILIES
outcomes:
  - id: P01.PLATFORM.thing.report
    family: P01
    provider: platform
    operation: report
    outcome: Does a thing.
    vendor_claim: {status: ga, paraphrase: Claim., sources: [S001], entitlement: null, implementation: native, limitations: null}
    competitor_observation: none
    datactl: {implementation: DIMPL, execution: DEXEC}
    decision: DDEC
    applicability: required
    notes: null
`

func writeLedgers(t *testing.T, baseline, caps, findings string) string {
	t.Helper()
	var fams strings.Builder
	for _, id := range []string{"P01", "P02", "P03", "P04", "P05", "P06", "P07", "P08", "P09", "P10"} {
		fams.WriteString("  - {id: " + id + ", name: x}\n")
	}
	dir := t.TempDir()
	files := map[string]string{
		"baseline.yaml":     strings.Replace(baseline, "FAMILIES", fams.String(), 1),
		"capabilities.yaml": caps,
		"findings.yaml":     findings,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func fill(impl, exec, dec string) string {
	return strings.NewReplacer("DIMPL", impl, "DEXEC", exec, "DDEC", dec).Replace(goodBaseline)
}

const goodCaps = "version: 1\ncapabilities:\n  - {id: a.b, title: T, section: \"6\", stage: D0, roles: [any], status: planned}\n"
const noFindings = "version: 1\nfindings: []\n"

func TestCheckerFindsHiddenGaps(t *testing.T) {
	cases := []struct {
		name                     string
		baseline, caps, findings string
		want                     string
	}{
		{"valid", fill("planned", "untested", "pending"), goodCaps, noFindings, ""},
		{"claimed advantage without observation", fill("verified", "verified", "advantage"), goodCaps, noFindings, "advantage needs a competitor observation"},
		{"parity without execution", fill("implemented", "untested", "parity"), goodCaps, noFindings, "needs verified datactl execution"},
		{"unknown status", fill("done", "untested", "pending"), goodCaps, noFindings, "not one of"},
		{"verified without evidence", fill("planned", "untested", "pending"), "version: 1\ncapabilities:\n  - {id: a.b, title: T, section: \"6\", stage: D0, roles: [any], status: verified}\n", noFindings, "verified needs at least one test"},
		{"empty inventory", fill("planned", "untested", "pending"), "version: 1\ncapabilities: []\n", noFindings, "inventory is empty"},
		{"orphan baseline reference", fill("planned", "untested", "pending"), "version: 1\ncapabilities:\n  - {id: a.b, title: T, section: \"6\", stage: D0, roles: [any], status: planned, baseline: [P02.NOPE]}\n", noFindings, "matches no outcome"},
		{"closed finding without replay", fill("planned", "untested", "pending"), goodCaps, "version: 1\nfindings:\n  - {id: F-0001, title: T, severity: high, status: closed, owner: o, found: x, expected: x, observed: x, impact: x, fix: abc}\n", "closed needs a fix"},
		{"unknown field", fill("planned", "untested", "pending"), "version: 1\ncapabilties: []\n", noFindings, "does not parse"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			problems, err := CheckDir(writeLedgers(t, c.baseline, c.caps, c.findings))
			if err != nil {
				t.Fatal(err)
			}
			if c.want == "" {
				if len(problems) != 0 {
					t.Fatalf("unexpected problems: %v", problems)
				}
				return
			}
			for _, p := range problems {
				if strings.Contains(p.Text, c.want) {
					return
				}
			}
			t.Fatalf("no problem containing %q in %v", c.want, problems)
		})
	}
}
