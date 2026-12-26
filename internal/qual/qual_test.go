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

// writeRepo lays out a small repository with one test of each kind, one API
// operation, one console route and one command, and the ledgers in
// qualification/. It returns the ledger directory.
func writeRepo(t *testing.T, ledger map[string]string) string {
	t.Helper()
	var fams strings.Builder
	for _, id := range []string{"P01", "P02", "P03", "P04", "P05", "P06", "P07", "P08", "P09", "P10"} {
		fams.WriteString("  - {id: " + id + ", name: x}\n")
	}
	files := map[string]string{
		"api/openapi.json": `{"paths":{"/a":{"get":{"operationId":"list-things"},"parameters":[]}}}`,
		"web/src/App.tsx": "import { Area } from \"@/pages/area/Area\";\n" +
			`<Route index element={<H />} /><Route path="things/:id" element={<T />} /><Route path="area/*" element={<Area />} /><Route path="*" element={<N />} />`,
		"web/src/pages/area/Area.tsx": `<Route index element={<A />} /><Route path="part" element={<P />} /><Route path="*" element={<N />} />`,
		"internal/cli/cli.go":         "package cli\nvar c = []command{{name: \"start\", summary: \"x\"}}\n",
		"cmd/datactl/main.go":         "package main\n",
		"web/e2e/01.spec.ts":          `test("a thing is listed", async () => {});`,
		"lab/trial/trial.go":          "package trial\nvar scenarios = map[string]func(){\n\t\"walk\": walk,\n}\nfunc walk() { t.step(\"claim\", nil) }\n",
		"real/a_test.go":              "package real\nfunc TestAgainstTheServer(t *testing.T) {}\n",
		"real/b_test.go":              "//go:build connectors\n\npackage real\nfunc TestNeedsADatabase(t *testing.T) {}\n",
		"fake/contract_test.go":       "package fake\nfunc TestAgainstAFake(t *testing.T) {}\n",
		"fake/azurite_test.go":        "package fake\nfunc TestAgainstAnEmulator(t *testing.T) {}\n",
		"qualification/baseline.yaml": strings.Replace(fill("planned", "untested", "pending"), "FAMILIES", fams.String(), 1),
	}
	for name, body := range ledger {
		files["qualification/"+name] = body
	}
	root := t.TempDir()
	for name, body := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(root, "qualification")
}

func fill(impl, exec, dec string) string {
	return strings.NewReplacer("DIMPL", impl, "DEXEC", exec, "DDEC", dec).Replace(goodBaseline)
}

const goodCaps = `version: 1
capabilities:
  - id: a.verified
    title: T
    section: "6"
    stage: D0
    roles: [any]
    status: verified
    evidence: real
    counterpart: the server
    surfaces: {api: [list-things], console: [/, "/things/:id", /area, /area/part], cli: [datactl start]}
    proof:
      - {test: real.TestAgainstTheServer, asserts: A, kind: real, run: ci-1}
      - {spec: web/e2e/01.spec.ts, title: a thing is listed, asserts: A, kind: real, run: ci-1}
      - {trial: walk/claim, asserts: A, kind: real, run: trial-1}
    unproven: Much.
`

const goodRuns = `version: 1
runs:
  - {id: ci-1, kind: ci, commit: abcdef0, date: "2026-01-01", source: x, suites: {go: success, console: success}}
  - {id: trial-1, kind: trial, commit: abcdef0, date: "2026-01-01", source: x, steps: {walk/claim: pass}}
`

const goodFindings = `version: 1
findings:
  - {id: F-0001, title: T, severity: high, status: closed, owner: o, found: x, expected: x, observed: x, impact: x,
     fix: abcdef0, regression: [real.TestAgainstTheServer], last_replay: ci-1, capabilities: [a.verified]}
`

func good() map[string]string {
	return map[string]string{"capabilities.yaml": goodCaps, "runs.yaml": goodRuns, "findings.yaml": goodFindings}
}

// Each case breaks the good ledgers in one way, and the checker has to say so.
func TestCheckerFindsHiddenGaps(t *testing.T) {
	problems, err := CheckDir(writeRepo(t, good()))
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 0 {
		t.Fatalf("the unbroken ledgers have problems: %v", problems)
	}
	const caps, runs, finds, base = "capabilities.yaml", "runs.yaml", "findings.yaml", "baseline.yaml"
	cases := []struct {
		name, file, old, new, want string
	}{
		{"unknown status", caps, "status: verified", "status: done", `status "done" is not one of`},
		{"unknown field", caps, "unproven:", "unprooven:", "does not parse"},
		{"test that does not exist", caps, "real.TestAgainstTheServer", "real.TestRenamed", "test real.TestRenamed does not exist"},
		{"spec that does not exist", caps, "e2e/01.spec.ts", "e2e/02.spec.ts", "does not exist"},
		{"spec title that does not exist", caps, "title: a thing is listed", "title: a thing is gone", "has no test titled"},
		{"trial step that does not exist", caps, "trial: walk/claim", "trial: walk/nothing", "trial step walk/nothing does not exist"},
		{"operation that does not exist", caps, "api: [list-things]", "api: [list-things, drop-things]", `operation "drop-things" is not in`},
		{"route that does not exist", caps, `/area/part]`, `/area/part, /cases]`, `console route "/cases" does not exist`},
		{"command that does not exist", caps, "cli: [datactl start]", "cli: [datactl start, datactl worker]", `command "datactl worker" does not exist`},
		{"page that does not exist", caps, "cli: [datactl start]", "cli: [datactl start], docs: [docs/nothing.md]", "page \"docs/nothing.md\" does not exist"},
		{"terraform that does not exist", caps, "cli: [datactl start]", "cli: [datactl start], terraform: [thing]", "no Terraform provider"},
		{"role that does not exist", caps, "roles: [any]", "roles: [analyst]", `role "analyst" does not exist`},
		{"orphan operation", caps, "api: [list-things], ", "", "no capability names operation list-things"},
		{"orphan route", caps, `console: [/, "/things/:id"`, "console: [/", "no capability names console route /things/:id"},
		{"orphan page inside an area", caps, `, /area/part]`, "]", "no capability names console route /area/part"},
		{"orphan command", caps, ", cli: [datactl start]", "", "no capability names command datactl start"},
		{"duplicate id", caps, "version: 1\ncapabilities:\n", "version: 1\ncapabilities:\n  - {id: a.verified, title: T, section: \"6\", stage: D0, roles: [any], status: planned, evidence: none}\n", "duplicate capability id"},
		{"overstated evidence kind", caps, "real.TestAgainstTheServer, asserts: A, kind: real", "fake.TestAgainstAFake, asserts: A, kind: real", "talks to a stand-in"},
		{"emulator called real", caps, "real.TestAgainstTheServer, asserts: A, kind: real", "fake.TestAgainstAnEmulator, asserts: A, kind: real", "talks to an emulator"},
		{"summary above the proofs", caps, "evidence: real", "evidence: none", "does not match the proofs"},
		{"no proof named twice", caps, "- {spec:", "- {test: real.TestAgainstTheServer, asserts: A, kind: real}\n      - {spec:", "listed twice"},
		{"nothing left unproven", caps, "    unproven: Much.\n", "", "unproven is required"},
		{"planned with proofs", caps, "status: verified", "status: planned", "planned cannot have proofs"},
		{"verified without a run", runs, "go: success, console: success", "go: cancelled, console: cancelled", "did not pass in run ci-1"},
		{"cluster step that does not exist", caps, "- {test: real.TestAgainstTheServer", "- {step: Nobody wrote this", "has no step Nobody wrote this"},
		{"run that does not exist", caps, "kind: real, run: ci-1}\n      - {spec", "kind: real, run: ci-9}\n      - {spec", "unknown run ci-9"},
		{"suite that did not run the test", caps, "real.TestAgainstTheServer", "real.TestNeedsADatabase", "did not pass in run ci-1"},
		{"failed trial step", runs, "walk/claim: pass", "walk/claim: fail", "did not pass in run trial-1"},
		{"failed package", runs, "suites: {go: success, console: success}", "suites: {go: failure, console: success}, failed: [real]", "real.TestAgainstTheServer did not pass"},
		{"conflicting package results", runs, "suites: {go: success, console: success}", "suites: {go: failure, console: success}, failed: [real], passed_packages: [real]", "duplicate package result"},
		{"invented partial job", runs, "suites: {go: success, console: success}", "suites: {go: success, console: success}, passed_packages: [real]", "partial package results belong to a failed go job"},
		{"invalid measurement", runs, "kind: trial, commit: abcdef0, date: \"2026-01-01\", source: x, steps: {walk/claim: pass}", "kind: measurement, commit: abcdef0, date: \"2026-01-01\", source: x, measured: {p99_ms: .nan}", "finite value"},
		{"proofs that never ran", caps, goodCaps, "version: 1\ncapabilities:\n  - {id: a.b, title: T, section: \"6\", stage: D0, roles: [any], status: implemented, evidence: real, unproven: x, proof: [{test: real.TestAgainstTheServer, asserts: A, kind: real}]}\n", `the strongest that passed is "none"`},
		{"run nobody cites", runs, "runs:\n", "runs:\n  - {id: ci-0, kind: ci, commit: abcdef0, date: x, source: x, suites: {go: success}}\n", "no proof or finding refers"},
		{"measurement with steps", runs, "kind: trial, commit: abcdef0", "kind: measurement, measured: {files: 1}, commit: abcdef0", "a measurement needs"},
		{"measurement without totals", runs, "kind: trial, commit: abcdef0, date: \"2026-01-01\", source: x, steps: {walk/claim: pass}", "kind: measurement, commit: abcdef0, date: \"2026-01-01\", source: x", "a measurement needs"},
		{"trial with totals", runs, "kind: trial, commit: abcdef0", "kind: trial, measured: {files: 1}, commit: abcdef0", "only a measurement has totals"},
		{"closed finding without replay", finds, "last_replay: ci-1, ", "", "closed needs a fix"},
		{"regression test that does not exist", finds, "regression: [real.TestAgainstTheServer]", "regression: [real.TestGone]", "test real.TestGone does not exist"},
		{"finding about nothing", finds, "capabilities: [a.verified]", "capabilities: [a.gone]", "unknown capability a.gone"},
		{"open finding that states nothing", finds, "status: closed", "status: open", "must state what remains"},
		{"fix that is no commit", finds, "fix: abcdef0", "fix: soon", "is not a commit id"},
		{"claimed advantage without observation", base, "decision: pending", "decision: advantage", "advantage needs a competitor observation"},
		{"parity without execution", base, "decision: pending", "decision: parity", "needs verified datactl execution"},
		{"orphan baseline reference", caps, "    unproven: Much.\n", "    unproven: Much.\n    baseline: [P02.NOPE]\n", "matches no outcome"},
		{"empty inventory", caps, goodCaps, "version: 1\ncapabilities: []\n", "inventory is empty"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := writeRepo(t, good())
			path := filepath.Join(dir, c.file)
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			broken := strings.Replace(string(b), c.old, c.new, 1)
			if broken == string(b) {
				t.Fatalf("the case changes nothing: %q is not in %s", c.old, c.file)
			}
			if err := os.WriteFile(path, []byte(broken), 0o600); err != nil {
				t.Fatal(err)
			}
			problems, err := CheckDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range problems {
				if strings.Contains(p.String(), c.want) {
					return
				}
			}
			t.Fatalf("no problem containing %q in %v", c.want, problems)
		})
	}
}

// The release builder has a CI job of its own since the go job stopped running
// its tests, so its proofs follow that job.
// TestARunIsEvidenceOnlyForWhatRanInIt gives a run to proofs of every sort: one
// that passed, one of a job that failed, one written later and one that names an
// older run already.
func TestARunIsEvidenceOnlyForWhatRanInIt(t *testing.T) {
	ledger := good()
	ledger["capabilities.yaml"] = strings.Replace(goodCaps, "    unproven: Much.\n", `    unproven: Much.
  - id: b.new
    title: T
    section: "6"
    stage: D0
    roles: [any]
    status: implemented
    evidence: none
    counterpart: the server
    surfaces: {}
    proof:
      - test: real.TestNeedsADatabase
        asserts: "of a job that failed"
        kind: real
      - test: real.TestWrittenLater
        asserts: "did not exist"
        kind: real
      - test: fake.TestAgainstAFake
        asserts: "passed"
        kind: stand_in
      - spec: web/e2e/01.spec.ts
        title: a thing is listed
        asserts: "passed"
        kind: stand_in
        run: ci-1
    unproven: Much.
`, 1)
	ledger["runs.yaml"] = goodRuns + `  - {id: ci-2, kind: ci, commit: abcdef1, date: "2026-01-02", source: x, suites: {go: success, console: success, connectors: failure}}
`
	dir := writeRepo(t, ledger)
	then := filepath.Dir(writeRepo(t, nil))
	later := filepath.Join(filepath.Dir(dir), "real", "c_test.go")
	if err := os.WriteFile(later, []byte("package real\nfunc TestWrittenLater(t *testing.T) {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if commit, err := Commit(dir, "ci-2"); err != nil || commit != "abcdef1" {
		t.Fatalf("commit %q, %v", commit, err)
	}
	c, err := Cite(dir, "ci-2", then)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(ledger["capabilities.yaml"], "    evidence: none\n", "    evidence: stand_in\n", 1)
	want = strings.Replace(want, "        asserts: \"passed\"\n        kind: stand_in\n      - spec", "        asserts: \"passed\"\n        kind: stand_in\n        run: ci-2\n      - spec", 1)
	if string(c.Text) != want || c.Proofs != 1 || len(c.Real) != 0 {
		t.Fatalf("%d proofs, %v:\n%s", c.Proofs, c.Real, c.Text)
	}
	if err := os.WriteFile(filepath.Join(dir, "capabilities.yaml"), c.Text, 0o600); err != nil {
		t.Fatal(err)
	}
	problems, err := CheckDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

func TestWhichJobAProofFollows(t *testing.T) {
	split := Run{Suites: map[string]string{"go": "success", "packaging": "failure"}}
	before := Run{Suites: map[string]string{"go": "success"}}
	if split.passed("go", "packaging.TestX") || split.passed("go", "packaging/cmd/x.TestX") {
		t.Error("a packaging test passed although its job failed")
	}
	if !split.passed("go", "internal/db.TestX") || !before.passed("go", "packaging.TestX") {
		t.Error("a test of the go job did not count")
	}
}

func TestPartialGoJobNeedsPositiveEvidence(t *testing.T) {
	r := Run{Suites: map[string]string{"go": "failure"}, Failed: []string{"internal/reviews"}}
	if r.passed("go", "internal/never_run.TestLater") {
		t.Fatal("a missing package was credited just because another package failed")
	}
	r.PassedPackages = []string{"internal/db"}
	if !r.passed("go", "internal/db.TestX") || r.passed("go", "internal/db/child.TestX") || r.passed("connectors", "internal/db.TestY") {
		t.Fatal("a recorded result must apply only to the exact package and job")
	}
}

func TestScorecardShowsMeasurementsInOrder(t *testing.T) {
	l := good()
	l["runs.yaml"] += "  - {id: measurement-1, kind: measurement, commit: abcdef0, date: 2026-01-01, source: x, measured: {p99_ms: 304.874, errors: 0}}\n"
	got, err := Scorecard(writeRepo(t, l))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "| measurement-1 | abcdef0 | errors 0, p99_ms 304.874 |") {
		t.Fatal("the scorecard omits or misreports the measured result")
	}
}

// The committed pages have to be what the ledgers say today.
func TestGeneratedPagesAreCurrent(t *testing.T) {
	for _, page := range []struct {
		path, command string
		render        func(string) (string, error)
	}{{SupportMatrixPage, "matrix", SupportMatrix}, {ScorecardPage, "scorecard", Scorecard}, {GatesPage, "gates --page", GatesText}} {
		want, err := page.render(filepath.Join("..", "..", "qualification"))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(page.path)))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("%s is out of date: run go run ./cmd/datactl-qual %s", page.path, page.command)
		}
	}
}
