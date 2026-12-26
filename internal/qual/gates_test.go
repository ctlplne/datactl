package qual

import (
	"encoding/base64"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/packaging"
)

// Every key, package byte, person and result is synthetic and local to the
// test. The passing case exercises the real public policy, including every gate.
type gateFixture struct {
	t              *testing.T
	dir, trustFile string
	g              Gates
	v              Verdicts
	l              ledgers
	trust          gateTrust
	keys           map[string]crypto.SigningKey
	reports        map[string]gateReport
}

func (f *gateFixture) write(path string, b []byte) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *gateFixture) data(x any) []byte {
	f.t.Helper()
	b, err := yaml.Marshal(x)
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

func (f *gateFixture) release() {
	key := crypto.NewSigningKey(crypto.PurposeRelease)
	f.trust.ReleaseKey = key.Public().Text()
	c := &f.g.Candidate
	*c = Candidate{Version: "0.0.0-test", Commit: strings.Repeat("ab", 20), Frozen: "2026-01-02", Epoch: 1767225600, TrustRoot: "rehearsal", Packages: map[string]string{}}
	put := func(name string, data []byte) {
		c.Packages[name] = crypto.Digest(data)
		f.write(filepath.Join(f.dir, "private", "candidate", name), data)
	}
	manifest := func(name string, files []string) {
		var artifacts []packaging.Artifact
		for _, file := range files {
			data := []byte("synthetic " + file)
			put(file, data)
			artifacts = append(artifacts, packaging.Artifact{Name: file, Size: int64(len(data)), SHA256: strings.TrimPrefix(c.Packages[file], "sha256:")})
		}
		body := packaging.Manifest(c.release(), c.TrustRoot, key.Public().ID(), artifacts)
		put(name, body)
		put(name+".sig", packaging.SignManifest(key, body))
	}
	manifest(packaging.ManifestName(c.release()), releaseFiles(c.release()))
	manifest("datactl_"+c.Version+"_offline_manifest.txt", []string{packaging.OfflineName(c.release())})
}

func newGateFixture(t *testing.T) *gateFixture {
	t.Helper()
	f := &gateFixture{t: t, dir: writeRepo(t, good()), trustFile: filepath.Join(t.TempDir(), "trust.yaml"),
		trust: gateTrust{Version: 1, Ledgers: map[string]string{}}, keys: map[string]crypto.SigningKey{}, reports: map[string]gateReport{}}
	var err error
	f.g, f.v, err = loadGates("../../qualification")
	if err != nil {
		t.Fatal(err)
	}
	f.v.Verdicts = nil
	f.g.Implementers = []string{"builder"}
	f.l, err = read(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	f.release()
	signer := func(id, role string) {
		key := crypto.NewSigningKey(gatePurpose)
		f.keys[id] = key
		f.trust.Signers = append(f.trust.Signers, gateSigner{ID: id, Role: role, Key: key.Public().Text()})
	}
	signer("lab", "runner")
	f.l.runs.Runs = append(f.l.runs.Runs, Run{ID: "measured", Kind: "measurement", Source: "synthetic", Measured: map[string]float64{}})
	for i := range f.l.runs.Runs {
		r := &f.l.runs.Runs[i]
		r.Date, r.Commit, r.Report = "2026-01-03", f.g.Candidate.Commit, r.ID+".yaml"
	}
	trial, measurement := &f.l.runs.Runs[1], &f.l.runs.Runs[2]
	ids := map[string]bool{}
	for _, gate := range f.g.Gates {
		for _, n := range gate.Needs {
			for _, name := range n.Suites {
				f.l.runs.Runs[0].Suites[name] = "success"
			}
			for _, step := range n.Steps {
				trial.Steps[step] = "pass"
			}
			for _, id := range n.Capabilities {
				if id == "all" {
					continue
				}
				if strings.HasSuffix(id, ".") {
					id += "example"
				}
				ids[id] = true
			}
			if n.Measured != "" {
				value := 0.0
				if n.AtLeast != nil {
					value = *n.AtLeast
				}
				measurement.Measured[n.Measured] = value
			}
			if n.Verdict != "" {
				id := "person-" + n.Verdict
				signer(id, n.Verdict)
				f.v.Verdicts = append(f.v.Verdicts, Verdict{Need: n.ID, Role: n.Verdict, Reviewer: id, Method: "synthetic exercise", Scope: n.What,
					Candidate: f.g.Candidate.Commit, Verdict: "ready", Date: "2026-01-05", Expires: "2026-02-01", Evidence: n.ID + ".yaml"})
			}
		}
	}
	var trialSource strings.Builder
	trialSource.WriteString("package trial\nvar scenarios = map[string]func(){\n\t\"walkthrough\": walk,\n}\nfunc walk(){\n")
	for _, step := range slices.Sorted(maps.Keys(trial.Steps)) {
		if name, ok := strings.CutPrefix(step, "walkthrough/"); ok {
			fmt.Fprintf(&trialSource, "t.step(%q,nil)\n", name)
		}
	}
	trialSource.WriteString("}\n")
	f.write(filepath.Join(f.dir, "..", "lab", "trial", "walkthrough.go"), []byte(trialSource.String()))
	f.write(filepath.Join(f.dir, "..", "docs", "example.md"), []byte("Synthetic instructions"))
	template := &f.l.caps.Capabilities[0]
	template.Unproven = "none"
	template.Surfaces.Docs = []string{"docs/example.md"}
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		cp := *template
		cp.ID = id
		cp.Proof = slices.Clone(cp.Proof)
		f.l.caps.Capabilities = append(f.l.caps.Capabilities, cp)
	}
	return f
}

func (f *gateFixture) report(name string, r gateReport) {
	f.t.Helper()
	f.reports[name] = r
	body := f.data(r)
	path := filepath.Join(f.dir, "private", "reports", name)
	f.write(path, body)
	f.write(path+".sig", []byte(base64.StdEncoding.EncodeToString(f.keys[r.Signer].Sign(body))))
}

func (f *gateFixture) seal() {
	f.t.Helper()
	for name, x := range map[string]any{"gates.yaml": f.g, "verdicts.yaml": f.v, "capabilities.yaml": f.l.caps, "runs.yaml": f.l.runs, "findings.yaml": f.l.findings} {
		body := f.data(x)
		f.trust.Ledgers[name] = crypto.Digest(body)
		f.write(filepath.Join(f.dir, name), body)
	}
	f.write(f.trustFile, f.data(f.trust))
	signed := func(name, signer string, run *Run, x *Verdict, checks []string) {
		r := gateReport{Version: 1, Signer: signer, Candidate: f.g.Candidate, Ledgers: f.trust.Ledgers, Run: run, Verdict: x, Method: "synthetic trial", Result: "recorded observations", Observations: map[string]string{}}
		for _, key := range checks {
			r.Observations[key] = "Synthetic observation of " + key
		}
		f.report(name, r)
	}
	for _, r := range f.l.runs.Runs {
		if r.Report != "" {
			signed(r.Report, "lab", &r, nil, checkNames(f.l, r.ID))
		}
	}
	for _, x := range f.v.Verdicts {
		if x.Evidence != "" {
			signed(x.Evidence, x.Reviewer, nil, &x, []string{x.Need})
		}
	}
}

func (f *gateFixture) decision(day string) string {
	f.t.Helper()
	now, err := time.Parse(time.DateOnly, day)
	if err != nil {
		f.t.Fatal(err)
	}
	results, err := Judge(f.dir, f.trustFile, now.Add(23*time.Hour))
	if err != nil {
		return err.Error()
	}
	if len(results) != 10 {
		f.t.Fatal("gate count changed")
	}
	var reasons []string
	for _, r := range results {
		if !r.Passed() {
			if len(r.Open) == 0 {
				f.t.Fatal("open gate has no explanation")
			}
			reasons = append(reasons, r.Open...)
		}
	}
	return strings.Join(reasons, "\n")
}

func TestGateEvidenceCompleteFixture(t *testing.T) {
	f := newGateFixture(t)
	f.seal()
	if why := f.decision("2026-02-01"); why != "" {
		t.Fatal(why)
	}
	if why := f.decision("2026-02-02"); !strings.Contains(why, "expiry") {
		t.Fatal("expired review counted", why)
	}
	if why := f.decision("2026-02-03"); !strings.Contains(why, "stale") {
		t.Fatal("stale observations counted", why)
	}
	if why := f.decision("2026-01-02"); !strings.Contains(why, "future") {
		t.Fatal("future observations counted", why)
	}
	text, err := GatesText(f.dir)
	if err != nil || strings.Contains(text, "**passed**") {
		t.Fatal("public page issued an approval", err)
	}
	f.trustFile = ""
	if why := f.decision("2026-01-10"); !strings.Contains(why, "--trust") {
		t.Fatal("approval without evaluator trust", why)
	}
}

func TestGateIncompleteEvidence(t *testing.T) {
	// Mutate before the independent ledgers are pinned and signed so malformed
	// evidence fails on its merits, even if an authorized signer attests it.
	for _, tc := range []struct {
		name, want string
		change     func(*gateFixture)
	}{
		{"missing gate", "policy v1", func(f *gateFixture) { f.g.Gates = f.g.Gates[:9] }},
		{"missing requirement", "policy v1", func(f *gateFixture) { f.g.Gates[0].Needs = f.g.Gates[0].Needs[:2] }},
		{"weakened bound", "policy v1", func(f *gateFixture) {
			for _, g := range f.g.Gates {
				for _, n := range g.Needs {
					if n.Measured == "endurance.hours" {
						*n.AtLeast = 120
					}
				}
			}
		}},
		{"no findings", "nonempty", func(f *gateFixture) { f.l.findings.Findings = nil }},
		{"empty inventory", "inventory is empty", func(f *gateFixture) { f.l.caps.Capabilities = nil; f.l.findings.Findings[0].Capabilities = nil }},
		{"prefix commit", "full commit", func(f *gateFixture) { f.g.Candidate.Commit = f.g.Candidate.Commit[:7] }},
		{"prefix run", "another commit", func(f *gateFixture) { f.l.runs.Runs[0].Commit = f.g.Candidate.Commit[:7] }},
		{"no digest", "inventory", func(f *gateFixture) { delete(f.g.Candidate.Packages, "install.sh") }},
		{"bad digest", "malformed package digest", func(f *gateFixture) { f.g.Candidate.Packages["install.sh"] = "sha256:1" }},
		{"wrong release key", "does not describe", func(f *gateFixture) { f.trust.ReleaseKey = crypto.NewSigningKey(crypto.PurposeRelease).Public().Text() }},
		{"no signer independence", "implementer", func(f *gateFixture) { f.g.Implementers = []string{"lab"} }},
		{"review by builder", "cannot be the independent", func(f *gateFixture) { f.g.Implementers = []string{f.v.Verdicts[0].Reviewer} }},
		{"key reused for another role", "reused signing key", func(f *gateFixture) { f.trust.Signers[1].Key = f.trust.Signers[0].Key }},
		{"wrong role", "asked for", func(f *gateFixture) { f.v.Verdicts[0].Role = "owner" }},
		{"missing review", "missing the decision", func(f *gateFixture) { f.v.Verdicts = f.v.Verdicts[1:] }},
		{"empty verdict scope", "scope is required", func(f *gateFixture) { f.v.Verdicts[0].Scope = " " }},
		{"scoped verdict", "ready_within_scope", func(f *gateFixture) { f.v.Verdicts[0].Verdict = "ready_within_scope" }},
		{"duplicate report", "unique report", func(f *gateFixture) { f.v.Verdicts[0].Evidence = f.v.Verdicts[1].Evidence }},
		{"refusal after approval", "not_ready", func(f *gateFixture) {
			x := f.v.Verdicts[0]
			x.Evidence, x.Reviewer, x.Verdict = "refusal.yaml", "other-reviewer", "not_ready"
			key := crypto.NewSigningKey(gatePurpose)
			f.keys[x.Reviewer] = key
			f.trust.Signers = append(f.trust.Signers, gateSigner{ID: x.Reviewer, Role: x.Role, Key: key.Public().Text()})
			f.v.Verdicts = append(f.v.Verdicts, x)
		}},
		{"pre-freeze trial", "before freeze", func(f *gateFixture) { f.l.runs.Runs[1].Date = "2026-01-01" }},
		{"real proof from history", "candidate replay", func(f *gateFixture) {
			r := f.l.runs.Runs[0]
			r.ID, r.Report, r.Commit = "early", "", "0123456"
			f.l.runs.Runs = append(f.l.runs.Runs, r)
			f.l.caps.Capabilities[0].Proof[0].Run = r.ID
		}},
		{"stand-in alone", "real counterpart", func(f *gateFixture) {
			x := &f.l.caps.Capabilities[0]
			x.Evidence = "stand_in"
			for i := range x.Proof {
				x.Proof[i].Kind = "stand_in"
			}
		}},
		{"unproven scope", "unproven scope", func(f *gateFixture) { f.l.caps.Capabilities[0].Unproven = "real provider still required" }},
		{"open critical", "F-0001", func(f *gateFixture) {
			x := &f.l.findings.Findings[0]
			x.Status, x.Severity, x.Remaining = "open", "critical", "pending replay"
		}},
		{"low unresolved", "F-0001", func(f *gateFixture) {
			x := &f.l.findings.Findings[0]
			x.Status, x.Severity, x.Remaining = "open", "low", "pending replay"
		}},
		{"low accepted blocker", "F-0001", func(f *gateFixture) {
			x := &f.l.findings.Findings[0]
			x.Status, x.Severity, x.Remaining, x.Mitigation = "accepted_limitation", "low", "pending", "workaround"
			blocker := true
			x.Blocking = &blocker
		}},
		{"final review too early", "final review predates", func(f *gateFixture) {
			for i, x := range f.v.Verdicts {
				if x.Need == "E10.acceptance" {
					f.v.Verdicts[i].Date = "2026-01-03"
				}
			}
		}},
		{"same build failed CI", "candidate CI did not pass", func(f *gateFixture) {
			f.l.runs.Runs = append(f.l.runs.Runs, Run{ID: "second", Kind: "ci", Date: "2026-01-04", Commit: f.g.Candidate.Commit, Source: "synthetic", Suites: map[string]string{"go": "failure"}, Report: "second.yaml"})
		}},
		{"two partial trials", "no one trial", func(f *gateFixture) {
			delete(f.l.runs.Runs[1].Steps, "walkthrough/install")
			f.l.runs.Runs = append(f.l.runs.Runs, Run{ID: "second", Kind: "trial", Date: "2026-01-04", Commit: f.g.Candidate.Commit, Source: "synthetic", Steps: map[string]string{"walkthrough/install": "pass"}, Report: "second.yaml"})
		}},
		{"no endurance", "no candidate measurement", func(f *gateFixture) { delete(f.l.runs.Runs[2].Measured, "endurance.hours") }},
		{"latency equality", "outside its required range", func(f *gateFixture) { f.l.runs.Runs[2].Measured["small_site.gateway.added_p99_ms"] = 50 }},
		{"impossible count", "outside its required range", func(f *gateFixture) { f.l.runs.Runs[2].Measured["failover.lost_records"] = -1 }},
		{"impossible proportion", "outside its required range", func(f *gateFixture) { f.l.runs.Runs[2].Measured["blocking.recall_low"] = 1.1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGateFixture(t)
			tc.change(f)
			f.seal()
			if why := f.decision("2026-01-10"); !strings.Contains(why, tc.want) {
				t.Fatalf("want %q, got %s", tc.want, why)
			}
		})
	}
}

func TestGateTampering(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		change     func(*gateFixture)
	}{
		{"changed package", "digest mismatch", func(f *gateFixture) {
			f.write(filepath.Join(f.dir, "private", "candidate", "install.sh"), []byte("changed"))
		}},
		{"missing package", "missing or unexpected", func(f *gateFixture) {
			if err := os.Remove(filepath.Join(f.dir, "private", "candidate", "install.sh")); err != nil {
				f.t.Fatal(err)
			}
		}},
		{"missing report", "missing", func(f *gateFixture) {
			if err := os.Remove(filepath.Join(f.dir, "private", "reports", f.v.Verdicts[0].Evidence)); err != nil {
				f.t.Fatal(err)
			}
		}},
		{"unreferenced report", "orphaned", func(f *gateFixture) {
			f.write(filepath.Join(f.dir, "private", "reports", "extra.yaml"), []byte("extra"))
		}},
		{"edited reviewer report", "signature", func(f *gateFixture) {
			r := f.reports[f.v.Verdicts[0].Evidence]
			r.Result = "unapproved change"
			f.write(filepath.Join(f.dir, "private", "reports", r.Verdict.Evidence), f.data(r))
		}},
		{"signed but unrelated verdict", "does not match", func(f *gateFixture) {
			r := f.reports[f.v.Verdicts[0].Evidence]
			r.Verdict.Method = "other method"
			f.report(r.Verdict.Evidence, r)
		}},
		{"signed but unrelated build", "does not match", func(f *gateFixture) {
			r := f.reports["ci-1.yaml"]
			r.Candidate.Commit = strings.Repeat("01", 20)
			f.report("ci-1.yaml", r)
		}},
		{"runner acting as reviewer", "authorized", func(f *gateFixture) {
			r := f.reports[f.v.Verdicts[0].Evidence]
			r.Signer = "lab"
			f.report(r.Verdict.Evidence, r)
		}},
		{"signed skipped regression", "every named check", func(f *gateFixture) {
			r := f.reports["ci-1.yaml"]
			delete(r.Observations, "F-0001 real.TestAgainstTheServer")
			f.report("ci-1.yaml", r)
		}},
		{"signed empty observation", "empty observation", func(f *gateFixture) {
			r := f.reports["ci-1.yaml"]
			r.Observations["F-0001 real.TestAgainstTheServer"] = ""
			f.report("ci-1.yaml", r)
		}},
		{"rewritten ledger", "trust pin mismatch", func(f *gateFixture) {
			f.v.Verdicts[0].Method = "rewritten"
			f.write(filepath.Join(f.dir, "verdicts.yaml"), f.data(f.v))
		}},
		{"extra document", "exactly one YAML", func(f *gateFixture) {
			f.write(filepath.Join(f.dir, "gates.yaml"), append(f.data(f.g), []byte("---\ngates: []\n")...))
		}},
		{"self selected trust", "outside the checkout", func(f *gateFixture) {
			f.trustFile = filepath.Join(f.dir, "trust.yaml")
			f.write(f.trustFile, f.data(f.trust))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGateFixture(t)
			f.seal()
			tc.change(f)
			if why := f.decision("2026-01-10"); !strings.Contains(why, tc.want) {
				t.Fatalf("want %q, got %s", tc.want, why)
			}
		})
	}
}

func TestGateWithoutCandidate(t *testing.T) {
	f := newGateFixture(t)
	f.g.Candidate = Candidate{}
	f.v.Verdicts = nil
	f.l.runs.Runs = f.l.runs.Runs[:2]
	for i := range f.l.runs.Runs {
		f.l.runs.Runs[i].Report = ""
	}
	f.seal()
	results, err := Judge(f.dir, "", time.Now())
	if err != nil || len(results) != 10 {
		t.Fatalf("expected ten gates, got %d: %v", len(results), err)
	}
	for _, r := range results {
		if r.Passed() || r.Met != 0 || len(r.Open) == 0 {
			t.Errorf("credited evidence without a candidate in %s", r.Gate.ID)
		}
	}
	if err := os.Remove(filepath.Join(f.dir, "verdicts.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := Judge(f.dir, "", time.Now()); err == nil {
		t.Fatal("missing verdicts ledger accepted")
	}
}
