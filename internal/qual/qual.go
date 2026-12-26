// Package qual validates the qualification ledgers in qualification/. The
// ledgers are the public record of what datactl claims, what was run and what
// is still open. Validation fails on anything that could hide an open item:
// an unknown status, a missing owner, an orphaned reference or an empty ledger.
package qual

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ctlplne/datactl/internal/authz"
)

// Problem is one validation failure.
type Problem struct {
	File string
	Item string
	Text string
}

// Error lets a problem be returned as an error.
func (p Problem) Error() string { return p.String() }

func (p Problem) String() string {
	if p.Item == "" {
		return fmt.Sprintf("%s: %s", p.File, p.Text)
	}
	return fmt.Sprintf("%s: %s: %s", p.File, p.Item, p.Text)
}

// Baseline is the dated competitor capability ledger.
type Baseline struct {
	BaselineVersion string    `yaml:"baseline_version"`
	GeneratedOn     string    `yaml:"generated_on"`
	Competitor      string    `yaml:"competitor"`
	Sources         []Source  `yaml:"sources"`
	Families        []Family  `yaml:"families"`
	Outcomes        []Outcome `yaml:"outcomes"`
}

// Source is one document the baseline relies on.
type Source struct {
	ID          string  `yaml:"id"`
	URL         string  `yaml:"url"`
	Title       string  `yaml:"title"`
	Type        string  `yaml:"type"`
	RetrievedOn string  `yaml:"retrieved_on"`
	PublishedOn *string `yaml:"published_on"`
	FetchStatus string  `yaml:"fetch_status"`
}

// Family groups outcomes for comparison.
type Family struct {
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
}

// Outcome is one atomic customer outcome.
type Outcome struct {
	ID          string `yaml:"id"`
	Family      string `yaml:"family"`
	Provider    string `yaml:"provider"`
	Operation   string `yaml:"operation"`
	Outcome     string `yaml:"outcome"`
	VendorClaim struct {
		Status         string   `yaml:"status"`
		Paraphrase     string   `yaml:"paraphrase"`
		Sources        []string `yaml:"sources"`
		Entitlement    *string  `yaml:"entitlement"`
		Implementation string   `yaml:"implementation"`
		Limitations    *string  `yaml:"limitations"`
	} `yaml:"vendor_claim"`
	CompetitorObservation string `yaml:"competitor_observation"`
	Datactl               struct {
		Implementation string   `yaml:"implementation"`
		Execution      string   `yaml:"execution"`
		Capabilities   []string `yaml:"capabilities"`
	} `yaml:"datactl"`
	Decision      string  `yaml:"decision"`
	Applicability string  `yaml:"applicability"`
	Notes         *string `yaml:"notes"`
}

// Capabilities is the inventory of what datactl offers and must offer.
type Capabilities struct {
	Version      int          `yaml:"version"`
	Capabilities []Capability `yaml:"capabilities"`
}

// Capability links one operator outcome to its surfaces, tests and evidence.
type Capability struct {
	ID      string   `yaml:"id"`
	Title   string   `yaml:"title"`
	Section string   `yaml:"section"` // requirement group number
	Stage   string   `yaml:"stage"`   // D0..D8
	Roles   []string `yaml:"roles"`
	Status  string   `yaml:"status"`
	// Evidence is the kind of the strongest proof that passed in a recorded
	// run: real, emulator, stand_in or none. Counterpart names the real other side that "real" refers to.
	Evidence     string   `yaml:"evidence"`
	Counterpart  string   `yaml:"counterpart"`
	Surfaces     Surfaces `yaml:"surfaces"`
	Proof        []Proof  `yaml:"proof"`
	Unproven     string   `yaml:"unproven"`
	Baseline     []string `yaml:"baseline"` // baseline outcome IDs or prefixes this supports
	Limits       string   `yaml:"limits"`
	Inapplicable []string `yaml:"inapplicable"` // surfaces that do not apply, each "surface: reason"
	Support      *Support `yaml:"support"`      // set for a source or a channel
}

// Surfaces lists where the capability can be used. Empty means not offered
// there; an intentionally absent surface goes into Inapplicable.
type Surfaces struct {
	Console   []string `yaml:"console"` // routes of web/src/App.tsx
	API       []string `yaml:"api"`     // operation IDs of api/openapi.json
	CLI       []string `yaml:"cli"`     // for example "datactl backup drill"
	MCP       []string `yaml:"mcp"`
	Terraform []string `yaml:"terraform"`
	Docs      []string `yaml:"docs"`
}

// Proof is one thing that shows a capability: a Go test, a browser spec, a step
// of a lab trial or a step of a CI job. Exactly one of Test, Spec, Trial and Step
// is set.
type Proof struct {
	Test    string `yaml:"test"`  // "package/dir.TestName"
	Spec    string `yaml:"spec"`  // "web/e2e/file.spec.ts"
	Title   string `yaml:"title"` // part of the title of the test in the spec
	Trial   string `yaml:"trial"` // "scenario/step"
	Step    string `yaml:"step"`  // name of a step of the workflow that installs the chart on a cluster
	Asserts string `yaml:"asserts"`
	Kind    string `yaml:"kind"` // real, emulator or stand_in
	Run     string `yaml:"run"`  // run in runs.yaml in which it passed
}

// Support is what the support matrix says about one source or channel.
type Support struct {
	Group   string `yaml:"group"` // source or channel
	Name    string `yaml:"name"`
	Tried   string `yaml:"tried"`
	Works   string `yaml:"works"`
	Partial string `yaml:"partial"`
	Missing string `yaml:"missing"`
}

// Runs lists the executions that proofs refer to.
type Runs struct {
	Version int   `yaml:"version"`
	Runs    []Run `yaml:"runs"`
}

// Run is one execution of tests at one commit.
type Run struct {
	ID     string            `yaml:"id"`
	Kind   string            `yaml:"kind"` // ci, trial or measurement
	Commit string            `yaml:"commit"`
	Date   string            `yaml:"date"`
	Report string            `yaml:"report,omitempty"` // signed report for an enterprise gate
	Source string            `yaml:"source"`           // where the result can be read
	Suites map[string]string `yaml:"suites"`           // ci: job to conclusion
	// A failed job can stop before some packages run. Only explicit package
	// results from its test log count, never the complement of Failed.
	Failed         []string          `yaml:"failed"`
	PassedPackages []string          `yaml:"passed_packages"`
	Steps          map[string]string `yaml:"steps"` // trial: "scenario/step" to pass, fail or blocked
	// Measured are the totals of a measurement. It proves no capability by
	// itself; a finding or a page refers to it.
	Measured map[string]float64 `yaml:"measured"`
}

// Findings is the defect and gap ledger.
type Findings struct {
	Version  int       `yaml:"version"`
	Findings []Finding `yaml:"findings"`
}

// Finding records one defect from first failure to replay.
type Finding struct {
	Blocking     *bool    `yaml:"blocking,omitempty"`
	Mitigation   string   `yaml:"mitigation,omitempty"`
	ID           string   `yaml:"id"`
	Title        string   `yaml:"title"`
	Severity     string   `yaml:"severity"`
	Status       string   `yaml:"status"`
	Owner        string   `yaml:"owner"`
	Found        string   `yaml:"found"` // date and build
	Reproduction string   `yaml:"reproduction"`
	Expected     string   `yaml:"expected"`
	Observed     string   `yaml:"observed"`
	Impact       string   `yaml:"impact"`
	Fix          string   `yaml:"fix"`         // commit
	Regression   []string `yaml:"regression"`  // "package/dir.TestName", a browser spec file, "walkthrough/step" or "job:chart"
	LastReplay   string   `yaml:"last_replay"` // run in runs.yaml
	Remaining    string   `yaml:"remaining"`
	Capabilities []string `yaml:"capabilities"`
}

var (
	// Statuses are the normalised states used by every ledger.
	Statuses = []string{"unknown", "planned", "implemented", "attempted", "correctly_denied", "receipt_only", "verified", "failed", "blocked", "needs_revalidation"}

	outcomeOps          = []string{"discover", "classify", "read", "activity", "enforce", "remediate", "rollback", "verify", "report", "govern", "integrate", "deploy"}
	claimStatuses       = []string{"ga", "preview", "announced", "partner", "service", "unknown"}
	claimImplementation = []string{"native", "partner", "unknown"}
	sourceTypes         = []string{"vendor_page", "vendor_blog", "vendor_press", "vendor_docs", "marketplace", "news", "analyst", "other"}
	applicability       = []string{"required", "service", "preview", "excluded_candidate"}
	decisions           = []string{"pending", "parity", "gap", "advantage", "not_applicable"}
	executionStatuses   = append([]string{"untested"}, Statuses...)
	severities          = []string{"critical", "high", "medium", "low"}
	findingStatuses     = []string{"open", "fixed_unreplayed", "closed", "accepted_limitation"}
	stages              = []string{"D0", "D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8"}
	evidenceKinds       = []string{"none", "stand_in", "emulator", "real"} // weakest first
	suites              = []string{"go", "packaging", "connectors", "directories", "console", "lint", "supply_chain", "chart", "walkthrough", "channels"}

	outcomeID    = regexp.MustCompile(`^P(0[1-9]|10)(\.[A-Z0-9_]+)(\.[a-z0-9_]+){1,5}$`)
	capabilityID = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_]+){1,4}$`)
	findingID    = regexp.MustCompile(`^F-\d{4}$`)
	commitID     = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
)

// CheckDir validates every ledger below dir and returns all problems.
func CheckDir(dir string) ([]Problem, error) {
	return checkDir(dir, nil)
}

// Judge consumes the checked values directly, without reloading mutable ledgers.
func checkDir(dir string, snapshot *judge) ([]Problem, error) {
	var problems []Problem
	var base Baseline
	basePath := filepath.Join(dir, "baseline.yaml")
	if err := load(basePath, &base); err != nil {
		problems = append(problems, Problem{File: basePath, Text: err.Error()})
	} else {
		problems = append(problems, checkBaseline(basePath, base)...)
	}
	outcomes := make([]string, 0, len(base.Outcomes))
	for _, o := range base.Outcomes {
		outcomes = append(outcomes, o.ID)
	}
	l, loadProblems := loadLedgers(dir)
	problems = append(problems, loadProblems...)
	known := map[string]bool{}
	for _, c := range l.caps.Capabilities {
		known[c.ID] = true
	}
	for _, o := range base.Outcomes {
		for _, c := range o.Datactl.Capabilities {
			if !known[c] {
				problems = append(problems, Problem{File: basePath, Item: o.ID, Text: "refers to unknown capability " + c})
			}
		}
	}
	// The repository that the ledgers describe is the directory above them.
	repo, err := scanRepo(filepath.Dir(filepath.Clean(dir)))
	if err != nil {
		return nil, err
	}
	if l.capsOK && l.runsOK {
		problems = append(problems, checkRuns(filepath.Join(dir, "runs.yaml"), l.runs, l)...)
		problems = append(problems, checkCapabilities(filepath.Join(dir, "capabilities.yaml"), l.caps, outcomes, l.runs, repo)...)
	}
	if l.findingsOK && l.runsOK {
		problems = append(problems, checkFindings(filepath.Join(dir, "findings.yaml"), l.findings, l, repo)...)
	}
	// A signed report can also be used directly by a gate. Validate that
	// reference below before accepting it in place of a proof or finding.
	// A historical checkout can predate the gates. Judge always requires both files.
	_, gatesErr := os.Stat(filepath.Join(dir, "gates.yaml"))
	_, verdictsErr := os.Stat(filepath.Join(dir, "verdicts.yaml"))
	if snapshot != nil || !errors.Is(gatesErr, os.ErrNotExist) || !errors.Is(verdictsErr, os.ErrNotExist) || slices.ContainsFunc(l.runs.Runs, func(r Run) bool { return r.Report != "" }) {
		g, v, err := loadGates(dir)
		if err != nil {
			problems = append(problems, Problem{File: dir, Text: err.Error()})
		} else {
			problems = append(problems, checkGates(dir, g, v, l, repo)...)
			if snapshot != nil {
				snapshot.g, snapshot.v, snapshot.l = g, v, l
			}
		}
	}
	// The measured detectors are optional, but a file that is there must hold.
	detPath := filepath.Join(dir, "detectors.yaml")
	if _, err := os.Stat(detPath); err == nil {
		var det Detectors
		if err := load(detPath, &det); err != nil {
			problems = append(problems, Problem{File: detPath, Text: err.Error()})
		} else {
			problems = append(problems, checkDetectors(detPath, det)...)
		}
	}
	return problems, nil
}

type ledgers struct {
	caps                       Capabilities
	findings                   Findings
	runs                       Runs
	capsOK, findingsOK, runsOK bool
}

func loadLedgers(dir string) (ledgers, []Problem) {
	var l ledgers
	var problems []Problem
	one := func(name string, out any) bool {
		path := filepath.Join(dir, name)
		if err := load(path, out); err != nil {
			problems = append(problems, Problem{File: path, Text: err.Error()})
			return false
		}
		return true
	}
	l.capsOK = one("capabilities.yaml", &l.caps)
	l.findingsOK = one("findings.yaml", &l.findings)
	l.runsOK = one("runs.yaml", &l.runs)
	return l, problems
}

func load(path string, out any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("ledger is missing")
		}
		return err
	}
	return decodeLedger(data, out)
}

func decodeLedger(data []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("does not parse: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("expected exactly one YAML document")
	}
	return nil
}

type checker struct {
	file     string
	problems []Problem
}

func (c *checker) add(item, format string, args ...any) {
	c.problems = append(c.problems, Problem{File: c.file, Item: item, Text: fmt.Sprintf(format, args...)})
}

func (c *checker) oneOf(item, field, value string, allowed []string) {
	if !slices.Contains(allowed, value) {
		c.add(item, "%s %q is not one of %s", field, value, strings.Join(allowed, ", "))
	}
}

func (c *checker) required(item, field, value string) {
	if strings.TrimSpace(value) == "" {
		c.add(item, "%s is required", field)
	}
}

func checkBaseline(file string, b Baseline) []Problem {
	c := &checker{file: file}
	if len(b.Outcomes) == 0 || len(b.Sources) == 0 || len(b.Families) == 0 {
		c.add("", "baseline must have sources, families and outcomes")
	}
	sources := map[string]bool{}
	for _, s := range b.Sources {
		if sources[s.ID] {
			c.add(s.ID, "duplicate source id")
		}
		sources[s.ID] = true
		c.required(s.ID, "url", s.URL)
		c.required(s.ID, "retrieved_on", s.RetrievedOn)
		c.oneOf(s.ID, "type", s.Type, sourceTypes)
		c.oneOf(s.ID, "fetch_status", s.FetchStatus, []string{"ok", "partial", "unavailable"})
	}
	families := map[string]bool{}
	for _, f := range b.Families {
		if families[f.ID] {
			c.add(f.ID, "duplicate family")
		}
		families[f.ID] = true
	}
	for n := 1; n <= 10; n++ {
		id := fmt.Sprintf("P%02d", n)
		if !families[id] {
			c.add("", "family %s is missing", id)
		}
	}
	seen := map[string]bool{}
	for _, o := range b.Outcomes {
		if !outcomeID.MatchString(o.ID) {
			c.add(o.ID, "id does not match the outcome pattern")
		}
		if seen[o.ID] {
			c.add(o.ID, "duplicate outcome id")
		}
		seen[o.ID] = true
		if !families[o.Family] || !strings.HasPrefix(o.ID, o.Family+".") {
			c.add(o.ID, "family %q does not match the id", o.Family)
		}
		c.required(o.ID, "provider", o.Provider)
		c.required(o.ID, "outcome", o.Outcome)
		c.required(o.ID, "vendor_claim.paraphrase", o.VendorClaim.Paraphrase)
		c.oneOf(o.ID, "operation", o.Operation, outcomeOps)
		c.oneOf(o.ID, "vendor_claim.status", o.VendorClaim.Status, claimStatuses)
		c.oneOf(o.ID, "vendor_claim.implementation", o.VendorClaim.Implementation, claimImplementation)
		if len(o.VendorClaim.Sources) == 0 {
			c.add(o.ID, "vendor_claim needs at least one source")
		}
		for _, s := range o.VendorClaim.Sources {
			if !sources[s] {
				c.add(o.ID, "vendor_claim cites unknown source %s", s)
			}
		}
		if o.CompetitorObservation == "" {
			c.add(o.ID, "competitor_observation must state none or describe an observation")
		}
		c.oneOf(o.ID, "datactl.implementation", o.Datactl.Implementation, Statuses)
		c.oneOf(o.ID, "datactl.execution", o.Datactl.Execution, executionStatuses)
		c.oneOf(o.ID, "decision", o.Decision, decisions)
		c.oneOf(o.ID, "applicability", o.Applicability, applicability)
		if o.Datactl.Execution == "verified" && len(o.Datactl.Capabilities) == 0 {
			c.add(o.ID, "verified execution must name the datactl capability that provides it")
		}
		if o.Decision == "parity" || o.Decision == "advantage" {
			if o.Datactl.Execution != "verified" {
				c.add(o.ID, "decision %s needs verified datactl execution", o.Decision)
			}
		}
		if o.Decision == "advantage" && o.CompetitorObservation == "none" {
			c.add(o.ID, "an advantage needs a competitor observation")
		}
	}
	return c.problems
}

// passed says whether a test of a suite passed in the run.
func (r Run) passed(suite, test string) bool {
	dir, _, _ := strings.Cut(test, ".")
	// Since the release builder has a job of its own, the go job leaves it out.
	if suite == "go" && r.Suites["packaging"] != "" && (dir == "packaging" || strings.HasPrefix(dir, "packaging/")) {
		suite = "packaging"
	}
	if r.Suites[suite] == "success" {
		return true
	}
	return suite == "go" && r.Suites["go"] == "failure" && test != "" &&
		slices.Contains(r.PassedPackages, dir) && !slices.Contains(r.Failed, dir)
}

// proves says whether a proof passed in the run.
func (r Run) proves(suite string, p Proof) bool {
	if p.Trial != "" {
		// The CI job of the walkthrough passes only when every step does.
		return r.Steps[p.Trial] == "pass" || strings.HasPrefix(p.Trial, "walkthrough/") && r.Suites["walkthrough"] == "success"
	}
	return r.passed(suite, p.Test)
}

func checkRuns(file string, r Runs, l ledgers) []Problem {
	c := &checker{file: file}
	if r.Version != 1 {
		c.add("", "version must be 1")
	}
	used := map[string]bool{}
	for _, cp := range l.caps.Capabilities {
		for _, p := range cp.Proof {
			used[p.Run] = true
		}
	}
	for _, f := range l.findings.Findings {
		used[f.LastReplay] = true
	}
	seen := map[string]bool{}
	for _, x := range r.Runs {
		if seen[x.ID] {
			c.add(x.ID, "duplicate run id")
		}
		seen[x.ID] = true
		c.required(x.ID, "id", x.ID)
		c.required(x.ID, "date", x.Date)
		c.required(x.ID, "source", x.Source)
		c.oneOf(x.ID, "kind", x.Kind, []string{"ci", "trial", "measurement"})
		if !commitID.MatchString(x.Commit) {
			c.add(x.ID, "commit %q is not a commit id", x.Commit)
		}
		switch tests := len(x.Suites) + len(x.Steps); {
		case x.Kind == "measurement" && (tests > 0 || len(x.Measured) == 0):
			c.add(x.ID, "a measurement needs what was measured, and nothing else")
		case x.Kind != "measurement" && (tests == 0 || len(x.Measured) > 0):
			c.add(x.ID, "a run needs suites or steps; only a measurement has totals")
		}
		for k, v := range x.Suites {
			c.oneOf(x.ID, "suite", k, suites)
			c.oneOf(x.ID, "conclusion", v, []string{"success", "failure", "cancelled"})
		}
		for k, v := range x.Steps {
			c.oneOf(x.ID, "result of "+k, v, []string{"pass", "fail", "blocked"})
		}
		if len(x.Failed)+len(x.PassedPackages) > 0 && (x.Kind != "ci" || x.Suites["go"] != "failure") {
			c.add(x.ID, "partial package results belong to a failed go job")
		}
		packages := map[string]bool{}
		for _, group := range [][]string{x.Failed, x.PassedPackages} {
			for _, pkg := range group {
				if packages[pkg] || pkg == "" || !fs.ValidPath(pkg) || pkg == "." {
					c.add(x.ID, "invalid or duplicate package result %q", pkg)
				}
				packages[pkg] = true
			}
		}
		for k, v := range x.Measured {
			if strings.TrimSpace(k) == "" || math.IsNaN(v) || math.IsInf(v, 0) {
				c.add(x.ID, "a measurement needs a name and a finite value")
			}
		}
		if !used[x.ID] && x.Report == "" {
			c.add(x.ID, "no proof or finding refers to this run")
		}
	}
	return c.problems
}

func checkCapabilities(file string, caps Capabilities, outcomes []string, runs Runs, repo *repository) []Problem {
	c := &checker{file: file}
	if caps.Version != 1 {
		c.add("", "version must be 1")
	}
	if len(caps.Capabilities) == 0 {
		c.add("", "the capability inventory is empty")
	}
	seen := map[string]bool{}
	for _, cp := range caps.Capabilities {
		if !capabilityID.MatchString(cp.ID) {
			c.add(cp.ID, "id does not match the capability pattern")
		}
		if seen[cp.ID] {
			c.add(cp.ID, "duplicate capability id")
		}
		seen[cp.ID] = true
		c.required(cp.ID, "title", cp.Title)
		c.required(cp.ID, "section", cp.Section)
		c.oneOf(cp.ID, "stage", cp.Stage, stages)
		c.oneOf(cp.ID, "status", cp.Status, Statuses)
		c.oneOf(cp.ID, "evidence", cp.Evidence, evidenceKinds)
		for _, role := range cp.Roles {
			if _, ok := authz.LookupRole(role); !ok && role != "any" && role != "host_operator" {
				c.add(cp.ID, "role %q does not exist", role)
			}
		}
		checkProofs(c, cp, runs, repo)
		checkSurfaces(c, cp, repo)
		if cp.Status == "blocked" && cp.Limits == "" {
			c.add(cp.ID, "blocked needs the reason in limits")
		}
		if s := cp.Support; s != nil {
			c.oneOf(cp.ID, "support.group", s.Group, []string{"source", "channel"})
			c.required(cp.ID, "support.name", s.Name)
			c.required(cp.ID, "support.works", s.Works)
			c.required(cp.ID, "support.tried", s.Tried)
			c.required(cp.ID, "support.missing", s.Missing)
		}
		for _, x := range cp.Inapplicable {
			surface, reason, ok := strings.Cut(x, ":")
			if !ok || strings.TrimSpace(reason) == "" || !slices.Contains([]string{"console", "api", "cli", "mcp", "terraform"}, strings.TrimSpace(surface)) {
				c.add(cp.ID, "inapplicable entry %q needs the form \"surface: reason\"", x)
			}
		}
		for _, ref := range cp.Baseline {
			if !slices.ContainsFunc(outcomes, func(id string) bool { return id == ref || strings.HasPrefix(id, ref+".") }) {
				c.add(cp.ID, "baseline reference %q matches no outcome", ref)
			}
		}
	}
	checkOrphans(c, caps, repo)
	return c.problems
}

func checkProofs(c *checker, cp Capability, runs Runs, repo *repository) {
	strongest := 0 // among the proofs that passed in a recorded run
	refs := map[string]bool{}
	for _, p := range cp.Proof {
		ref, n := "", 0
		for _, v := range []string{p.Test, p.Spec, p.Trial, p.Step} {
			if v != "" {
				ref, n = v, n+1
			}
		}
		if n != 1 {
			c.add(cp.ID, "a proof names exactly one test, spec, trial step or step of the cluster job")
			continue
		}
		if refs[ref+p.Title] {
			c.add(cp.ID, "proof %s is listed twice", ref)
		}
		refs[ref+p.Title] = true
		c.required(cp.ID, "asserts of "+ref, p.Asserts)
		c.oneOf(cp.ID, "kind of "+ref, p.Kind, evidenceKinds[1:])
		suite, problem := repo.resolve(p)
		if problem != "" {
			c.add(cp.ID, "%s", problem)
			continue
		}
		if p.Run == "" {
			continue
		}
		i := slices.IndexFunc(runs.Runs, func(r Run) bool { return r.ID == p.Run })
		if i < 0 {
			c.add(cp.ID, "%s cites unknown run %s", ref, p.Run)
			continue
		}
		if !runs.Runs[i].proves(suite, p) {
			c.add(cp.ID, "%s did not pass in run %s", ref, p.Run)
			continue
		}
		// Only what was seen to pass counts as evidence.
		strongest = max(strongest, slices.Index(evidenceKinds, p.Kind))
	}
	if slices.Contains(evidenceKinds, cp.Evidence) && cp.Evidence != evidenceKinds[strongest] {
		c.add(cp.ID, "evidence %q does not match the proofs, the strongest that passed is %q", cp.Evidence, evidenceKinds[strongest])
	}
	switch cp.Status {
	case "planned", "unknown":
		if len(cp.Proof) > 0 || len(cp.Surfaces.API)+len(cp.Surfaces.CLI)+len(cp.Surfaces.Console) > 0 {
			c.add(cp.ID, "%s cannot have proofs or surfaces", cp.Status)
		}
	default:
		c.required(cp.ID, "unproven", cp.Unproven)
	}
	if cp.Status == "verified" {
		c.required(cp.ID, "counterpart", cp.Counterpart)
		if strongest != slices.Index(evidenceKinds, "real") {
			c.add(cp.ID, "verified needs a proof against the real counterpart that passed in a recorded run")
		}
	}
}

func checkSurfaces(c *checker, cp Capability, repo *repository) {
	s := cp.Surfaces
	for _, v := range s.API {
		if !repo.operations[v] {
			c.add(cp.ID, "operation %q is not in api/openapi.json", v)
		}
	}
	for _, v := range s.Console {
		if !repo.routes[v] {
			c.add(cp.ID, "console route %q does not exist in web/src/App.tsx", v)
		}
	}
	for _, v := range s.CLI {
		f := strings.Fields(v)
		ok := len(f) > 0 && (repo.binaries[f[0]] && f[0] != "datactl" || f[0] == "datactl" && len(f) > 1 && repo.commands[f[1]])
		if !ok {
			c.add(cp.ID, "command %q does not exist", v)
		}
	}
	for _, v := range s.Docs {
		if !repo.exists(v) {
			c.add(cp.ID, "page %q does not exist", v)
		}
	}
	if len(s.MCP)+len(s.Terraform) > 0 {
		c.add(cp.ID, "datactl has no MCP server and no Terraform provider to name")
	}
	for _, list := range [][]string{s.API, s.Console, s.CLI, s.Docs} {
		seen := map[string]bool{}
		for _, v := range list {
			if seen[v] {
				c.add(cp.ID, "%q is listed twice", v)
			}
			seen[v] = true
		}
	}
}

// checkOrphans fails when something that an operator can reach, or a page about
// a source, belongs to no capability.
func checkOrphans(c *checker, caps Capabilities, repo *repository) {
	used := map[string]bool{}
	for _, cp := range caps.Capabilities {
		for _, v := range cp.Surfaces.API {
			used["operation "+v] = true
		}
		for _, v := range cp.Surfaces.Console {
			used["console route "+v] = true
		}
		for _, v := range cp.Surfaces.CLI {
			if f := strings.Fields(v); len(f) > 1 && f[0] == "datactl" {
				used["command datactl "+f[1]] = true
			}
		}
		for _, v := range cp.Surfaces.Docs {
			used["page "+v] = true
		}
	}
	var all []string
	for v := range repo.operations {
		all = append(all, "operation "+v)
	}
	for v := range repo.routes {
		if repo.parents[v] {
			continue
		}
		// Whoever names /people/* names every page below it.
		named := false
		for p := v; p != "/" && !named; {
			p = path.Dir(p)
			named = used["console route "+path.Join(p, "*")] || p == path.Dir(v) && used["console route "+path.Join(v, "*")]
		}
		if !named {
			all = append(all, "console route "+v)
		}
	}
	for v := range repo.commands {
		all = append(all, "command datactl "+v)
	}
	for _, v := range repo.sourcePages {
		all = append(all, "page "+v)
	}
	slices.Sort(all)
	for _, v := range all {
		if !used[v] {
			c.add("", "no capability names %s", v)
		}
	}
}

// regression reads what a finding names as the test that keeps it closed. A
// step of the walkthrough counts, because CI runs all of them on every push. A
// job of CI that is one test in itself, such as the chart on a cluster, is
// written as "job:chart" and never comes here.
func regression(ref string) Proof {
	switch {
	case strings.HasPrefix(ref, "web/e2e/"):
		return Proof{Spec: ref}
	case strings.HasPrefix(ref, "walkthrough/"):
		return Proof{Trial: ref}
	}
	return Proof{Test: ref}
}

func checkFindings(file string, f Findings, l ledgers, repo *repository) []Problem {
	c := &checker{file: file}
	if f.Version != 1 {
		c.add("", "version must be 1")
	}
	seen := map[string]bool{}
	for _, x := range f.Findings {
		if !findingID.MatchString(x.ID) {
			c.add(x.ID, "id must look like F-0001")
		}
		if seen[x.ID] {
			c.add(x.ID, "duplicate finding id")
		}
		seen[x.ID] = true
		c.required(x.ID, "title", x.Title)
		c.required(x.ID, "owner", x.Owner)
		c.required(x.ID, "found", x.Found)
		c.required(x.ID, "expected", x.Expected)
		c.required(x.ID, "observed", x.Observed)
		c.required(x.ID, "impact", x.Impact)
		c.oneOf(x.ID, "severity", x.Severity, severities)
		c.oneOf(x.ID, "status", x.Status, findingStatuses)
		if x.Fix != "" && !commitID.MatchString(x.Fix) {
			c.add(x.ID, "fix %q is not a commit id", x.Fix)
		}
		for _, id := range x.Capabilities {
			if !slices.ContainsFunc(l.caps.Capabilities, func(cp Capability) bool { return cp.ID == id }) {
				c.add(x.ID, "refers to unknown capability %s", id)
			}
		}
		for _, ref := range x.Regression {
			if job, ok := strings.CutPrefix(ref, "job:"); ok {
				c.oneOf(x.ID, "regression job", job, suites)
			} else if _, problem := repo.resolve(regression(ref)); problem != "" {
				c.add(x.ID, "%s", problem)
			}
		}
		if x.LastReplay != "" {
			i := slices.IndexFunc(l.runs.Runs, func(r Run) bool { return r.ID == x.LastReplay })
			if i < 0 {
				c.add(x.ID, "last_replay names unknown run %s", x.LastReplay)
			} else {
				for _, ref := range x.Regression {
					job, ok := strings.CutPrefix(ref, "job:")
					passed := ok && l.runs.Runs[i].Suites[job] == "success"
					if !ok {
						p := regression(ref)
						suite, problem := repo.resolve(p)
						passed = problem != "" || l.runs.Runs[i].proves(suite, p) // a missing one is reported above
					}
					if !passed {
						c.add(x.ID, "%s did not pass in run %s", ref, x.LastReplay)
					}
				}
			}
		}
		if x.Status == "closed" && (x.Fix == "" || len(x.Regression) == 0 || x.LastReplay == "") {
			c.add(x.ID, "closed needs a fix, a regression test and a replay")
		}
		if x.Status == "accepted_limitation" && x.Remaining == "" {
			c.add(x.ID, "an accepted limitation must state the remaining exposure")
		}
		if x.Status == "open" && x.Remaining == "" {
			c.add(x.ID, "an open finding must state what remains")
		}
	}
	return c.problems
}
