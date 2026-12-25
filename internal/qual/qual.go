// Package qual validates the qualification ledgers in qualification/. The
// ledgers are the public record of what datactl claims, what was run and what
// is still open. Validation fails on anything that could hide an open item:
// an unknown status, a missing owner, an orphaned reference or an empty ledger.
package qual

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Problem is one validation failure.
type Problem struct {
	File string
	Item string
	Text string
}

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

// Capabilities is the inventory of what datactl offers.
type Capabilities struct {
	Version      int          `yaml:"version"`
	Capabilities []Capability `yaml:"capabilities"`
}

// Capability links one operator outcome to its surfaces, tests and evidence.
type Capability struct {
	ID           string   `yaml:"id"`
	Title        string   `yaml:"title"`
	Section      string   `yaml:"section"` // goal section the capability answers, for example "6"
	Stage        string   `yaml:"stage"`   // D0..D8
	Roles        []string `yaml:"roles"`
	Surfaces     Surfaces `yaml:"surfaces"`
	Status       string   `yaml:"status"`
	Tests        []string `yaml:"tests"`    // Go test names or browser test files
	Evidence     []string `yaml:"evidence"` // run IDs
	Baseline     []string `yaml:"baseline"` // baseline outcome IDs or prefixes this supports
	Limits       string   `yaml:"limits"`
	Inapplicable []string `yaml:"inapplicable"` // surfaces that do not apply, each with a reason "surface: reason"
}

// Surfaces lists where the capability can be used. Empty means not offered
// there yet; an intentionally absent surface goes into Inapplicable.
type Surfaces struct {
	Console   string `yaml:"console"`
	API       string `yaml:"api"`
	CLI       string `yaml:"cli"`
	MCP       string `yaml:"mcp"`
	Terraform string `yaml:"terraform"`
	Docs      string `yaml:"docs"`
}

// Findings is the defect and gap ledger.
type Findings struct {
	Version  int       `yaml:"version"`
	Findings []Finding `yaml:"findings"`
}

// Finding records one defect from first failure to replay.
type Finding struct {
	ID           string `yaml:"id"`
	Title        string `yaml:"title"`
	Severity     string `yaml:"severity"`
	Status       string `yaml:"status"`
	Owner        string `yaml:"owner"`
	Found        string `yaml:"found"` // date and build
	Reproduction string `yaml:"reproduction"`
	Expected     string `yaml:"expected"`
	Observed     string `yaml:"observed"`
	Impact       string `yaml:"impact"`
	Fix          string `yaml:"fix"`        // commit
	Regression   string `yaml:"regression"` // test
	LastReplay   string `yaml:"last_replay"`
	Remaining    string `yaml:"remaining"`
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

	outcomeID    = regexp.MustCompile(`^P(0[1-9]|10)(\.[A-Z0-9_]+)(\.[a-z0-9_]+){1,5}$`)
	capabilityID = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_]+){1,4}$`)
	findingID    = regexp.MustCompile(`^F-\d{4}$`)
)

// CheckDir validates every ledger below dir and returns all problems.
func CheckDir(dir string) ([]Problem, error) {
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
	var caps Capabilities
	capPath := filepath.Join(dir, "capabilities.yaml")
	if err := load(capPath, &caps); err != nil {
		problems = append(problems, Problem{File: capPath, Text: err.Error()})
	} else {
		problems = append(problems, checkCapabilities(capPath, caps, outcomes)...)
	}
	known := map[string]bool{}
	for _, c := range caps.Capabilities {
		known[c.ID] = true
	}
	for _, o := range base.Outcomes {
		for _, c := range o.Datactl.Capabilities {
			if !known[c] {
				problems = append(problems, Problem{File: basePath, Item: o.ID, Text: "refers to unknown capability " + c})
			}
		}
	}
	var finds Findings
	findPath := filepath.Join(dir, "findings.yaml")
	if err := load(findPath, &finds); err != nil {
		problems = append(problems, Problem{File: findPath, Text: err.Error()})
	} else {
		problems = append(problems, checkFindings(findPath, finds)...)
	}
	return problems, nil
}

func load(path string, out any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("ledger is missing")
		}
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("does not parse: %w", err)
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

func checkCapabilities(file string, caps Capabilities, outcomes []string) []Problem {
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
		if cp.Status == "verified" && (len(cp.Tests) == 0 || len(cp.Evidence) == 0) {
			c.add(cp.ID, "verified needs at least one test and one evidence run")
		}
		if cp.Status == "blocked" && cp.Limits == "" {
			c.add(cp.ID, "blocked needs the reason in limits")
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
	return c.problems
}

func checkFindings(file string, f Findings) []Problem {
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
		if x.Status == "closed" && (x.Fix == "" || x.Regression == "" || x.LastReplay == "") {
			c.add(x.ID, "closed needs a fix, a regression test and a replay")
		}
		if x.Status == "accepted_limitation" && x.Remaining == "" {
			c.add(x.ID, "an accepted limitation must state the remaining exposure")
		}
	}
	return c.problems
}
