package qual

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
)

// Gates say what has to be shown before anybody may call datactl ready for an
// enterprise, and for which build. The verifier trusts no status that a person
// wrote: it looks for the evidence, and evidence of another build, from long ago,
// against a stand-in or from the people who built the thing does not count.
type Gates struct {
	Version   int       `yaml:"version"`
	Candidate Candidate `yaml:"candidate"`
	// FreshDays is how old evidence may be on the day of the decision.
	FreshDays int `yaml:"fresh_days"`
	// Implementers are the names that no independent verdict may come from.
	Implementers []string `yaml:"implementers"`
	Gates        []Gate   `yaml:"gates"`
}

// Candidate is the one build that a decision is about.
type Candidate struct {
	Version   string            `yaml:"version"`
	Epoch     int64             `yaml:"epoch"`
	TrustRoot string            `yaml:"trust_root"`
	Commit    string            `yaml:"commit"`
	Frozen    string            `yaml:"frozen"`   // date
	Packages  map[string]string `yaml:"packages"` // file name to its sha256
}

// Gate is one of the ten decisions.
type Gate struct {
	ID    string `yaml:"id"`
	Title string `yaml:"title"`
	Needs []Need `yaml:"needs"`
}

// Need is one thing that a gate asks for. Exactly one kind of evidence is named.
type Need struct {
	ID   string `yaml:"id"`
	What string `yaml:"what"`
	// Capabilities are IDs or prefixes that end in a dot, or "all": each has to be
	// verified, with a proof against the real counterpart in a run of the candidate.
	Capabilities []string `yaml:"capabilities,omitempty"`
	// Suites have to succeed in CI runs of the candidate.
	Suites []string `yaml:"suites,omitempty"`
	// Steps of a trial, "scenario/step", have to pass in a run of the candidate.
	Steps []string `yaml:"steps,omitempty"`
	// Measured names a number of a measurement of the candidate, with its bound.
	Measured string   `yaml:"measured,omitempty"`
	Below    *float64 `yaml:"below,omitempty"`
	AtMost   *float64 `yaml:"at_most,omitempty"`
	AtLeast  *float64 `yaml:"at_least,omitempty"`
	// Verdict is the role of a person whose signed verdict is needed.
	Verdict string `yaml:"verdict,omitempty"`
	// Defects are the severities of which no finding may be open.
	Defects []string `yaml:"defects,omitempty"`
}

// Verdicts are what people decided. A program can check who decided about what
// and when; it cannot decide for them.
type Verdicts struct {
	Version  int       `yaml:"version"`
	Verdicts []Verdict `yaml:"verdicts"`
}

// Verdict is the decision of one person about one need.
type Verdict struct {
	Need      string `yaml:"need"`
	Reviewer  string `yaml:"reviewer"` // a name or a stable alias
	Role      string `yaml:"role"`
	Method    string `yaml:"method"`
	Scope     string `yaml:"scope"`
	Candidate string `yaml:"candidate"` // commit
	Verdict   string `yaml:"verdict"`   // ready, ready_within_scope, not_ready or unverified
	Date      string `yaml:"date"`
	Expires   string `yaml:"expires"`
	Evidence  string `yaml:"evidence"` // where it can be read
}

// GateResult is the decision about one gate.
type GateResult struct {
	Gate  Gate
	Met   int
	Total int
	Open  []string // what is missing, in words
}

// Passed reports whether nothing is missing.
func (r GateResult) Passed() bool { return r.Total > 0 && len(r.Open) == 0 && r.Met == r.Total }

var (
	gateAlias   = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	gateFile    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_~.+-]{0,159}$`)
	gateDigest  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	gateVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)
)

// Version one fixes every need, selector and bound before a candidate is
// declared. Changing scope requires a reviewed policy revision in the verifier.
const policyV1 = "sha256:474692b3bc1942a581324bd9a6786ba149bc10367cae2c78a3bf3509cd878008"

var gateIDs = []string{"E01", "E02", "E03", "E04", "E05", "E06", "E07", "E08", "E09", "E10"}

var verdictWords = []string{"ready", "ready_within_scope", "not_ready", "unverified"}

func loadGates(dir string) (Gates, Verdicts, error) {
	var g Gates
	var v Verdicts
	if err := load(filepath.Join(dir, "gates.yaml"), &g); err != nil {
		return g, v, fmt.Errorf("gates.yaml: %w", err)
	}
	if err := load(filepath.Join(dir, "verdicts.yaml"), &v); err != nil {
		return g, v, fmt.Errorf("verdicts.yaml: %w", err)
	}
	return g, v, nil
}

// covers reports whether a capability is meant by a list of IDs and prefixes.
func covers(list []string, id string) bool {
	return slices.ContainsFunc(list, func(p string) bool {
		return p == "all" || p == id || strings.HasSuffix(p, ".") && strings.HasPrefix(id, p)
	})
}

// checkGates finds what is wrong with the list itself: a gate that is missing,
// empty or named twice, a need that asks for nothing or for something that does
// not exist, a capability that no gate asks about, and verdicts that nobody asked
// for or that the wrong person gave.
func checkGates(dir string, g Gates, v Verdicts, l ledgers, repo *repository) []Problem {
	c := &checker{file: filepath.Join(dir, "gates.yaml")}
	if g.Version != 1 || v.Version != 1 {
		c.add("", "version must be 1")
	}
	if g.FreshDays < 1 || g.FreshDays > 30 {
		c.add("", "fresh_days must be between 1 and 30")
	}
	policy, err := json.Marshal(g.Gates)
	if err != nil || crypto.Digest(policy) != policyV1 {
		c.add("", "the mandatory requirements differ from gate policy v1")
	}
	if len(g.Implementers) == 0 {
		c.add("", "implementers are required")
	}
	developers := map[string]bool{}
	for _, id := range g.Implementers {
		if !gateAlias.MatchString(id) || developers[id] {
			c.add("", "invalid or duplicate implementer")
		}
		developers[id] = true
	}
	build := g.Candidate
	if build.Commit == "" {
		if build.Frozen != "" || len(build.Packages) > 0 || build.Version != "" || build.TrustRoot != "" || build.Epoch != 0 || len(v.Verdicts) > 0 {
			c.add("candidate", "an unfrozen candidate cannot have build metadata or verdicts")
		}
	} else {
		day, err := time.Parse(time.DateOnly, build.Frozen)
		if len(build.Commit) != 40 || !commitID.MatchString(build.Commit) || strings.Trim(build.Commit, "0") == "" || !gateVersion.MatchString(build.Version) ||
			!gateAlias.MatchString(build.TrustRoot) || err != nil || build.Epoch <= 0 || build.Epoch >= day.AddDate(0, 0, 1).Unix() {
			c.add("candidate", "need the full commit, version, source epoch, trust root and freeze date")
		}
		if err := build.checkPackages(); err != nil {
			c.add("candidate", "%s", err)
		}
	}
	known := map[string]bool{}
	for _, x := range l.caps.Capabilities {
		known[x.ID] = true
	}
	seen, needs, asked := map[string]bool{}, map[string]Need{}, map[string]bool{}
	for _, gate := range g.Gates {
		if seen[gate.ID] {
			c.add(gate.ID, "duplicate gate")
		}
		seen[gate.ID] = true
		c.oneOf(gate.ID, "gate", gate.ID, gateIDs)
		c.required(gate.ID, "title", gate.Title)
		if len(gate.Needs) == 0 {
			c.add(gate.ID, "a gate that asks for nothing would always pass")
		}
		for _, n := range gate.Needs {
			if !strings.HasPrefix(n.ID, gate.ID+".") {
				c.add(n.ID, "the ID of a need begins with its gate")
			}
			if _, dup := needs[n.ID]; dup {
				c.add(n.ID, "duplicate need")
			}
			needs[n.ID] = n
			c.required(n.ID, "what", n.What)
			kinds := 0
			for _, has := range []bool{len(n.Capabilities) > 0, len(n.Suites) > 0, len(n.Steps) > 0, n.Measured != "", n.Verdict != "", len(n.Defects) > 0} {
				if has {
					kinds++
				}
			}
			if kinds != 1 {
				c.add(n.ID, "a need names exactly one kind of evidence")
			}
			for _, p := range n.Capabilities {
				some := false
				for id := range known {
					if covers([]string{p}, id) {
						some, asked[id] = true, true
					}
				}
				if !some {
					c.add(n.ID, "asks for %s, which no capability has", p)
				}
			}
			for _, s := range n.Suites {
				c.oneOf(n.ID, "suite", s, suites)
			}
			for _, s := range n.Steps {
				if !repo.steps[s] {
					c.add(n.ID, "asks for the step %s, which no trial has", s)
				}
			}
			bounds := 0
			for _, b := range []*float64{n.AtLeast, n.AtMost, n.Below} {
				if b != nil {
					bounds++
					if math.IsNaN(*b) || math.IsInf(*b, 0) || *b < 0 {
						c.add(n.ID, "invalid bound")
					}
				}
			}
			if n.Measured == "" && bounds > 0 || n.Measured != "" && bounds != 1 {
				c.add(n.ID, "only measurements have a bound and each needs one")
			}
			for _, s := range n.Defects {
				c.oneOf(n.ID, "severity", s, severities)
			}
		}
	}
	for _, id := range gateIDs {
		if !seen[id] {
			c.add(id, "the gate is missing")
		}
	}
	for _, x := range l.caps.Capabilities {
		if !asked[x.ID] {
			c.add(x.ID, "no gate asks about this capability")
		}
	}
	reports := map[string]bool{}
	report := func(id, name string) {
		if !gateFile.MatchString(name) || !strings.HasSuffix(name, ".yaml") || reports[name] {
			c.add(id, "a unique report filename ending in .yaml is required")
		}
		reports[name] = true
	}
	c.file = filepath.Join(dir, "runs.yaml")
	if len(l.runs.Runs) == 0 || len(l.findings.Findings) == 0 {
		c.add("", "run and finding inventories must be present and nonempty")
	}
	for _, r := range l.runs.Runs {
		if r.Commit != build.Commit {
			if r.Report != "" {
				c.add(r.ID, "a candidate report cannot refer to another commit")
			}
			continue
		}
		if r.Kind == "trial" && len(r.Suites) != 0 || r.Kind == "ci" && len(r.Steps) != 0 {
			c.add(r.ID, "only CI runs can have suites and only trials can have steps")
		}
		report(r.ID, r.Report)
		used := false
		for _, n := range needs {
			if n.Measured != "" {
				if _, ok := r.Measured[n.Measured]; ok {
					used = true
				}
			}
			for _, k := range n.Suites {
				if r.Suites[k] != "" {
					used = true
				}
			}
			for _, k := range n.Steps {
				if r.Steps[k] != "" {
					used = true
				}
			}
		}
		if !used && len(checkNames(l, r.ID)) == 0 {
			c.add(r.ID, "no gate or proof refers to this report")
		}
	}
	c.file = filepath.Join(dir, "verdicts.yaml")
	given := map[string]bool{}
	for _, x := range v.Verdicts {
		n, ok := needs[x.Need]
		report(x.Need, x.Evidence)
		if !gateAlias.MatchString(x.Reviewer) {
			c.add(x.Need, "invalid reviewer alias")
		}
		if x.Candidate != build.Commit {
			c.add(x.Need, "the verdict is about another build")
		}
		if _, err := time.Parse(time.DateOnly, x.Date); err != nil {
			c.add(x.Need, "invalid verdict date")
		}
		if _, err := time.Parse(time.DateOnly, x.Expires); err != nil || x.Expires < x.Date {
			c.add(x.Need, "invalid verdict expiry")
		}
		switch {
		case !ok || n.Verdict == "":
			c.add(x.Need, "nobody asked for this verdict")
		case x.Role != n.Verdict:
			c.add(x.Need, "the verdict of a %s was asked for and a %s gave it", n.Verdict, x.Role)
		}
		if given[x.Need+"\x00"+x.Reviewer] {
			c.add(x.Need, "%s decided twice", x.Reviewer)
		}
		given[x.Need+"\x00"+x.Reviewer] = true
		for field, value := range map[string]string{"reviewer": x.Reviewer, "method": x.Method, "scope": x.Scope, "candidate": x.Candidate, "date": x.Date, "expires": x.Expires, "evidence": x.Evidence} {
			c.required(x.Need, field, value)
		}
		c.oneOf(x.Need, "verdict", x.Verdict, verdictWords)
		if n.Verdict != "owner" && developers[x.Reviewer] {
			c.add(x.Need, "%s works on datactl and cannot be the independent %s", x.Reviewer, x.Role)
		}
	}
	return c.problems
}

// Judge makes a live decision. The trust file must come from the evaluator
// outside the checkout. A public page, a clean ledger or a green CI job alone
// cannot establish that any gate passed.
func Judge(dir, trustFile string, today time.Time) ([]GateResult, error) {
	j := judge{today: today.UTC().Format(time.DateOnly), runs: map[string]Run{}}
	problems, err := checkDir(dir, &j)
	if err != nil {
		return nil, err
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("the ledgers do not hold: %w", problems[0])
	}
	g, v, l := j.g, j.v, j.l
	if g.Candidate.Commit != "" {
		if err := verifyEvidence(dir, trustFile, g, v, l); err != nil {
			return nil, err
		}
		for _, r := range l.runs.Runs {
			if r.Commit != g.Candidate.Commit {
				continue
			}
			if !j.fresh(r.Date) {
				return nil, fmt.Errorf("%s: run date is invalid, stale, before freeze or in the future", r.ID)
			}
			for _, status := range r.Suites {
				if status != "success" {
					return nil, fmt.Errorf("%s: candidate CI did not pass", r.ID)
				}
			}
			for _, status := range r.Steps {
				if status != "pass" {
					return nil, fmt.Errorf("%s: candidate trial did not pass", r.ID)
				}
			}
			j.runs[r.ID] = r
		}
	}
	results := make([]GateResult, 0, len(g.Gates))
	for _, gate := range g.Gates {
		results = append(results, j.gate(gate))
	}
	return results, nil
}

type judge struct {
	g     Gates
	v     Verdicts
	l     ledgers
	today string
	runs  map[string]Run // verified reports for this exact candidate
}

// All dates are UTC calendar days. The expiry day is inclusive.
func (j *judge) fresh(date string) bool {
	d, err := time.Parse(time.DateOnly, date)
	return err == nil && date >= j.g.Candidate.Frozen && date <= j.today && j.today <= d.AddDate(0, 0, j.g.FreshDays).Format(time.DateOnly)
}

func (j *judge) gate(g Gate) GateResult {
	r := GateResult{Gate: g}
	for _, n := range g.Needs {
		check := func(why string) {
			r.Total++
			switch {
			case j.g.Candidate.Commit == "":
				if len(r.Open) == 0 {
					r.Open = append(r.Open, "no frozen candidate")
				}
			case why != "":
				r.Open = append(r.Open, n.ID+": "+why)
			default:
				r.Met++
			}
		}
		switch {
		case len(n.Capabilities) > 0:
			for _, x := range j.l.caps.Capabilities {
				if covers(n.Capabilities, x.ID) {
					check(j.capability(x))
				}
			}
		case len(n.Suites) > 0:
			for _, suite := range n.Suites {
				why := suite + " has no successful CI report"
				for _, r := range j.runs {
					if r.Kind == "ci" && r.Suites[suite] == "success" {
						why = ""
						break
					}
				}
				check(why)
			}
		case len(n.Steps) > 0:
			// A single continuous trial has to observe the whole journey.
			why := "no one trial passed every required step"
			for _, r := range j.runs {
				if r.Kind == "trial" && !slices.ContainsFunc(n.Steps, func(s string) bool { return r.Steps[s] != "pass" }) {
					why = ""
					break
				}
			}
			check(why)
		case n.Measured != "":
			check(j.measure(n))
		case n.Verdict != "":
			check(j.verdict(n))
		case len(n.Defects) > 0:
			check(j.defects(n))
		default:
			check("unrecognized requirement")
		}
	}
	return r
}

func (j *judge) capability(x Capability) string {
	if x.Status != "verified" || x.Evidence != "real" || x.Unproven != "none" || len(x.Roles) == 0 || len(x.Surfaces.Docs) == 0 {
		return x.ID + ": requires a real verified outcome, roles, documentation and no unproven scope"
	}
	for _, p := range x.Proof {
		// CheckDir resolved the test and checked the named run. The signed
		// report must also contain a matching observation for this exact proof.
		if run, ok := j.runs[p.Run]; !ok || p.Trial != "" && run.Steps[p.Trial] != "pass" {
			return x.ID + ": a proof lacks a candidate replay"
		}
	}
	return ""
}

func (j *judge) measure(n Need) string {
	found := false
	for _, r := range j.l.runs.Runs {
		v, ok := r.Measured[n.Measured]
		if _, counts := j.runs[r.ID]; !ok || !counts || r.Kind != "measurement" {
			continue
		}
		found = true
		isCount := slices.Contains([]string{"failover.hosts", "failover.lost_records", "enterprise_site.objects", "enterprise_site.edges", "notify.real_services", "upgrade.mixed_versions", "release.platforms_replayed", "endurance.missing_or_failed_windows", "security.violations"}, n.Measured)
		if v < 0 || isCount && math.Trunc(v) != v || (strings.HasSuffix(n.Measured, "_low") || strings.HasSuffix(n.Measured, ".recall")) && v > 1 ||
			n.AtMost != nil && v > *n.AtMost || n.AtLeast != nil && v < *n.AtLeast || n.Below != nil && v >= *n.Below {
			return fmt.Sprintf("%s = %g is outside its required range", n.Measured, v)
		}
	}
	if !found {
		return n.Measured + " has no candidate measurement"
	}
	return ""
}

func (j *judge) verdict(n Need) string {
	found := false
	for _, x := range j.v.Verdicts {
		if x.Need != n.ID {
			continue
		}
		found = true
		if x.Verdict != "ready" {
			return x.Reviewer + " decided " + x.Verdict
		}
		if n.ID == "E10.acceptance" {
			for _, run := range j.runs {
				if run.Date > x.Date {
					return "final review predates a candidate run"
				}
			}
			for _, other := range j.v.Verdicts {
				if other.Need != x.Need && other.Date > x.Date {
					return "final review predates another decision"
				}
			}
		}
		if !j.fresh(x.Date) || x.Expires < j.today {
			return "review date or expiry is outside the allowed window"
		}
	}
	if !found {
		return "missing the decision of a " + strings.ReplaceAll(n.Verdict, "_", " ")
	}
	return ""
}

func (j *judge) defects(n Need) string {
	for _, f := range j.l.findings.Findings {
		if f.Status != "closed" && (slices.Contains(n.Defects, f.Severity) || f.Status != "accepted_limitation" || f.Severity != "low" ||
			f.Blocking == nil || *f.Blocking || strings.TrimSpace(f.Mitigation) == "") {
			return fmt.Sprintf("%s (%s, %s)", f.ID, f.Severity, f.Status)
		}
		if _, ok := j.runs[f.LastReplay]; !ok || len(f.Regression) == 0 {
			return f.ID + ": missing candidate regression"
		}
	}
	return ""
}

// GatesPage is a public description of the reviewed scope. It deliberately
// cannot render a live approval from a past run or a repository checkout.
const GatesPage = "qualification/gates.md"

func GatesText(dir string) (string, error) {
	g, _, err := loadGates(dir)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(g.Gates)
	if err != nil || crypto.Digest(body) != policyV1 {
		return "", errors.New("the mandatory requirements differ from gate policy v1")
	}
	var b strings.Builder
	b.WriteString(`# Enterprise gates

<!-- Generated by "go run ./cmd/datactl-qual gates --page" from gates.yaml. Do not edit by hand. -->

Each of the ten gates must pass on the same frozen candidate. The [policy](gates.yaml) defines the requirements. [Independent verification](gate-evidence.md) checks package bytes, signed observations and [review decisions](verdicts.yaml) on the day of evaluation. Historical runs in the [scorecard](scorecard.md) do not grant approval.

`)
	if g.Candidate.Commit == "" {
		b.WriteString("**No candidate is frozen. All ten gates are open.**\n")
	} else {
		fmt.Fprintf(&b, "Candidate `%s` was frozen on %s. Run the live verifier for a decision.\n", g.Candidate.Commit, g.Candidate.Frozen)
	}
	for _, gate := range g.Gates {
		fmt.Fprintf(&b, "\n## %s. %s\n\n", gate.ID, gate.Title)
		for _, n := range gate.Needs {
			fmt.Fprintf(&b, "- `%s` %s.", n.ID, strings.TrimSuffix(n.What, "."))
			switch {
			case n.AtMost != nil:
				fmt.Fprintf(&b, " At most %g.", *n.AtMost)
			case n.AtLeast != nil:
				fmt.Fprintf(&b, " At least %g.", *n.AtLeast)
			case n.Below != nil:
				fmt.Fprintf(&b, " Strictly below %g.", *n.Below)
			case n.Verdict != "":
				fmt.Fprintf(&b, " Requires a signed decision from `%s`.", n.Verdict)
			}
			b.WriteByte('\n')
		}
	}
	return b.String(), nil
}
