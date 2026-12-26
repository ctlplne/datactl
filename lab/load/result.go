package load

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Result is what one run measured. The form is stable: fields and metric names
// are only added. lab/load/README.md describes it.
type Result struct {
	Schema    int       `json:"schema"`
	Started   time.Time `json:"started"`
	Finished  time.Time `json:"finished"`
	Complete  bool      `json:"complete"` // false while the run is going or when it stopped early
	Pass      bool      `json:"pass"`     // every check held; targets are judged apart
	Commit    string    `json:"commit"`
	Product   string    `json:"product"`
	Machine   Machine   `json:"machine"`
	Size      Size      `json:"size"`
	Data      Totals    `json:"data"`
	Database  []Table   `json:"tables"`
	Phases    []Phase   `json:"phases"`
	Metrics   []Metric  `json:"metrics"`
	Checks    []Check   `json:"checks"`
	SmallSite SmallSite `json:"small_site"`
	Cost      *Cost     `json:"cost,omitempty"`
}

// Machine is where the run happened.
type Machine struct {
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	CPUs        int    `json:"cpus"`
	MemoryBytes int64  `json:"memory_bytes"`
	Runner      string `json:"runner,omitempty"`
}

// Size is what was asked for.
type Size struct {
	Objects    int    `json:"objects"`
	Rows       int    `json:"rows"`
	Minutes    int    `json:"minutes"` // of gateway traffic, for each of the two runs
	APISeconds int    `json:"api_seconds"`
	Users      int    `json:"users"`
	Rate       int    `json:"requests_per_second"`
	Seed       uint64 `json:"seed"`
	// Phases are the optional parts that ran, when not all of them did.
	Phases []string `json:"phases,omitempty"`
	// MetadataOnly is a trial of the harness: no content was read.
	MetadataOnly bool `json:"metadata_only,omitempty"`
}

// Phase is one part of the run with what the processes used during it.
type Phase struct {
	Name    string           `json:"name"`
	Started time.Time        `json:"started"`
	Seconds float64          `json:"seconds"`
	Load    string           `json:"load_average"` // when it began and ended
	Usage   map[string]Usage `json:"usage"`
	Source  *Served          `json:"source,omitempty"`
	Error   string           `json:"error,omitempty"`
}

// Metric is one number.
type Metric struct {
	ID     string   `json:"id"`
	Value  float64  `json:"value"`
	Unit   string   `json:"unit"`
	How    string   `json:"how"`
	Target string   `json:"target,omitempty"`
	Limit  *float64 `json:"limit,omitempty"` // the value must be below it
	Met    *bool    `json:"met,omitempty"`
}

// Check is one comparison of the product with the truth.
type Check struct {
	ID     string `json:"id"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail"`
}

func round(v float64) float64 { return math.Round(v*1000) / 1000 }

func (r *Result) metric(id string, v float64, unit, how string) {
	// Preserve the measurement used at quality and latency thresholds.
	if unit != "share" && unit != "ms" {
		v = round(v)
	}
	r.Metrics = append(r.Metrics, Metric{ID: id, Value: v, Unit: unit, How: how})
}

// target records a number that has to stay below a limit fixed before the run.
func (r *Result) target(id string, v float64, unit, how string, below float64) {
	met := v < below
	r.Metrics = append(r.Metrics, Metric{ID: id, Value: v, Unit: unit, How: how, Target: fmt.Sprintf("below %g %s", below, unit), Limit: &below, Met: &met})
}

func (r *Result) value(id string) float64 {
	for _, m := range r.Metrics {
		if m.ID == id {
			return m.Value
		}
	}
	return 0
}

func (r *Result) check(id string, pass bool, format string, a ...any) {
	r.Checks = append(r.Checks, Check{ID: id, Pass: pass, Detail: fmt.Sprintf(format, a...)})
}

// percentile takes the value at or above which the given share of all samples
// lies, from the complete list.
func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(p/100*float64(len(sorted)))) - 1
	return sorted[max(0, min(i, len(sorted)-1))]
}

func sortedMillis(d []time.Duration) []float64 {
	out := make([]float64, len(d))
	for i, v := range d {
		out[i] = float64(v) / float64(time.Millisecond)
	}
	slices.Sort(out)
	return out
}

func loadAverage(ctx context.Context) string {
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 3 {
			return strings.Join(f[:3], " ")
		}
	}
	if b, err := exec.CommandContext(ctx, "uptime").Output(); err == nil {
		if _, l, ok := strings.Cut(string(b), "load average"); ok {
			return strings.TrimSpace(strings.TrimLeft(l, "s: "))
		}
	}
	return ""
}

func machine(ctx context.Context) Machine {
	m := Machine{OS: runtime.GOOS, Arch: runtime.GOARCH, CPUs: runtime.NumCPU(), Runner: os.Getenv("ImageOS")}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			if rest, ok := strings.CutPrefix(line, "MemTotal:"); ok {
				n, _ := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(rest), " kB"), 10, 64)
				m.MemoryBytes = n * 1024
			}
		}
	} else if b, err := exec.CommandContext(ctx, "sysctl", "-n", "hw.memsize").Output(); err == nil {
		m.MemoryBytes, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	return m
}

func (r *Result) save(dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	r.Pass = r.Complete && !slices.ContainsFunc(r.Checks, func(c Check) bool { return !c.Pass }) &&
		!slices.ContainsFunc(r.Phases, func(p Phase) bool { return p.Error != "" })
	r.SmallSite = r.objectives()
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "result.json"), append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "summary.md"), []byte(r.Markdown()), 0o600)
}

// Markdown is the short table of a result.
func (r *Result) Markdown() string {
	var b strings.Builder
	state := "complete, every check held"
	switch {
	case !r.Complete:
		state = "NOT COMPLETE"
	case !r.Pass:
		state = "complete, SOME CHECKS OR PHASES FAILED"
	}
	if len(r.Size.Phases) > 0 {
		state += "; PART OF A RUN: only " + strings.Join(r.Size.Phases, ", ") + " after the first scan"
	}
	if r.Size.MetadataOnly {
		state += "; METADATA ONLY, no content was read"
	}
	fmt.Fprintf(&b, "# Load run: %s\n\n", state)
	fmt.Fprintf(&b, "%d objects, %.2f GB, %d database rows, gateway %d requests/s for %d min, %d console users. Seed %d.\n\n",
		r.Data.Objects, float64(r.Data.Bytes)/1e9, r.Size.Rows, r.Size.Rate, r.Size.Minutes, r.Size.Users, r.Size.Seed)
	fmt.Fprintf(&b, "Machine: %s/%s, %d CPUs, %.1f GiB. Commit %s.\n\n", r.Machine.OS, r.Machine.Arch, r.Machine.CPUs, float64(r.Machine.MemoryBytes)/(1<<30), r.Commit)
	profile := r.objectives()
	judgement := map[string]string{
		"not_evaluated": "The selected workload differs from the reference profile.",
		"incomplete":    "The reference workload has missing or invalid measurements.",
		"invalid":       "A functional check or phase failed.",
		"missed":        "The reference workload missed one or more targets.",
		"met":           "The measured workload met its targets. Check the host and revision before comparing runs.",
	}
	fmt.Fprintf(&b, "## Small-site objectives (%s)\n\n%s\n\n", profile.Protocol, judgement[profile.Verdict])
	if s := profile.Summary; s != nil {
		fmt.Fprintf(&b, "Worst view p95 was %g ms. Worst added gateway p99 was %g ms. Minimum object recall by class was %g. Minimum precision was %g.\n\n", s.WorstViewP95, s.WorstGatewayP99, s.MinimumRecall, s.MinimumPrecision)
	}
	if len(profile.Missed) > 0 {
		fmt.Fprintf(&b, "Missed targets include %s.\n\n", strings.Join(profile.Missed, ", "))
	}
	if len(profile.Missing) > 0 {
		fmt.Fprintf(&b, "Missing or invalid evidence includes %s.\n\n", strings.Join(profile.Missing, ", "))
	}
	b.WriteString("| Number | Value | Unit | Target | Met |\n|---|---:|---|---|---|\n")
	for _, m := range r.Metrics {
		met := ""
		if m.Met != nil {
			met = map[bool]string{true: "yes", false: "**NO**"}[*m.Met]
		}
		fmt.Fprintf(&b, "| %s | %g | %s | %s | %s |\n", m.ID, m.Value, m.Unit, m.Target, met)
	}
	b.WriteString("\n| Phase | Seconds | Load average | Server peak MiB | Gateway peak MiB | PostgreSQL peak MiB | CPU s (server, gateway, PostgreSQL) |\n|---|---:|---|---:|---:|---:|---|\n")
	for _, p := range r.Phases {
		s, g, d := p.Usage["server"], p.Usage["gateway"], p.Usage["postgres"]
		fmt.Fprintf(&b, "| %s | %.1f | %s | %d | %d | %d | %g, %g, %g |\n", p.Name, p.Seconds, p.Load, s.PeakBytes>>20, g.PeakBytes>>20, d.PeakBytes>>20, s.CPUSeconds, g.CPUSeconds, d.CPUSeconds)
	}
	b.WriteString("\n| Check | Result |\n|---|---|\n")
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "| %s | %s: %s |\n", c.ID, map[bool]string{true: "held", false: "**FAILED**"}[c.Pass], strings.ReplaceAll(c.Detail, "|", "/"))
	}
	for _, p := range r.Phases {
		if p.Error != "" {
			fmt.Fprintf(&b, "\nPhase %s stopped: %s\n", p.Name, p.Error)
		}
	}
	return b.String()
}
