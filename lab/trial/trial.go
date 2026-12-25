// Package trial operates the packaged product the way people do, against the
// lab estate, and judges it by what independent receivers, databases and the
// dataset's expected answers show. It talks to the product only through its
// command line and public API and never imports product code.
package trial

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/ctlplne/datactl/lab/dataset"
	"github.com/ctlplne/datactl/lab/dataset/synth"
	"github.com/ctlplne/datactl/lab/services/estate"
)

// Options configure a run.
type Options struct {
	Product     string // datactl binary under test
	Lab         string // datactl-lab binary for the estate's processes
	Verify      string // datactl-verify, the offline checker of evidence and exports
	PostgresBin string // passed to datactl start, and used for the databases of the lab; empty uses the packaged archive and PATH
	Seed        uint64
	Work        string // working directory, removed only by the caller
	Out         string // where the run record goes
	Keep        bool   // leave the estate and product running for inspection
	Scenario    string
	Log         io.Writer
}

// Step is one observable result.
type Step struct {
	ID       string         `json:"id"`
	Title    string         `json:"title"`
	Status   string         `json:"status"` // pass, fail or blocked
	Error    string         `json:"error,omitempty"`
	Blocked  string         `json:"blocked_by,omitempty"`
	MS       int64          `json:"ms"`
	Measures map[string]any `json:"measures,omitempty"`
}

// Record is the machine-readable result of a run.
type Record struct {
	Schema   int       `json:"schema"`
	Run      string    `json:"run"`
	Scenario string    `json:"scenario"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Pass     bool      `json:"pass"`
	Product  struct {
		Version string `json:"version"`
		Digest  string `json:"sha256"`
		Bytes   int64  `json:"bytes"`
	} `json:"product"`
	Host struct {
		OS   string `json:"os"`
		Arch string `json:"arch"`
		CPUs int    `json:"cpus"`
		Load string `json:"load,omitempty"`
	} `json:"host"`
	Seed  uint64 `json:"seed"`
	Steps []Step `json:"steps"`
}

// Trial is a running evaluation.
type Trial struct {
	opt      Options
	rec      Record
	failed   map[string]bool
	estate   *estate.Estate
	ep       *estate.Endpoints
	oracle   dataset.Oracle
	access   dataset.Access
	p        *product
	measures map[string]any
	leaked   string // card number the model double invents
	onStop   []func()
}

func (t *Trial) path(parts ...string) string {
	return filepath.Join(append([]string{t.opt.Work}, parts...)...)
}
func (t *Trial) dataset() string { return t.path("estate") }
func (t *Trial) answers() string { return t.path("oracle") }

func (t *Trial) logf(format string, a ...any) { fmt.Fprintf(t.opt.Log, format+"\n", a...) }

// measure adds a number or fact to the current step.
func (t *Trial) measure(name string, v any) {
	if t.measures == nil {
		t.measures = map[string]any{}
	}
	t.measures[name] = v
}

// step runs one step unless a step it needs failed.
func (t *Trial) step(id, title string, needs []string, fn func() error) {
	s := Step{ID: id, Title: title, Status: "pass"}
	for _, n := range needs {
		if t.failed[n] {
			s.Status, s.Blocked = "blocked", n
		}
	}
	t.measures = nil
	if s.Status == "pass" {
		begin := time.Now()
		err := fn()
		s.MS = time.Since(begin).Milliseconds()
		if err != nil {
			s.Status, s.Error = "fail", err.Error()
		}
	}
	s.Measures = t.measures
	if s.Status != "pass" {
		t.failed[id] = true
	}
	t.rec.Steps = append(t.rec.Steps, s)
	line := fmt.Sprintf("%-8s %-28s %7d ms  %s", s.Status, id, s.MS, title)
	if s.Error != "" {
		line += "\n         " + s.Error
	}
	if len(s.Measures) > 0 {
		b, _ := json.Marshal(s.Measures)
		line += "\n         " + string(b)
	}
	t.logf("%s", line)
}

// Run executes a scenario and writes the record.
func Run(ctx context.Context, opt Options) (*Record, error) {
	scenario := scenarios[opt.Scenario]
	if scenario == nil {
		return nil, fmt.Errorf("unknown scenario %q", opt.Scenario)
	}
	if opt.Log == nil {
		opt.Log = io.Discard
	}
	var err error
	if opt.Verify == "" {
		opt.Verify = filepath.Join(filepath.Dir(opt.Product), "datactl-verify")
	}
	for _, p := range []*string{&opt.Product, &opt.Lab, &opt.Verify, &opt.Work, &opt.Out} {
		if *p, err = filepath.Abs(*p); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(opt.Work, 0o700); err != nil {
		return nil, err
	}
	if opt.PostgresBin != "" {
		// The lab's company runs databases of its own with the same programs. A
		// Linux distribution keeps them out of PATH.
		if err := os.Setenv("PATH", opt.PostgresBin+string(os.PathListSeparator)+os.Getenv("PATH")); err != nil {
			return nil, err
		}
	}
	t := &Trial{opt: opt, failed: map[string]bool{}}
	t.rec.Schema, t.rec.Scenario, t.rec.Seed = 1, opt.Scenario, opt.Seed
	t.rec.Started = time.Now().UTC()
	t.rec.Run = t.rec.Started.Format("20060102T150405Z") + "-" + opt.Scenario
	t.rec.Host.OS, t.rec.Host.Arch, t.rec.Host.CPUs = runtime.GOOS, runtime.GOARCH, runtime.NumCPU()
	if b, err := exec.CommandContext(ctx, "uptime").Output(); err == nil {
		if _, l, ok := strings.Cut(string(b), "load average"); ok {
			t.rec.Host.Load = strings.TrimSpace(strings.TrimLeft(l, "s: "))
		}
	}
	if err := t.identify(ctx); err != nil {
		return nil, err
	}
	if !opt.Keep {
		defer t.cleanup()
	}
	scenario(ctx, t)
	t.rec.Finished = time.Now().UTC()
	t.rec.Pass = len(t.failed) == 0 && len(t.rec.Steps) > 0
	return &t.rec, t.save()
}

// identify ties the record to the exact program under test.
func (t *Trial) identify(ctx context.Context) error {
	f, err := os.Open(t.opt.Product)
	if err != nil {
		return fmt.Errorf("the product binary: %w", err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if t.rec.Product.Bytes, err = io.Copy(h, f); err != nil {
		return err
	}
	t.rec.Product.Digest = hex.EncodeToString(h.Sum(nil))
	out, err := exec.CommandContext(ctx, t.opt.Product, "version").Output() //nolint:gosec // the evaluator names the program
	if err != nil {
		return fmt.Errorf("datactl version: %w", err)
	}
	t.rec.Product.Version = strings.TrimSpace(string(out))
	return nil
}

func (t *Trial) save() error {
	dir := filepath.Join(t.opt.Out, t.rec.Run)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(t.rec, "", "  ")
	if err != nil {
		return err
	}
	t.logf("record: %s", filepath.Join(dir, "result.json"))
	return os.WriteFile(filepath.Join(dir, "result.json"), append(b, '\n'), 0o600)
}

func (t *Trial) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if t.p != nil {
		if err := t.p.stop(30 * time.Second); err != nil {
			t.logf("stopping the product: %v", err)
		}
	}
	for _, f := range t.onStop {
		f()
	}
	if t.estate != nil {
		if _, err := t.estate.Down(ctx, false); err != nil {
			t.logf("stopping the estate: %v", err)
		}
	}
}

// startEstate generates the companies and starts their systems.
func (t *Trial) startEstate(ctx context.Context) error {
	if err := dataset.Generate(t.dataset(), t.answers(), t.opt.Seed); err != nil {
		return err
	}
	for name, v := range map[string]any{"oracle.json": &t.oracle, "access.json": &t.access} {
		b, err := os.ReadFile(filepath.Join(t.answers(), name))
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, v); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	// The model double repeats this in its answers. The number is invented with
	// a correct check digit; detectors rightly ignore published test numbers.
	leak := t.path("leak.txt")
	t.leaked = synth.PAN(synth.New(t.opt.Seed, "trial/leak"), "visa")
	if err := os.WriteFile(leak, []byte("Please send the receipt to zoe.angstrom@leak.example, card "+t.leaked+".\n"), 0o600); err != nil {
		return err
	}
	e, err := estate.Open(estate.Options{Out: t.dataset(), State: t.path("state"), BasePort: freeBlock(), Exe: t.opt.Lab, LeakFile: leak})
	if err != nil {
		return err
	}
	t.estate = e
	t.ep, err = e.Up(ctx)
	if err == nil && len(t.ep.Warnings) > 0 {
		t.measure("warnings", t.ep.Warnings)
	}
	return err
}

// eventually polls a condition with a deadline.
func eventually(ctx context.Context, d time.Duration, what string, fn func() (bool, error)) error {
	end := time.Now().Add(d)
	var last error
	for {
		ok, err := fn()
		if ok {
			return nil
		}
		last = err
		if time.Now().After(end) {
			return errors.Join(fmt.Errorf("after %s still waiting until %s", d, what), last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func want(ok bool, format string, a ...any) error {
	if ok {
		return nil
	}
	return fmt.Errorf(format, a...)
}
