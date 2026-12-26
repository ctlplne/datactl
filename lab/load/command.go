package load

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/lab/cli"
)

// Options configure a run.
type Options struct {
	Product     string
	PostgresBin string
	Work        string // empty directory; the data of the run is written there
	Out         string
	Commit      string
	Seed        uint64
	Objects     int
	Rows        int
	Minutes     int
	Users       int
	Rate        int
	Keep        bool // keep the data of the company after the run
	// Phases is "all" or a list of the parts after the first scan that run.
	Phases     string
	APISeconds int // of console use; zero derives it from Minutes
	Log        io.Writer
	// MetadataOnly connects the sources to read names and permissions and no
	// content. Every phase then runs in minutes, on a machine too busy to start
	// a parser for every object in reasonable time. The checks of content are
	// left out.
	MetadataOnly bool
}

func (o Options) check() error {
	switch {
	case o.Product == "" || o.Work == "":
		return errors.New("--product and --work are required")
	case o.Objects < 50 || o.Rows < 200:
		return errors.New("use at least 50 objects and 200 rows")
	case o.APISeconds < 0 || o.APISeconds > 24*60*60:
		return errors.New("use --api-seconds from 0 through 86400")
	case o.Minutes < 1 || o.Rate < 1 || o.Users < 5:
		return errors.New("use at least 1 minute, 1 request a second and 5 users")
	}
	return nil
}

// optionalPhases are the parts that a run may leave out. The company, the
// installation and the first scan always run.
var optionalPhases = []string{"verify", "scan", "api", "gateway", "gateway-with-scan"}

// selected reads a list of phases.
func selected(list string) (map[string]bool, error) {
	out := map[string]bool{}
	if list == "" || strings.TrimSpace(list) == "all" {
		for _, name := range optionalPhases {
			out[name] = true
		}
		return out, nil
	}
	for part := range strings.SplitSeq(list, ",") {
		name := strings.TrimSpace(part)
		if !slices.Contains(optionalPhases, name) || out[name] {
			return nil, fmt.Errorf("--phases must be all or distinct names from %s", strings.Join(optionalPhases, ", "))
		}
		out[name] = true
	}
	return out, nil
}

// Commands returns `load run` and `load generate`.
func Commands() []cli.Command {
	var opt Options
	var out string
	size := func(fs *flag.FlagSet) {
		fs.Uint64Var(&opt.Seed, "seed", 1, "seed; the same seed gives the same bytes")
		fs.IntVar(&opt.Objects, "objects", 100_000, "objects in the object store")
		fs.IntVar(&opt.Rows, "rows", 1_000_000, "rows in the database")
	}
	return []cli.Command{{
		Name:    "load generate",
		Summary: "write the objects of the load data set to a folder, with their truth",
		Flags: func(fs *flag.FlagSet) {
			size(fs)
			fs.StringVar(&out, "out", "", "empty directory for objects/ and truth.jsonl; required")
		},
		Run: func(_ context.Context, _ []string) error {
			return generate(Data{Seed: opt.Seed, Objects: opt.Objects}, out)
		},
	}, {
		Name:    "load run",
		Summary: "measure an installation under load with a company of a chosen size",
		Flags: func(fs *flag.FlagSet) {
			size(fs)
			fs.StringVar(&opt.Product, "product", "", "datactl binary under test; required")
			fs.StringVar(&opt.PostgresBin, "postgres-bin", "", "directory with PostgreSQL programs, used for datactl and the company's database")
			fs.StringVar(&opt.Work, "work", "", "working directory, empty or new; required")
			fs.StringVar(&opt.Out, "out", "", "directory for result.json and summary.md (default: WORK/out)")
			fs.StringVar(&opt.Commit, "commit", "", "commit that the result names (default: of the current directory)")
			fs.IntVar(&opt.Minutes, "minutes", 30, "length of each of the two runs of gateway traffic; the console is used for ten seconds per minute, at most five minutes")
			fs.IntVar(&opt.Users, "users", 20, "people who use the console at the same time")
			fs.IntVar(&opt.Rate, "rate", 50, "gateway requests a second")
			fs.StringVar(&opt.Phases, "phases", "all", "what runs after the company, the installation and the first scan: all, or a list of "+strings.Join(optionalPhases, ", "))
			fs.IntVar(&opt.APISeconds, "api-seconds", 0, "how long the console is used; 0 takes ten seconds for each of --minutes, between 20 and 300")
			fs.BoolVar(&opt.Keep, "keep", false, "keep the company's data in the working directory")
			fs.BoolVar(&opt.MetadataOnly, "metadata-only", false, "read names and permissions only, to try the harness quickly; findings are not checked and the result says so")
		},
		Run: func(ctx context.Context, _ []string) error {
			opt.Log = os.Stdout
			res, err := Run(ctx, opt)
			if err != nil {
				return err
			}
			if !res.Pass {
				return errors.New("the run did not pass; see the checks in the summary")
			}
			return nil
		},
	}}
}

func generate(d Data, dir string) error {
	if dir == "" {
		return errors.New("--out is required")
	}
	if es, err := os.ReadDir(dir); err == nil && len(es) > 0 {
		return fmt.Errorf("--out must be empty: %s", dir)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	f, err := os.Create(filepath.Join(dir, "truth.jsonl"))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	totals, err := d.Truth(f, func(o Object, body []byte, _ string) error {
		path := filepath.Join(dir, "objects", filepath.FromSlash(o.Key))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return err
		}
		return os.WriteFile(path, body, 0o600)
	})
	if err != nil {
		return err
	}
	fmt.Printf("%d objects, %d bytes\n", totals.Objects, totals.Bytes)
	return nil
}

func commit(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, "git", "rev-parse", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	c := strings.TrimSpace(string(out))
	if s, err := exec.CommandContext(ctx, "git", "status", "--porcelain").Output(); err == nil && len(s) > 0 {
		c += " with uncommitted changes"
	}
	return c
}
