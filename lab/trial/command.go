package trial

import (
	"context"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/lab/cli"
)

// Commands returns `trial run`.
func Commands() []cli.Command {
	var opt Options
	names := make([]string, 0, len(scenarios))
	for n := range scenarios {
		names = append(names, n)
	}
	slices.Sort(names)
	return []cli.Command{{
		Name:    "trial run",
		Summary: "operate a datactl binary through a journey and judge it by independent receivers",
		Flags: func(fs *flag.FlagSet) {
			fs.StringVar(&opt.Product, "product", "", "datactl binary under test; required")
			fs.StringVar(&opt.Lab, "lab", "", "datactl-lab binary for the estate's processes (default: this binary)")
			fs.StringVar(&opt.Verify, "verify", "", "datactl-verify binary (default: next to the product)")
			fs.StringVar(&opt.PostgresBin, "postgres-bin", "", "directory with PostgreSQL programs (default: the archive next to datactl)")
			fs.Uint64Var(&opt.Seed, "seed", 1, "dataset seed")
			fs.StringVar(&opt.Work, "work", "", "working directory for this run; required, must be empty or new")
			fs.StringVar(&opt.Out, "out", "qualification/runs", "directory for run records")
			fs.StringVar(&opt.Scenario, "scenario", "protected-task", "one of: "+strings.Join(names, ", "))
			fs.BoolVar(&opt.Keep, "keep", false, "leave everything running afterwards")
		},
		Run: func(ctx context.Context, _ []string) error {
			if opt.Product == "" || opt.Work == "" {
				return fmt.Errorf("--product and --work are required")
			}
			if es, err := os.ReadDir(opt.Work); err == nil && len(es) > 0 {
				return fmt.Errorf("--work must be empty: %s", opt.Work)
			}
			if opt.Lab == "" {
				exe, err := os.Executable()
				if err != nil {
					return err
				}
				opt.Lab = exe
			}
			opt.Log = os.Stdout
			rec, err := Run(ctx, opt)
			if err != nil {
				return err
			}
			if !rec.Pass {
				return fmt.Errorf("the journey did not pass")
			}
			return nil
		},
	}}
}
