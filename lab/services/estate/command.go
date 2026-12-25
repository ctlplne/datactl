package estate

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/ctlplne/datactl/lab/cli"
)

// Commands returns the estate commands.
func Commands() []cli.Command {
	mk := func(name, summary, usage string, run func(ctx context.Context, e *Estate, purge bool) error) cli.Command {
		var opt Options
		var purge bool
		return cli.Command{
			Name:    "estate " + name,
			Summary: summary,
			Flags: func(fs *flag.FlagSet) {
				fs.Usage = func() {
					fmt.Fprint(fs.Output(), usage+`
Safety: the estate starts only its own processes on its own ports (--base-port
and the next 31), keeps all data under --state, and stops only the pids it
recorded in STATE/procs.json after checking their command lines. It never
touches other databases, containers or processes, and clears PG*, MINIO_*,
MC_* and AWS_* variables from the environment of everything it starts.
Running 'up' twice is safe.

Ports relative to --base-port: +0 receiver control, +1 approved, +2 unapproved,
+3 model, +4 model control, +5 smtp, +6 smtp control, +7 files, +8 files control,
+10/+11 tools tenant-a (mcp/control), +12/+13 tools tenant-b, +20/+21 postgres
tenant-a/b, +30 minio, +31 minio console.

Flags:
`)
					fs.PrintDefaults()
				}
				fs.StringVar(&opt.Out, "out", "", "dataset output directory (from 'dataset generate'); required")
				fs.StringVar(&opt.State, "state", "", "state directory for data, logs, captures and credentials; required")
				fs.IntVar(&opt.BasePort, "base-port", 7100, "first port of the estate's port block")
				fs.StringVar(&opt.Exe, "exe", "", "datactl-lab binary used for service processes (default: this binary)")
				fs.StringVar(&opt.LeakFile, "leak-file", "", "file holding the value the model double leaks (default: a generated sample)")
				fs.BoolVar(&opt.NoMinio, "no-minio", false, "do not start the object store")
				fs.StringVar(&opt.Endpoint, "endpoints", "", "where to write endpoints.json (default STATE/endpoints.json)")
				if name == "down" {
					fs.BoolVar(&purge, "purge", false, "also delete the data directories the estate created")
				}
			},
			Run: func(ctx context.Context, _ []string) error {
				e, err := Open(opt)
				if err != nil {
					return err
				}
				return run(ctx, e, purge)
			},
		}
	}
	print := func(v any) error {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	return []cli.Command{
		mk("up", "start PostgreSQL per tenant, the object store and the lab services; write endpoints.json",
			"Usage: datactl-lab estate up --out DIR --state DIR [--base-port 7100]\n\nStarts one private PostgreSQL cluster per tenant and loads the dataset SQL files in\norder, starts MinIO (when 'minio' is on PATH; identities through 'mc' when present),\nthe receiver, model double, tool servers per tenant, SMTP and file drop, and writes\nSTATE/endpoints.json.",
			func(ctx context.Context, e *Estate, _ bool) error {
				ep, err := e.Up(ctx)
				if err != nil {
					return err
				}
				return print(map[string]any{"endpoints_file": e.opt.Endpoint, "warnings": ep.Warnings, "processes": ep.Processes})
			}),
		mk("down", "stop only the processes this estate started",
			"Usage: datactl-lab estate down --out DIR --state DIR [--purge]\n\nStops the recorded processes (PostgreSQL through pg_ctl on its own data directory).",
			func(ctx context.Context, e *Estate, purge bool) error {
				stopped, err := e.Down(ctx, purge)
				if err != nil {
					return err
				}
				return print(map[string]any{"stopped": stopped})
			}),
		mk("status", "show which estate processes are running",
			"Usage: datactl-lab estate status --out DIR --state DIR\n\nPrints a JSON list; exits 1 when any recorded process is not running.",
			func(ctx context.Context, e *Estate, _ bool) error {
				st := e.Status(ctx)
				if err := print(st); err != nil {
					return err
				}
				for _, s := range st {
					if !s.Running {
						return fmt.Errorf("%s is not running", s.Name)
					}
				}
				if len(st) == 0 {
					return fmt.Errorf("the estate is not running")
				}
				return nil
			}),
		mk("apply-day2", "apply the day 2 changes (put, rename, delete, permission change) to the object store",
			"Usage: datactl-lab estate apply-day2 --out DIR --state DIR\n\nApplies day2/tenant-X/ops.json from 'dataset delta' to the running object store.\nRepeating it is safe.",
			func(ctx context.Context, e *Estate, _ bool) error {
				if err := e.ApplyDay2(ctx); err != nil {
					return err
				}
				return print(map[string]any{"applied": true})
			}),
	}
}
