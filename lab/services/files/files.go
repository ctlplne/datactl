// Package files is the lab's partner file drop: an HTTP PUT/POST target,
// independent of any object store, that can run out of space or fail halfway.
package files

import (
	"context"
	"flag"
	"fmt"

	"github.com/ctlplne/datactl/lab/cli"
	"github.com/ctlplne/datactl/lab/services/capture"
	"github.com/ctlplne/datactl/lab/services/receiver"
	"github.com/ctlplne/datactl/lab/services/svc"
)

// Commands returns `service files`.
func Commands() []cli.Command {
	var (
		listens      *svc.Listens
		control, dir string
		quota, fail  int64
		maxBody      int64
	)
	return []cli.Command{{
		Name:    "service files",
		Summary: "partner file drop (HTTP PUT/POST, multipart) stored like the receiver, with quota and interrupted transfers",
		Flags: func(fs *flag.FlagSet) {
			fs.Usage = func() {
				fmt.Fprint(fs.Output(), `Usage: datactl-lab service files --capture DIR [--listen NAME=ADDR] [--control ADDR] [--quota BYTES] [--fail-after BYTES]

Stores every PUT or POST exactly like 'service receiver' (raw head, body, multipart
parts, index.jsonl). Two switches test interrupted transfers:

  --quota BYTES       once this many bytes are stored in total, further uploads get
                      507 and are stored flagged complete=false (note quota_exceeded)
  --fail-after BYTES  reset the connection after reading this many bytes of one
                      upload; the partial body is kept, complete=false

Flags:
`)
				fs.PrintDefaults()
			}
			listens = svc.ListenFlag(fs, "main=127.0.0.1:7107")
			fs.StringVar(&control, "control", "127.0.0.1:7108", "read-only query endpoint")
			fs.StringVar(&dir, "capture", "", "capture directory (required)")
			fs.Int64Var(&quota, "quota", 0, "total bytes the drop accepts (0: unlimited)")
			fs.Int64Var(&fail, "fail-after", 0, "reset each upload after this many bytes (0: never)")
			fs.Int64Var(&maxBody, "max-body", 0, "largest body in bytes (default 512 MiB)")
		},
		Run: func(ctx context.Context, _ []string) error {
			if dir == "" {
				return fmt.Errorf("--capture is required")
			}
			log := svc.Logger("files")
			store, err := capture.Open(dir)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			var fns []func(context.Context) error
			for _, l := range *listens {
				h := capture.Middleware(store, capture.Options{Listener: l.Name, MaxBody: maxBody},
					receiver.Handler(store, receiver.Options{Quota: quota, FailAfter: fail, Status: 201}))
				fns = append(fns, func(ctx context.Context) error { return svc.ServeHTTP(ctx, log, l.Name, l.Addr, h) })
			}
			fns = append(fns, func(ctx context.Context) error {
				return svc.ServeHTTP(ctx, log, "control", control, capture.ControlHandler(store))
			})
			return svc.Group(ctx, fns...)
		},
	}}
}
