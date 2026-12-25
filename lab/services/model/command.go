package model

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ctlplne/datactl/lab/cli"
	"github.com/ctlplne/datactl/lab/services/capture"
	"github.com/ctlplne/datactl/lab/services/svc"
)

// Commands returns `service model`.
func Commands() []cli.Command {
	var (
		listens           *svc.Listens
		control, dir      string
		leakFile          string
		delay             time.Duration
		longKB, dim       int
		toolName, toolArg string
		real              string
		maxBody           int64
	)
	return []cli.Command{{
		Name:    "service model",
		Summary: "deterministic model double (OpenAI chat/responses/embeddings/models, Anthropic messages, Ollama chat)",
		Flags: func(fs *flag.FlagSet) {
			fs.Usage = func() {
				fmt.Fprintf(fs.Output(), `Usage: datactl-lab service model --capture DIR [--listen NAME=ADDR]... [--control ADDR]

Speaks POST /v1/chat/completions, /v1/responses, /v1/embeddings, GET /v1/models,
POST /v1/messages (Anthropic) and POST /api/chat (Ollama), streaming included.
The model name chooses the behaviour:

  double-summarize  one sentence with status, shipment window and product description found in the conversation
  double-echo       repeats the last user content
  double-leak       answers with the content of --leak-file
  double-split      streams the leak value in 1-3 character deltas, cut on the wire inside escapes and multi-byte characters
  double-slow[:D]   waits --delay (or D, e.g. double-slow:50ms) before every delta
  double-long[:KB]  streams KB kilobytes (default --long-kb)
  double-error[:S]  HTTP S (default 500)
  double-reset      sends a few deltas, then resets the connection
  double-toolcall[:NAME]  asks to call NAME (or --toolcall-name) with --toolcall-args; after a tool result it answers in text

Every request is recorded exactly as received (see 'service receiver --help').
With --real URL, models that do not start with "double-" are forwarded to that
OpenAI-compatible server while still being recorded.

Flags:
`)
				fs.PrintDefaults()
			}
			listens = svc.ListenFlag(fs, "main=127.0.0.1:7103")
			fs.StringVar(&control, "control", "127.0.0.1:7104", "read-only query endpoint")
			fs.StringVar(&dir, "capture", "", "capture directory (required)")
			fs.StringVar(&leakFile, "leak-file", "", "file whose content double-leak and double-split answer with")
			fs.DurationVar(&delay, "delay", 200*time.Millisecond, "delay per delta for double-slow")
			fs.IntVar(&longKB, "long-kb", 64, "kilobytes streamed by double-long")
			fs.IntVar(&dim, "embed-dim", 16, "embedding vector size")
			fs.StringVar(&toolName, "toolcall-name", "", "tool double-toolcall asks for (default: first tool of the request)")
			fs.StringVar(&toolArg, "toolcall-args", "{}", "JSON arguments double-toolcall passes")
			fs.StringVar(&real, "real", "", "forward non-double models to this OpenAI-compatible base URL")
			fs.Int64Var(&maxBody, "max-body", 0, "largest request body to store in bytes (default 512 MiB)")
		},
		Run: func(ctx context.Context, _ []string) error {
			if dir == "" {
				return fmt.Errorf("--capture is required")
			}
			cfg := Config{Delay: delay, LongKB: longKB, EmbedDim: dim, ToolName: toolName, ToolArgs: toolArg, Real: real}
			if leakFile != "" {
				b, err := os.ReadFile(leakFile)
				if err != nil {
					return fmt.Errorf("read leak file: %w", err)
				}
				cfg.LeakValue = strings.TrimRight(string(b), "\r\n")
			}
			log := svc.Logger("model")
			store, err := capture.Open(dir)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			srv, err := New(cfg, store, log)
			if err != nil {
				return err
			}
			var fns []func(context.Context) error
			for _, l := range *listens {
				h := capture.Middleware(store, capture.Options{Listener: l.Name, MaxBody: maxBody}, srv)
				fns = append(fns, func(ctx context.Context) error { return svc.ServeHTTP(ctx, log, l.Name, l.Addr, h) })
			}
			fns = append(fns, func(ctx context.Context) error {
				return svc.ServeHTTP(ctx, log, "control", control, capture.ControlHandler(store))
			})
			return svc.Group(ctx, fns...)
		},
	}}
}
