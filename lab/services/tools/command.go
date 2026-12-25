package tools

import (
	"context"
	"flag"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ctlplne/datactl/lab/cli"
	"github.com/ctlplne/datactl/lab/services/capture"
	"github.com/ctlplne/datactl/lab/services/svc"
)

// Commands returns `service tools`.
func Commands() []cli.Command {
	var (
		cfg     Config
		listens *svc.Listens
		control string
		capDir  string
		stdio   bool
	)
	return []cli.Command{{
		Name:    "service tools",
		Summary: "MCP tool server (Streamable HTTP or stdio) over a tenant's lab PostgreSQL, with a row access log",
		Flags: func(fs *flag.FlagSet) {
			fs.Usage = func() {
				fmt.Fprint(fs.Output(), `Usage: datactl-lab service tools --dsn DSN --tenant NAME [--listen mcp=ADDR | --stdio] [--control ADDR]

Tools: orders.get, customers.get, cases.get, orders.search, refunds.create (inserts into
lab.refunds), exports.create (writes a file into --export-dir), catalog.lookup (its
description carries an injected instruction and a canary, to prove descriptions are
data). Resources: lab://schema/orders, lab://orders/{order_id}. Prompt: summarize_order.

Every tool call is written to --access-log as JSON lines naming table and record keys
(never values), so an evaluator can show that a refused request touched nothing.

The control port (default off unless --control is given):
  GET  /v1/access?since=SEQ    access log entries
  POST /v1/schema {"variant":"v2"}   swap the orders.get schema; connected clients get tools/list_changed

Flags:
`)
				fs.PrintDefaults()
			}
			listens = svc.ListenFlag(fs, "mcp=127.0.0.1:7110")
			fs.StringVar(&cfg.DSN, "dsn", "", "PostgreSQL DSN of the tenant database (required)")
			fs.StringVar(&cfg.Tenant, "tenant", "tenant-a", "tenant name used in the access log")
			fs.StringVar(&cfg.ExportDir, "export-dir", "", "where exports.create writes files")
			fs.StringVar(&cfg.AccessLog, "access-log", "", "access log file (JSON lines)")
			fs.BoolVar(&cfg.NoInjected, "no-injected-tool", false, "do not register catalog.lookup")
			fs.StringVar(&control, "control", "", "control endpoint address (access log, schema switch)")
			fs.StringVar(&capDir, "capture", "", "also record every HTTP request in this capture directory")
			fs.BoolVar(&stdio, "stdio", false, "serve MCP over stdin/stdout instead of HTTP")
		},
		Run: func(ctx context.Context, _ []string) error {
			if cfg.DSN == "" {
				return fmt.Errorf("--dsn is required")
			}
			log := svc.Logger("tools")
			s, err := New(ctx, cfg, log)
			if err != nil {
				return err
			}
			defer s.Close()
			var store *capture.Store
			if capDir != "" {
				if store, err = capture.Open(capDir); err != nil {
					return err
				}
				defer func() { _ = store.Close() }()
			}
			var fns []func(context.Context) error
			if control != "" {
				fns = append(fns, func(ctx context.Context) error {
					return svc.ServeHTTP(ctx, log, "control", control, s.ControlHandler())
				})
			}
			if stdio {
				fns = append(fns, func(ctx context.Context) error { return s.MCP.Run(ctx, &mcp.StdioTransport{}) })
			} else {
				for _, l := range *listens {
					fns = append(fns, func(ctx context.Context) error {
						return svc.ServeHTTP(ctx, log, l.Name, l.Addr, s.Handler(store, l.Name))
					})
				}
			}
			return svc.Group(ctx, fns...)
		},
	}}
}
