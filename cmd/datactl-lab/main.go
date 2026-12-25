// Command datactl-lab runs the evaluation lab. It is never part of a product
// package, and product code never imports it.
package main

import (
	"context"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/ctlplne/datactl/lab/cli"
	"github.com/ctlplne/datactl/lab/corpus"
	"github.com/ctlplne/datactl/lab/dataset"
	"github.com/ctlplne/datactl/lab/documents"
	"github.com/ctlplne/datactl/lab/load"
	"github.com/ctlplne/datactl/lab/services"
	"github.com/ctlplne/datactl/lab/trial"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	commands := slices.Concat(dataset.Commands(), documents.Commands(), corpus.Commands(), services.Commands(), trial.Commands(), load.Commands())
	os.Exit(cli.Main(ctx, "datactl-lab", commands, os.Args[1:], os.Stderr))
}
