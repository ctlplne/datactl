// Command datactl-qual validates the qualification ledgers and measures
// classification accuracy on a labelled corpus.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/qual"
)

const usage = `usage:
  datactl-qual check [qualification-dir]
  datactl-qual accuracy --corpus FILE [--mode inline|inspection] [--json]`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "check":
		err = check(os.Args[2:])
	case "accuracy":
		err = accuracy(ctx, os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "datactl-qual:", err)
		os.Exit(1)
	}
}

func check(args []string) error {
	dir := "qualification"
	if len(args) > 0 {
		dir = args[0]
	}
	problems, err := qual.CheckDir(dir)
	if err != nil {
		return err
	}
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, p)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d problem(s) in %s", len(problems), dir)
	}
	fmt.Println("qualification ledgers are consistent")
	return nil
}

func accuracy(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("accuracy", flag.ContinueOnError)
	corpus := fs.String("corpus", "", "labelled corpus in JSON lines")
	mode := fs.String("mode", "inspection", "inspection scores documents as a scan does; inline scores spans as a gateway does")
	asJSON := fs.Bool("json", false, "print the full result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *mode != "inline" && *mode != "inspection" {
		return fmt.Errorf("unknown mode %q", *mode)
	}
	f, err := os.Open(*corpus)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	eng := classify.NewEngine(classify.Options{Detectors: detect.Builtin(), Bundle: detect.BundleEvidence})
	acc, err := qual.Measure(ctx, eng, f, *mode)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(acc)
	}
	fmt.Printf("%-34s %5s %6s %6s %6s %6s %6s %9s\n", "class", "n", "prec", "low", "recall", "low", "f1", "lookalike")
	for _, c := range acc.Classes {
		fmt.Printf("%-34s %5d %6.3f %6.3f %6.3f %6.3f %6.3f %4d/%-4d\n", c.Class, c.Positives, c.Precision, c.PrecisionLow, c.Recall, c.RecallLow, c.F1, c.LookalikeHits, c.Lookalikes)
	}
	p, r := acc.Totals()
	fmt.Printf("\n%d records, mode %s, engine %s: precision %.3f, recall %.3f\n", acc.Records, acc.Mode, acc.Engine, p, r)
	return nil
}
