// Command datactl-qual validates the qualification ledgers, writes the pages
// that are generated from them and measures classification accuracy on a
// labelled corpus.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/qual"
)

const usage = `usage:
  datactl-qual check [qualification-dir]
  datactl-qual matrix [qualification-dir]
  datactl-qual scorecard [qualification-dir]
  datactl-qual accuracy --corpus FILE [--mode inline|inspection] [--json]
  datactl-qual documents --files DIR --labels FILE [--json]`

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
	case "matrix":
		err = generate(os.Args[2:], qual.SupportMatrixPage, qual.SupportMatrix)
	case "scorecard":
		err = generate(os.Args[2:], qual.ScorecardPage, qual.Scorecard)
	case "accuracy":
		err = accuracy(ctx, os.Args[2:])
	case "documents":
		err = documents(ctx, os.Args[2:])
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

// generate writes one page next to the ledger directory that it is made from.
func generate(args []string, page string, render func(string) (string, error)) error {
	dir := "qualification"
	if len(args) > 0 {
		dir = args[0]
	}
	text, err := render(dir)
	if err != nil {
		return err
	}
	out := filepath.Join(filepath.Dir(filepath.Clean(dir)), filepath.FromSlash(page))
	if err := os.WriteFile(out, []byte(text), 0o644); err != nil { //nolint:gosec // a public documentation page
		return err
	}
	fmt.Println("wrote", page)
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

// documents measures whole files, as a scan of a file share would.
func documents(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("documents", flag.ContinueOnError)
	files := fs.String("files", "", "directory with the documents")
	labels := fs.String("labels", "", "labels.jsonl of the same corpus")
	asJSON := fs.Bool("json", false, "print the full result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	eng := classify.NewEngine(classify.Options{Detectors: detect.Builtin(), Bundle: detect.BundleEvidence})
	r, err := qual.MeasureDocuments(ctx, eng, *files, *labels)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(r)
	}
	fmt.Printf("%-34s %5s %6s %6s %6s %6s %9s\n", "class", "n", "prec", "low", "recall", "low", "lookalike")
	for _, c := range r.Classes {
		fmt.Printf("%-34s %5d %6.3f %6.3f %6.3f %6.3f %4d/%-4d\n", c.Class, c.Positives, c.Precision, c.PrecisionLow, c.Recall, c.RecallLow, c.LookalikeHits, c.Lookalikes)
	}
	for _, m := range []struct {
		name string
		s    map[string]*qual.Slice
	}{{"language", r.Languages}, {"format", r.Formats}} {
		fmt.Printf("\nrecall by %s:", m.name)
		for _, k := range slices.Sorted(maps.Keys(m.s)) {
			fmt.Printf(" %s %.2f", k, m.s[k].Recall)
		}
	}
	p, rec := r.Totals()
	fmt.Printf("\n\ntiers %v\ncounts %v\nfiles without anything sensitive: %d, of those reported as sensitive: %d\nunreadable: %d\n", r.Tiers, r.Counts, r.Clean, r.CleanHits, r.Unreadable)
	fmt.Printf("%d files, split %s, engine %s: precision %.3f, recall %.3f\n", r.Files, r.Split, r.Engine, p, rec)
	return nil
}
