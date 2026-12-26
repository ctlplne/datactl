// Command datactl-qual validates the qualification ledgers, writes the pages
// that are generated from them and measures classification accuracy on a
// labelled corpus.
package main

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/qual"
)

const usage = `usage:
  datactl-qual check [qualification-dir]
  datactl-qual matrix [qualification-dir]
  datactl-qual scorecard [qualification-dir]
  datactl-qual gates [-v] [--trust FILE] [--page] [qualification-dir]
  datactl-qual cite RUN [qualification-dir]
  datactl-qual accuracy --corpus FILE [--mode inline|inspection] [--json]
  datactl-qual documents --files DIR --labels FILE [--json]
  datactl-qual detectors --commit HASH --seed N --corpus NAME=FILES,LABELS ... --out FILE`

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
		err = check(ctx, os.Args[2:])
	case "matrix":
		err = generate(os.Args[2:], qual.SupportMatrixPage, qual.SupportMatrix)
	case "scorecard":
		err = generate(os.Args[2:], qual.ScorecardPage, qual.Scorecard)
	case "gates":
		err = gates(os.Args[2:])
	case "cite":
		err = cite(ctx, os.Args[2:])
	case "accuracy":
		err = accuracy(ctx, os.Args[2:])
	case "documents":
		err = documents(ctx, os.Args[2:])
	case "detectors":
		err = detectors(ctx, os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "datactl-qual:", err)
		os.Exit(1)
	}
}

func check(ctx context.Context, args []string) error {
	dir := "qualification"
	if len(args) > 0 {
		dir = args[0]
	}
	problems, err := qual.CheckDir(dir)
	if err != nil {
		return err
	}
	if len(problems) == 0 {
		if problems, err = strays(ctx, dir); err != nil {
			return err
		}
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

// gates decides about the ten gates today and fails unless all of them pass.
func gates(args []string) error {
	fs := flag.NewFlagSet("gates", flag.ContinueOnError)
	page := fs.Bool("page", false, "write "+qual.GatesPage+" instead of deciding")
	trust := fs.String("trust", "", "independently obtained trust file for the frozen candidate")
	verbose := fs.Bool("v", false, "print everything that is missing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 1 || *page && (*trust != "" || *verbose) {
		return errors.New("use either gates [--trust FILE] [-v] or gates --page with one optional directory")
	}
	dir := "qualification"
	if fs.NArg() > 0 {
		dir = fs.Arg(0)
	}
	if *page {
		return generate([]string{dir}, qual.GatesPage, qual.GatesText)
	}
	results, err := qual.Judge(dir, *trust, time.Now().UTC())
	if err != nil {
		return err
	}
	open := 0
	for _, r := range results {
		state := "passed"
		if !r.Passed() {
			state, open = "OPEN", open+1
		}
		fmt.Printf("%s %-6s %4d of %-4d %s\n", r.Gate.ID, state, r.Met, r.Total, r.Gate.Title)
		most := len(r.Open)
		if !*verbose {
			most = min(most, 3)
		}
		for _, o := range r.Open[:most] {
			fmt.Println("      " + o)
		}
		if n := len(r.Open) - most; n > 0 {
			fmt.Printf("      and %d more (-v prints them)\n", n)
		}
	}
	if open > 0 {
		return fmt.Errorf("%d of %d gates are open: datactl is not ready for an enterprise", open, len(results))
	}
	fmt.Println("all gates pass for the candidate")
	return nil
}

// strays returns the commits of the ledgers that are not in the history of this
// checkout. A checkout without its history cannot tell, and says so.
func strays(ctx context.Context, dir string) ([]qual.Problem, error) {
	repo := filepath.Dir(filepath.Clean(dir))
	git := func(args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, "git", append([]string{"-C", repo}, args...)...).Output() //nolint:gosec // fixed commands and commit ids by their form
		return strings.TrimSpace(string(out)), err
	}
	// Without git, or outside a repository, the answer is empty.
	if shallow, _ := git("rev-parse", "--is-shallow-repository"); shallow != "false" {
		fmt.Println("the commits that the ledgers name were not looked up: this checkout has no complete history")
		return nil, nil
	}
	named, err := qual.Commits(dir)
	if err != nil {
		return nil, err
	}
	var out []qual.Problem
	for _, commit := range slices.Sorted(maps.Keys(named)) {
		if _, err := git("merge-base", "--is-ancestor", commit, "HEAD"); err != nil {
			out = append(out, named[commit]...)
		}
	}
	return out, nil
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

// cite enters a run that runs.yaml describes as evidence for what ran in it.
func cite(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("name the run")
	}
	dir := "qualification"
	if len(args) > 1 {
		dir = args[1]
	}
	commit, err := qual.Commit(dir, args[0])
	if err != nil {
		return err
	}
	then, err := os.MkdirTemp("", "datactl-qual-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(then) }()
	if err := treeOf(ctx, filepath.Dir(filepath.Clean(dir)), commit, then); err != nil {
		return fmt.Errorf("read commit %s: %w", commit, err)
	}
	c, err := qual.Cite(dir, args[0], then)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "capabilities.yaml"), c.Text, 0o644); err != nil { //nolint:gosec // a public ledger
		return err
	}
	fmt.Printf("%d more proofs passed in %s\n", c.Proofs, args[0])
	for _, id := range c.Real {
		fmt.Printf("%s has real evidence and is not called verified\n", id)
	}
	return nil
}

// treeOf writes the files of a commit into a directory.
func treeOf(ctx context.Context, repo, commit, into string) error {
	root, err := os.OpenRoot(into) // no file leaves it, whatever its name is
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	cmd := exec.CommandContext(ctx, "git", "-C", repo, "archive", "--format=tar", commit) //nolint:gosec // a commit id by its form
	cmd.Stderr = os.Stderr
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	for t := tar.NewReader(pipe); ; {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = cmd.Wait()
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(t)
		if err == nil {
			err = root.MkdirAll(path.Dir(h.Name), 0o700)
		}
		if err == nil {
			err = root.WriteFile(h.Name, b, 0o600)
		}
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return err
		}
	}
	return cmd.Wait()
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

// detectors measures several document corpora and writes precision and recall
// of every class by confidence, pooled over them, with 95 % Wilson bounds.
func detectors(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("detectors", flag.ContinueOnError)
	commit := fs.String("commit", "", "commit of the detectors measured")
	seed := fs.Uint64("seed", 1, "seed the corpora were generated with")
	out := fs.String("out", "", "YAML file to write")
	var corpora []string
	fs.Func("corpus", "NAME=FILES,LABELS; repeat for each corpus", func(v string) error {
		corpora = append(corpora, v)
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *commit == "" || *out == "" || len(corpora) == 0 {
		return errors.New("detectors needs --commit, --out and at least one --corpus")
	}
	eng := classify.NewEngine(classify.Options{Detectors: detect.Builtin(), Bundle: detect.BundleEvidence})
	var runs []qual.DetectorRun
	var reports []*qual.DocumentReport
	for _, c := range corpora {
		name, paths, _ := strings.Cut(c, "=")
		files, labels, ok := strings.Cut(paths, ",")
		if !ok {
			return fmt.Errorf("corpus %q is not NAME=FILES,LABELS", name)
		}
		r, err := qual.MeasureDocuments(ctx, eng, files, labels)
		if err != nil {
			return err
		}
		runs = append(runs, qual.DetectorRun{Corpus: name, Seed: *seed, Files: r.Files})
		reports = append(reports, r)
	}
	data, err := yaml.Marshal(qual.BuildDetectors(*commit, runs, reports))
	if err != nil {
		return err
	}
	header := "# Precision and recall of every class by confidence, written by\n# datactl-qual detectors and checked by datactl-qual check. Do not edit.\n"
	return os.WriteFile(*out, append([]byte(header), data...), 0o644) //nolint:gosec // a public ledger
}
