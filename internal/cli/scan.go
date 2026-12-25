package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"text/tabwriter"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/parse/sandbox"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

// tierUnknown marks a file that could not be read completely.
const tierUnknown = taxonomy.Tier("unknown")

// errFound ends the command with its own exit code, so that scripts can tell
// "found something" from "could not run".
var errFound = errors.New("found")

// fileResult is one line of the JSON output. It never holds a value from the
// file.
type fileResult struct {
	Path     string             `json:"path"`
	Status   parse.Status       `json:"status"`
	Reasons  []parse.Reason     `json:"reasons,omitempty"`
	Media    string             `json:"media_type,omitempty"`
	Tier     taxonomy.Tier      `json:"tier"`
	Findings []classify.Finding `json:"findings"`
}

func scanFiles(ctx context.Context, args []string) error {
	fs := flagsFor("scan", "[flags] PATH...", "Classifies files on this computer without a server. Prints classes, counts and places, never values.\nExit code 3 means that a file reached the level given with --fail-on.")
	asJSON := fs.Bool("json", false, "print one JSON object per file")
	failOn := fs.String("fail-on", "", "exit with 3 when a file is at least internal, confidential or restricted")
	all := fs.Bool("all", false, "also list files without findings")
	if err := fs.Parse(args); err != nil {
		return parseError(err)
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	limit := taxonomy.Tier(*failOn)
	if *failOn != "" && limit.Rank() < 0 {
		return fmt.Errorf("unknown level %q", *failOn)
	}
	eng := classify.NewEngine(classify.Options{Detectors: detect.Builtin(), Bundle: detect.BundleEvidence})
	var results []fileResult
	unreadable := 0
	enc := json.NewEncoder(os.Stdout)
	for _, root := range fs.Args() {
		err := walkFiles(root, func(path string) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			r := scanFile(ctx, eng, path)
			if r.Status != parse.StatusComplete && r.Status != parse.StatusEmpty {
				unreadable++
			}
			if *asJSON {
				return enc.Encode(r)
			}
			results = append(results, r)
			return nil
		})
		if err != nil {
			return err
		}
	}
	if !*asJSON {
		printResults(os.Stdout, results, *all)
		fmt.Printf("\n%d files, %d of them not read completely\n", len(results), unreadable)
	}
	if *failOn != "" && slices.ContainsFunc(results, func(r fileResult) bool { return r.Tier.Rank() >= limit.Rank() }) {
		return errFound
	}
	return nil
}

// walkFiles visits regular files below a path. It does not follow links, so a
// link cannot lead the scan out of the directory that was named.
func walkFiles(root string, visit func(path string) error) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: cannot be opened\n", path)
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		return visit(path)
	})
}

func scanFile(ctx context.Context, eng *classify.Engine, path string) fileResult {
	r := fileResult{Path: path, Tier: tierUnknown, Findings: []classify.Finding{}}
	f, err := os.Open(path)
	if err != nil {
		r.Status = parse.StatusCorrupt
		r.Reasons = []parse.Reason{{Code: "unreadable", Detail: "the file cannot be opened"}}
		return r
	}
	defer func() { _ = f.Close() }()
	in := eng.Inspect(filepath.Base(path), nil)
	res, err := sandbox.Parse(ctx, filepath.Base(path), f, parse.DefaultLimits(), func(s parse.Segment) error { in.Segment(s); return nil })
	r.Status, r.Reasons, r.Media = res.Status, res.Reasons, res.MediaType
	if err != nil {
		r.Status = parse.StatusCorrupt
		r.Reasons = append(r.Reasons, parse.Reason{Code: "parser_failed", Detail: "the file could not be inspected"})
	}
	rep := in.Report()
	r.Findings = rep.Findings
	r.Tier = tierOf(res.Status, rep.Findings)
	return r
}

// tierOf gives a file its level. A file that was not read completely is only
// ever at least as sensitive as what was found, so without findings it stays
// unknown.
func tierOf(status parse.Status, fs []classify.Finding) taxonomy.Tier {
	t := tierUnknown
	if status == parse.StatusComplete || status == parse.StatusEmpty {
		t = taxonomy.TierInternal
	}
	for _, f := range fs {
		if f.State != classify.StateTest && f.Tier.Rank() > t.Rank() {
			t = f.Tier
		}
	}
	return t
}

func printResults(w io.Writer, rs []fileResult, all bool) {
	slices.SortStableFunc(rs, func(a, b fileResult) int { return cmp.Compare(b.Tier.Rank(), a.Tier.Rank()) })
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	defer func() { _ = tw.Flush() }()
	fmt.Fprintln(tw, "LEVEL\tFILE\tCLASS\tCOUNT\tCONFIDENCE\tWHERE")
	for _, r := range rs {
		if len(r.Findings) == 0 {
			if all || r.Status != parse.StatusComplete && r.Status != parse.StatusEmpty {
				why := string(r.Status)
				if len(r.Reasons) > 0 {
					why += ": " + r.Reasons[0].Detail
				}
				fmt.Fprintf(tw, "%s\t%s\t-\t-\t-\t%s\n", r.Tier, r.Path, why)
			}
			continue
		}
		for _, f := range r.Findings {
			class := f.Class
			if f.State != classify.StateUnknown && f.State != "" {
				class += " (" + string(f.State) + ")"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%.2f\t%s\n", f.Tier, r.Path, class, f.Occurrences, f.Confidence, f.Field)
		}
	}
}

func parseError(err error) error {
	if errors.Is(err, flag.ErrHelp) {
		return err
	}
	return errUsage // the flag package already explained it
}
