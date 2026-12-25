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

// scanSchema names the form of the JSON output, documented in
// docs/reference/scan-output.md. Fields are only ever added to it.
const scanSchema = "datactl.scan/1"

// errFound ends the command with its own exit code, so that scripts can tell
// "found something" from "could not run".
var errFound = errors.New("found")

// fileResult is one line of the JSON output. It never holds a value from the
// file.
type fileResult struct {
	Schema   string             `json:"schema"`
	Path     string             `json:"path"`
	Status   parse.Status       `json:"status"`
	Reasons  []parse.Reason     `json:"reasons,omitempty"`
	Media    string             `json:"media_type,omitempty"`
	Tier     taxonomy.Tier      `json:"tier"`
	Findings []classify.Finding `json:"findings"`
	// Unattributed counts the values in the findings of that state.
	Unattributed int64 `json:"unattributed"`
}

func scanFiles(ctx context.Context, args []string) error {
	fs := flagsFor("scan", "[flags] PATH...", "Classifies files on this computer without a server. Prints classes, counts and places, never values.\nExit code 3 means that a file reached the level given with --fail-on; a file that could not be read\ncompletely counts as reaching it.")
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
	var files, unreadable int
	var unattributed int64
	reached := false
	enc := json.NewEncoder(os.Stdout)
	record := func(r fileResult) error {
		files++
		if r.Status != parse.StatusComplete && r.Status != parse.StatusEmpty {
			unreadable++
		}
		unattributed += r.Unattributed
		// An unknown level counts as reaching any level: a file that was not
		// read is not a clean file.
		reached = reached || *failOn != "" && r.Tier.AtLeast(limit)
		if *asJSON {
			return enc.Encode(r)
		}
		results = append(results, r)
		return nil
	}
	for _, root := range fs.Args() {
		if _, err := os.Lstat(root); err != nil {
			return fmt.Errorf("%s: cannot be opened", root)
		}
		err := walkFiles(root, func(path, problem string) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if problem != "" {
				return record(unread(path, problem))
			}
			return record(scanFile(ctx, eng, path))
		})
		if err != nil {
			return err
		}
	}
	if !*asJSON {
		printResults(os.Stdout, results, *all)
		fmt.Printf("\n%d files, %d of them not read completely\n", files, unreadable)
		if unattributed > 0 {
			fmt.Printf("%d values are unattributed: contact points given to an organisation or tied to nobody\n", unattributed)
		}
	}
	if reached {
		return errFound
	}
	return nil
}

// walkFiles visits the files below a path. It does not follow links, so a
// link cannot lead the scan out of the directory that was named. What it cannot
// read is visited with the reason, so that nothing is left out in silence.
func walkFiles(root string, visit func(path, problem string) error) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			if e := visit(path, "cannot be opened"); e != nil {
				return e
			}
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		case d.IsDir() && d.Name() == ".git":
			return filepath.SkipDir
		case d.IsDir():
			return nil
		case !d.Type().IsRegular():
			return visit(path, "not a regular file: links are not followed")
		}
		return visit(path, "")
	})
}

// unread is the result of a file whose content was not looked at.
func unread(path, why string) fileResult {
	return fileResult{Schema: scanSchema, Path: path, Status: parse.StatusUnsupported, Tier: tierUnknown, Findings: []classify.Finding{},
		Reasons: []parse.Reason{{Code: "unreadable", Detail: why}}}
}

func scanFile(ctx context.Context, eng *classify.Engine, path string) fileResult {
	r := fileResult{Schema: scanSchema, Path: path, Tier: tierUnknown, Findings: []classify.Finding{}}
	f, err := os.Open(path)
	if err != nil {
		return unread(path, "the file cannot be opened")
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
	for _, x := range rep.Findings {
		if x.State == classify.StateUnattributed {
			r.Unattributed += x.Occurrences
		}
	}
	r.Tier = tierOf(r.Status, &rep)
	return r
}

// tierOf gives a file its level. Harmless values, such as test data and
// unattributed contact points, raise it no further than internal. A file that
// was not read completely is only ever at least as sensitive as what was found,
// and below confidential that says nothing, so it stays unknown.
func tierOf(status parse.Status, rep *classify.Report) taxonomy.Tier {
	found := rep.Tier()
	if status == parse.StatusComplete || status == parse.StatusEmpty {
		return taxonomy.MaxTier(taxonomy.TierInternal, found)
	}
	if found.Rank() >= taxonomy.TierConfidential.Rank() {
		return found
	}
	return tierUnknown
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
