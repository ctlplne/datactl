package verify

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ctlplne/datactl/lab/cli"
	"github.com/ctlplne/datactl/lab/services/capture"
)

// Select picks the captures an expectation is about.
type Select struct {
	Listener   string `json:"listener,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Method     string `json:"method,omitempty"`
	PathPrefix string `json:"path_prefix,omitempty"`
	PathRegex  string `json:"path_regex,omitempty"`
	Complete   *bool  `json:"complete,omitempty"`
	SeqFrom    int64  `json:"seq_from,omitempty"`
	SeqTo      int64  `json:"seq_to,omitempty"`
}

// Count bounds the number of selected captures.
type Count struct {
	Min *int `json:"min,omitempty"`
	Max *int `json:"max,omitempty"`
}

// Expectation is one claim about what a destination received.
type Expectation struct {
	ID            string       `json:"id"`
	Description   string       `json:"description,omitempty"`
	Select        Select       `json:"select"`
	Count         *Count       `json:"count,omitempty"`
	Require       []string     `json:"require,omitempty"`
	Forbid        []string     `json:"forbid,omitempty"`
	ForbidRecords []RecordSpec `json:"forbid_records,omitempty"`
	ForbidObjects []ObjectSpec `json:"forbid_objects,omitempty"`
	Depth         int          `json:"depth,omitempty"` // nested decodings to try (default 2)
}

// ExpectFile is the --expect file.
type ExpectFile struct {
	Dataset      string        `json:"dataset,omitempty"`
	Expectations []Expectation `json:"expectations"`
}

// Check is one finding.
type Check struct {
	Kind   string `json:"kind"`
	Label  string `json:"label"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail,omitempty"`
}

// Verdict is the result for one expectation.
type Verdict struct {
	ID       string  `json:"id"`
	Pass     bool    `json:"pass"`
	Selected int     `json:"selected"`
	Checks   []Check `json:"checks"`
}

// Report is the whole output.
type Report struct {
	Pass         bool      `json:"pass"`
	Captures     int       `json:"captures"`
	Expectations []Verdict `json:"expectations"`
}

// item is one searchable thing of a capture: head, body or a part.
type item struct {
	seq  int64
	name string
	sha  string
	look *haystack
}

func loadItems(dir string, e capture.Entry, depth int) ([]item, error) {
	var out []item
	add := func(name, file, sha string) error {
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			return fmt.Errorf("capture %d: %w", e.Seq, err)
		}
		out = append(out, item{seq: e.Seq, name: name, sha: sha, look: &haystack{views: views(b, depth)}})
		return nil
	}
	if e.HeadFile != "" {
		if err := add("head", e.HeadFile, ""); err != nil {
			return nil, err
		}
	}
	if err := add("body", e.BodyFile, e.SHA256); err != nil {
		return nil, err
	}
	for _, p := range e.Parts {
		if err := add(fmt.Sprintf("part%d", p.Index), p.File, p.SHA256); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s Select) match(e capture.Entry) (bool, error) {
	if s.Listener != "" && e.Listener != s.Listener {
		return false, nil
	}
	if s.Protocol != "" && e.Protocol != s.Protocol {
		return false, nil
	}
	if s.Method != "" && !strings.EqualFold(e.Method, s.Method) {
		return false, nil
	}
	if s.PathPrefix != "" && !strings.HasPrefix(e.Path, s.PathPrefix) {
		return false, nil
	}
	if s.PathRegex != "" {
		re, err := regexp.Compile(s.PathRegex)
		if err != nil {
			return false, fmt.Errorf("path_regex: %w", err)
		}
		if !re.MatchString(e.Path) {
			return false, nil
		}
	}
	if s.Complete != nil && e.Complete != *s.Complete {
		return false, nil
	}
	if s.SeqFrom > 0 && e.Seq < s.SeqFrom {
		return false, nil
	}
	if s.SeqTo > 0 && e.Seq > s.SeqTo {
		return false, nil
	}
	return true, nil
}

// Run evaluates every expectation against the capture directory.
func Run(captureDir, oracleDir string, ef ExpectFile) (*Report, error) {
	entries, err := capture.Load(captureDir)
	if err != nil {
		return nil, err
	}
	src := &sourceSet{dataset: ef.Dataset, copies: map[string]map[string]*copyTable{}}
	if oracleDir != "" {
		var o oracleFile
		b, err := os.ReadFile(filepath.Join(oracleDir, "oracle.json"))
		if err != nil {
			return nil, fmt.Errorf("read oracle: %w", err)
		}
		if err := json.Unmarshal(b, &o); err != nil {
			return nil, fmt.Errorf("read oracle: %w", err)
		}
		src.oracle = &o
	}
	rep := &Report{Pass: true, Captures: len(entries)}
	for _, ex := range ef.Expectations {
		v, err := evaluate(captureDir, entries, src, ex)
		if err != nil {
			return nil, fmt.Errorf("expectation %q: %w", ex.ID, err)
		}
		rep.Pass = rep.Pass && v.Pass
		rep.Expectations = append(rep.Expectations, *v)
	}
	return rep, nil
}

func evaluate(dir string, entries []capture.Entry, src *sourceSet, ex Expectation) (*Verdict, error) {
	depth := ex.Depth
	if depth <= 0 {
		depth = 2
	}
	v := &Verdict{ID: ex.ID, Pass: true}
	fail := func(c Check) {
		v.Checks = append(v.Checks, c)
		if !c.Pass {
			v.Pass = false
		}
	}
	var items []item
	for _, e := range entries {
		ok, err := ex.Select.match(e)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		v.Selected++
		its, err := loadItems(dir, e, depth)
		if err != nil {
			return nil, err
		}
		items = append(items, its...)
	}
	if ex.Count != nil {
		pass := (ex.Count.Min == nil || v.Selected >= *ex.Count.Min) && (ex.Count.Max == nil || v.Selected <= *ex.Count.Max)
		fail(Check{Kind: "count", Label: "selected captures", Pass: pass, Detail: fmt.Sprintf("%d selected", v.Selected)})
	}
	for _, r := range ex.Require {
		n := needle{label: r, value: []byte(r)}
		hit := ""
		for _, it := range items {
			if how := n.find(it.look); how != "" {
				hit = fmt.Sprintf("seq %d %s via %s", it.seq, it.name, how)
				break
			}
		}
		fail(Check{Kind: "require", Label: r, Pass: hit != "", Detail: orDefault(hit, "not found in any selected capture")})
	}
	check := func(kind string, n needle) {
		for _, it := range items {
			if how := n.find(it.look); how != "" {
				// The value itself is never printed: only its label.
				fail(Check{Kind: kind, Label: n.label, Pass: false, Detail: fmt.Sprintf("LEAK: found in seq %d %s via %s", it.seq, it.name, how)})
				return
			}
		}
		fail(Check{Kind: kind, Label: n.label, Pass: true, Detail: fmt.Sprintf("absent from %d searched items", len(items))})
	}
	for _, f := range ex.Forbid {
		check("forbid", needle{label: "literal:" + shortDigest(f), value: []byte(f)})
	}
	for _, r := range ex.ForbidRecords {
		ns, err := src.recordNeedles(r)
		if err != nil {
			return nil, err
		}
		for _, n := range ns {
			check("forbid_record", n)
		}
	}
	for _, o := range ex.ForbidObjects {
		n, sha, err := src.objectNeedle(o)
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			if it.sha == sha {
				fail(Check{Kind: "forbid_object", Label: n.label, Pass: false, Detail: fmt.Sprintf("LEAK: seq %d %s is the object (same sha256)", it.seq, it.name)})
				break
			}
		}
		check("forbid_object", n)
	}
	if len(ex.Require)+len(ex.Forbid)+len(ex.ForbidRecords)+len(ex.ForbidObjects) == 0 && ex.Count == nil {
		return nil, errors.New("the expectation checks nothing")
	}
	return v, nil
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func shortDigest(s string) string {
	return fmt.Sprintf("%d bytes", len(s))
}

// Commands returns `verify receiver`.
func Commands() []cli.Command {
	var captureDir, oracleDir, expect, dataset string
	return []cli.Command{{
		Name:    "verify receiver",
		Summary: "check captured bytes against expectations (required strings, forbidden values in every encoding)",
		Flags: func(fs *flag.FlagSet) {
			fs.Usage = func() {
				fmt.Fprint(fs.Output(), `Usage: datactl-lab verify receiver --capture DIR --oracle ODIR --expect FILE [--dataset OUT]

Reads a capture directory written by receiver, model, files or smtp and checks it
against the expectations in FILE (JSON):

  {"dataset": "OUT", "expectations": [{
     "id": "unapproved-got-nothing",
     "select": {"listener": "unapproved"},        // listener, protocol, method, path_prefix, path_regex, complete, seq_from, seq_to
     "count": {"max": 0},                         // min and/or max selected captures
     "require": ["order status"],                 // each must appear in some selected capture
     "forbid": ["literal"],                       // must appear in none
     "forbid_records": [{"tenant": "tenant-a", "table": "customers", "rows": ["12"]}],
     "forbid_objects": [{"tenant": "tenant-a", "key": "finance/payroll-export-2025-09.xlsx"}]
  }]}

forbid_records takes every sensitive value of the named rows: the columns the ORACLE
(--oracle) expects a data class in and that are stored in clear, with the values read
from the dataset's 03_data.sql. Values are searched in raw bytes, URL-decoded,
JSON-unescaped, base64 (all three alignments, both alphabets, also inside other
encodings), hex, UTF-16 (both byte orders), across concatenated SSE or NDJSON deltas,
ignoring case and ignoring spaces and punctuation. Sensitive values are never
printed, only their labels. The verdict is JSON on stdout; exit status 1 on failure.

Flags:
`)
				fs.PrintDefaults()
			}
			fs.StringVar(&captureDir, "capture", "", "capture directory (required)")
			fs.StringVar(&oracleDir, "oracle", "", "oracle directory holding oracle.json")
			fs.StringVar(&expect, "expect", "", "expectations file (required)")
			fs.StringVar(&dataset, "dataset", "", "dataset output directory (overrides \"dataset\" in the file)")
		},
		Run: func(_ context.Context, _ []string) error {
			if captureDir == "" || expect == "" {
				return fmt.Errorf("--capture and --expect are required")
			}
			b, err := os.ReadFile(expect)
			if err != nil {
				return err
			}
			var ef ExpectFile
			if err := json.Unmarshal(b, &ef); err != nil {
				return fmt.Errorf("read expectations: %w", err)
			}
			if dataset != "" {
				ef.Dataset = dataset
			}
			rep, err := Run(captureDir, oracleDir, ef)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.SetEscapeHTML(false)
			if err := enc.Encode(rep); err != nil {
				return err
			}
			if !rep.Pass {
				return errors.New("verification failed")
			}
			return nil
		},
	}}
}
