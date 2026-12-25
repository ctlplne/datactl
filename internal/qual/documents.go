package qual

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

// DocumentLabel describes one file of a labelled document corpus.
type DocumentLabel struct {
	Path     string `json:"path"`
	Split    string `json:"split"`
	Language string `json:"language"`
	Type     string `json:"document_type"`
	Format   string `json:"format"`
	Expected []struct {
		Class string `json:"class"`
		Count int    `json:"count"`
	} `json:"expected_classes"`
	MustNot []struct {
		Class  string `json:"class"`
		Reason string `json:"reason"`
	} `json:"must_not_report"`
	Tier     string `json:"expected_tier"`
	Reserved bool   `json:"reserved_values"`
}

// Slice is a part of the corpus with its own score.
type Slice struct {
	Files  int     `json:"files"`
	Wanted int     `json:"wanted"` // classes the labels expect, over all files
	Found  int     `json:"found"`
	Recall float64 `json:"recall"`
}

// DocumentReport is the result of scanning a document corpus. A finding for a
// class that the labels neither expect nor forbid counts as unasserted, not as
// a mistake, because the labels do not say.
type DocumentReport struct {
	Engine     string              `json:"engine"`
	Split      string              `json:"split"`
	Files      int                 `json:"files"`
	Unreadable int                 `json:"unreadable"` // files the parser gave nothing for
	Classes    []ClassScore        `json:"classes"`
	Languages  map[string]*Slice   `json:"languages"`
	Formats    map[string]*Slice   `json:"formats"`
	Tiers      map[string]int      `json:"tiers"`  // right, higher and lower than expected
	Counts     map[string]int      `json:"counts"` // occurrences: right, more and fewer than written
	Clean      int                 `json:"clean"`  // files without any expected class
	CleanHits  int                 `json:"clean_hits"`
	Unasserted map[string]int      `json:"unasserted"`
	Misses     map[string][]string `json:"misses,omitempty"`
	Extras     map[string][]string `json:"extras,omitempty"`
	// Bands counts, per class and threshold, what was found at or above it.
	Bands map[string][]Count `json:"bands,omitempty"`
	// Unattributed counts, per class, the files where a contact point was
	// reported only as unattributed: where the labels expect the class (it
	// counts as missed), forbid it, or say nothing.
	Unattributed map[string]*Unattributed `json:"unattributed,omitempty"`
}

// Unattributed counts files that hold a class only as unattributed values.
type Unattributed struct {
	Expected   int `json:"expected"`
	Forbidden  int `json:"forbidden"`
	Unasserted int `json:"unasserted"`
}

// MeasureDocuments scans the files of a corpus as a worker does and compares
// the findings with the labels. File names are reported only for a split that
// people may look at while they work on detectors.
func MeasureDocuments(ctx context.Context, eng *classify.Engine, files, labels string) (*DocumentReport, error) {
	f, err := os.Open(labels) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	r := &DocumentReport{Engine: eng.Version(), Languages: map[string]*Slice{}, Formats: map[string]*Slice{}, Tiers: map[string]int{}, Counts: map[string]int{}, Unasserted: map[string]int{},
		Misses: map[string][]string{}, Extras: map[string][]string{}, Bands: map[string][]Count{}, Unattributed: map[string]*Unattributed{}}
	type tally struct{ pos, tp, fp, look int }
	t := map[string]*tally{}
	get := func(c string) *tally {
		if t[c] == nil {
			t[c] = &tally{}
		}
		return t[c]
	}
	slice := func(m map[string]*Slice, k string) *Slice {
		if m[k] == nil {
			m[k] = &Slice{}
		}
		m[k].Files++
		return m[k]
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		var l DocumentLabel
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			return nil, fmt.Errorf("label %d: %w", r.Files+1, err)
		}
		if r.Split != "" && r.Split != l.Split {
			return nil, errors.New("one run measures one split")
		}
		r.Files++
		r.Split = l.Split
		report, extracted, err := inspectFile(ctx, eng, files, l.Path)
		if err != nil {
			return nil, err
		}
		if extracted == 0 {
			r.Unreadable++
		}
		found := map[string]int64{}
		sure := map[string]float64{}
		kept := map[string]bool{}
		for _, x := range report.Findings {
			if x.State == classify.StateUnattributed {
				// Kept and shown, but not counted as sensitive: scored apart.
				kept[x.Class] = true
				continue
			}
			found[x.Class] += x.Occurrences
			sure[x.Class] = max(sure[x.Class], x.Confidence)
		}
		tier := string((&report).Tier())
		lang, format := slice(r.Languages, l.Language), slice(r.Formats, l.Format)
		wanted := map[string]bool{}
		for _, e := range l.Expected {
			wanted[e.Class] = true
			x := get(e.Class)
			x.pos++
			lang.Wanted++
			format.Wanted++
			n, ok := found[e.Class]
			if !ok {
				if len(r.Misses[e.Class]) < 40 {
					r.Misses[e.Class] = append(r.Misses[e.Class], l.Path)
				}
				continue
			}
			x.tp++
			lang.Found++
			format.Found++
			switch off := float64(n-int64(e.Count)) / float64(max(e.Count, 1)); {
			case math.Abs(off) <= 0.1:
				r.Counts["right"]++
			case off > 0:
				r.Counts["more"]++
			default:
				r.Counts["fewer"]++
			}
		}
		forbidden := map[string]bool{}
		for _, m := range l.MustNot {
			if !wanted[m.Class] {
				forbidden[m.Class] = true
			}
		}
		for c := range kept {
			if _, ok := found[c]; ok {
				continue
			}
			a := r.Unattributed[c]
			if a == nil {
				a = &Unattributed{}
				r.Unattributed[c] = a
			}
			switch {
			case wanted[c]:
				a.Expected++
			case forbidden[c]:
				a.Forbidden++
			default:
				a.Unasserted++
			}
		}
		for c := range forbidden {
			x := get(c)
			x.look++
			if _, ok := found[c]; ok {
				x.fp++
				if len(r.Extras[c]) < 40 {
					r.Extras[c] = append(r.Extras[c], l.Path)
				}
			}
		}
		for c := range found {
			if !wanted[c] && !forbidden[c] {
				r.Unasserted[c]++
				continue
			}
			if r.Bands[c] == nil {
				r.Bands[c] = make([]Count, len(Thresholds))
			}
			for i, from := range Thresholds {
				switch {
				case sure[c] < from:
				case wanted[c]:
					r.Bands[c][i].True++
				default:
					r.Bands[c][i].False++
				}
			}
		}
		if len(l.Expected) == 0 {
			r.Clean++
			if tier == "restricted" || tier == "confidential" {
				r.CleanHits++
			}
		}
		switch got, want := rank(tier), rank(l.Tier); {
		case got == want:
			r.Tiers["right"]++
		case got > want:
			r.Tiers["higher"]++
		default:
			r.Tiers["lower"]++
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for c, x := range t {
		s := ClassScore{Class: c, Positives: x.pos, TruePositive: x.tp, FalsePositive: x.fp, FalseNegative: x.pos - x.tp, Lookalikes: x.look, LookalikeHits: x.fp}
		s.Precision, s.PrecisionLow = ratio(x.tp, x.tp+x.fp)
		s.Recall, s.RecallLow = ratio(x.tp, x.pos)
		if s.Precision+s.Recall > 0 {
			s.F1 = round3(2 * s.Precision * s.Recall / (s.Precision + s.Recall))
		}
		r.Classes = append(r.Classes, s)
	}
	slices.SortFunc(r.Classes, func(a, b ClassScore) int { return cmp.Compare(a.Class, b.Class) })
	for _, m := range []map[string]*Slice{r.Languages, r.Formats} {
		for _, s := range m {
			s.Recall, _ = ratio(s.Found, s.Wanted)
		}
	}
	if r.Split == "test" {
		// Whoever works on detectors must not learn from the reserved files.
		r.Misses, r.Extras = nil, nil
	}
	return r, nil
}

func rank(tier string) int {
	return slices.Index([]string{"", "public", "internal", "confidential", "restricted"}, tier)
}

func inspectFile(ctx context.Context, eng *classify.Engine, dir, name string) (classify.Report, int64, error) {
	if !filepath.IsLocal(name) {
		return classify.Report{}, 0, fmt.Errorf("a label names a file outside the corpus")
	}
	f, err := os.Open(filepath.Join(dir, name)) //nolint:gosec // inside the corpus, see above
	if err != nil {
		return classify.Report{}, 0, err
	}
	defer func() { _ = f.Close() }()
	insp := eng.Inspect(name, nil)
	res, err := parse.Parse(ctx, filepath.Base(name), f, parse.DefaultLimits(), func(s parse.Segment) error { insp.Segment(s); return nil })
	if err != nil {
		return classify.Report{}, 0, err
	}
	return insp.Report(), res.ExtractedBytes, nil
}

// Totals returns micro-averaged precision and recall.
func (r *DocumentReport) Totals() (precision, recall float64) {
	a := Accuracy{Classes: r.Classes}
	return a.Totals()
}

// Families sums the scores of the classes below each top level of the
// taxonomy.
func (r *DocumentReport) Families() map[string]Slice {
	out := map[string]Slice{}
	for _, c := range r.Classes {
		if _, ok := taxonomy.Lookup(c.Class); !ok {
			continue
		}
		top, _, _ := strings.Cut(c.Class, ".")
		s := out[top]
		s.Wanted += c.Positives
		s.Found += c.TruePositive
		out[top] = s
	}
	for k, s := range out {
		s.Recall, _ = ratio(s.Found, s.Wanted)
		out[k] = s
	}
	return out
}
