package qual

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/parse"
)

// CorpusRecord is one labelled document from the evaluation corpus.
type CorpusRecord struct {
	ID           string       `json:"id"`
	Family       string       `json:"family"`
	Organisation string       `json:"organisation"`
	Language     string       `json:"language"`
	Format       string       `json:"format"`
	Text         string       `json:"text"`
	Field        string       `json:"field"`
	Spans        []CorpusSpan `json:"spans"`
	NegativesFor []string     `json:"negatives_for"`
	Implied      []string     `json:"implied,omitempty"` // expected from the whole document, not from one piece of text
	Environment  string       `json:"environment"`
}

// CorpusSpan is one labelled value.
type CorpusSpan struct {
	Start int    `json:"start"`
	End   int    `json:"end"`
	Class string `json:"class"`
}

// ClassScore holds the outcome for one class with 95 percent Wilson intervals.
type ClassScore struct {
	Class         string  `json:"class"`
	Positives     int     `json:"positives"`
	TruePositive  int     `json:"true_positive"`
	FalsePositive int     `json:"false_positive"`
	FalseNegative int     `json:"false_negative"`
	Lookalikes    int     `json:"lookalikes"`     // records that look like the class and are not
	LookalikeHits int     `json:"lookalike_hits"` // of those, wrongly reported
	Precision     float64 `json:"precision"`
	PrecisionLow  float64 `json:"precision_low"`
	Recall        float64 `json:"recall"`
	RecallLow     float64 `json:"recall_low"`
	F1            float64 `json:"f1"`
}

// Accuracy is the result of one run.
type Accuracy struct {
	Mode      string              `json:"mode"`
	Engine    string              `json:"engine"`
	Records   int                 `json:"records"`
	Classes   []ClassScore        `json:"classes"`
	Languages map[string][2]int   `json:"languages"` // found and labelled spans or documents per language
	Misses    map[string][]string `json:"misses"`    // class to record IDs, bounded
	Extras    map[string][]string `json:"extras"`
}

// Measure scores an engine on a corpus. In "inline" mode the raw text is
// scanned as one value and spans must overlap, which is what a gateway does.
// In "inspection" mode each document passes through the parser and the engine's
// aggregation, and a class counts once per document, which is what a scan does.
func Measure(ctx context.Context, eng *classify.Engine, corpus io.Reader, mode string) (*Accuracy, error) {
	acc := &Accuracy{Mode: mode, Engine: eng.Version(), Languages: map[string][2]int{}, Misses: map[string][]string{}, Extras: map[string][]string{}}
	type tally struct{ pos, tp, fp, fn, look, lookHit int }
	t := map[string]*tally{}
	get := func(c string) *tally {
		if t[c] == nil {
			t[c] = &tally{}
		}
		return t[c]
	}
	note := func(m map[string][]string, class, id string) {
		if len(m[class]) < 20 {
			m[class] = append(m[class], id)
		}
	}
	sc := bufio.NewScanner(corpus)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var r CorpusRecord
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, fmt.Errorf("corpus record %d: %w", acc.Records+1, err)
		}
		acc.Records++
		lang := acc.Languages[r.Language]
		if mode == "inline" {
			found := eng.Scan(&classify.Input{Text: r.Text, Kind: "text"})
			found = slices.DeleteFunc(found, func(m classify.Match) bool {
				return m.Confidence < classify.DefaultFloor || m.State == classify.StateUnattributed
			})
			for _, s := range r.Spans {
				c := get(s.Class)
				c.pos++
				lang[1]++
				if slices.ContainsFunc(found, func(m classify.Match) bool { return m.Class == s.Class && m.Start < s.End && s.Start < m.End }) {
					c.tp++
					lang[0]++
				} else {
					c.fn++
					note(acc.Misses, s.Class, r.ID)
				}
			}
			for _, m := range found {
				if !slices.ContainsFunc(r.Spans, func(s CorpusSpan) bool { return m.Class == s.Class && m.Start < s.End && s.Start < m.End }) && !slices.Contains(r.Implied, m.Class) {
					get(m.Class).fp++
					note(acc.Extras, m.Class, r.ID)
				}
			}
			for _, n := range r.NegativesFor {
				get(n).look++
				if slices.ContainsFunc(found, func(m classify.Match) bool { return m.Class == n }) {
					get(n).lookHit++
				}
			}
		} else {
			insp := eng.Inspect(r.ID+"."+r.Format, nil)
			if _, err := parse.Parse(ctx, "document."+r.Format, strings.NewReader(r.Text), parse.DefaultLimits(), func(s parse.Segment) error { insp.Segment(s); return nil }); err != nil {
				return nil, err
			}
			found := map[string]bool{}
			for _, f := range insp.Report().Findings {
				if f.State == classify.StateUnattributed {
					continue // kept and shown, but not a report of something sensitive
				}
				found[f.Class] = true
			}
			want := map[string]bool{}
			for _, s := range r.Spans {
				want[s.Class] = true
			}
			for _, c := range r.Implied {
				want[c] = true
			}
			for c := range want {
				x := get(c)
				x.pos++
				lang[1]++
				if found[c] {
					x.tp++
					lang[0]++
				} else {
					x.fn++
					note(acc.Misses, c, r.ID)
				}
			}
			for c := range found {
				if !want[c] {
					get(c).fp++
					note(acc.Extras, c, r.ID)
				}
			}
			for _, n := range r.NegativesFor {
				get(n).look++
				if found[n] {
					get(n).lookHit++
				}
			}
		}
		acc.Languages[r.Language] = lang
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for c, x := range t {
		s := ClassScore{Class: c, Positives: x.pos, TruePositive: x.tp, FalsePositive: x.fp, FalseNegative: x.fn, Lookalikes: x.look, LookalikeHits: x.lookHit}
		s.Precision, s.PrecisionLow = ratio(x.tp, x.tp+x.fp)
		s.Recall, s.RecallLow = ratio(x.tp, x.tp+x.fn)
		if s.Precision+s.Recall > 0 {
			s.F1 = round3(2 * s.Precision * s.Recall / (s.Precision + s.Recall))
		}
		acc.Classes = append(acc.Classes, s)
	}
	slices.SortFunc(acc.Classes, func(a, b ClassScore) int { return cmp.Compare(a.Class, b.Class) })
	return acc, nil
}

// ratio returns k/n and the lower end of its 95 percent Wilson interval.
func ratio(k, n int) (float64, float64) {
	if n == 0 {
		return 0, 0
	}
	const z = 1.959964
	p, m := float64(k)/float64(n), float64(n)
	centre := p + z*z/(2*m)
	spread := z * math.Sqrt(p*(1-p)/m+z*z/(4*m*m))
	return round3(p), round3(max(0, (centre-spread)/(1+z*z/m)))
}

func round3(x float64) float64 { return math.Round(x*1000) / 1000 }

// Totals returns micro-averaged precision and recall.
func (a *Accuracy) Totals() (precision, recall float64) {
	var tp, fp, fn int
	for _, c := range a.Classes {
		tp, fp, fn = tp+c.TruePositive, fp+c.FalsePositive, fn+c.FalseNegative
	}
	precision, _ = ratio(tp, tp+fp)
	recall, _ = ratio(tp, tp+fn)
	return precision, recall
}
