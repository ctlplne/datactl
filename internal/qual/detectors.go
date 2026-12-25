package qual

import (
	"fmt"
	"slices"
)

// Thresholds are the confidences at which each class is scored, so that a
// policy can ask from which confidence a class may block.
var Thresholds = []float64{0.5, 0.6, 0.7, 0.8, 0.9, 0.95}

// BlockPrecision is the lower bound of the 95 % Wilson interval that a class
// needs at a confidence before blocking on it can be proposed.
const BlockPrecision = 0.99

// Count is what was found at or above one confidence: files with the class that
// should have it, and files that the labels say must not have it.
type Count struct {
	True  int `json:"true" yaml:"true"`
	False int `json:"false" yaml:"false"`
}

// Band is the measure of one class at or above one confidence.
type Band struct {
	From          float64 `yaml:"from"`
	Count         `yaml:",inline"`
	Precision     float64 `yaml:"precision"`
	PrecisionLow  float64 `yaml:"precision_low"`
	PrecisionHigh float64 `yaml:"precision_high"`
	Recall        float64 `yaml:"recall"`
	RecallLow     float64 `yaml:"recall_low"`
	RecallHigh    float64 `yaml:"recall_high"`
}

// DetectorClass is the measure of one class over all runs.
type DetectorClass struct {
	Class     string `yaml:"class"`
	Positives int    `yaml:"positives"`
	Bands     []Band `yaml:"bands"`
	// BlockFrom is the lowest confidence from which the lower bound of the
	// precision reaches BlockPrecision, or absent with the reason why not.
	BlockFrom *float64 `yaml:"block_from,omitempty"`
	NoBlock   string   `yaml:"no_block,omitempty"`
}

// DetectorRun names one measured corpus.
type DetectorRun struct {
	Corpus string `yaml:"corpus"`
	Seed   uint64 `yaml:"seed"`
	Files  int    `yaml:"files"`
}

// Detectors is the measured precision and recall of every class by confidence.
type Detectors struct {
	Version int             `yaml:"version"`
	Commit  string          `yaml:"commit"`
	Engine  string          `yaml:"engine"`
	Runs    []DetectorRun   `yaml:"runs"`
	Classes []DetectorClass `yaml:"classes"`
}

// wilsonHigh is the upper end of the interval whose lower end ratio gives.
func wilsonHigh(k, n int) float64 {
	if n == 0 {
		return 0
	}
	_, low := ratio(n-k, n)
	return round3(1 - low)
}

func band(from float64, c Count, positives int) Band {
	b := Band{From: from, Count: c}
	b.Precision, b.PrecisionLow = ratio(c.True, c.True+c.False)
	b.PrecisionHigh = wilsonHigh(c.True, c.True+c.False)
	b.Recall, b.RecallLow = ratio(c.True, positives)
	b.RecallHigh = wilsonHigh(c.True, positives)
	return b
}

// blockFrom picks the lowest confidence that may block, or says why none can.
func blockFrom(bands []Band) (*float64, string) {
	best := Band{}
	for _, b := range bands {
		if b.True+b.False > 0 && b.PrecisionLow >= BlockPrecision {
			from := b.From
			return &from, ""
		}
		if b.PrecisionLow > best.PrecisionLow {
			best = b
		}
	}
	if len(bands) > 0 && bands[0].False == 0 {
		return nil, fmt.Sprintf("too few files to show it: no false report, but the lower bound with %d correct is %.3f", bands[0].True, bands[0].PrecisionLow)
	}
	return nil, fmt.Sprintf("the lower bound of precision is at most %.3f at any confidence", best.PrecisionLow)
}

// BuildDetectors pools the confidence counts of several measured corpora.
func BuildDetectors(commit string, runs []DetectorRun, reports []*DocumentReport) Detectors {
	out := Detectors{Version: 1, Commit: commit, Runs: runs}
	positives := map[string]int{}
	counts := map[string][]Count{}
	for _, r := range reports {
		out.Engine = r.Engine
		for _, c := range r.Classes {
			positives[c.Class] += c.Positives
		}
		for class, cs := range r.Bands {
			if counts[class] == nil {
				counts[class] = make([]Count, len(Thresholds))
			}
			for i, c := range cs {
				counts[class][i].True += c.True
				counts[class][i].False += c.False
			}
		}
	}
	classes := make([]string, 0, len(positives))
	for c := range positives {
		classes = append(classes, c)
	}
	slices.Sort(classes)
	for _, class := range classes {
		d := DetectorClass{Class: class, Positives: positives[class]}
		cs := counts[class]
		if cs == nil {
			cs = make([]Count, len(Thresholds))
		}
		for i, from := range Thresholds {
			d.Bands = append(d.Bands, band(from, cs[i], positives[class]))
		}
		d.BlockFrom, d.NoBlock = blockFrom(d.Bands)
		out.Classes = append(out.Classes, d)
	}
	return out
}

// checkDetectors verifies that the data file is consistent with its counts, so
// that nobody can propose blocking with a number that the counts do not give.
func checkDetectors(path string, d Detectors) []Problem {
	var out []Problem
	add := func(item, text string) { out = append(out, Problem{File: path, Item: item, Text: text}) }
	if d.Commit == "" || d.Engine == "" || len(d.Runs) == 0 {
		add("", "needs commit, engine and runs")
	}
	if len(d.Classes) == 0 {
		add("", "measures no class")
	}
	for _, c := range d.Classes {
		if len(c.Bands) != len(Thresholds) {
			add(c.Class, "needs one band per threshold")
			continue
		}
		for i, b := range c.Bands {
			if b.From != Thresholds[i] || b != band(Thresholds[i], b.Count, c.Positives) || b.True > c.Positives {
				add(c.Class, fmt.Sprintf("band %v does not follow from its counts", b.From))
			}
		}
		want, why := blockFrom(c.Bands)
		if (want == nil) != (c.BlockFrom == nil) || want != nil && *want != *c.BlockFrom || why != c.NoBlock {
			add(c.Class, "block_from does not follow from the counts")
		}
	}
	return out
}
