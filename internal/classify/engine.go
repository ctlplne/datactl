package classify

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

// BundleFunc scores a combination of classes found in one record. It returns
// zero when the combination does not identify a person.
type BundleFunc func(classes map[string]float64) (float64, []Signal)

// Options configure an engine.
type Options struct {
	Detectors []Detector
	Bundle    BundleFunc
	// Tier overrides the sensitivity of a class for this tenant. It returns
	// false when the tenant has no override.
	Tier func(class string) (taxonomy.Tier, bool)
	// Remap applies reviewed corrections. It returns the class to report, or
	// an empty string to suppress the match, and the rule that decided.
	Remap func(class, field, container string) (to, rule string, changed bool)
	// Revision identifies the tenant's rule set.
	Revision string
	// Floor is the lowest confidence that becomes a finding.
	Floor float64
}

// Engine runs detectors and aggregates their matches into findings. It is safe
// for concurrent use; each document or table gets its own Inspection.
type Engine struct {
	opt     Options
	version string
	chance  map[string]float64 // detector to the share of unrelated values it accepts
	whole   []Detector         // detectors that judge a document as a whole
}

// DefaultFloor keeps weak single hits out of the findings list. Weaker
// evidence is still counted in Report.Possible.
const DefaultFloor = 0.5

// generation is part of the version of every engine. Raise it whenever the
// engine, a detector or a parser finds something else in the same content: a scan
// reads an unchanged object again only when the version changed. A test in
// lab/documents notices when it was forgotten.
const generation = 3

// NewEngine builds an engine.
func NewEngine(opt Options) *Engine {
	if opt.Floor == 0 {
		opt.Floor = DefaultFloor
	}
	h := newVersionHash()
	for _, d := range opt.Detectors {
		i := d.Info()
		h.add(i.ID, i.Version)
	}
	h.add("rules", opt.Revision)
	e := &Engine{opt: opt, version: "e" + strconv.Itoa(generation) + "-" + h.sum(), chance: map[string]float64{}}
	for _, d := range opt.Detectors {
		i := d.Info()
		e.chance[i.ID] = i.Chance
		if i.MaxSpan == 0 {
			e.whole = append(e.whole, d)
		}
	}
	return e
}

// Version changes whenever results may change, so callers know which objects
// need another look after a detector or rule update.
func (e *Engine) Version() string { return e.version }

// Bundle returns the record combination rule, or nil.
func (e *Engine) Bundle() BundleFunc { return e.opt.Bundle }

// MaxSpan returns the longest match any detector can produce, and whether some
// detector is unbounded.
func (e *Engine) MaxSpan() (longest int, unbounded bool) {
	for _, d := range e.opt.Detectors {
		if s := d.Info().MaxSpan; s == 0 {
			unbounded = true
		} else {
			longest = max(longest, s)
		}
	}
	return longest, unbounded
}

// Scan runs every detector on one input and resolves overlapping matches. The
// gateway uses it directly for redaction; the matches never leave the process.
func (e *Engine) Scan(in *Input) []Match {
	spans, whole := e.candidates(in, e.opt.Detectors)
	return append(resolve(spans), dedupeWhole(whole)...)
}

// candidates returns every match before overlaps are resolved.
func (e *Engine) candidates(in *Input, detectors []Detector) (spans, whole []Match) {
	for _, d := range detectors {
		info := d.Info()
		d.Find(in, func(m Match) {
			if m.Start < 0 || m.End > len(in.Text) || m.Start >= m.End || m.Confidence <= 0 {
				return
			}
			m.Detector = info.ID
			if e.opt.Remap != nil {
				if to, rule, changed := e.opt.Remap(m.Class, in.Field, in.Container); changed {
					if to == "" {
						return
					}
					m.Class = to
					m.Signals = append(slices.Clip(m.Signals), Signal{Kind: "review", Detail: "reclassified by reviewed rule " + rule, Weight: 0})
				}
			}
			if info.MaxSpan == 0 {
				whole = append(whole, m)
			} else {
				spans = append(spans, m)
			}
		})
	}
	return spans, whole
}

// resolve keeps the strongest of overlapping matches. A longer match wins a tie
// because it explains more of the text.
func resolve(ms []Match) []Match {
	if len(ms) < 2 {
		return ms
	}
	sort.SliceStable(ms, func(i, j int) bool {
		a, b := ms[i], ms[j]
		if a.Confidence != b.Confidence {
			return a.Confidence > b.Confidence
		}
		if a.End-a.Start != b.End-b.Start {
			return a.End-a.Start > b.End-b.Start
		}
		if a.Start != b.Start {
			return a.Start < b.Start
		}
		return a.Class < b.Class
	})
	var kept []Match
	for _, m := range ms {
		clash := slices.ContainsFunc(kept, func(k Match) bool {
			if m.Start >= k.End || k.Start >= m.End {
				return false
			}
			// A sentence or a field value that holds a stronger value of another
			// class (a medication line that ends in a telephone number) describes
			// more than that value does; they are not rivals for the same text.
			if m.Class == k.Class {
				return true
			}
			mInK := k.Start <= m.Start && m.End <= k.End && k.End-k.Start >= m.End-m.Start+24
			kInM := m.Start <= k.Start && k.End <= m.End && m.End-m.Start >= k.End-k.Start+24
			return !mInK && !kInM
		})
		if !clash {
			kept = append(kept, m)
		}
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].Start < kept[j].Start })
	return kept
}

// dedupeWhole keeps the best match per class for document-level evidence.
func dedupeWhole(ms []Match) []Match {
	best := map[string]Match{}
	for _, m := range ms {
		if b, ok := best[m.Class]; !ok || m.Confidence > b.Confidence {
			best[m.Class] = m
		}
	}
	out := make([]Match, 0, len(best))
	for _, m := range best {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Class < out[j].Class })
	return out
}

// TierOf returns the tenant's tier for a class.
func (e *Engine) TierOf(class string) taxonomy.Tier {
	if e.opt.Tier != nil {
		if t, ok := e.opt.Tier(class); ok {
			return t
		}
	}
	return taxonomy.TierOf(class)
}

// Finding is the aggregated, storable result for one class in one field.
type Finding struct {
	Class         string        `json:"class"`
	Tier          taxonomy.Tier `json:"tier"`
	Field         string        `json:"field"`
	Confidence    float64       `json:"confidence"`
	Occurrences   int64         `json:"occurrences"`
	Distinct      int64         `json:"distinct"`
	DistinctExact bool          `json:"distinct_exact"`
	Examined      int64         `json:"examined"` // values or segments inspected in this field
	State         State         `json:"state"`
	Signals       []Signal      `json:"signals"`
	Contrary      []Signal      `json:"contrary"`
	Detectors     []string      `json:"detectors"`
	Locations     []Location    `json:"locations"`
	// Untied counts the different values among these that nothing ties to
	// anybody, so that a caller that sees a document in parts can add them up
	// against BulkUntied.
	Untied int64 `json:"untied,omitempty"`
}

// Location points an authorised reviewer to a match without showing it.
type Location struct {
	Container []string `json:"container,omitempty"`
	Part      string   `json:"part,omitempty"`
	Row       int64    `json:"row,omitempty"`
	Line      int      `json:"line,omitempty"`
}

// Report is the outcome for one object.
type Report struct {
	Findings []Finding        `json:"findings"`
	Possible map[string]int64 `json:"possible,omitempty"` // classes seen only below the floor
	Records  int64            `json:"records"`
	Fields   int              `json:"fields"`
	Engine   string           `json:"engine"`
}

// Tier returns the most sensitive tier that the findings expose.
func (r *Report) Tier() taxonomy.Tier {
	best := taxonomy.Tier("")
	for i, f := range r.Findings {
		t := f.Tier
		if slices.Contains(Harmless, f.State) && t != taxonomy.TierPublic {
			t = taxonomy.TierInternal
		}
		if i == 0 {
			best = t
		}
		best = taxonomy.MaxTier(best, t)
	}
	return best
}

// Inspection collects evidence for one object.
type Inspection struct {
	eng       *Engine
	container string
	neighbors []string
	tabular   bool
	hdrPart   string // the sheet or part whose header names are in neighbors

	fields  map[string]*fieldStats
	agg     map[aggKey]*aggregate
	records map[int64]map[string]float64
	order   []int64
	bundles aggregate
	nrec    int64

	// text collects what a document says in its many small segments, so that a
	// contract or a device configuration is judged as one text.
	text   strings.Builder
	parts  int
	found  map[string]Match     // best match per class of the detectors for whole documents
	untied map[string]*distinct // values tied to nobody, by class, over the whole document
}

type fieldStats struct {
	examined int64
	bytes    int64
	digits   map[int]int64 // values that are only digits and separators, by number of digits
}

const (
	textWindow  = 48 << 10
	textOverlap = 2 << 10
)

// collect adds a segment to the running text. Table cells are left out; a
// table is judged by its columns.
func (in *Inspection) collect(s *parse.Segment) {
	switch s.Kind {
	case parse.KindCell, parse.KindHeader:
		return
	case parse.KindField, parse.KindMetadata:
		if s.Field != "" && s.Field != "line" {
			in.text.WriteString(s.Field)
			in.text.WriteString(": ")
		}
	}
	in.text.WriteString(s.Text)
	in.text.WriteByte('\n')
	in.parts++
	if in.text.Len() >= textWindow {
		in.judge()
	}
}

// judge runs the detectors for whole documents over the running text and keeps
// its end for the next window.
func (in *Inspection) judge() {
	text := in.text.String()
	if in.parts > 1 { // a single segment was already judged as a whole
		_, whole := in.eng.candidates(&Input{Text: text, Container: in.container, Kind: "document"}, in.eng.whole)
		for _, m := range dedupeWhole(whole) {
			if b, ok := in.found[m.Class]; !ok || m.Confidence > b.Confidence {
				in.found[m.Class] = m
			}
		}
	}
	in.text.Reset()
	if len(text) > textWindow {
		tail := text[len(text)-textOverlap:]
		in.text.WriteString(strings.ToValidUTF8(tail, ""))
		in.parts = 2
	} else {
		in.parts = 0
	}
}

// onlyDigits counts the digits of a value that holds nothing else but the
// separators people put between them.
func onlyDigits(s string) (int, bool) {
	if len(s) > 40 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			n++
		case c == ' ' || c == '-' || c == '.' || c == '/':
		default:
			return 0, false
		}
	}
	return n, n > 0
}

type aggKey struct{ field, class string }

type aggregate struct {
	count     int64
	matched   int64 // values with at least one match, for ratios
	maxConf   float64
	sumLogit  float64
	sumSure   float64 // the same for matches of at least weakMatch
	nSure     int64
	named     bool // field name supports the class
	states    map[State]int64
	signals   map[string]*signalStats
	contrary  map[string]*signalStats
	detectors map[string]bool
	distinct  distinct
	locations []Location
	document  bool
	shared    bool          // the value shape is shared with common non-sensitive codes: no consistency bonus
	strong    bool          // the field name says outright what the values are
	cued      bool          // a label in the text itself directly precedes a value: the column does not decide
	embedded  int64         // matches that are a small part of a longer text: a note, not a value of a column
	digits    map[int]int64 // matched values that are only digits, by number of digits
	// unattributed counts the matches in that state, untied those of them that
	// nothing ties to anybody, with the different values among them.
	unattributed, untied int64
	untiedValues         distinct
}

// weakMatch is the confidence below which a match is a guess that the average
// of a free text ignores.
const weakMatch = 0.3

// strongName is the weight from which a field name settles the question.
const strongName = 3.0

type signalStats struct {
	signal Signal
	count  int64
}

const (
	maxFields    = 20_000
	maxLocations = 5
	maxOpenRecs  = 4096
)

// Inspect starts an inspection. Container is the table or file name. Fields
// lists the column names of a table, or nil for free-form content.
func (e *Engine) Inspect(container string, fields []string) *Inspection {
	n := make([]string, 0, len(fields))
	for _, f := range fields {
		n = append(n, NormalizeField(f))
	}
	return &Inspection{eng: e, container: strings.ToLower(container), neighbors: n, tabular: len(fields) > 0,
		fields: map[string]*fieldStats{}, agg: map[aggKey]*aggregate{}, records: map[int64]map[string]float64{}, found: map[string]Match{}, untied: map[string]*distinct{}}
}

// Segment inspects one piece of extracted text.
func (in *Inspection) Segment(s parse.Segment) {
	if s.Text == "" {
		return
	}
	if s.Kind == parse.KindHeader && !in.tabular {
		// A file that carries its own header row: the column names seen so
		// far are the neighbours of the values that follow, as for a table
		// whose fields were given up front.
		if s.Loc.Part != in.hdrPart {
			in.neighbors, in.hdrPart = nil, s.Loc.Part
		}
		if f := NormalizeField(s.Field); f != "" && len(in.neighbors) < 256 && !slices.Contains(in.neighbors, f) {
			in.neighbors = append(in.neighbors, f)
		}
	}
	field := NormalizeField(s.Field)
	structured := s.Kind == parse.KindCell || s.Kind == parse.KindField
	fs := in.fields[field]
	if fs == nil {
		if len(in.fields) >= maxFields {
			field = ""
			fs = in.fields[""]
		}
		if fs == nil {
			fs = &fieldStats{digits: map[int]int64{}}
			in.fields[field] = fs
		}
	}
	fs.examined++
	fs.bytes += int64(len(s.Text))
	digits, number := onlyDigits(s.Text)
	number = number && structured
	if number {
		fs.digits[digits]++
	}
	in.collect(&s)
	input := &Input{Text: s.Text, Field: field, Neighbors: in.neighbors, Container: in.container, Kind: string(s.Kind)}
	seen := map[string]bool{}
	aggOf := func(class string) *aggregate {
		key := aggKey{field, class}
		a := in.agg[key]
		if a == nil {
			a = newAggregate()
			in.agg[key] = a
		}
		return a
	}
	spans, whole := in.eng.candidates(input, in.eng.opt.Detectors)
	if number {
		// Several kinds of number can claim one value, and only the strongest
		// keeps it. The column needs to know how many values each kind accepts,
		// so this is counted before one of them wins.
		passed := map[string]bool{}
		for _, m := range spans {
			if in.eng.chance[m.Detector] > 0 && !passed[m.Class] {
				passed[m.Class] = true
				aggOf(m.Class).digits[digits]++
			}
		}
	}
	for _, m := range append(resolve(spans), dedupeWhole(whole)...) {
		a := aggOf(m.Class)
		a.add(m, s.Text[m.Start:m.End], s.Loc)
		if m.State == StateUnattributed && Untied(m) {
			d := in.untied[m.Class]
			if d == nil {
				d = &distinct{}
				in.untied[m.Class] = d
			}
			d.add(s.Text[m.Start:m.End])
		}
		if (m.End-m.Start)*10 < len(s.Text)*6 && len(s.Text) > 40 {
			a.embedded++
		}
		if !seen[m.Class] {
			seen[m.Class] = true
			a.matched++
		}
		if m.Start == 0 && m.End == len(s.Text) && !structured {
			a.document = true
		}
		if s.Record != 0 && in.eng.opt.Bundle != nil && !slices.Contains(Harmless, m.State) {
			// A placeholder, a masked or a tokenised value identifies nobody, so
			// a fixture row of invented values is not a bundle.
			in.noteRecord(s.Record, m.Class, m.Confidence)
		}
	}
}

func newAggregate() *aggregate {
	return &aggregate{states: map[State]int64{}, signals: map[string]*signalStats{}, contrary: map[string]*signalStats{}, detectors: map[string]bool{}, digits: map[int]int64{}}
}

func (a *aggregate) add(m Match, value string, loc parse.Location) {
	a.count++
	a.maxConf = max(a.maxConf, m.Confidence)
	a.sumLogit += logit(m.Confidence)
	if m.Confidence >= weakMatch {
		a.sumSure += logit(m.Confidence)
		a.nSure++
	}
	st := m.State
	if st == "" {
		st = StateUnknown
	}
	a.states[st]++
	if st == StateUnattributed {
		a.unattributed++
		if Untied(m) {
			a.untied++
			a.untiedValues.add(value)
		}
	}
	a.detectors[m.Detector] = true
	for _, s := range m.Signals {
		if s.Kind == "field_name" {
			a.named = true
			a.strong = a.strong || s.Weight >= strongName
		}
		if s.Kind == "shared_shape" {
			a.shared = true
		}
		if s.Kind == "context_term" {
			a.cued = true
		}
		note(a.signals, s)
	}
	for _, s := range m.Contrary {
		note(a.contrary, s)
	}
	a.distinct.add(value)
	if len(a.locations) < maxLocations {
		a.locations = append(a.locations, Location{Container: loc.Container, Part: loc.Part, Row: loc.Row, Line: loc.Line})
	}
}

func note(m map[string]*signalStats, s Signal) {
	k := s.Kind + "\x00" + s.Detail
	if st := m[k]; st != nil {
		st.count++
		return
	}
	if len(m) < 64 {
		m[k] = &signalStats{signal: s, count: 1}
	}
}

// noteRecord keeps the classes of recent records until they can be scored.
// Rows arrive in order, so a small window is enough.
func (in *Inspection) noteRecord(rec int64, class string, conf float64) {
	r := in.records[rec]
	if r == nil {
		if len(in.order) >= maxOpenRecs {
			in.closeRecord(in.order[0])
			in.order = in.order[1:]
		}
		r = map[string]float64{}
		in.records[rec] = r
		in.order = append(in.order, rec)
	}
	r[class] = max(r[class], conf)
}

func (in *Inspection) closeRecord(rec int64) {
	r := in.records[rec]
	delete(in.records, rec)
	if len(r) < 2 {
		return
	}
	conf, signals := in.eng.opt.Bundle(r)
	if conf <= 0 {
		return
	}
	in.nrec++
	b := &in.bundles
	b.count++
	b.maxConf = max(b.maxConf, conf)
	b.sumLogit += logit(conf)
	if b.signals == nil {
		b.signals = map[string]*signalStats{}
	}
	for _, s := range signals {
		note(b.signals, s)
	}
}

// Report closes the inspection.
func (in *Inspection) Report() Report {
	for _, rec := range in.order {
		if in.records[rec] != nil {
			in.closeRecord(rec)
		}
	}
	in.order = nil
	in.judge()
	for class, m := range in.found {
		if in.seen(class, m.Confidence) {
			continue
		}
		a := newAggregate()
		a.document = true
		a.add(m, class, parse.Location{Part: "document"})
		in.agg[aggKey{"", class}] = a
	}
	for special, general := range moreSpecific {
		if in.seen(special, in.eng.opt.Floor) {
			for key := range in.agg {
				// The key of a service account file is read from its own field;
				// a key block that stands in running text beside one is another
				// key, and the detectors already leave out the one inside.
				if key.class == general && key.field != "" {
					delete(in.agg, key)
				}
			}
		}
	}
	rep := Report{Engine: in.eng.version, Possible: map[string]int64{}, Records: in.nrec, Fields: len(in.fields)}
	for key, a := range in.agg {
		if a.count == 0 {
			continue // every value went to a stronger kind of number
		}
		in.attributeBulk(key.class, a)
		fs := in.fields[key.field]
		conf, extra, contrary := a.confidence(key.field, fs, in.eng.chance)
		if conf < in.eng.opt.Floor {
			rep.Possible[key.class] += a.count
			continue
		}
		n, exact := a.distinct.count()
		if a.unattributed > 0 && a.unattributed < a.count {
			contrary = append(contrary, Signal{Kind: SignalOrganisation, Detail: itoaInt(a.unattributed) + " of the values are given to an organisation or tied to nobody"})
		}
		untied, _ := a.untiedValues.count()
		rep.Findings = append(rep.Findings, Finding{Untied: untied, Class: key.class, Tier: in.eng.TierOf(key.class), Field: key.field, Confidence: round(conf),
			Occurrences: a.count, Distinct: n, DistinctExact: exact, Examined: max(fs.count(), a.count), State: a.state(),
			Signals: top(a.signals, extra), Contrary: top(a.contrary, contrary), Detectors: keysOf(a.detectors), Locations: nonNilLocs(a.locations)})
	}
	if b := &in.bundles; b.count > 0 {
		const class = "personal.identity_bundle"
		if conf := sigmoid(b.sumLogit / float64(b.count)); conf >= in.eng.opt.Floor {
			rep.Findings = append(rep.Findings, Finding{Class: class, Tier: in.eng.TierOf(class), Confidence: round(conf), Occurrences: b.count,
				Distinct: b.count, DistinctExact: true, Examined: b.count, State: StateUnknown, Signals: top(b.signals, nil), Contrary: []Signal{},
				Detectors: []string{"personal.identity_bundle/record"}, Locations: []Location{}})
		}
	}
	slices.SortFunc(rep.Findings, func(a, b Finding) int {
		if c := b.Tier.Rank() - a.Tier.Rank(); c != 0 {
			return c
		}
		if c := strings.Compare(a.Class, b.Class); c != 0 {
			return c
		}
		return strings.Compare(a.Field, b.Field)
	})
	if rep.Findings == nil {
		rep.Findings = []Finding{}
	}
	return rep
}

// moreSpecific names classes that already say what a general class would: the
// key inside a service account file is that service account's key.
var moreSpecific = map[string]string{"credential.gcp_service_account": "credential.private_key"} //nolint:gosec // class names, not credentials

// seen reports whether a segment alone already showed the class at least as
// clearly.
func (in *Inspection) seen(class string, conf float64) bool {
	for key, a := range in.agg {
		if key.class == class && a.maxConf >= conf {
			return true
		}
	}
	return false
}

func (f *fieldStats) count() int64 {
	if f == nil {
		return 0
	}
	return f.examined
}

// luck compares how many numbers of a column pass a check with how many
// unrelated numbers of the same length would. All of a hundred numbers passing
// is proof; one in ten passing is what a check digit modulo 10 lets through.
func (a *aggregate) luck(fs *fieldStats, chance float64) (w float64, detail string) {
	length, hits := 0, int64(0)
	for l, n := range a.digits {
		if n > hits || n == hits && l > length {
			length, hits = l, n
		}
	}
	if chance <= 0 || chance >= 1 || fs == nil || hits == 0 {
		return 0, ""
	}
	n := max(fs.digits[length], hits)
	if n < 8 {
		return 0, ""
	}
	rate := float64(hits) / float64(n)
	detail = fmt.Sprintf("%d of %d numbers with %d digits pass the check, which unrelated numbers do in %.0f%% of cases", hits, n, length, chance*100)
	// The log-likelihood ratio between the observed rate and pure luck.
	gain := rate * math.Log(rate/chance)
	if rate < 1 {
		gain += (1 - rate) * math.Log((1-rate)/(1-chance))
	}
	gain *= float64(n)
	switch {
	case rate > chance && gain >= 2 && (chance < 0.5 || rate > 0.97):
		return min(gain, 4), detail
	case rate <= chance || gain < 2 && chance < 0.5 && rate < 0.5, chance >= 0.5 && rate < 0.97 && n >= 30:
		return -5, detail
	}
	return 0, detail
}

// confidence combines the average evidence of the matches with how consistently
// the field matches. A column of card numbers matches almost always; a column
// of random numbers passes a check digit about one time in ten.
func (a *aggregate) confidence(field string, fs *fieldStats, chances map[string]float64) (float64, []Signal, []Signal) {
	l := a.sumLogit / float64(a.count)
	// One strong value in a document is enough. Let the best match pull the
	// average up for free text.
	if (field == "" || a.document) && a.nSure > 0 {
		// In free text, guesses of low confidence (a given name that stands
		// alone) do not dilute the matches that are better supported.
		l = a.sumSure / float64(a.nSure)
	}
	if field == "" || a.document || a.cued && !a.named || a.embedded*2 > a.count && !a.named {
		// A value that carries its own label ("Username x is locked") is judged
		// where it stands; how many other cells of the column hold one says
		// nothing about it.
		l = max(l, logit(a.maxConf)-0.5)
		return sigmoid(l), nil, nil
	}
	if a.shared && !a.named {
		return sigmoid(l), nil, nil // a barcode column that happens to pass the check is not evidence
	}
	chance := 0.0
	for id := range a.detectors {
		chance = max(chance, chances[id])
	}
	if w, detail := a.luck(fs, chance); w > 0 {
		// The column is settled, so the values that another kind of number took
		// for itself belong here as well.
		for _, n := range a.digits {
			a.count = max(a.count, n)
		}
		return sigmoid(l + w), []Signal{{Kind: "consistency", Detail: detail, Weight: math.Round(w*10) / 10}}, nil
	} else if w < 0 {
		return sigmoid(l + w), nil, []Signal{{Kind: "consistency", Detail: detail, Weight: w}}
	}
	if fs == nil || fs.examined < 20 || fs.bytes/fs.examined > 200 {
		return sigmoid(l), nil, nil
	}
	ratio := float64(a.matched) / float64(fs.examined)
	pct := fmt.Sprintf("%.0f%% of %d inspected values match", ratio*100, fs.examined)
	switch {
	case ratio >= 0.8:
		w := 2.0
		return sigmoid(l + w), []Signal{{Kind: "consistency", Detail: pct, Weight: w}}, nil
	case ratio >= 0.4:
		return sigmoid(l + 1), []Signal{{Kind: "consistency", Detail: pct, Weight: 1}}, nil
	case ratio >= 0.2 && !a.named || a.strong:
		return sigmoid(l), nil, nil
	case ratio >= 0.2:
		// A name such as "name" or "number" fits many columns. When most values
		// do not look like the class, it was the wrong reading of the name.
		return sigmoid(l - 1.5), nil, []Signal{{Kind: "consistency", Detail: "only " + pct, Weight: -1.5}}
	default:
		return sigmoid(l - 3), nil, []Signal{{Kind: "consistency", Detail: "only " + pct, Weight: -3}}
	}
}

func (a *aggregate) state() State {
	best := StateUnknown
	var n int64
	for _, s := range []State{StateMasked, StateTokenized, StateTest, StateAnonymized, StateProduction} {
		if a.states[s] > n {
			best, n = s, a.states[s]
		}
	}
	if a.unattributed == a.count {
		return StateUnattributed
	}
	// Values that are unattributed do not decide the state of the others.
	if n*2 < a.count-a.unattributed {
		return StateUnknown
	}
	return best
}

func top(m map[string]*signalStats, extra []Signal) []Signal {
	all := make([]*signalStats, 0, len(m))
	for _, s := range m {
		all = append(all, s)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].count != all[j].count {
			return all[i].count > all[j].count
		}
		return all[i].signal.Detail < all[j].signal.Detail
	})
	out := append([]Signal{}, extra...)
	for _, s := range all {
		if len(out) >= 8 {
			break
		}
		out = append(out, s.signal)
	}
	return out
}

func keysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func nonNilLocs(l []Location) []Location {
	if l == nil {
		return []Location{}
	}
	return l
}

func logit(p float64) float64 {
	p = min(max(p, 0.0005), 0.9995)
	return math.Log(p / (1 - p))
}

func sigmoid(x float64) float64 { return 1 / (1 + math.Exp(-x)) }

func round(p float64) float64 { return math.Round(p*1000) / 1000 }

// NormalizeField turns a header or key into lower snake case so that detectors
// and rules compare like with like: "Kunden-Nr." becomes "kunden_nr" and
// "customerID" becomes "customer_id".
func NormalizeField(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	prev := rune(0)
	runes := []rune(s)
	for i, r := range runes {
		switch {
		case r >= 'A' && r <= 'Z':
			lowerNext := i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z'
			if prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' || prev >= 'A' && prev <= 'Z' && lowerNext {
				b.WriteByte('_')
			}
			b.WriteRune(r + ('a' - 'A'))
		case r == '.' && i > 0 && i < len(runes)-1:
			trimUnderscore(&b)
			b.WriteByte('.')
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r > 0x7f && isWord(r):
			b.WriteRune(r)
		default:
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "_") && !strings.HasSuffix(b.String(), ".") {
				b.WriteByte('_')
			}
		}
		prev = r
	}
	out := strings.Trim(b.String(), "_.")
	if len(out) > 200 {
		out = out[:200]
	}
	return strings.ToLower(out)
}

func trimUnderscore(b *strings.Builder) {
	s := b.String()
	if strings.HasSuffix(s, "_") {
		b.Reset()
		b.WriteString(strings.TrimRight(s, "_"))
	}
}

// attributeBulk reports untied values as ordinary ones when the document holds
// so many different ones of the class that they cannot be the lines and doors
// of an organisation.
func (in *Inspection) attributeBulk(class string, a *aggregate) {
	d := in.untied[class]
	if d == nil || a.untied == 0 {
		return
	}
	if n, _ := d.count(); n < BulkUntied {
		return
	}
	a.unattributed -= a.untied
	a.states[StateUnattributed] -= a.untied
	a.states[StateUnknown] += a.untied
	a.untied, a.untiedValues = 0, distinct{}
	note(a.signals, Signal{Kind: "bulk", Detail: "the document holds many different values of this kind that nothing ties to anybody: they are read as people's"})
}

func itoaInt(n int64) string { return strconv.FormatInt(n, 10) }
