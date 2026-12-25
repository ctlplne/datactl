package detect

import (
	"slices"
	"strings"
	"sync"

	"github.com/ctlplne/datactl/internal/classify"
)

// setID identifies a group of terms (a context list or a prefix family).
type setID int

type index struct {
	matcher *classify.Matcher
	patSets [][]setID
	sets    map[string]setID
	names   []string
	fields  *fieldIndex
}

var idx = sync.OnceValue(buildIndex)

func buildIndex() *index {
	ix := &index{sets: map[string]setID{}}
	var pats []classify.Pattern
	byKey := map[string]int{}
	set := func(name string) setID {
		if id, ok := ix.sets[name]; ok {
			return id
		}
		id := setID(len(ix.names))
		ix.sets[name] = id
		ix.names = append(ix.names, name)
		return id
	}
	add := func(setName, text string, flags uint8) {
		if text == "" {
			return
		}
		id := set(setName)
		key := string(rune('0'+flags)) + text
		pi, ok := byKey[key]
		if !ok {
			pi = len(pats)
			byKey[key] = pi
			pats = append(pats, classify.Pattern{Text: text, Flags: flags})
			ix.patSets = append(ix.patSets, nil)
		}
		if !slices.Contains(ix.patSets[pi], id) {
			ix.patSets[pi] = append(ix.patSets[pi], id)
		}
	}
	addTerms := func(setName, terms string) {
		for _, t := range strings.Split(terms, "|") {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			var flags uint8
			suffix := false
			if t[0] == '~' {
				suffix = true
				t = t[1:]
			}
			if !suffix && isWordASCII(t[0]) {
				flags |= classify.WordStart
			}
			if isWordASCII(t[len(t)-1]) {
				flags |= classify.WordEnd
			}
			add(setName, t, flags)
		}
	}
	for _, l := range lexicon {
		addTerms("ctx:"+l.class, l.ctx)
	}
	for _, td := range append(append([]termDef{}, termDefs...), docTermDefs...) {
		addTerms(td.set, td.terms)
	}
	for _, d := range phraseDicts {
		addTerms(dictSetName(d), strings.Join(loadLines(d), "|"))
	}
	for _, p := range prefixDefs {
		flags := classify.CaseSensitive
		if isWordASCII(p.text[0]) {
			flags |= classify.WordStart
		}
		add(p.set, p.text, flags)
	}
	ix.matcher = classify.NewMatcher(pats)
	ix.fields = buildFieldIndex()
	return ix
}

func isWordASCII(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

func (ix *index) set(name string) setID {
	id, ok := ix.sets[name]
	if !ok {
		return -1
	}
	return id
}

// ctx is the per-input analysis shared by all detectors.
type ctx struct {
	in    *classify.Input
	s     *classify.Scan
	text  string
	field *fieldInfo
	ix    *index

	cc       *candCache
	ids      *[]idCand
	hitsDone bool
	hits     []classify.Hit
	bySet    map[setID][]classify.Hit
}

func contextOf(in *classify.Input) *ctx {
	s := in.Scan()
	if c, ok := s.Ext.(*ctx); ok && c.in.Field == in.Field && c.in.Container == in.Container && c.in.Kind == in.Kind {
		return c
	}
	ix := idx()
	c := &ctx{in: in, s: s, text: in.Text, ix: ix, field: ix.fields.lookup(in.Field, in.Container)}
	s.Ext = c
	return c
}

func (c *ctx) bucket(id setID) []classify.Hit {
	if !c.hitsDone {
		c.hitsDone = true
		c.hits = c.s.Hits(c.ix.matcher)
		if len(c.hits) > 0 {
			c.bySet = map[setID][]classify.Hit{}
			for _, h := range c.hits {
				for _, sid := range c.ix.patSets[h.Pat] {
					c.bySet[sid] = append(c.bySet[sid], h)
				}
			}
		}
	}
	if id < 0 {
		return nil
	}
	return c.bySet[id]
}

// hitsOf returns the hits of a named set ordered by end offset.
func (c *ctx) hitsOf(name string) []classify.Hit {
	if !c.hasHits() {
		return nil
	}
	return c.bucket(c.ix.set(name))
}

// ctxSet names the context-term set of a class without allocating.
func ctxSet(class string) string {
	if n, ok := ctxNames[class]; ok {
		return n
	}
	return "ctx:" + class
}

var ctxNames = func() map[string]string {
	m := make(map[string]string, len(lexicon))
	for _, l := range lexicon {
		m[l.class] = "ctx:" + l.class
	}
	return m
}()

// nearHit returns the first hit of the set that overlaps [start-dist, end+dist]
// and does not overlap the value itself.
func (c *ctx) nearHit(name string, start, end, dist int) (classify.Hit, bool) {
	hs := c.hitsOf(name)
	if len(hs) == 0 {
		return classify.Hit{}, false
	}
	lo, hi := start-dist, end+dist
	i, _ := slices.BinarySearchFunc(hs, lo, func(h classify.Hit, t int) int { return h.End - t })
	for ; i < len(hs); i++ {
		h := hs[i]
		if h.Start > hi {
			break
		}
		if h.End > start && h.Start < end {
			continue
		}
		return h, true
	}
	return classify.Hit{}, false
}

func (c *ctx) near(name string, start, end int) bool {
	_, ok := c.nearHit(name, start, end, contextWindow)
	return ok
}

func (c *ctx) hasHits() bool {
	c.bucket(-1)
	return len(c.hits) > 0
}

// isRecordValue reports whether the segment is one labelled value, so the
// whole text is the candidate and the field name speaks for it.
func (c *ctx) isRecordValue() bool {
	return c.in.Field != "" && len(c.in.Text) <= 512
}

// trimmed returns the span of the text without surrounding space, quotes and
// brackets.
func (c *ctx) trimmed() (int, int) {
	t := c.text
	a, b := 0, len(t)
	for a < b && strings.IndexByte(" \t\r\n\"'`<>[](){}", t[a]) >= 0 {
		a++
	}
	for b > a && strings.IndexByte(" \t\r\n\"'`<>[](){},;", t[b-1]) >= 0 {
		b--
	}
	return a, b
}

// boundary reports whether [start,end) is not glued to letters, digits or '_'.
func (c *ctx) boundary(start, end int) bool {
	return !wordAt(c.text, start-1) && !wordAt(c.text, end)
}

func wordAt(t string, i int) bool {
	if i < 0 || i >= len(t) {
		return false
	}
	b := t[i]
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_'
}

// ev accumulates evidence for one candidate.
type ev struct {
	logit    float64
	sig, con []classify.Signal
	checked  bool // a check digit or strong structural validation passed
	labelled bool // a field name or context term supports the class
	// selfEvident marks formats that identify themselves (an email address);
	// tokenFormat marks provider tokens with a fixed prefix and length.
	selfEvident, tokenFormat bool
	published                bool // the value matched a published test list
	state                    classify.State
}

func newEv(prior float64) *ev { return &ev{logit: prior} }

func (e *ev) pos(kind, detail string, w float64) {
	e.logit += w
	e.sig = append(e.sig, classify.Signal{Kind: kind, Detail: detail, Weight: w})
}

func (e *ev) neg(kind, detail string, w float64) {
	e.logit -= w
	e.con = append(e.con, classify.Signal{Kind: kind, Detail: detail, Weight: -w})
}

func (e *ev) setState(s classify.State) {
	if e.state == "" || e.state == classify.StateUnknown {
		e.state = s
	}
}

// fieldEv adds the column-name evidence for class. strict marks identifier
// classes for which look-alike columns and other identifier columns argue
// against the match.
func (c *ctx) fieldEv(e *ev, class string, strict bool) {
	f := c.field
	if f == nil || f.empty {
		return
	}
	if neg, ok := f.negFor(class); ok {
		e.neg("field_name", "field name "+neg+" is not a "+shortClass(class), wNegClassField)
		e.labelled = false
		return
	}
	if h, ok := f.get(class); ok {
		if h.strong {
			e.pos("field_name", "field name matches "+h.term, wFieldStrong)
		} else {
			e.pos("field_name", "field name suggests "+h.term, wFieldWeak)
		}
		e.labelled = true
		return
	}
	if !strict {
		return
	}
	if f.generic != "" {
		e.neg("field_name", "field name "+f.generic+" is a generic identifier or measure", wNegField)
	} else if f.other != "" {
		e.neg("field_name", "field name belongs to another class ("+f.other+")", wOtherField)
	}
}

func shortClass(c string) string {
	if i := strings.LastIndexByte(c, '.'); i >= 0 {
		return c[i+1:]
	}
	return c
}

// ctxEv adds context-term evidence around [start,end) for class.
func (c *ctx) ctxEv(e *ev, class string, start, end int) {
	if !c.hasHits() {
		return
	}
	hs := c.hitsOf(ctxSet(class))
	if len(hs) > 0 {
		n := 0
		lo, hi := start-contextWindow, end+contextWindow
		seen := ""
		for _, h := range hs {
			if h.End <= lo || h.Start >= hi || h.End > start && h.Start < end {
				continue
			}
			t := c.s.Lower[h.Start:h.End]
			if t == seen {
				continue
			}
			seen = t
			n++
			if n == 1 {
				e.pos("context_term", "context term \""+t+"\" near the value", wContext)
				e.labelled = true
			} else {
				e.pos("context_term", "a second context term near the value", wContextExtra)
				break
			}
		}
	}
	if h, ok := c.nearHit("neg.numeric", start, end, contextWindow); ok {
		e.neg("negative_term", "nearby term \""+c.s.Lower[h.Start:h.End]+"\" marks an order, version or reference number", wNegContext)
	}
	if h, ok := c.nearHit("test.marker", start, end, contextWindow); ok {
		e.neg("test_context", "nearby term \""+c.s.Lower[h.Start:h.End]+"\" marks sample data", wTestContext)
	}
}

// testFieldEv notes a column or container name that marks sample data.
func (c *ctx) testFieldEv(e *ev) {
	if c.field != nil && c.field.test {
		e.neg("test_context", "field or container name marks sample data", wTestField)
	}
}

// minEmit is the lowest confidence worth reporting for an ordinary candidate;
// the engine owns the real threshold and may keep lower findings for
// combinations.
const minEmit = 0.10

// report emits a match with the confidence the evidence supports. ceiling, when
// positive, is an absolute maximum for this detector.
func (c *ctx) report(emit func(classify.Match), class string, start, end int, e *ev, ceiling float64) {
	p := logistic(e.logit)
	switch {
	case e.labelled:
	case e.tokenFormat:
		if p > capTokenFormat {
			p = capTokenFormat
		}
	case e.checked:
		if p > capChecksumOnly {
			p = capChecksumOnly
		}
	case e.selfEvident:
		if p > capSelfEvident {
			p = capSelfEvident
		}
	default:
		if p > capUnlabelled {
			p = capUnlabelled
		}
	}
	if ceiling > 0 && p > ceiling {
		p = ceiling
	}
	if p > capMax {
		p = capMax
	}
	st := e.state
	if st == "" {
		st = classify.StateUnknown
	}
	if p < minEmit {
		// Values in a non-live state (published test values, labelled fillers,
		// masked, tokenised or anonymised values) are reported with a floor
		// confidence; anything else this weak is dropped.
		if st == classify.StateUnknown || st == classify.StateTest && !e.published && !e.labelled {
			return
		}
		p = max(p, 0.02)
	}
	emit(classify.Match{
		Class: class, Start: start, End: end, Confidence: p,
		Signals: e.sig, Contrary: e.con, State: st,
	})
}

// detector adapts a function to classify.Detector.
type detector struct {
	info classify.DetectorInfo
	run  func(c *ctx, emit func(classify.Match))
}

func (d *detector) Info() classify.DetectorInfo { return d.info }

func (d *detector) Find(in *classify.Input, emit func(classify.Match)) {
	// Column and key names are schema, not data; their findings belong to the
	// values below them.
	if in == nil || len(in.Text) == 0 || in.Kind == "header" {
		return
	}
	d.run(contextOf(in), emit)
}

func newDetector(id, kind, title, explain string, maxSpan int, classes []string, run func(*ctx, func(classify.Match))) *detector {
	return &detector{
		info: classify.DetectorInfo{
			ID: id, Classes: classes, Version: "1", Kind: kind, Title: title, Explain: explain, MaxSpan: maxSpan,
		},
		run: run,
	}
}

// wide returns the byte length of n characters when every digit may be a
// three-byte full-width form.
func wide(n int) int { return n * 3 }

// Builtin returns every built-in detector in a stable order.
func Builtin() []classify.Detector {
	var out []classify.Detector
	for _, f := range detectorLists {
		for _, d := range f() {
			out = append(out, d)
		}
	}
	return out
}

// detectorLists names the detector groups in the order Builtin returns them.
var detectorLists = []func() []*detector{
	contactDetectors, identityDetectors, govIDDetectors, financeDetectors,
	healthDetectors, secretDetectors, documentDetectors,
}
