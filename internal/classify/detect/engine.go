package detect

import (
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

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
			// A trailing '*' lets the term be the stem of a longer word, for
			// the inflected forms of languages that decline their nouns.
			stem := strings.HasSuffix(t, "*")
			t = strings.TrimSuffix(t, "*")
			if t == "" {
				continue
			}
			if !suffix && isWordASCII(t[0]) {
				flags |= classify.WordStart
			}
			if !stem && isWordASCII(t[len(t)-1]) {
				flags |= classify.WordEnd
			}
			add(setName, t, flags)
		}
	}
	for _, l := range lexicon {
		addTerms("ctx:"+l.class, l.ctx)
	}
	for _, td := range slices.Concat(termDefs, docTermDefs, docExtraDefs, genreTermDefs(), attrTermDefs, []termDef{personTermDef, negNumericExtra, negGeoTerm, negPremisesTerm, healthLabelTerm, orgContactTerm, ownContactTerm, placeTerm, publishedAccountTerm, ownResidenceTerm}) {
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

// ctx is the per-input analysis shared by all detectors.
type ctx struct {
	in    *classify.Input
	s     *classify.Scan
	text  string
	field *fieldInfo
	ix    *index

	cc       *candCache
	ids      *[]idCand
	pr       *[]pair
	memo     map[string][]classify.Match
	recs     *[]nameDateRec
	hitsDone bool
	hits     []classify.Hit
	sets     []setHits
	gen      *genreInfo
	net      *netInfo
	byID     map[setID]int
	setIdx   map[string]int // built when an input hits more than manySets sets
}

func contextOf(in *classify.Input) *ctx {
	s := in.Scan()
	if c, ok := s.Ext.(*ctx); ok && c.in == in && c.text == in.Text {
		return c // every detector of one input shares the analysis
	}
	if c, ok := s.Ext.(*ctx); ok && c.in.Field == in.Field && c.in.Container == in.Container && c.in.Kind == in.Kind {
		return c
	}
	ix := idx()
	c := &ctx{in: in, s: s, text: in.Text, ix: ix, field: ix.fields.lookup(in.Field, in.Container)}
	s.Ext = c
	return c
}

// setHits is the hits of one named set within the input.
type setHits struct {
	id   setID
	name string
	hits []classify.Hit
}

// manySets is the number of distinct sets in one input above which lookups go
// through a map: a short cell hits a handful of sets and a linear scan over
// their names beats hashing the name, a long text may hit dozens.
const manySets = 12

func (c *ctx) bucket(id setID) []classify.Hit {
	if !c.hitsDone {
		c.hitsDone = true
		c.hits = c.s.Hits(c.ix.matcher)
		for _, h := range c.hits {
			for _, sid := range c.ix.patSets[h.Pat] {
				i := -1
				if len(c.sets) > manySets {
					if idx, ok := c.byID[sid]; ok {
						i = idx
					}
				} else {
					for k := range c.sets {
						if c.sets[k].id == sid {
							i = k
							break
						}
					}
				}
				if i < 0 {
					i = len(c.sets)
					c.sets = append(c.sets, setHits{id: sid, name: c.ix.names[sid]})
					if i == manySets {
						c.byID = make(map[setID]int, 2*manySets)
						for k := range c.sets {
							c.byID[c.sets[k].id] = k
						}
					} else if i > manySets {
						c.byID[sid] = i
					}
				}
				c.sets[i].hits = append(c.sets[i].hits, h)
			}
		}
	}
	for i := range c.sets {
		if c.sets[i].id == id {
			return c.sets[i].hits
		}
	}
	return nil
}

// hitsOf returns the hits of a named set ordered by end offset.
func (c *ctx) hitsOf(name string) []classify.Hit {
	if !c.hasHits() {
		return nil
	}
	if len(c.sets) <= manySets {
		for i := range c.sets {
			if c.sets[i].name == name {
				return c.sets[i].hits
			}
		}
		return nil
	}
	if c.setIdx == nil {
		c.setIdx = make(map[string]int, len(c.sets))
		for i := range c.sets {
			c.setIdx[c.sets[i].name] = i
		}
	}
	if i, ok := c.setIdx[name]; ok {
		return c.sets[i].hits
	}
	return nil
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
func (c *ctx) nearHit(name string, start, end int) (classify.Hit, bool) {
	hs := c.hitsOf(name)
	if len(hs) == 0 {
		return classify.Hit{}, false
	}
	lo, hi := start-contextWindow, end+contextWindow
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
	_, ok := c.nearHit(name, start, end)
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
	adjacent                 bool // a positive label directly precedes the value
	state                    classify.State
	// organisation and untied give the reason why a contact point is not
	// taken to be a person's.
	organisation string
	untied       bool
}

// whose records that a contact point is an organisation's, for the reason
// given, or, without one, that nothing ties it to anybody.
func (c *ctx) whose(e *ev, org string, start, end int, long bool) {
	switch {
	case org != "":
		e.organisation = org
	case long && c.organisationContact(start, end):
		e.organisation = "the text gives it to an organisation or a place"
	case long && c.in.Field == "" && len(c.text) > documentSize && !c.addressAttributed(start, end):
		e.untied = true
	}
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

// test records that the value is sample data. The state says so; the
// confidence stays where the other evidence puts it, because a documented test
// card is still a card number and policy decides what to do with test data.
func (e *ev) test(kind, detail string) {
	e.sig = append(e.sig, classify.Signal{Kind: kind, Detail: detail, Weight: 0})
	e.setState(classify.StateTest)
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
	c.fieldEvInfo(e, class, strict, c.field)
}

func shortClass(c string) string {
	if i := strings.LastIndexByte(c, '.'); i >= 0 {
		return c[i+1:]
	}
	return c
}

// ctxEv adds context-term evidence around [start,end) for class.
func (c *ctx) ctxEv(e *ev, class string, start, end int) {
	c.pairEv(e, class, start)
	if f := c.fieldAt(start); f != nil {
		if _, neg := f.negFor(class); neg {
			return // the column name says this is something else
		}
	}
	if strictClass[class] && c.aloneOnLine(start, end) {
		e.pos("structure", "the value stands alone on its line", wAlone)
	}
	if !c.hasHits() {
		return
	}
	hs := c.hitsOf(ctxSet(class))
	if e.labelled && c.field != nil && c.fieldAt(start) == c.field {
		// The column names the class and the text beside the value does too.
		// Two labels never count for less than the one in the text alone.
		if h, ok := c.nearHit(ctxSet(class), start, end); ok {
			e.pos("context_term", "context term \""+c.s.Lower[h.Start:h.End]+"\" near the value confirms the column name", wContextExtra)
			c.adjacentEv(e, c.closestBefore(ctxSet(class), start, h), start)
		}
	}
	if len(hs) > 0 && !e.labelled {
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
				c.adjacentEv(e, c.closestBefore(ctxSet(class), start, h), start)
			} else {
				e.pos("context_term", "a second context term near the value", wContextExtra)
				break
			}
		}
	}
	if class == "payment.pan" && e.labelled && c.otherIDLabelAdjacent(class, start) {
		e.neg("context_term", "the label directly before the number names an identity document, not a card", 4.0)
	}
	if !e.labelled && c.otherIDLabel(class, start, end) {
		e.neg("context_term", "the nearby label names a different identifier", wOtherLabel)
	} else if !e.labelled {
		for _, set := range genericContext(class) {
			if h, ok := c.nearHit(set, start, end); ok {
				e.pos("context_term", "context term \""+c.s.Lower[h.Start:h.End]+"\" names this kind of identifier", wContextGeneric)
				e.labelled = true
				c.adjacentEv(e, c.closestBefore(set, start, h), start)
				break
			}
		}
	}
	if h, ok := c.nearHit("neg.numeric", start, end); ok && strictClass[class] && class != "network.private_ip" && class != "personal.ip_address" && !e.adjacent && !disableNeg && c.standaloneWord(h) && c.sameLine(h.Start, h.End, start, end) {
		e.neg("negative_term", "nearby term \""+c.s.Lower[h.Start:h.End]+"\" marks an order, version or reference number", wNegContext)
	}
	if class == "personal.geolocation" {
		if h, ok := c.nearHit("neg.geo", start, end); ok && c.sameLine(h.Start, h.End, start, end) {
			e.neg("negative_term", "nearby term \""+c.s.Lower[h.Start:h.End]+"\" says these are coordinates of a facility", 4.8)
		}
	}
	if class == "personal.address" || class == "personal.phone" {
		if h, ok := c.nearHit("neg.premises", start, end); ok && (c.sameLine(h.Start, h.End, start, end) || !c.personEvidence(start, end)) {
			e.organisation = "nearby term \"" + c.s.Lower[h.Start:h.End] + "\" says this is where a business can be found"
		}
	}
	if h, ok := c.nearHit("test.marker", start, end); ok && c.standaloneWord(h) && c.sameLine(h.Start, h.End, start, end) {
		e.test("test_context", "nearby term \""+c.s.Lower[h.Start:h.End]+"\" marks sample data")
	}
}

// testFieldEv notes a column or container name that marks sample data.
func (c *ctx) testFieldEv(e *ev) {
	if c.field != nil && c.field.test {
		e.test("test_context", "field or container name marks sample data")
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
	switch {
	// An organisation's line is unattributed even in a range reserved for
	// fiction: that it is nobody's says more than that it is invented.
	case e.organisation != "" && (e.state == "" || e.state == classify.StateUnknown || e.state == classify.StateTest):
		e.state = classify.StateUnattributed
		e.con = append(e.con, classify.Signal{Kind: classify.SignalOrganisation, Detail: e.organisation})
	case e.untied && e.state == classify.StateTest:
		// Invented and tied to nobody: not one of the values that make a list.
		e.state = classify.StateUnattributed
		e.con = append(e.con, classify.Signal{Kind: classify.SignalOrganisation, Detail: "a reserved value that nothing ties to a person"})
	case e.state != "" && e.state != classify.StateUnknown:
	case e.untied:
		e.state = classify.StateUnattributed
		e.con = append(e.con, classify.Signal{Kind: classify.SignalUntied, Detail: "nothing in the text ties it to a person"})
	}
	st := e.state
	if st == "" {
		st = classify.StateUnknown
	}
	if st == classify.StateTest && p > capTestValue && fixtureClass(class) && e.sampleValue(class) {
		// A published test value or a value in a fixture is known not to be
		// live. It stays visible as a weak possibility, below the finding floor.
		p = capTestValue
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

// capTestValue keeps documented test values and fixture values below the
// default floor of a finding; the engine still counts them as possible.
const capTestValue = 0.45

// fixtureClass lists the classes whose published test values are not findings:
// card and account numbers, secrets and the SSN. Other classes keep their
// confidence in the test state; a passport specimen is still a passport.
func fixtureClass(class string) bool {
	return strings.HasPrefix(class, "payment.") || class == "personal.email" || class == "personal.name" || strings.HasPrefix(class, "financial.") || strings.HasPrefix(class, "credential.") || class == "personal.gov_id.us_ssn"
}

// sampleValue reports that the test state rests on the value itself (a
// published test number, a filler) or on a fixture name, not only on a word
// such as "test" somewhere near the value.
func (e *ev) sampleValue(_ string) bool {
	for _, s := range e.sig {
		// A published test number alone does not make a fixture: a card in a
		// payment file may be a test card and still be data to protect. The
		// name of the file, table or key must say so too.
		if s.Kind == "test_context" && strings.HasPrefix(s.Detail, "field or container name") {
			return true
		}
	}
	return false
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
			ID: id, Classes: classes, Version: "3", Kind: kind, Title: title, Explain: explain, MaxSpan: maxSpan,
		},
		run: run,
	}
}

// withChance states how often an unrelated number of the same length passes.
func (d *detector) withChance(p float64) *detector {
	d.info.Chance = p
	return d
}

// wide returns the byte length of n characters when every digit may be a
// three-byte full-width form.
func wide(n int) int { return n * 3 }

// Builtin returns every built-in detector in a stable order.
func Builtin() []classify.Detector {
	var out []classify.Detector
	for _, d := range allDetectors() {
		out = append(out, d)
	}
	return out
}

func allDetectors() []*detector {
	var out []*detector
	for _, f := range detectorLists {
		out = append(out, f()...)
	}
	return out
}

// detectorLists names the detector groups in the order Builtin returns them.
var detectorLists = []func() []*detector{
	contactDetectors, identityDetectors, govIDDetectors, financeDetectors,
	healthDetectors, secretDetectors, documentDetectors, employeeCodeDetectors, attrDetectors, bundleDetectors,
}

// genericContext lists the shared label sets that also speak for a class: an
// "ID number" label fits every national ID, a "tax number" label every tax ID.
func genericContext(class string) []string {
	switch class {
	case "personal.gov_id.us_ssn", "personal.gov_id.us_itin", "personal.gov_id.us_ein", "personal.gov_id.de_tax_id", "personal.gov_id.in_pan",
		"personal.gov_id.it_cf", "personal.gov_id.br_cpf", "personal.gov_id.br_cnpj", "personal.gov_id.es_dni", "personal.gov_id.ca_sin",
		"personal.gov_id.au_tfn", "personal.gov_id.nl_bsn", "personal.gov_id.pl_pesel", "personal.gov_id.se_personnummer":
		return []string{"ctx.taxid", "ctx.govid"}
	}
	if strings.HasPrefix(class, "personal.gov_id.") {
		return []string{"ctx.govid"}
	}
	return nil
}

// adjacentEv adds evidence when the label hit h ends right before the value
// at start, separated only by punctuation, brackets, quotes and filler words
// ("SSN: 123...", "numero is 123...", "ssn=123").
func (c *ctx) adjacentEv(e *ev, h classify.Hit, start int) {
	if h.End > start || start-h.End > 16 {
		return
	}
	t := c.text
	p := h.End
	for p < start {
		ch := t[p]
		if ch == ' ' || ch == ':' || ch == '=' || ch == '#' || ch == '"' || ch == '\'' || ch == '.' || ch == '-' || ch == '\t' || ch == '(' || ch == '[' || ch == '>' {
			p++
			continue
		}
		if r, w := utf8.DecodeRuneInString(t[p:]); r >= 0x80 && !isCJKRune(r) && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			p += w // full-width colon, corner brackets, quotes
			continue
		}
		if r, w := utf8.DecodeRuneInString(t[p:]); isCJKRune(r) && p+w <= start && (r == 'は' || r == 'が' || r == 'の' || r == '为' || r == '是') {
			p += w // "番号は", "号码是"
			continue
		}
		if w := fillerWordAt(c.s.Lower, p); w > 0 {
			p += w
			continue
		}
		return
	}
	e.adjacent = true
	e.pos("context_term", "the label directly precedes the value", wLabelAdjacent)
}

// aloneOnLine reports whether the value is all that its line holds, apart from
// a list bullet, a chat speaker prefix and closing punctuation.
func (c *ctx) aloneOnLine(start, end int) bool {
	t := c.text
	if p := c.pairContaining(start); p != nil && p.vs == start && p.ve == end && messageKey(p.key) {
		return true // the whole text of a log message or note field
	}
	ls, le := c.lineOf(start)
	a, b := trimSpan(t, ls, le)
	if start < a || end > b {
		return false
	}
	pre := t[a:start]
	post := t[end:b]
	pre = strings.TrimLeft(pre, " \t-*\u2022>\"'([")
	if strings.HasPrefix(pre, "[") || pre != "" && len(pre) <= 40 && strings.HasSuffix(strings.TrimRight(pre, " "), ":") && strings.Count(pre, " ") <= 2 {
		// "[10:02] Customer: " and "Name: " prefixes are labels, not company.
		if strings.Contains(pre, ":") && strings.Count(pre, ":") >= 1 && len(strings.TrimSpace(pre[strings.LastIndex(pre, ":")+1:])) == 0 && !strings.Contains(pre, "[") {
			return false
		}
		if i := strings.Index(pre, "] "); i >= 0 {
			pre = pre[i+2:]
			if j := strings.Index(pre, ": "); j >= 0 && j < 24 {
				pre = pre[j+2:]
			}
		}
	}
	if k := strings.Index(pre, ". "); k >= 0 && k <= 3 && isDigits(pre[:k]) {
		pre = pre[k+2:]
	}
	pre = strings.Trim(pre, " \t\"'([")
	post = strings.Trim(post, " \t.,;\"')]。、，")
	return pre == "" && post == ""
}

// cachedRun lets several detectors share the matches of another, so that the
// identity bundle detector can read the names and birth dates found in a
// line without running those detectors twice.
func cachedRun(key string, run func(*ctx, func(classify.Match))) func(*ctx, func(classify.Match)) {
	return func(c *ctx, emit func(classify.Match)) {
		for _, m := range c.cached(key, run) {
			emit(m)
		}
	}
}

func (c *ctx) cached(key string, run func(*ctx, func(classify.Match))) []classify.Match {
	if m, ok := c.memo[key]; ok {
		return m
	}
	if c.memo == nil {
		c.memo = map[string][]classify.Match{}
	}
	var out []classify.Match
	run(c, func(m classify.Match) { out = append(out, m) })
	c.memo[key] = out
	return out
}

func employeeCodeDetectors() []*detector { return []*detector{employeeCodeDetector()} }

func bundleDetectors() []*detector { return []*detector{bundleDetector()} }

// sameLine reports whether no line break separates the two spans.
func (c *ctx) sameLine(a1, a2, b1, b2 int) bool {
	lo, hi := min(a1, b1), max(a2, b2)
	return !strings.Contains(c.text[lo:hi], "\n")
}

// govCtxSets lists the context-term sets of the identity and tax classes.
var govCtxSets = sync.OnceValue(func() []string {
	var out []string
	for _, l := range lexicon {
		if strings.HasPrefix(l.class, "personal.gov_id.") && l.ctx != "" {
			out = append(out, ctxSet(l.class))
		}
	}
	return out
})

// otherIDLabel reports whether a term that names another identity or tax
// class stands near the value on the same line ("tax file number" next to a
// number that happens to pass the BSN test).
func (c *ctx) otherIDLabel(class string, start, end int) bool {
	if !strings.HasPrefix(class, "personal.gov_id.") && class != "payment.pan" || !c.hasHits() {
		return false // a card-shaped number next to "identity card number" is that number
	}
	own := ctxSet(class)
	sets := govCtxSets()
	if class == "payment.pan" {
		sets = append(slices.Clone(sets), "ctx.govid", "ctx.taxid")
	}
	for _, set := range sets {
		if set == own {
			continue
		}
		for _, h := range c.hitsOf(set) {
			if h.End <= start-contextWindow || h.Start >= end+contextWindow || !c.sameLine(h.Start, h.End, start, end) || class != "payment.pan" && c.genericPattern(h.Pat) {
				continue
			}
			return true
		}
	}
	return false
}

// otherIDLabelAdjacent reports whether a label of an identity document, tax
// number or generic identifier ends right before the value ("identity card
// number 4108..."), which names the number even when "card" also appears.
func (c *ctx) otherIDLabelAdjacent(class string, start int) bool {
	if !c.hasHits() {
		return false
	}
	own := ctxSet(class)
	for _, set := range append(slices.Clone(govCtxSets()), "ctx.govid", "ctx.taxid") {
		if set == own {
			continue
		}
		for _, h := range c.hitsOf(set) {
			if h.End <= start && start-h.End <= 14 && !strings.ContainsAny(c.text[h.End:start], "0123456789,;") && c.sameLine(h.Start, h.End, start, start) {
				return true
			}
		}
	}
	return false
}

// genericPattern reports whether a pattern also belongs to a shared label set
// ("ID number", "tax number"), so that it does not name one class.
func (c *ctx) genericPattern(pat int) bool {
	for _, id := range c.ix.patSets[pat] {
		if n := c.ix.names[id]; n == "ctx.govid" || n == "ctx.taxid" {
			return true
		}
	}
	return false
}

// closestBefore returns the hit of the set that ends nearest before start,
// falling back to def. A longer label ("納税者番号") is the one that touches
// the value even when a shorter one ("納税者") also matched.
func (c *ctx) closestBefore(set string, start int, def classify.Hit) classify.Hit {
	best := def
	for _, h := range c.hitsOf(set) {
		if h.End <= start && start-h.End <= 16 && (best.End > start || h.End > best.End) {
			best = h
		}
	}
	return best
}

// disableNeg is a diagnostic switch used by tests that measure how many values
// the contrary context terms cost.
var disableNeg = false

// standaloneWord reports whether a contrary term stands as a word of its own in
// prose. A term inside an email address, host name, URL, path or identifier
// ("leak.example", "/orders/v1", "test_case", "build-3") is not evidence about
// the value.
func (c *ctx) standaloneWord(h classify.Hit) bool {
	t := c.text
	if h.Start > 0 && strings.IndexByte(".@/\\-_:=#%&?~", t[h.Start-1]) >= 0 {
		return false
	}
	if h.End < len(t) {
		switch ch := t[h.End]; {
		case strings.IndexByte("@/\\_~#%&?", ch) >= 0, ch == '-' && h.End+1 < len(t) && isAlnum(t[h.End+1]), ch == '.' && h.End+1 < len(t) && isAlnum(t[h.End+1]), ch == ':' && h.End+1 < len(t) && t[h.End+1] == '/':
			return false
		}
	}
	return true
}
