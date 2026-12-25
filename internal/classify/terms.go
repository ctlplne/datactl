package classify

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ContextWeight is evidence that a nearby word gives for or against a term.
type ContextWeight struct {
	Word   string  `json:"word"`
	Weight float64 `json:"weight"`
}

// TermDefinition describes a customer term, such as a project code name, that
// is sensitive only in some contexts.
type TermDefinition struct {
	Terms []string `json:"terms"`
	// CaseSensitive matches the term exactly as written, which separates the
	// code name "Bluefin" from the fish "bluefin" when people write it so.
	CaseSensitive bool `json:"case_sensitive,omitempty"`
	// Context words near the term raise or lower the confidence. Weights are
	// log-odds; the console shows and lets people edit them.
	Context []ContextWeight `json:"context,omitempty"`
	// Bias is the log-odds of a mention without any context word.
	Bias float64 `json:"bias"`
}

// DefaultTermBias keeps a bare mention below the finding threshold.
const DefaultTermBias = -0.6

const (
	termWindow   = 300 // characters on each side
	maxTerms     = 200
	maxContext   = 200
	maxTermBytes = 200
)

// Validate checks a definition before it is stored.
func (d TermDefinition) Validate() error {
	if len(d.Terms) == 0 || len(d.Terms) > maxTerms {
		return fmt.Errorf("give between 1 and %d terms", maxTerms)
	}
	for _, t := range d.Terms {
		if utf8.RuneCountInString(strings.TrimSpace(t)) < 3 || len(t) > maxTermBytes || !utf8.ValidString(t) {
			return fmt.Errorf("each term needs 3 characters or more and at most %d bytes", maxTermBytes)
		}
	}
	if len(d.Context) > maxContext {
		return fmt.Errorf("at most %d context words", maxContext)
	}
	for _, c := range d.Context {
		if strings.TrimSpace(c.Word) == "" || math.Abs(c.Weight) > 5 || math.IsNaN(c.Weight) {
			return fmt.Errorf("context word %q needs a weight between -5 and 5", c.Word)
		}
	}
	return nil
}

type termDetector struct {
	class, id, version string
	def                TermDefinition
	terms              []string
	context            map[string]float64
	maxSpan            int
}

// NewTermDetector builds a detector for a customer class.
func NewTermDetector(ruleID, version, class string, def TermDefinition) (Detector, error) {
	if err := def.Validate(); err != nil {
		return nil, err
	}
	d := &termDetector{class: class, id: "term/" + ruleID, version: version, def: def, context: map[string]float64{}}
	for _, t := range def.Terms {
		t = strings.Join(strings.Fields(t), " ")
		if !def.CaseSensitive {
			t = strings.ToLower(t)
		}
		d.terms = append(d.terms, t)
		d.maxSpan = max(d.maxSpan, 2*len(t)+16) // room for wider spacing in the text
	}
	slices.SortFunc(d.terms, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	for _, c := range def.Context {
		d.context[strings.ToLower(strings.TrimSpace(c.Word))] += c.Weight
	}
	return d, nil
}

func (d *termDetector) Info() DetectorInfo {
	return DetectorInfo{ID: d.id, Classes: []string{d.class}, Version: d.version, Kind: "context", Title: "Customer term",
		Explain: "Finds a term your organisation defined and weighs the words around it.", MaxSpan: d.maxSpan}
}

func (d *termDetector) Find(in *Input, emit func(Match)) {
	text := in.Text
	folded := text
	if !d.def.CaseSensitive {
		folded = strings.ToLower(text)
		if len(folded) != len(text) {
			// Lower-casing changed byte lengths for some script; fold per rune
			// so that offsets keep pointing into the original.
			folded = foldSameLength(text)
		}
	}
	pos := 0
	for pos < len(folded) {
		start, end := -1, -1
		for _, t := range d.terms {
			if s, e := findTerm(folded[pos:], t); s >= 0 && (start < 0 || s < start) {
				start, end = s, e
			}
		}
		if start < 0 {
			return
		}
		start, end = pos+start, pos+end
		d.score(in, start, end, emit)
		pos = end
	}
}

func (d *termDetector) score(in *Input, start, end int, emit func(Match)) {
	lo, hi := start, end
	for n := 0; lo > 0 && n < termWindow; n++ {
		_, w := utf8.DecodeLastRuneInString(in.Text[:lo])
		lo -= w
	}
	for n := 0; hi < len(in.Text) && n < termWindow; n++ {
		_, w := utf8.DecodeRuneInString(in.Text[hi:])
		hi += w
	}
	l := d.def.Bias
	signals := []Signal{{Kind: "term", Detail: "matches a term your organisation defined", Weight: d.def.Bias}}
	var contrary []Signal
	seen := map[string]bool{}
	note := func(words string) {
		for w := range strings.FieldsFuncSeq(strings.ToLower(words), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
			weight, ok := d.context[w]
			if !ok || seen[w] {
				continue
			}
			seen[w] = true
			l += weight
			s := Signal{Kind: "context_term", Detail: "near the word " + quoteWord(w), Weight: weight}
			if weight < 0 {
				contrary = append(contrary, s)
			} else {
				signals = append(signals, s)
			}
		}
	}
	note(in.Text[lo:start])
	note(in.Text[end:hi])
	note(strings.NewReplacer("_", " ", ".", " ", "-", " ").Replace(in.Container + " " + in.Field))
	emit(Match{Class: d.class, Start: start, End: end, Confidence: sigmoid(l), Signals: signals, Contrary: contrary, State: StateUnknown})
}

// quoteWord names a context word. Context words come from the customer's own
// definition, so showing them reveals nothing new.
func quoteWord(w string) string { return "\"" + w + "\"" }

// findTerm locates a term on word boundaries and accepts any run of white
// space where the term has a space.
func findTerm(text, term string) (int, int) {
	first, rest, spaced := strings.Cut(term, " ")
	off := 0
	for {
		i := strings.Index(text[off:], first)
		if i < 0 {
			return -1, -1
		}
		start := off + i
		end := start + len(first)
		ok := boundary(text, start, true)
		if ok && spaced {
			end = matchRest(text, end, rest)
			ok = end > 0
		}
		if ok && boundary(text, end, false) {
			return start, end
		}
		_, w := utf8.DecodeRuneInString(text[start:])
		off = start + max(w, 1)
	}
}

func matchRest(text string, at int, rest string) int {
	for _, part := range strings.Split(rest, " ") {
		n := 0
		for at+n < len(text) && (text[at+n] == ' ' || text[at+n] == '\t' || text[at+n] == '\n' || text[at+n] == '\r' || text[at+n] == '-') {
			n++
		}
		if n == 0 || n > 8 || !strings.HasPrefix(text[at+n:], part) {
			return -1
		}
		at += n + len(part)
	}
	return at
}

func boundary(text string, at int, before bool) bool {
	var r rune
	if before {
		if at == 0 {
			return true
		}
		r, _ = utf8.DecodeLastRuneInString(text[:at])
	} else {
		if at >= len(text) {
			return true
		}
		r, _ = utf8.DecodeRuneInString(text[at:])
	}
	return !unicode.IsLetter(r) && !unicode.IsDigit(r)
}

func foldSameLength(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		l := unicode.ToLower(r)
		if utf8.RuneLen(l) == utf8.RuneLen(r) {
			b.WriteRune(l)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

var stopWords = func() map[string]bool {
	m := map[string]bool{}
	for w := range strings.FieldsSeq(`a an and are as at be been by for from had has have he her his i if in into is it its me my no not of on or our she so that the their them there they this to up was we were what when which who will with you your
der die das und ist im in den dem ein eine zu mit auf für von nicht les des une dans pour que qui sur avec est el la los las una con por para como il lo gli di da per che non een het van en op te`) {
		m[w] = true
	}
	return m
}()

// LearnContext proposes context weights from example passages in which the term
// is sensitive and passages in which it is not. The result is a readable list
// that a person can edit, not an opaque model.
func LearnContext(terms, positive, negative []string) []ContextWeight {
	own := map[string]bool{}
	for _, t := range terms {
		for w := range strings.FieldsSeq(strings.ToLower(t)) {
			own[w] = true
		}
	}
	count := func(examples []string) (map[string]int, int) {
		n := map[string]int{}
		for _, ex := range examples {
			seen := map[string]bool{}
			for w := range strings.FieldsFuncSeq(strings.ToLower(ex), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
				if utf8.RuneCountInString(w) < 3 || stopWords[w] || own[w] || seen[w] || isNumber(w) {
					continue
				}
				seen[w] = true
				n[w]++
			}
		}
		return n, len(examples)
	}
	pos, np := count(positive)
	neg, nn := count(negative)
	words := map[string]bool{}
	for w := range pos {
		words[w] = true
	}
	for w := range neg {
		words[w] = true
	}
	var out []ContextWeight
	for w := range words {
		weight := math.Log((float64(pos[w])+0.5)/(float64(np)+1)) - math.Log((float64(neg[w])+0.5)/(float64(nn)+1))
		weight = min(max(weight, -2.5), 2.5)
		if math.Abs(weight) < 0.7 {
			continue
		}
		out = append(out, ContextWeight{Word: w, Weight: math.Round(weight*100) / 100})
	}
	slices.SortFunc(out, func(a, b ContextWeight) int {
		if c := cmp.Compare(math.Abs(b.Weight), math.Abs(a.Weight)); c != 0 {
			return c
		}
		return cmp.Compare(a.Word, b.Word)
	})
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

func isNumber(w string) bool {
	return strings.IndexFunc(w, func(r rune) bool { return !unicode.IsDigit(r) }) < 0
}

// Membership tests whether a normalised value belongs to a protected set
// without revealing the set.
type Membership interface {
	Contains(normalised string) bool
	MaxLength() int
}

type exactDetector struct {
	class, id, version string
	set                Membership
}

// NewExactDetector finds values from a customer list, such as badge numbers,
// by keyed hash.
func NewExactDetector(ruleID, version, class string, set Membership) Detector {
	return &exactDetector{class: class, id: "exact/" + ruleID, version: version, set: set}
}

func (d *exactDetector) Info() DetectorInfo {
	return DetectorInfo{ID: d.id, Classes: []string{d.class}, Version: d.version, Kind: "exact", Title: "Customer value list",
		Explain: "Matches values from a list your organisation supplied. The list is stored only as keyed hashes.", MaxSpan: d.set.MaxLength()*2 + 8}
}

// NormalizeExact folds case and drops separators so that "AB-12 34" and
// "ab1234" compare equal.
func NormalizeExact(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

func (d *exactDetector) Find(in *Input, emit func(Match)) {
	text := in.Text
	limit := d.set.MaxLength()
	start := -1
	flush := func(end int) {
		if start < 0 {
			return
		}
		tok := text[start:end]
		if n := NormalizeExact(tok); len(n) >= 4 && len(n) <= limit && d.set.Contains(n) {
			emit(Match{Class: d.class, Start: start, End: end, Confidence: 0.98, Signals: []Signal{{Kind: "exact", Detail: "matches a value from your list", Weight: 4}}, State: StateProduction})
		}
		start = -1
	}
	for i, r := range text {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' && start >= 0 || r == '/' && start >= 0 {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
	}
	flush(len(text))
}
