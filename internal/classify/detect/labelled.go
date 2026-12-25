package detect

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/classify"
)

// labelSpec describes a class whose value has a loose form and is recognised
// by its label: a column name, or a term such as "MRN:" right before it.
type labelSpec struct {
	class, id, title, explain string
	prior                     float64
	value                     string // anchored at the start; the value must end at a boundary
	maxLen                    int    // longest value in characters
	needDigit                 bool
	validate                  func(v string) bool // optional extra structure check
	structure                 string              // name used in the signal when validate passes
	tests                     map[string]bool
	locales                   []string
	// bare, when set, lets a whole cell that has the layout and passes validate
	// stand without a label: a column of them is judged by its consistency. The
	// number is the prior; it is low enough that one such value alone is no
	// finding.
	bare float64
}

func labelledDetector(sp labelSpec) *detector {
	re := regexp.MustCompile("(?i)^(?:" + sp.value + ")")
	return newDetector(sp.id, "context", sp.title, sp.explain, wide(sp.maxLen)+8, []string{sp.class}, func(c *ctx, emit func(classify.Match)) {
		try := func(start int) {
			end := start + sp.maxLen*3 + 2
			if end > len(c.text) {
				end = len(c.text)
			}
			loc := re.FindStringIndex(c.text[start:end])
			if loc == nil {
				return
			}
			vs, ve := start, start+loc[1]
			if wordAt(c.text, ve) {
				return
			}
			val := c.text[vs:ve]
			if sp.needDigit && !strings.ContainsAny(val, "0123456789") {
				return
			}
			e := newEv(sp.prior)
			c.fieldEv(e, sp.class, true)
			c.ctxEv(e, sp.class, vs, ve)
			if !e.labelled {
				return
			}
			if sp.class == "payment.expiry" && !c.field.hasClass(sp.class) && strings.Contains(c.s.Lower[max(0, vs-16):vs], "valid ") && !c.near(ctxSet("payment.pan"), vs, ve) && !c.near("card.brand", vs, ve) {
				return // "valid until 07/2027" of an offer, a pass or a licence is no card expiry
			}
			if sp.validate != nil {
				if sp.validate(val) {
					e.pos("structure", sp.structure, wStructure)
					e.checked = false
				} else {
					e.neg("structure", "value does not follow the "+shortClass(sp.class)+" layout", wChecksumFail)
				}
			}
			compact := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(val))
			c.testValueEv(e, compact, sp.tests)
			c.testFieldEv(e)
			c.stateContext(e, vs, ve)
			c.report(emit, sp.class, vs, ve, e, 0)
		}
		for _, v := range c.valueSpans(sp.class) {
			try(v.a)
		}
		if sp.bare != 0 && sp.validate != nil && (c.in.Kind == "cell" || c.in.Kind == "field") {
			a, b := c.trimmed()
			if val := c.text[a:b]; b > a && b-a <= sp.maxLen && strings.ToUpper(val) == val && sp.validate(val) && re.FindString(val) == val && (!sp.needDigit || strings.ContainsAny(val, "0123456789")) && !c.field.hasClass(sp.class) {
				e := newEv(sp.bare)
				e.pos("structure", sp.structure, wStructure)
				c.testValueEv(e, val, sp.tests)
				c.testFieldEv(e)
				c.report(emit, sp.class, a, b, e, 0)
			}
		}
		if !c.hasHits() {
			return
		}
		for _, h := range c.hitsOf(ctxSet(sp.class)) {
			p := c.skipLabelTail(h.End)
			if p >= len(c.text) || p == h.End && wordAt(c.text, h.End) {
				continue
			}
			try(p)
		}
	})
}

var fillerWords = []string{"number", "numero", "nummer", "num", "no.", "no", "nr.", "nr", "n°", "id", "is", "was", "ist", "est", "es", "è", "é", "e", "sind", "sont", "son", "sono", "são", "zijn", "är", "jest", "of", "für", "pour", "para", "per", "voor", "för", "dla"}

// fillerWordAt returns the length of a filler word at p followed by a
// separator, or 0.
func fillerWordAt(l string, p int) int {
	for _, w := range fillerWords {
		if strings.HasPrefix(l[p:], w) {
			n := p + len(w)
			if n < len(l) && (l[n] == ' ' || l[n] == ':' || l[n] == '#' || l[n] == '.') {
				return len(w)
			}
		}
	}
	return 0
}

// skipLabelTail steps over the separators and filler words between a label and
// its value: spaces, colons, equals signs, quotes, "is", "est", "は", and the
// full-width punctuation of Chinese and Japanese text.
func (c *ctx) skipLabelTail(p int) int {
	start := p
	for p < len(c.text) && p-start < 28 {
		ch := c.text[p]
		if ch == ' ' || ch == ':' || ch == '#' || ch == '=' || ch == '.' || ch == '"' || ch == '\'' || ch == '\t' || ch == '-' && p+1 < len(c.text) && c.text[p+1] == ' ' {
			p++
			continue
		}
		if ch >= 0x80 {
			if r, w := utf8.DecodeRuneInString(c.text[p:]); strings.ContainsRune("：、「『“（(は为是が", r) || r >= 0x2000 && r < 0x3000 {
				p += w
				continue
			}
		}
		if w := fillerWordAt(c.s.Lower, p); w > 0 {
			p += w
			continue
		}
		break
	}
	return p
}
