package detect

import (
	"regexp"
	"strings"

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
}

func labelledDetector(sp labelSpec) *detector {
	re := regexp.MustCompile("(?i)^(?:" + sp.value + ")")
	return newDetector(sp.id, "context", sp.title, sp.explain, wide(sp.maxLen)+8, []string{sp.class}, func(c *ctx, emit func(classify.Match)) {
		try := func(start int, adjacent bool) {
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
			if adjacent {
				e.pos("context_term", "the label directly precedes the value", wLabelAdjacent)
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
		if c.isRecordValue() {
			if h, ok := c.field.get(sp.class); ok && h.strong {
				a, b := c.trimmed()
				if a < b {
					try(a, false)
				}
				return
			}
		}
		if !c.hasHits() {
			return
		}
		for _, h := range c.hitsOf(ctxSet(sp.class)) {
			p := h.End
			skipped := 0
			// Step over separators and filler words between label and value.
			for p < len(c.text) && skipped < 24 {
				ch := c.text[p]
				if ch == ' ' || ch == ':' || ch == '#' || ch == '=' || ch == '.' || ch == '"' || ch == '\'' || ch == '\t' || ch == '-' && p+1 < len(c.text) && c.text[p+1] == ' ' {
					p++
					skipped++
					continue
				}
				if w := fillerWordAt(c.s.Lower, p); w > 0 {
					p += w
					skipped += w
					continue
				}
				break
			}
			if p >= len(c.text) || p == h.End && wordAt(c.text, h.End) {
				continue
			}
			try(p, true)
		}
	})
}

var fillerWords = []string{"number", "numero", "nummer", "num", "no.", "no", "nr.", "nr", "n°", "id", "is", "was", "ist", "est", "es", "è", "e", "of", "für", "pour", "para", "per", "voor", "för", "dla"}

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
