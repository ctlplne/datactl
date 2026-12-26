package detect

import (
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/classify"
)

// Statements about a person's religion, origin, politics, orientation, health,
// work performance or biometric enrolment are recognised by a term from the
// matching vocabulary together with a person in the same sentence. A term on
// its own is a topic ("diabetes awareness month", "every nationality"), not a
// statement about someone.

type attrSpec struct {
	class, set, title, explain string
	idToken                    bool    // a template identifier such as FP-8BF75849 also counts
	needAmount                 bool    // the sentence must also hold a currency amount
	personOptional             bool    // two distinct terms are enough without a pronoun or name
	prior                      float64 // log-odds with no evidence
}

var attrSpecs = []attrSpec{
	{class: "personal.religion", set: "attr.religion", title: "Religious belief", explain: "A religion or observance attributed to a person in the same sentence.", prior: -4.0},
	{class: "personal.nationality", set: "attr.nationality", title: "Nationality or ethnic origin", explain: "A nationality or ethnic origin attributed to a person in the same sentence.", prior: -4.2},
	{class: "personal.political", set: "attr.political", title: "Political opinion", explain: "A party membership or political activity attributed to a person in the same sentence.", prior: -4.2},
	{class: "personal.orientation", set: "attr.orientation", title: "Sexual orientation", explain: "An orientation or same-sex partner attributed to a person in the same sentence.", prior: -4.2},
	{class: "health.condition", set: "attr.health", title: "Health condition", explain: "A diagnosis, treatment or medication attributed to a person in the same sentence.", prior: -4.2},
	{class: "employment.performance", set: "attr.performance", title: "Performance review", explain: "A rating, warning or disciplinary step attributed to a person in the same sentence.", prior: -4.2},
	{class: "financial.transaction", set: "attr.transaction", title: "Transaction record", explain: "A transfer or payment with an amount, an account and an account holder in one sentence.", needAmount: true, personOptional: true, prior: -4.4},
	{class: "personal.biometric", set: "attr.biometric", title: "Biometric identifier", explain: "A fingerprint, voiceprint or face template identifier recorded for a person.", idToken: true, prior: -4.0},
}

var amountInRe = regexp.MustCompile(`(?i)[0-9][0-9.,\x{a0}\x{202f} ]*\s?(?:eur|usd|gbp|chf|€|\$|£|¥|欧元|ユーロ|円|元|रुपये)|[€$£¥]\s?[0-9]`)

var templateIDRe = regexp.MustCompile(`\b[A-Z]{2,3}-[0-9A-Fa-f]{6,}\b`)

func attrDetectors() []*detector {
	var out []*detector
	for _, sp := range attrSpecs {
		out = append(out, sp.detector())
	}
	return out
}

func (sp attrSpec) detector() *detector {
	return newDetector(sp.class+"/sentence", "context", sp.title, sp.explain, 560, []string{sp.class, "personal.name"}, func(c *ctx, emit func(classify.Match)) {
		hits := c.hitsOf(sp.set)
		if sp.class == "health.condition" {
			hits = c.withConditions(hits)
		}
		if len(hits) == 0 {
			return
		}
		t := c.text
		done := -1
		for i := 0; i < len(hits); i++ {
			h := hits[i]
			if h.Start < done || sp.class == "personal.political" && numberFollows(t, h.End) {
				continue // "partij 809453125" is a batch number, not a party
			}
			a, b := c.sentenceAround(h.Start, h.End)
			if f := c.pairContaining(h.Start); f != nil {
				a, b = max(a, f.vs), min(b, f.ve)
			}
			done = b
			distinct := map[string]bool{}
			for _, hh := range hits {
				if hh.Start >= a && hh.End <= b {
					distinct[c.s.Lower[hh.Start:hh.End]] = true
				}
			}
			e := newEv(sp.prior)
			e.pos("dictionary", itoa(len(distinct))+" distinct "+shortClass(sp.class)+" terms in the sentence", 2.4+0.9*float64(min(len(distinct)-1, 3)))
			person := c.personInSentence(a, b)
			if person {
				e.pos("structure", "the sentence is about a person", 2.0)
			} else if sp.class == "employment.performance" && c.fieldNames("rating", "review", "performance", "appraisal", "outcome") {
				person = true
				e.pos("field_name", "the column holds reviews of people", 2.0)
			} else if sp.class == "health.condition" && c.namesCondition(a, b) && !publicHealth(c.s.Lower[a:b]) && c.recordAbout(a) {
				// A clinical note does not repeat the name in every sentence.
				person = true
				e.pos("structure", "the sentence stands in a record about a named person", 2.0)
			}
			if sp.needAmount {
				account := c.accountNear(a, b)
				switch {
				case amountInRe.MatchString(t[a:b]):
					e.pos("format", "the sentence holds a currency amount", 1.2)
				case account && decimalAmountRe.MatchString(t[a:b]):
					e.pos("format", "the sentence holds an amount to two places", 1.2)
				default:
					continue
				}
				if account {
					// Money moved on a named account or card is a record of it.
					person = true
					e.pos("structure", "an account or card number stands with it", 1.0)
				}
			}
			if sp.idToken && templateIDRe.MatchString(t[a:b]) {
				e.pos("format", "a template identifier is recorded", 2.4)
				person = true
			}
			if !person && (!sp.personOptional || len(distinct) < 2) {
				continue
			}
			if !strings.ContainsAny(t[a:b], " \u3000") && strings.Count(t[a:b], ",") >= 2 {
				continue // a row of column names, not a sentence
			}
			e.labelled = true
			c.testFieldEv(e)
			// The person the sentence is about is a name, with evidence that no
			// dictionary supplies: they are the subject of the statement. The
			// engine keeps only the strongest of overlapping matches, so the
			// statement is reported on the rest of the sentence and the name on
			// its own span.
			as, ae := a, b
			if ns, ne, ok := c.sentenceName(a, b); ok && !c.namesAThing(ns, ne) && (sp.class != "health.condition" || c.givenName(ns, ne)) {
				n := newEv(-1.0)
				n.pos("structure", "the subject of a sentence about a sensitive characteristic", 2.6)
				n.labelled = true
				c.report(emit, "personal.name", ns, ne, n, 0.9)
				if ns-a <= b-ne {
					as = ne
				} else {
					ae = ns
				}
				if ae-as < 8 {
					as, ae = a, b
				}
			}
			c.report(emit, sp.class, as, ae, e, 0.95)
		}
	})
}

// sentenceAround returns the bounds of the sentence holding [start,end),
// clipped to a bounded length.
func (c *ctx) sentenceAround(start, end int) (int, int) {
	t := c.text
	a := start
	for a > 0 && start-a < 240 {
		ch := t[a-1]
		if ch == '\n' || ch == '!' || ch == '?' || ch == '.' && (a >= len(t) || t[a] == ' ' || t[a] == '\n') {
			break
		}
		if strings.HasPrefix(t[max(0, a-3):a], "。") || strings.HasPrefix(t[max(0, a-3):a], "！") || strings.HasPrefix(t[max(0, a-3):a], "？") {
			break
		}
		a--
	}
	b := end
	for b < len(t) && b-end < 240 {
		ch := t[b]
		if ch == '\n' || ch == '!' || ch == '?' {
			break
		}
		if ch == '.' && (b+1 >= len(t) || t[b+1] == ' ' || t[b+1] == '\n') {
			b++
			break
		}
		if strings.HasPrefix(t[b:], "。") || strings.HasPrefix(t[b:], "！") || strings.HasPrefix(t[b:], "？") {
			b += 3
			break
		}
		b++
	}
	for a < b && (t[a] == ' ' || t[a] == '\t' || t[a] == '-' || t[a] == '*') {
		a++
	}
	// Chat and log prefixes ("[10:02] Customer: ", timestamps) are not content.
	if i := strings.Index(t[a:b], "] "); i >= 0 && i < 12 && t[a] == '[' {
		a += i + 2
		if j := strings.Index(t[a:b], ": "); j >= 0 && j < 24 {
			a += j + 2
		}
	}
	for a < b && !utf8.RuneStart(t[a]) {
		a++
	}
	for b > a && !utf8.RuneStart(t[b-1]) && b < len(t) {
		b--
	}
	return a, b
}

var sentenceStopStarts = toSet("the", "a", "an", "this", "that", "der", "die", "das", "ein", "eine", "el", "la", "los", "las", "le", "les", "il", "lo", "gli", "o", "os", "as", "um", "uma", "de", "het", "een", "det", "den", "en", "et")

// personInSentence reports whether the sentence refers to a person: a pronoun
// or role noun, or two capitalised words that look like a name.
func (c *ctx) personInSentence(a, b int) bool {
	t := c.text
	for _, h := range c.hitsOf("attr.person") {
		if h.Start >= a && h.End <= b {
			return true
		}
	}
	// A capitalised pair, not led by an article.
	toks := c.s.Tokens
	lo, hi := 0, len(toks)
	for lo < hi {
		m := (lo + hi) / 2
		if toks[m].End <= a {
			lo = m + 1
		} else {
			hi = m
		}
	}
	for i := lo; i+1 < len(toks) && toks[i].End <= b; i++ {
		x, y := toks[i], toks[i+1]
		if y.End > b || y.Start != x.End+1 || t[x.End] != ' ' {
			continue
		}
		if !isCapWord(t, x.Start, x.End) || !isCapWord(t, y.Start, y.End) || sentenceStopStarts[c.s.Lower[x.Start:x.End]] {
			continue
		}
		if businessWords[c.s.Lower[y.Start:y.End]] || businessWords[c.s.Lower[x.Start:x.End]] {
			continue
		}
		overlaps := false
		for _, set := range attrSetNames {
			for _, h := range c.hitsOf(set) {
				if h.Start < y.End && x.Start < h.End {
					overlaps = true
				}
			}
		}
		if !overlaps {
			return true
		}
	}
	// A subject in a script without capitals ("山田さんは", "अनन्या कपूर ने"): the
	// words before the first particle, none of which is itself a term.
	return c.unicameralSubject(a, b)
}

// pairContaining returns the labelled value that holds offset p.
func (c *ctx) pairContaining(p int) *pair {
	ps := c.pairs()
	i := sort.Search(len(ps), func(i int) bool { return ps[i].ve > p })
	if i < len(ps) && ps[i].vs <= p {
		return &ps[i]
	}
	return nil
}

func (c *ctx) unicameralSubject(a, b int) bool {
	t := c.text
	nd := names()
	r, _ := utf8.DecodeRuneInString(t[a:b])
	termInside := func(lo, hi int) bool {
		for _, set := range []string{"attr.religion", "attr.nationality", "attr.political", "attr.orientation", "attr.health", "attr.performance", "attr.biometric"} {
			for _, h := range c.hitsOf(set) {
				if h.Start < hi && lo < h.End {
					return true
				}
			}
		}
		return false
	}
	switch {
	case isCJKRune(r):
		n, ok := cjkNameLen(t[a:b], nd)
		return ok && !termInside(a, a+n)
	case unicode.Is(unicode.Devanagari, r):
		words := strings.Fields(t[a:min(b, a+80)])
		if len(words) >= 2 && (nd.first[words[0]] || nd.last[words[1]]) {
			return !termInside(a, a+len(words[0])+1+len(words[1]))
		}
	}
	return false
}

// cjkNameLen reads a Chinese or Japanese personal name at the start of s: a
// known family name followed by one to two more Han or kana characters, with an
// optional space between the parts as Japanese text often has. It returns the
// byte length of the name.
func cjkNameLen(s string, nd nameDicts) (int, bool) {
	runes := []rune(s)
	for _, fam := range []int{2, 1, 3} {
		if len(runes) < fam+1 {
			continue
		}
		if !nd.cjk[string(runes[:fam])] {
			continue
		}
		p := fam
		if p < len(runes) && runes[p] == ' ' {
			p++
		}
		given := 0
		for p+given < len(runes) && given < 2 && isCJKRune(runes[p+given]) {
			given++
		}
		if given == 0 {
			continue
		}
		return len(string(runes[:p+given])), true
	}
	return 0, false
}

// sentenceName finds the name of the person a sentence is about: a run of
// capitalised words at its start (or, failing that, the first capitalised pair
// that is not itself a term), a Chinese or Japanese family name with its given
// name, or the first two words of a Hindi sentence that are known names.
func (c *ctx) sentenceName(a, b int) (int, int, bool) {
	t := c.text
	nd := names()
	r, _ := utf8.DecodeRuneInString(t[a:b])
	switch {
	case isCJKRune(r):
		if n, ok := cjkNameLen(t[a:b], nd); ok {
			return a, a + n, true
		}
		return 0, 0, false
	case unicode.Is(unicode.Devanagari, r):
		words := strings.Fields(t[a:min(b, a+80)])
		if len(words) >= 2 && (nd.first[words[0]] || nd.last[words[1]]) {
			return a, a + len(words[0]) + 1 + len(words[1]), true
		}
		return 0, 0, false
	}
	toks := c.s.Tokens
	lo, hi := 0, len(toks)
	for lo < hi {
		m := (lo + hi) / 2
		if toks[m].End <= a {
			lo = m + 1
		} else {
			hi = m
		}
	}
	for i := lo; i+1 < len(toks) && toks[i].End <= b; i++ {
		x, y := toks[i], toks[i+1]
		if y.End > b || y.Start != x.End+1 || t[x.End] != ' ' || !isCapWord(t, x.Start, x.End) || !isCapWord(t, y.Start, y.End) || sentenceStopStarts[c.s.Lower[x.Start:x.End]] {
			continue
		}
		if businessWords[c.s.Lower[x.Start:x.End]] || businessWords[c.s.Lower[y.Start:y.End]] || nonNameWords[c.s.Lower[x.Start:x.End]] {
			continue
		}
		overlaps := false
		for _, set := range attrSetNames {
			for _, h := range c.hitsOf(set) {
				if h.Start < y.End && x.Start < h.End {
					overlaps = true
				}
			}
		}
		if !overlaps {
			return x.Start, y.End, true
		}
	}
	return 0, 0, false
}

var attrSetNames = []string{"dict.conditions", "dict.medications", "dict.care", "attr.religion", "attr.nationality", "attr.political", "attr.orientation", "attr.health", "attr.performance", "attr.biometric", "attr.transaction"}

// numberFollows reports a number of four or more digits right after the term:
// the word numbers a thing.
func numberFollows(t string, end int) bool {
	for end < len(t) && (t[end] == ' ' || t[end] == ':') {
		end++
	}
	n := 0
	for end+n < len(t) && isDigit(t[end+n]) {
		n++
	}
	return n >= 5 // a year does not number a thing
}

// withConditions adds the dictionary of conditions and medications to the terms
// that make a sentence about health, in the order of the text.
func (c *ctx) withConditions(hits []classify.Hit) []classify.Hit {
	more := len(hits)
	out := slices.Clone(hits)
	for _, set := range []string{dictSetName("conditions"), dictSetName("medications"), dictSetName("care")} {
		out = append(out, c.hitsOf(set)...)
	}
	if len(out) == more {
		return hits
	}
	slices.SortStableFunc(out, func(a, b classify.Hit) int { return a.Start - b.Start })
	return out
}

// recordReach is how far back a sentence looks for the person its record is
// about.
const recordReach = 300

// recordAbout reports a person named a few lines above: a given name from the
// dictionary followed by a capitalised word.
func (c *ctx) recordAbout(a int) bool {
	t := c.text
	toks := c.s.Tokens
	lo := sort.Search(len(toks), func(i int) bool { return toks[i].Start >= a-recordReach })
	first := names().first
	for i := lo; i+1 < len(toks) && toks[i+1].End <= a; i++ {
		x, y := toks[i], toks[i+1]
		if y.Start == x.End+1 && t[x.End] == ' ' && first[c.s.Lower[x.Start:x.End]] && isCapWord(t, x.Start, x.End) && isCapWord(t, y.Start, y.End) && !businessWords[c.s.Lower[y.Start:y.End]] {
			return true
		}
	}
	return false
}

// givenName reports a run that begins with a given name from the dictionary. A
// sentence about medicines is full of brands that look like a person.
func (c *ctx) givenName(a, b int) bool {
	r, _ := utf8.DecodeRuneInString(c.text[a:b])
	if isCJKRune(r) {
		return true
	}
	w, _, _ := strings.Cut(c.s.Lower[a:b], " ")
	return names().first[w]
}

// fieldNames reports that the column or key holds one of the words.
func (c *ctx) fieldNames(words ...string) bool {
	f := strings.ToLower(c.in.Field)
	return f != "" && containsAny(f, words...)
}

var (
	decimalAmountRe = regexp.MustCompile(`(^|[^0-9.,])[0-9]{1,3}(?:[0-9]{0,6}|(?:[,. ][0-9]{3}){0,3})[.,][0-9]{2}($|[^0-9.,]|[.,]($|[^0-9]))`)
	accountRe       = regexp.MustCompile(`\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){3,}|[0-9](?:[ -]?[0-9]){9,18}`)
)

// accountNear reports an account or card number in the sentence or the lines
// around it.
func (c *ctx) accountNear(a, b int) bool {
	return accountRe.MatchString(c.text[max(0, a-240):min(len(c.text), b+200)])
}

// namesCondition reports a condition, medicine or care word from the
// dictionaries in the sentence, not only a heading such as "diagnosis".
func (c *ctx) namesCondition(a, b int) bool {
	for _, set := range []string{dictSetName("conditions"), dictSetName("medications"), dictSetName("care")} {
		for _, h := range c.hitsOf(set) {
			if h.Start >= a && h.End <= b {
				return true
			}
		}
	}
	return false
}

// publicHealth reports wording of a campaign or an article, which speaks of a
// condition and of nobody.
func publicHealth(sentence string) bool {
	return containsAny(sentence, "awareness", "campaign", "sensibilis", "sensibiliz", "aufklärung", "kampagne", "campagne", "campaña", "campagna", "campanha", "article", "blog", "guide ")
}
