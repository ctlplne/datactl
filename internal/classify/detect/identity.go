package detect

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/classify"
)

func identityDetectors() []*detector {
	return []*detector{
		dobDetector(), ageDetector(), nameDetector(), addressDetector(),
		categoryDetector("personal.nationality", "nationalities", "Nationality or ethnicity", "A nationality word in a labelled field or next to wording such as \"nationality\"."),
		categoryDetector("personal.religion", "religions", "Religious belief", "A religion or denomination word in a labelled field or next to wording such as \"religion\"."),
		categoryDetector("personal.political", "politics", "Political opinion", "A party or political affiliation word in a labelled field or next to political wording."),
		categoryDetector("personal.orientation", "orientation", "Sexual orientation", "An orientation word in a labelled field or next to wording such as \"sexual orientation\"."),
		biometricDetector(),
	}
}

var monthNames = func() map[string]int {
	m := map[string]int{}
	add := func(n int, names ...string) {
		for _, s := range names {
			m[s] = n
		}
	}
	add(1, "يناير", "كانون الثاني", "january", "jan", "januar", "janvier", "janv", "enero", "gennaio", "gen", "janeiro", "januari", "styczeń", "stycznia", "जनवरी")
	add(2, "فبراير", "شباط", "february", "feb", "februar", "février", "fevrier", "févr", "febrero", "febbraio", "fevereiro", "februari", "luty", "lutego", "फरवरी")
	add(3, "مارس", "آذار", "march", "mar", "märz", "maerz", "mars", "marzo", "março", "marco", "maart", "mrt", "marzec", "marca", "मार्च")
	add(4, "أبريل", "نيسان", "april", "apr", "avril", "avr", "abril", "aprile", "kwiecień", "kwietnia", "अप्रैल")
	add(5, "مايو", "أيار", "may", "mai", "mayo", "maggio", "mag", "maio", "mei", "maj", "maja", "मई")
	add(6, "يونيو", "حزيران", "june", "jun", "juni", "juin", "junio", "giugno", "giu", "junho", "czerwiec", "czerwca", "जून")
	add(7, "يوليو", "تموز", "july", "jul", "juli", "juillet", "juil", "julio", "luglio", "lug", "julho", "lipiec", "lipca", "जुलाई")
	add(8, "أغسطس", "آب", "august", "aug", "août", "aout", "agosto", "ago", "augustus", "augusti", "sierpień", "sierpnia", "अगस्त")
	add(9, "سبتمبر", "أيلول", "september", "sep", "sept", "septembre", "septiembre", "settembre", "set", "setembro", "wrzesień", "września", "सितंबर", "सितम्बर")
	add(10, "أكتوبر", "تشرين الأول", "october", "oct", "okt", "oktober", "octobre", "octubre", "ottobre", "ott", "outubro", "październik", "października", "अक्टूबर")
	add(11, "نوفمبر", "تشرين الثاني", "november", "nov", "novembre", "noviembre", "novembro", "listopad", "listopada", "नवंबर", "नवम्बर")
	add(12, "ديسمبر", "كانون الأول", "december", "dec", "dez", "dezember", "décembre", "decembre", "diciembre", "dic", "dicembre", "dezembro", "december", "grudzień", "grudnia", "दिसंबर", "दिसम्बर")
	return m
}()

const (
	yearMin = 1900 // dates of birth before this are treated as other data
	yearMax = 2030 // dates after this are never dates of birth; fixed so output does not depend on the clock
)

var (
	dmyNameRe = regexp.MustCompile(`(?i)\b(\d{1,2})(?:st|nd|rd|th|\.|º|er)?\s+(?:de\s+|di\s+|of\s+)?([\p{L}\p{M}]{2,12})\.?,?\s+(?:de\s+|del\s+)?(\d{4})\b`)
	mdyNameRe = regexp.MustCompile(`(?i)\b([\p{L}\p{M}]{2,12})\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})\b`)
)

type dateHit struct {
	start, end int
	y, m, d    int
	kind       string
}

func (c *ctx) datesIn(lo, hi int, strong bool) []dateHit {
	var out []dateHit
	gs := c.s.Groups
	t := c.text
	i, _ := searchGroup(gs, lo)
	hasYear := false
	for ; i < len(gs) && gs[i].End <= hi; i++ {
		g := gs[i]
		if g.N == 4 {
			hasYear = true
		}
		if g.Wide && g.N != 4 && g.N > 2 {
			continue
		}
		val := func(k int) int { return atoi(c.s.Digits(k, k)) }
		switch {
		case g.N == 4 && i+2 < len(gs) && gs[i+1].Sep == gs[i+2].Sep && sepDate(gs[i+1].Sep) && gs[i+1].N <= 2 && gs[i+2].N <= 2 && (i == 0 || gs[i].Sep == 0 || !sepDate(gs[i].Sep)) && (i+3 >= len(gs) || !sepDate(gs[i+3].Sep)):
			if validDate(val(i), val(i+1), val(i+2)) {
				out = append(out, dateHit{g.Start, gs[i+2].End, val(i), val(i + 1), val(i + 2), "iso"})
				i += 2
			}
		case g.N <= 2 && i+2 < len(gs) && gs[i+1].Sep == gs[i+2].Sep && sepDate(gs[i+1].Sep) && gs[i+1].N <= 2 && gs[i+2].N == 4 && (i == 0 || !sepDate(gs[i].Sep)) && (i+3 >= len(gs) || !sepDate(gs[i+3].Sep)):
			a, b, y := val(i), val(i+1), val(i+2)
			if validDate(y, b, a) || validDate(y, a, b) {
				d, m := a, b
				if !validDate(y, b, a) {
					d, m = b, a
				}
				out = append(out, dateHit{g.Start, gs[i+2].End, y, m, d, "dmy"})
				i += 2
			}
		case g.N == 8 && strong && !g.Wide:
			y, m, d := atoi(t[g.Start:g.Start+4]), atoi(t[g.Start+4:g.Start+6]), atoi(t[g.Start+6:g.End])
			if validDate(y, m, d) {
				out = append(out, dateHit{g.Start, g.End, y, m, d, "compact"})
			}
		case g.N == 4 && i+2 < len(gs) && strings.HasPrefix(t[g.End:], "年") && gs[i+1].Start == g.End+3 && strings.HasPrefix(t[gs[i+1].End:], "月") && gs[i+2].Start == gs[i+1].End+3:
			end := gs[i+2].End
			if strings.HasPrefix(t[end:], "日") {
				end += 3
			}
			if validDate(val(i), val(i+1), val(i+2)) {
				out = append(out, dateHit{g.Start, end, val(i), val(i + 1), val(i + 2), "cjk"})
				i += 2
			}
		case g.N == 2 && strong && i+2 < len(gs) && gs[i+1].Sep == gs[i+2].Sep && sepDate(gs[i+1].Sep) && gs[i+1].N == 2 && gs[i+2].N == 2 && (i == 0 || !sepDate(gs[i].Sep)):
			a, b, yy := val(i), val(i+1), val(i+2)
			y := 1900 + yy
			if yy < 30 {
				y = 2000 + yy
			}
			if validDate(y, b, a) || validDate(y, a, b) {
				out = append(out, dateHit{g.Start, gs[i+2].End, y, b, a, "dmy2"})
				i += 2
			}
		}
	}
	if !hasYear {
		return out
	}
	region := t[lo:hi]
	if !c.namedDatePossible(lo, hi) {
		return out // numeric cells and plain numbers never reach the expressions
	}
	for _, m := range dmyNameRe.FindAllStringSubmatchIndex(region, 12) {
		d, y := atoi(region[m[2]:m[3]]), atoi(region[m[6]:m[7]])
		if mo, ok := monthNames[strings.ToLower(region[m[4]:m[5]])]; ok && validDate(y, mo, d) {
			out = append(out, dateHit{lo + m[0], lo + m[1], y, mo, d, "named"})
		}
	}
	for _, m := range mdyNameRe.FindAllStringSubmatchIndex(region, 12) {
		d, y := atoi(region[m[4]:m[5]]), atoi(region[m[6]:m[7]])
		if mo, ok := monthNames[strings.ToLower(region[m[2]:m[3]])]; ok && validDate(y, mo, d) {
			out = append(out, dateHit{lo + m[0], lo + m[1], y, mo, d, "named"})
		}
	}
	return out
}

func sepDate(b byte) bool { return b == '-' || b == '/' || b == '.' }

func searchGroup(gs []classify.Group, pos int) (int, bool) {
	lo, hi := 0, len(gs)
	for lo < hi {
		m := (lo + hi) / 2
		if gs[m].Start < pos {
			lo = m + 1
		} else {
			hi = m
		}
	}
	return lo, lo < len(gs)
}

func dobDetector() *detector {
	class := "personal.dob"
	return newDetector(class+"/date", "context", "Date of birth", "A plausible calendar date in a birth-date field or next to wording such as \"born\" or \"date of birth\".", wide(40), []string{class}, cachedRun("dob", dobRun))
}

func dobRun(c *ctx, emit func(classify.Match)) {
	class := "personal.dob"
	type region struct {
		lo, hi int
		strong bool
		bare   bool // no label: the value needs a structural cue instead
	}
	var regs []region
	for _, sp := range c.valueSpans(class) {
		if h, ok := sp.f.get(class); ok && h.strong {
			regs = append(regs, region{sp.a, sp.b, true, false})
		}
	}
	if c.hasHits() {
		for _, h := range c.hitsOf(ctxSet(class)) {
			ls, le := c.lineOf(h.Start)
			regs = append(regs, region{max(ls, h.Start-40), min(le, h.End+48), false, false})
		}
	}
	if len(c.text) <= 1<<16 {
		regs = append(regs, region{0, len(c.text), false, true})
	}
	for _, r := range regs {
		seen := map[int]bool{}
		for _, d := range c.datesIn(r.lo, r.hi, r.strong) {
			if seen[d.start] {
				continue
			}
			seen[d.start] = true
			if d.y < yearMin || d.y > yearMax {
				continue
			}
			if r.bare && (d.y < 1920 || d.y >= 2008 || !c.birthDateCue(d.start, d.end)) {
				continue
			}
			e := newEv(-2.0)
			if r.bare {
				e.pos("structure", "the year is plausible for a birth date and the value sits in a person record", 2.6)
				e.labelled = true
			}
			e.pos("structure", "valid calendar date ("+d.kind+" layout)", wStructure)
			if d.y >= 2024 {
				e.neg("structure", "date is too recent to be a typical birth date", 1.5)
			}
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, d.start, d.end)
			if !e.labelled {
				continue
			}
			c.testFieldEv(e)
			c.report(emit, class, d.start, d.end, e, 0)
		}
	}
}

func ageDetector() *detector {
	class := "personal.age"
	return newDetector(class+"/number", "context", "Age", "A small number in an age field or next to wording such as \"years old\" or \"aged\".", wide(3), []string{class}, func(c *ctx, emit func(classify.Match)) {
		try := func(g classify.Group) {
			if g.N > 3 || g.Wide {
				return
			}
			v := atoi(c.text[g.Start:g.End])
			if v > 120 {
				return
			}
			e := newEv(-1.8)
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, g.Start, g.End)
			if !e.labelled {
				return
			}
			c.testFieldEv(e)
			c.report(emit, class, g.Start, g.End, e, 0)
		}
		gs := c.s.Groups
		c.agesInProse(emit)
		for _, sp := range c.valueSpans(class) {
			a, b := sp.a, sp.b
			if i, ok := searchGroup(gs, a); ok && gs[i].Start == a && (gs[i].End == b || b-gs[i].End <= 12 && !strings.ContainsAny(c.text[gs[i].End:b], "0123456789")) {
				try(gs[i])
			}
		}
		for _, h := range c.hitsOf(ctxSet(class)) {
			// number after the wording, then before it
			p := c.skipLabelTail(h.End)
			if i, ok := searchGroup(gs, p); ok && gs[i].Start == p {
				try(gs[i])
				continue
			}
			q := h.Start
			for q > 0 && h.Start-q < 3 && (c.text[q-1] == ' ' || c.text[q-1] == '-') {
				q--
			}
			if i, _ := searchGroup(gs, q); i > 0 && gs[i-1].End == q {
				try(gs[i-1])
			}
		}
	})
}

var testNames = toSet("john doe", "jane doe", "jane roe", "richard roe", "john roe", "max mustermann", "erika mustermann", "mario rossi", "jean dupont", "juan perez", "juan pérez", "joe bloggs", "john q. public", "test user", "foo bar", "otto normalverbraucher", "hans meier", "jan jansen", "lorem ipsum", "jan kowalski", "jean martin")

var nameParticles = toSet("delle", "degli", "dei", "dello", "des", "do", "am", "zur", "zum", "van", "von", "de", "del", "della", "di", "da", "der", "den", "ten", "ter", "la", "le", "bin", "al", "el", "dos", "das", "du", "mc", "o'")

func isCapWord(t string, a, b int) bool {
	if b-a < 2 || b-a > 24 {
		return false
	}
	c := t[a]
	upper := c >= 'A' && c <= 'Z' || c == 0xC3 && a+1 < b && t[a+1] >= 0x80 && t[a+1] <= 0x9E && t[a+1] != 0x97
	if !upper {
		return false
	}
	lower := 0
	for i := a + 1; i < b; i++ {
		ch := t[i]
		if ch >= 'a' && ch <= 'z' || ch >= 0x80 {
			lower++
		} else if ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' {
			if ch >= '0' && ch <= '9' || ch == '_' {
				return false
			}
		}
	}
	return lower >= (b-a-1)*2/3
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func isCJKRune(r rune) bool {
	return r >= 0x4E00 && r <= 0x9FFF || r >= 0x3040 && r <= 0x30FF || r >= 0x3400 && r <= 0x4DBF
}

// cjkBefore returns the start offset of up to n CJK runes ending at pos.
func cjkBefore(t string, pos, n int) int {
	s := pos
	for k := 0; k < n && s > 0; k++ {
		r, w := utf8.DecodeLastRuneInString(t[:s])
		if !isCJKRune(r) {
			break
		}
		s -= w
	}
	return s
}

// Addresses.

// postalRe matches the leading postal code of a text, as used on whole
// address cells; tailPostalRe finds one inside the tail that follows a street.
var postalRe = regexp.MustCompile(`^[ ,\n]*(?:` + postalForms + `)`)

var tailPostalRe = regexp.MustCompile(`(?:` + postalForms + `)`)

// postalForms lists the postal code layouts of the supported countries, each
// with the place name where the country writes it next to the code.
const postalForms = `(?:[A-Z][A-Za-z.]+,?\s+)?\b[A-Z]{2}\s+[0-9]{5}(?:-[0-9]{4})?\b` + // US state and ZIP
	`|\b(?:NSW|VIC|QLD|SA|WA|TAS|ACT|NT)\s+[0-9]{4}\b` + // AU
	`|\b[A-Z]{1,2}[0-9][A-Z0-9]?\s?[0-9][A-Z]{2}\b` + // UK
	`|\b[A-Z][0-9][A-Z]\s?[0-9][A-Z][0-9]\b` + // Canada
	`|\b[0-9]{4}\s?[A-Z]{2}\b` + // NL
	`|\b[0-9]{2}-[0-9]{3}\s+\p{Lu}\p{L}+` + // PL
	`|\b[0-9]{4}-[0-9]{3}\s+\p{Lu}\p{L}+` + // PT
	`|\b[0-9]{5}-[0-9]{3}\s+\p{Lu}[\p{L}. ]+` + // BR
	`|\b[0-9]{3}\s[0-9]{2}\s+\p{Lu}\p{L}+` + // SE
	`|(?:\b[A-Z]{1,2}[- ])?\b[0-9]{4,5}\s+\p{Lu}[\p{L}.'-]+` // DE, FR, ES, IT, AT, CH, DK, NO, BE

var (
	unitRe  = regexp.MustCompile(`(?i)\b(?:apt|apartment|suite|ste|unit|flat|fl|floor|room|rm|bldg|building|lgh|apto|piso|scala|int|bus|bte|etage|etagen|og|eg|stock|app|dept|m)\.?\s?#?[0-9A-Za-z-]{1,6}\b|#\s?[0-9]{1,5}[A-Za-z]?\b|\b[0-9]{1,2}[º°ª]\s?[A-Za-z]?\b`)
	poBoxRe = regexp.MustCompile(`\b(?:P\.?\s?O\.?\s?Box|Postfach|Case postale|Apartado|Casella postale|Caixa Postal|Postbus|Skr[ia]nr)\s+[0-9]{1,6}\b`)
)

// addressTail reads what follows a street and house number: units, the place
// and the postal code. It returns the end of the address, whether a postal code
// and a unit were seen. The tail stops at the end of the sentence.
func addressTail(t string, end int) (full int, postal, unit bool) {
	full = end
	if end >= len(t) {
		return
	}
	win := t[end:min(len(t), end+110)]
	if k := strings.Index(win, "\n\n"); k >= 0 {
		win = win[:k]
	}
	for i := 0; i+2 < len(win); i++ {
		if (win[i] == '.' || win[i] == '!' || win[i] == '?') && win[i+1] == ' ' && i >= 5 && isLowerOrDigit(win[i-1]) && isUpper(win[i+2]) && !isUpper(win[i-1]) {
			win = win[:i+1]
			break
		}
	}
	loc := tailPostalRe.FindStringIndex(win)
	if loc == nil {
		if m := unitRe.FindStringIndex(win); m != nil && m[0] <= 3 {
			return end + m[1], false, true
		}
		return
	}
	gap := win[:loc[0]]
	if len(gap) > 64 || strings.Count(gap, ",")+strings.Count(gap, "\n") > 4 {
		return
	}
	unit = unitRe.MatchString(gap)
	return end + loc[1], true, unit
}

func isLowerOrDigit(b byte) bool { return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b >= 0x80 }

// strongStreetTypes are street words that are rarely anything else after a
// house number and a capitalised name. The other type words need a postal
// code or a label beside them.
var strongStreetTypes = toSet("street", "st", "avenue", "ave", "road", "rd", "boulevard", "blvd", "lane", "ln", "drive", "dr", "terrace", "parkway", "pkwy",
	"rue", "chemin", "allée", "impasse", "calle", "avenida", "paseo", "passeig", "avinguda", "carrer", "via", "viale", "corso", "piazza", "piazzale", "vicolo",
	"rua", "travessa", "alameda", "estrada", "ul.", "ulica", "aleja", "straße", "strasse", "gasse", "platz", "allee", "weg", "gade", "vej", "gata", "gatan", "veien", "vägen", "katu")

// notStreetName lists words that follow a number in running text without
// naming a street: articles, quantities and units.
var notStreetName = toSet("the", "a", "an", "of", "our", "your", "my", "his", "her", "their", "this", "that", "these", "those", "each", "every", "all", "units", "items", "pieces", "cups", "minutes", "hours", "days", "weeks", "months", "years", "times", "people", "users", "tickets", "pcs", "kg", "lb", "lbs",
	"der", "die", "das", "den", "dem", "le", "la", "les", "el", "los", "las", "il", "lo", "gli", "o", "os", "as", "het", "een", "ein", "eine")

// referenceWords precede a number that numbers something else than a house.
var referenceWords = toSet("chapter", "page", "pages", "section", "figure", "fig", "table", "version", "v", "order", "invoice", "no", "nr", "number", "item", "ticket", "step", "channel", "exit", "route", "highway", "hwy", "interstate", "level", "grade", "class", "row", "seat", "gate", "flight", "line", "bus", "platform", "article", "clause", "volume", "vol", "part", "week", "day", "rev", "build", "release", "kapitel", "seite", "abschnitt", "chapitre", "capítulo", "capitolo", "hoofdstuk", "rozdział", "kapitel")

func isWordByteLetter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= 0x80
}

// wordBack returns the start of the word that ends at or before pos, skipping
// spaces and commas, or -1.
func wordBack(t string, pos int) (int, int) {
	e := pos
	for e > 0 && (t[e-1] == ' ' || t[e-1] == ',') {
		e--
	}
	s := e
	for s > 0 && (isWordByteLetter(t[s-1]) || isDigit(t[s-1]) || t[s-1] == '\'' || t[s-1] == '-' || t[s-1] == '.' && s > 1 && isWordByteLetter(t[s-2])) {
		s--
	}
	if s == e {
		return -1, -1
	}
	return s, e
}

func wordFwd(t string, pos int) (int, int) {
	s := pos
	for s < len(t) && (t[s] == ' ' || t[s] == ',') {
		s++
	}
	e := s
	for e < len(t) && (isWordByteLetter(t[e]) || isDigit(t[e]) || (t[e] == '\'' || t[e] == '-') && e > s) {
		e++
	}
	if e == s {
		return -1, -1
	}
	return s, e
}

// houseNumberAt reads a house number at p.
func houseNumberAt(t string, p int) (int, bool) {
	e := p
	for e < len(t) && isDigit(t[e]) && e-p < 5 {
		e++
	}
	if e == p {
		return p, false
	}
	if e < len(t) && (t[e] >= 'A' && t[e] <= 'Z' || t[e] >= 'a' && t[e] <= 'e') && (e+1 >= len(t) || !isAlnum(t[e+1])) {
		e++
	}
	for parts := 0; parts < 3 && e+1 < len(t) && (t[e] == '-' || t[e] == '/') && isDigit(t[e+1]); parts++ {
		e++
		for e < len(t) && isDigit(t[e]) && e-p < 14 {
			e++
		}
	}
	if e < len(t) && isAlnum(t[e]) {
		return p, false
	}
	return e, true
}

func (c *ctx) addressAround(h classify.Hit, suffix bool) (int, int, bool) {
	t := c.text
	low := c.s.Lower
	typeWord := low[h.Start:h.End]
	// Style D: compound suffix then number ("Hauptstraße 12", "Kerkstraat 12").
	if suffix {
		s := h.Start
		for s > 0 && (isWordByteLetter(t[s-1]) || t[s-1] == '-') && h.Start-s < 30 {
			s--
		}
		if h.Start-s < 3 {
			return 0, 0, false
		}
		if ns, ne := wordFwd(t, h.End); ns >= 0 && isDigit(t[ns]) {
			if e, ok := houseNumberAt(t, ns); ok && ne > 0 {
				return s, e, true
			}
		}
		// "Berliner Str. 5": preceded by a capitalised word with a space.
		return 0, 0, false
	}
	// Style A: NUM Words TYPE  (221B Baker Street)
	words := 0
	s := h.Start
	for words < 4 {
		ws, we := wordBack(t, s)
		if ws < 0 || we != s && strings.TrimSpace(t[we:s]) != "" && strings.TrimSpace(t[we:s]) != "," {
			break
		}
		if isCapWord(t, ws, we) || nameParticles[low[ws:we]] || isOrdinal(low[ws:we]) {
			s = ws
			words++
			continue
		}
		break
	}
	if words > 0 && !notStreetName[low[s:s+wordLen(t, s)]] {
		if ns, _ := wordBack(t, s); ns >= 0 && isDigit(t[ns]) && !referenceBefore(low, ns) {
			if e, ok := houseNumberAt(t, ns); ok && e <= s+1 {
				end := h.End
				if t[end-1] != '.' && end < len(t) && t[end] == '.' {
					end++
				}
				return ns, end, true
			}
		}
	}
	// Style B: NUM TYPE Words (12 rue de la Paix)
	if ns, _ := wordBack(t, h.Start); ns >= 0 && isDigit(t[ns]) && !referenceBefore(low, ns) {
		if e, ok := houseNumberAt(t, ns); ok && e <= h.Start {
			end := h.End
			w := 0
			p := end
			for w < 4 {
				ws, we := wordFwd(t, p)
				if ws < 0 || ws > p+2 {
					break
				}
				if isCapWord(t, ws, we) || nameParticles[low[ws:we]] || low[ws:we] == "des" || low[ws:we] == "du" || low[ws:we] == "l'" {
					end = we
					p = we
					w++
					continue
				}
				break
			}
			if w > 0 {
				return ns, end, true
			}
		}
	}
	// Style E: Word TYPE NUM (Wiener Straße 45, Berliner Allee 7)
	if isCapWord(t, h.Start, h.End) && (typeWord == "straße" || typeWord == "strasse" || typeWord == "gasse" || typeWord == "platz" || typeWord == "allee" || typeWord == "weg" || typeWord == "ring" || typeWord == "gade" || typeWord == "vej" || typeWord == "gata" || typeWord == "gatan") {
		if ws, we := wordBack(t, h.Start); ws >= 0 && we <= h.Start && isCapWord(t, ws, we) && !notStreetName[low[ws:we]] {
			if ns, _ := wordFwd(t, h.End); ns >= 0 && isDigit(t[ns]) {
				if e, ok := houseNumberAt(t, ns); ok {
					return ws, e, true
				}
			}
		}
	}
	// Style C: TYPE Words NUM (Calle Mayor 5, Via Roma 10, ul. Długa 5)
	if isCapWord(t, h.Start, h.End) || typeWord == "ul." || typeWord == "al." || typeWord == "os." || typeWord == "via" || typeWord == "rua" || typeWord == "calle" {
		p := h.End
		end := p
		w := 0
		for w < 4 {
			ws, we := wordFwd(t, p)
			if ws < 0 || ws > p+2 {
				break
			}
			if isDigit(t[ws]) {
				if e, ok := houseNumberAt(t, ws); ok && w > 0 {
					return h.Start, e, true
				}
				break
			}
			if isCapWord(t, ws, we) || nameParticles[low[ws:we]] || low[ws:we] == "das" || low[ws:we] == "dos" {
				end = we
				p = we
				w++
				continue
			}
			break
		}
		_ = end
	}
	return 0, 0, false
}

func isOrdinal(w string) bool {
	return w == "1st" || w == "2nd" || w == "3rd" || strings.HasSuffix(w, "th") && len(w) <= 4 && isDigit(w[0])
}

var (
	jpAddrRe = regexp.MustCompile(`(?:〒\s?[0-9０-９]{3}[-ー−][0-9０-９]{4}\s*)?[\p{Han}ぁ-んァ-ヶー]{2,6}[都道府県][\p{Han}ぁ-んァ-ヶー]{1,12}[市区町村郡][\p{Han}ぁ-んァ-ヶー0-9０-９丁目番地号－ー\-]{1,24}`)
	cnAddrRe = regexp.MustCompile(`[\p{Han}]{2,8}[省市][\p{Han}]{1,10}[区县市][\p{Han}0-9]{1,16}[路街道巷][\p{Han}0-9]{0,12}号?`)
)

func addressDetector() *detector {
	class := "personal.address"
	return newDetector(class+"/street", "pattern", "Postal address", "House number and street name in English, German, French, Spanish, Italian, Portuguese, Dutch, Swedish, Polish, Japanese or Chinese layouts, stronger with a postal code.", 512, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		seen := map[int]bool{}
		report := func(start, end int, base float64, structure string, strong bool) {
			if seen[start] {
				return
			}
			seen[start] = true
			e := newEv(base)
			w := 2.2
			if strong {
				w = 2.6
			}
			e.pos("structure", structure, w)
			e.checked = strong
			full, postal, unit := addressTail(t, end)
			if postal {
				e.pos("structure", "a postal code and place follow", 1.2)
				e.checked = true
			}
			if unit {
				e.pos("structure", "a unit, floor or apartment is given", 0.4)
			}
			c.fieldEv(e, class, false)
			c.ctxEv(e, class, start, full)
			if c.bizPlace(start) && !c.personEvidence(start, full) {
				e.organisation = "the text says where the organisation is: an office or shop address"
			}
			if c.neighborIs("personal.name") {
				e.pos("structure", "the record also holds a name field", 0.4)
			}
			c.testFieldEv(e)
			c.stateContext(e, start, full)
			c.whose(e, e.organisation, start, full, true)
			c.report(emit, class, start, full, e, 0.9)
		}
		for _, sp := range c.valueSpans(class) {
			a, b := sp.a, sp.b
			if b-a >= 6 && b-a <= 200 && (strings.ContainsAny(t[a:b], "0123456789") || strings.Count(t[a:b], " ") >= 2) && !strings.Contains(t[a:b], "@") {
				e := newEv(-1.5)
				c.fieldEvInfo(e, class, false, sp.f)
				if loc := postalRe.FindStringIndex(t[a:b]); loc != nil || containsAny(c.s.Lower[a:b], "street", "road", "avenue", "straße", "strasse", "rue ", "calle", "via ", "rua ", "straat") {
					e.pos("structure", "contains a street type or postal code", 1.2)
				}
				org := ""
				if h, ok := c.nearHit("neg.premises", a, b); ok {
					org = "nearby term \"" + c.s.Lower[h.Start:h.End] + "\" says this is where a business can be found"
				}
				c.testFieldEv(e)
				if org == "" && c.organisationContact(a, b) {
					org = "the text gives it to an organisation or a place"
				}
				e.organisation = org
				c.report(emit, class, a, b, e, 0.95)
			}
		}
		if !c.hasHits() {
			return
		}
		for _, h := range c.hitsOf("addr.type") {
			if s, e, ok := c.addressAround(h, false); ok {
				report(s, e, -2.0, "house number, street name and street type", strongStreetTypes[c.s.Lower[h.Start:h.End]])
			}
		}
		for _, h := range c.hitsOf("addr.suffix") {
			if s, e, ok := c.addressAround(h, true); ok {
				report(s, e, -2.0, "street name with a street suffix and a house number", !weakSuffix[strings.TrimLeft(c.s.Lower[h.Start:h.End], "~")])
			}
		}
		if hasNonASCII(t) {
			for _, m := range scriptAddrRe.FindAllStringIndex(t, 6) {
				report(m[0], m[1], -1.8, "a house or street word, a number, a place and a postal code in Devanagari or Arabic", true)
			}
		}
		if len(c.hitsOf("addr.pobox")) > 0 {
			for _, m := range poBoxRe.FindAllStringIndex(t, 4) {
				report(m[0], m[1], -2.0, "a post office box", true)
			}
		}
		if strings.Contains(t, "〒") || strings.Contains(t, "都") || strings.Contains(t, "県") {
			for _, m := range jpAddrRe.FindAllStringIndex(t, 8) {
				if m[1]-m[0] >= 12 {
					report(m[0], m[1], -1.5, "Japanese prefecture, city and block layout", true)
				}
			}
		}
		if strings.Contains(t, "号") && (strings.Contains(t, "省") || strings.Contains(t, "市")) {
			for _, m := range cnAddrRe.FindAllStringIndex(t, 8) {
				report(m[0], m[1], -1.5, "Chinese province, city and street layout", true)
			}
		}
	})
}

// categoryDetector finds value words of a sensitive personal category.
func categoryDetector(class, dict, title, explain string) *detector {
	set := dictSetName(dict)
	return newDetector(class+"/dictionary", "dictionary", title, explain, 64, []string{class}, func(c *ctx, emit func(classify.Match)) {
		for _, sp := range c.valueSpans(class) {
			a, b := sp.a, sp.b
			if b-a > 60 || strings.ContainsAny(c.text[a:b], "0123456789@") {
				continue
			}
			e := newEv(-2.2)
			c.fieldEvInfo(e, class, false, sp.f)
			dictHit := false
			for _, hh := range c.hitsOf(set) {
				if hh.Start >= a && hh.End <= b {
					dictHit = true
				}
			}
			if dictHit {
				e.pos("dictionary", "value contains a known "+shortClass(class)+" term", 2.0)
			} else {
				e.neg("dictionary", "value is not in the term list", 0.5)
			}
			c.testFieldEv(e)
			c.report(emit, class, a, b, e, 0.95)
		}
		if !c.hasHits() {
			return
		}
		for _, h := range c.hitsOf(set) {
			e := newEv(-3.2)
			e.pos("dictionary", "known "+shortClass(class)+" term", 1.5)
			c.ctxEv(e, class, h.Start, h.End)
			if !e.labelled {
				continue
			}
			c.testFieldEv(e)
			c.report(emit, class, h.Start, h.End, e, 0.9)
		}
	})
}

var base64ish = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{32,}$`)

func biometricDetector() *detector {
	class := "personal.biometric"
	return newDetector(class+"/template", "context", "Biometric template", "An opaque encoded value in a biometric field, or next to wording such as \"fingerprint template\".", 0, []string{class}, func(c *ctx, emit func(classify.Match)) {
		c.templateTokens(emit)
		for _, sp := range c.valueSpans(class) {
			a, b := sp.a, sp.b
			if b-a >= 24 {
				e := newEv(-1.5)
				c.fieldEvInfo(e, class, false, sp.f)
				if base64ish.MatchString(c.text[a:b]) {
					e.pos("format", "long encoded value, typical of a template", 1.0)
				}
				c.testFieldEv(e)
				c.report(emit, class, a, b, e, 0.95)
			}
		}
		for _, h := range c.hitsOf(ctxSet(class)) {
			p := h.End
			for p < len(c.text) && p-h.End < 8 && (c.text[p] == ' ' || c.text[p] == ':' || c.text[p] == '=' || c.text[p] == '"') {
				p++
			}
			q := p
			for q < len(c.text) && (isAlnum(c.text[q]) || strings.IndexByte("+/=_-", c.text[q]) >= 0) {
				q++
			}
			if q-p < 32 {
				continue
			}
			e := newEv(-2.5)
			e.pos("format", "long encoded value follows the wording", 1.0)
			c.ctxEv(e, class, p, q)
			c.testFieldEv(e)
			c.report(emit, class, p, q, e, 0.9)
		}
	})
}

// birthDateCue reports structure that makes an unlabelled date look like a
// date of birth: it follows a name and a comma ("Anna Ruiz, 1984-05-02, 40213"),
// it is the whole value of a free-text field, or it stands alone on a line.
func (c *ctx) birthDateCue(start, end int) bool {
	t := c.text
	for _, r := range c.nameDateRecords() {
		if r.dateStart == start {
			return true
		}
	}
	ls, _ := c.lineOf(start)
	pre := strings.TrimRight(t[ls:start], " ")
	if strings.HasSuffix(pre, ",") {
		w := strings.TrimSuffix(pre, ",")
		if i := strings.LastIndexAny(w, ":=\"|"); i >= 0 {
			w = w[i+1:]
		}
		w = strings.TrimSpace(w)
		if r, _ := utf8.DecodeRuneInString(w); w != "" && (unicode.IsLetter(r) && len(strings.Fields(w)) <= 4 && !strings.ContainsAny(w, "0123456789")) {
			return true
		}
	}
	if k := c.fieldKey(start); k != "" && messageKey(k) {
		return true
	}
	return c.aloneOnLine(start, end)
}

// namedDatePossible reports whether [lo,hi) has a four-digit group that a one
// or two digit group precedes with a letter between them ("5 March 2024") or
// before them ("March 5, 2024"). It only rules out text the two named-date
// expressions cannot match; they still decide.
func (c *ctx) namedDatePossible(lo, hi int) bool {
	gs := c.s.Groups
	t := c.text
	i, _ := searchGroup(gs, lo)
	for ; i < len(gs) && gs[i].End <= hi; i++ {
		g := gs[i]
		if g.N != 4 || i == 0 || gs[i-1].N > 2 || gs[i-1].Start < lo {
			continue
		}
		p := gs[i-1]
		if hasLetter(t[p.End:g.Start]) || hasLetter(t[max(lo, p.Start-16):p.Start]) {
			return true
		}
	}
	return false
}

// wordLen returns the length of the word that starts at s.
func wordLen(t string, s int) int {
	e := s
	for e < len(t) && (isWordByteLetter(t[e]) || t[e] == '\'') {
		e++
	}
	return e - s
}

// referenceBefore reports a word such as "chapter" or "order" just before the
// number at ns: the number then numbers something else than a house.
func referenceBefore(low string, ns int) bool {
	e := ns
	for e > 0 && (low[e-1] == ' ' || low[e-1] == '.' || low[e-1] == '#') {
		e--
	}
	s := e
	for s > 0 && (isWordByteLetter(low[s-1])) {
		s--
	}
	return s < e && referenceWords[low[s:e]]
}

// weakSuffix lists compound endings that name places other than streets
// about as often ("Bahnhof 12", "Marktplatz" is a street but "Zeile" is not).
var weakSuffix = toSet("hof", "berg", "markt", "tor", "brücke", "zeile", "kai", "promenade", "steig", "stieg", "pfad", "ufer")

// scriptAddrRe covers the address layouts of Hindi and Arabic text: a house or
// street word, a number, the place and a six-digit PIN code or five-digit
// postal code.
var scriptAddrRe = regexp.MustCompile(`(?:(?:मकान|फ्लैट|प्लॉट|घर|गली|मार्ग|रोड)[ \t]*(?:नं\.?|संख्या)?[ \t]*[0-9०-९]+[^\n]{0,70}?[0-9]{6})|(?:(?:شارع|طريق|حي)[^\n0-9]{2,50}[0-9]{1,4}[^\n0-9]{0,40}[0-9]{5})`)

// bizPlace reports wording that places an organisation just before start: "our
// office is at", "visit us", "Anfahrt". It looks back over the sentence or two
// before the value and a little after, in the same paragraph.
func (c *ctx) bizPlace(start int) bool {
	hs := c.hitsOf("biz.place")
	if len(hs) == 0 {
		return false
	}
	lo := max(0, start-220)
	if k := strings.LastIndex(c.text[lo:start], "\n\n"); k >= 0 {
		lo += k
	}
	for _, h := range hs {
		if h.End > lo && h.Start < start+40 {
			return true
		}
	}
	return false
}

// approxWords stand before an estimated age.
var approxWords = []string{"approx ", "approx. ", "about ", "around ", "circa ", "ca. ", "environ ", "aproximadamente ", "ongeveer ", "etwa ", "około ", "ungefär "}

// yearWords follow an age.
var yearWords = []string{" years", " yrs", " ans", " jahre", " años", " anni", " anos", " jaar", " år", " lat"}

// agesInProse reads the two ways prose gives an age without the word for it:
// "approx 44 years" and, after a person's name, "Mabel Roscoe, 46, ...".
func (c *ctx) agesInProse(emit func(classify.Match)) {
	const class = "personal.age"
	t := c.text
	if len(t) < 8 || len(t) > 1<<16 {
		return
	}
	for _, g := range c.s.Groups {
		if g.N != 2 || g.Wide || atoi(t[g.Start:g.End]) < 16 {
			continue
		}
		why := ""
		if (strings.HasPrefix(c.s.Lower[g.End:], ",") || yearsThenBreak(c.s.Lower[g.End:])) && g.Start >= 2 && t[g.Start-2:g.Start] == ", " {
			for _, m := range c.namesFrom(g.Start - 80) {
				if m.Start >= g.Start {
					break
				}
				if m.End == g.Start-2 && (m.Confidence >= classify.DefaultFloor || c.givenNameLeads(m.Start, m.End)) {
					why = "the number follows a person's name between commas"
				}
			}
		}
		if why == "" {
			for _, y := range yearWords {
				if strings.HasPrefix(c.s.Lower[g.End:], y) {
					head := c.s.Lower[max(0, g.Start-16):g.Start]
					for _, a := range approxWords {
						if strings.HasSuffix(head, a) {
							why = "an estimate of years stands as an age"
						}
					}
				}
			}
		}
		if why == "" && yearsThenBreak(c.s.Lower[g.End:]) && strings.HasSuffix(c.s.Lower[max(0, g.Start-6):g.Start], "tiene ") {
			why = "\"tiene N años\" says how old somebody is"
		}
		if why == "" {
			continue
		}
		e := newEv(-1.0)
		e.pos("structure", why, 2.2)
		e.labelled = true
		c.testFieldEv(e)
		c.report(emit, class, g.Start, g.End, e, 0)
	}
}

// templatePrefixes begin the identifier that a biometric system gives an
// enrolled template: the sensor or modality, a separator, an opaque value.
var templatePrefixes = []string{"iris-", "iris_", "faceid:", "face-", "face_", "voiceprint_", "voiceprint-", "vp_", "fpt_", "fpt-", "fp_template_", "fingerprint_"}

func (c *ctx) templateTokens(emit func(classify.Match)) {
	const class = "personal.biometric"
	t := c.text
	for _, p := range templatePrefixes {
		for from := 0; from < len(t); {
			k := strings.Index(t[from:], p)
			if k < 0 {
				break
			}
			a := from + k
			e := a + len(p)
			digit, lower, upper := false, false, false
			for e < len(t) && e-a < 200 && (isAlnum(t[e]) || t[e] == '+' || t[e] == '/' || t[e] == '=') {
				digit = digit || isDigit(t[e])
				lower = lower || isLower(t[e])
				upper = upper || isUpper(t[e])
				e++
			}
			from = a + len(p)
			if a > 0 && wordAt(t, a-1) || e-a-len(p) < 24 || !digit || !lower || !upper {
				continue
			}
			ev := newEv(-1.0)
			ev.pos("format", "the prefix of a biometric system and a long opaque value", 2.4)
			ev.labelled = true
			c.testFieldEv(ev)
			c.report(emit, class, a, e, ev, 0)
		}
	}
}

// yearsThenBreak reports a word for years that ends the statement: "48 años,"
// is an age, "36 years of experience" is not.
func yearsThenBreak(rest string) bool {
	for _, y := range yearWords {
		if after, ok := strings.CutPrefix(rest, y); ok {
			return after == "" || after[0] == ',' || after[0] == '.' || after[0] == '\n' || after[0] == ';'
		}
	}
	return false
}
