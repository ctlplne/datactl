package detect

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/classify"
)

// Whole-document classes are judged from several independent kinds of
// evidence, each added in log-odds so that an operator can read why a text was
// flagged and what spoke against it:
//
//   - a title or heading that names the genre (position matters: the same word
//     inside a sentence is weaker),
//   - the roles and operative language of the genre,
//   - structure: numbered clauses, a signature block, the "To / From / Re"
//     header of a memo, lines of metrics,
//   - secrecy or process vocabulary and wording that looks ahead,
//   - against it: wording of public texts (press releases, tutorials, job
//     advertisements, textbooks), a form whose fields are still empty.
//
// A genre needs at least two kinds before it reports anything, so a single
// strong word never decides alone and ten weak words of one kind never add up
// to a finding.

// genreLine describes one line of the document.
type genreLine struct {
	a, b     int  // trimmed content, without bullet, markdown mark or clause number
	numbered bool // starts with a clause or list number
	heading  bool
	blank    bool
}

// genreInfo is the structural reading of the text shared by the genres.
type genreInfo struct {
	lines        []genreLine
	firstContent int // index of the first non-blank line, or -1
	clauses      int // lines that begin with a clause number or article marker
	signatures   int // lines that look like part of a signature block
	placeholders int // unfilled fields: [Name], {{date}}, <<x>>, a blank inside a sentence
	memoHeader   int // header lines such as "To:", "From:", "Re:", "Date:"
	sentences    int // lines that read like full sentences
}

var memoLabels = []string{"to", "from", "cc", "re", "subject", "date", "an", "von", "betreff", "datum", "à", "de", "objet", "para", "asunto", "fecha", "assunto", "da", "oggetto", "data", "aan", "onderwerp", "do", "temat", "till", "ämne", "宛先", "差出人", "件名", "日付", "收件人", "发件人", "主题", "日期", "प्रति", "से", "विषय", "दिनांक", "إلى", "من", "الموضوع", "التاريخ"}

var signatureCues = []string{"signed", "signature", "sincerely", "unterschrift", "unterzeichnet", "signature", "signé", "firma", "firmado", "assinatura", "assinado", "firma", "firmato", "handtekening", "ondertekend", "podpis", "underskrift", "署名", "記名", "押印", "签字", "签章", "盖章", "हस्ताक्षर", "التوقيع", "in witness whereof", "zu urkund dessen", "en foi de quoi", "en fe de lo cual", "em fé do que", "in fede", "ten blijke waarvan", "na dowód", "till bevis", "成立の証として"}

// headLines and tailLines bound the lines of a long text that are read.
const (
	headLines = 300
	tailLines = 60
)

func (c *ctx) genre() *genreInfo {
	if c.gen != nil {
		return c.gen
	}
	t := c.text
	gi := &genreInfo{firstContent: -1}
	c.gen = gi
	ls := c.s.Lines
	if len(ls) > 4000 {
		ls = ls[:4000]
	}
	gi.lines = make([]genreLine, 0, len(ls))
	for i, start := range ls {
		if i >= headLines && i < len(ls)-tailLines {
			// A long text is judged from its opening and its end, where
			// titles, headers and signature blocks stand; the middle only
			// adds numbered clauses, which saturate quickly.
			gi.lines = append(gi.lines, genreLine{})
			continue
		}
		end := len(t)
		if i+1 < len(c.s.Lines) {
			end = c.s.Lines[i+1] - 1
		}
		a, b := trimSpan(t, start, end)
		l := genreLine{a: a, b: b, blank: a >= b}
		if l.blank {
			gi.lines = append(gi.lines, l)
			continue
		}
		if gi.firstContent < 0 {
			gi.firstContent = i
		}
		a, l.numbered = stripMarker(t, a, b)
		l.a = a
		gi.lines = append(gi.lines, l)
		if l.numbered {
			gi.clauses++
		}
	}
	// Headings need the neighbours, so they are decided in a second pass.
	nonBlank := 0
	for i := range gi.lines {
		l := &gi.lines[i]
		if l.blank || l.a == 0 && l.b == 0 {
			continue
		}
		nonBlank++
		line := t[l.a:l.b]
		if lab, rest := labelPrefix(line); lab != "" {
			if containsFold(memoLabels, lab) {
				gi.memoHeader++
			}
			if lab == "subject" || lab == "re" || lab == "betreff" || lab == "objet" || lab == "asunto" || lab == "assunto" || lab == "oggetto" || lab == "onderwerp" || lab == "temat" || lab == "ämne" || lab == "件名" || lab == "主题" || lab == "विषय" || lab == "الموضوع" || lab == "regarding" || lab == "title" {
				l.a += rest
				l.heading = true
				continue
			}
		}
		prevBlank := i == 0 || gi.lines[i-1].blank
		nextBlank := i+1 >= len(gi.lines) || gi.lines[i+1].blank
		l.heading = isHeadingText(line, nonBlank <= 2, prevBlank || nextBlank)
		if !l.heading && signatureLine(line) {
			gi.signatures++
		}
		if !l.heading && looksSentence(line) {
			gi.sentences++
		}
	}
	gi.placeholders = countPlaceholders(t[:min(len(t), 32<<10)])
	return gi
}

// stripMarker removes a bullet, markdown mark or clause number from the start
// of the line and reports whether a number or article marker was there.
func stripMarker(t string, a, b int) (int, bool) {
	numbered := false
	for a < b && (t[a] == '#' || t[a] == '*' || t[a] == '-' || t[a] == '>' || t[a] == '\t' || t[a] == ' ') {
		a++
	}
	if strings.HasPrefix(t[a:b], "•") || strings.HasPrefix(t[a:b], "·") {
		a += len("•")
	}
	s := t[a:b]
	switch {
	case s == "":
		return a, false
	case s[0] >= '0' && s[0] <= '9':
		i := 0
		for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
			i++
		}
		if i < len(s) && (s[i] == ')' || s[i] == ' ') || i == len(s) {
			if i < len(s) && s[i] == ')' {
				i++
			}
			rest := strings.TrimLeft(s[i:], " \t")
			if rest != "" && (rest[0] < '0' || rest[0] > '9') {
				numbered = true
				a += len(s) - len(rest)
			}
		}
	case s[0] == '(':
		if k := strings.IndexByte(s, ')'); k > 1 && k <= 5 {
			rest := strings.TrimLeft(s[k+1:], " \t")
			if rest != "" {
				numbered = true
				a += len(s) - len(rest)
			}
		}
	case strings.HasPrefix(s, "§"):
		rest := strings.TrimLeft(strings.TrimLeft(s[len("§"):], " "), "0123456789.")
		rest = strings.TrimLeft(rest, " .:-–")
		if rest != "" {
			numbered = true
			a += len(s) - len(rest)
		}
	case strings.HasPrefix(s, "第"):
		if k := strings.Index(s, "条"); k > 0 && k <= 30 {
			numbered = true
			a += k + len("条")
		}
	default:
		low := strings.ToLower(s[:min(len(s), 20)])
		for _, w := range []string{"article ", "section ", "clause ", "artikel ", "article ", "artículo ", "artigo ", "articolo ", "art. ", "art ", "sección ", "seção ", "sezione ", "rozdział ", "avsnitt ", "paragraf ", "§ "} {
			if strings.HasPrefix(low, w) {
				rest := s[len(w):]
				k := 0
				for k < len(rest) && (rest[k] >= '0' && rest[k] <= '9' || rest[k] == '.' || rest[k] == 'I' || rest[k] == 'V' || rest[k] == 'X' || rest[k] == 'A' && k == 0 && false) {
					k++
				}
				if k > 0 {
					numbered = true
					a += len(w) + k
					for a < b && (t[a] == ' ' || t[a] == '.' || t[a] == ':' || t[a] == '-' || t[a] == '\t') {
						a++
					}
				}
				break
			}
		}
	}
	return a, numbered
}

// labelPrefix splits "Subject: text" into the lower-case label and the offset
// of the text. Labels are one or two short words followed by a colon.
func labelPrefix(line string) (string, int) {
	head := line[:min(len(line), 28)]
	k := strings.IndexAny(head, ":：")
	if k <= 0 || k > 24 {
		return "", 0
	}
	if strings.Count(head[:k], " ") > 1 || strings.TrimSpace(head[:k]) == "" {
		return "", 0
	}
	lab := strings.ToLower(strings.TrimSpace(line[:k]))
	w := 1
	if line[k] != ':' {
		w = len("：")
	}
	rest := k + w
	for rest < len(line) && line[rest] == ' ' {
		rest++
	}
	return lab, rest
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// isHeadingText decides whether a line reads as a title or heading: short,
// without sentence punctuation, and written in capitals, title case, as a
// label ending in a colon, or as a short line of Han or kana text.
func isHeadingText(s string, early, isolated bool) bool {
	if len(s) > 400 {
		return false
	}
	n := utf8.RuneCountInString(s)
	if n == 0 || n > 100 {
		return false
	}
	last, _ := utf8.DecodeLastRuneInString(s)
	switch last {
	case '.', '!', '?', '。', '！', '？', ';', '；', ',', '，':
		return false
	}
	if strings.Count(s, ", ") > 1 {
		return false
	}
	if last == ':' || last == '：' {
		return true
	}
	letters, upper, lower, cjk := 0, 0, 0, 0
	words, caps := 0, 0
	inWord := false
	for _, r := range s {
		switch {
		case isCJKRune(r):
			cjk++
			letters++
			inWord = false
		case unicode.IsLetter(r):
			letters++
			if unicode.IsUpper(r) {
				upper++
				if !inWord {
					words++
					caps++
				}
			} else {
				lower++
				if !inWord {
					words++
				}
			}
			inWord = true
		default:
			inWord = false
		}
	}
	switch {
	case letters == 0:
		return false
	case cjk*2 >= letters:
		return n <= 40
	case lower == 0 && upper >= 3:
		return true
	case words >= 1 && caps*10 >= words*6:
		return true
	case (early || isolated) && n <= 60 && !strings.Contains(s, " the ") && words <= 8:
		return true
	}
	return false
}

// looksSentence reports a line that is running prose: long, with a verb-like
// shape, ending in a full stop.
func looksSentence(s string) bool {
	if len(s) < 40 {
		return false
	}
	last, _ := utf8.DecodeLastRuneInString(s)
	return last == '.' || last == '。' || last == '!' || last == '?'
}

// signatureLine reports a line of a signature block.
func signatureLine(s string) bool {
	if len(s) > 120 {
		return false
	}
	low := strings.ToLower(s[:min(len(s), 40)])
	for _, cue := range signatureCues {
		if strings.HasPrefix(low, cue) {
			return true
		}
	}
	if strings.HasPrefix(s, "/s/") || strings.HasPrefix(s, "By:") || strings.HasPrefix(s, "by:") {
		return true
	}
	// A rule such as "________" or "............" with at most a short label.
	run := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '_' || s[i] == '.' && i > 0 && s[i-1] == '.' {
			run++
			if run >= 8 {
				return len(s) <= 60
			}
		} else {
			run = 0
		}
	}
	return false
}

// countPlaceholders counts fields left empty in a template: [Name], <<date>>,
// {{client}}, "[•]" and a run of underscores in the middle of a sentence.
func countPlaceholders(t string) int {
	n := 0
	for i := 0; i < len(t); i++ {
		switch t[i] {
		case '[':
			if k := strings.IndexByte(t[i+1:min(len(t), i+40)], ']'); k > 0 {
				in := t[i+1 : i+1+k]
				if in == "•" || in == "●" || in == "…" || strings.Trim(in, "_ .") == "" || bracketField(in) {
					n++
					i += k
				}
			}
		case '{':
			if strings.HasPrefix(t[i:], "{{") {
				if k := strings.Index(t[i:min(len(t), i+40)], "}}"); k > 0 {
					n++
					i += k
				}
			}
		case '<':
			if strings.HasPrefix(t[i:], "<<") {
				if k := strings.Index(t[i:min(len(t), i+40)], ">>"); k > 0 {
					n++
					i += k
				}
			}
		case '_':
			j := i
			for j < len(t) && t[j] == '_' {
				j++
			}
			if j-i >= 4 && i > 0 && t[i-1] == ' ' && j < len(t) && (t[j] == ' ' || t[j] == ',' || t[j] == '.') && !atLineStart(t, i) {
				n++
			}
			i = j
		}
	}
	return n
}

func atLineStart(t string, i int) bool {
	for i > 0 && (t[i-1] == ' ' || t[i-1] == '\t') {
		i--
	}
	return i == 0 || t[i-1] == '\n'
}

// bracketField reports a short bracketed label such as "Name" or "INSERT DATE".
func bracketField(s string) bool {
	if len(s) < 2 || len(s) > 30 || strings.ContainsAny(s, "0123456789.,;:") {
		return false
	}
	if letters := strings.Trim(s, " _-"); len(letters) >= 3 && strings.ToUpper(letters) == letters && strings.ToLower(letters) != letters {
		return true // [DIAGNOSIS], [CODE NAME]
	}
	low := strings.ToLower(s)
	for _, w := range []string{"name", "date", "company", "party", "address", "insert", "amount", "title", "client", "customer", "employee", "city", "signature", "position", "project", "namen", "datum", "firma", "nom", "fecha", "nombre", "data", "nome", "naam", "imię", "namn", "氏名", "日付", "名称", "姓名", "日期", "公司"} {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

// genreEval accumulates the evidence of one genre.
type genreEval struct {
	c     *ctx
	e     *ev
	info  *genreInfo
	kinds int
	end   int // the core of the text ends here, see coreEnd
}

// hits returns the hits of a set inside the core of the text.
func (g *genreEval) hits(set string) []classify.Hit {
	hs := g.c.hitsOf(set)
	if g.end >= len(g.c.text) || len(hs) == 0 {
		return hs
	}
	i := 0
	for i < len(hs) && hs[i].End <= g.end {
		i++
	}
	return hs[:i]
}

// coreEnd returns where the substance of a text ends: before the first quoted
// reply header, the closing line of a letter ("Best regards,"), a signature
// delimiter or a legal footer. What follows is correspondence boilerplate that
// says nothing about the document, but contains words such as "confidential".
func (c *ctx) coreEnd() int {
	t := c.text
	end := len(t)
	lineStartOf := func(p int) int {
		ls, _ := c.lineOf(p)
		return ls
	}
	for _, h := range c.hitsOf("g.reply") {
		end = min(end, lineStartOf(h.Start))
		break
	}
	for _, h := range c.hitsOf("name.closing") {
		ls, le := c.lineOf(h.Start)
		a, b := trimSpan(t, ls, le)
		if a == h.Start && b-a <= h.End-h.Start+3 && ls > 0 {
			end = min(end, ls)
			break
		}
	}
	if k := strings.Index(t[:end], "\n-- \n"); k >= 0 {
		end = k
	} else if k := strings.Index(t[:end], "\n--\n"); k >= 0 {
		end = k
	}
	if end < 40 {
		return len(t) // a text that is nothing but a reply or a closing line is judged whole
	}
	return end
}

// shortBoost makes up for the fewer words of a short passage: a paragraph that
// holds three telling terms is as telling as a long file that holds three.
func shortBoost(n int) float64 {
	switch {
	case n <= 500:
		return 1.2
	case n >= 2500:
		return 0
	}
	return 1.2 * float64(2500-n) / 2000
}

func (g *genreEval) add(kind, detail string, w float64) {
	if w <= 0 {
		return
	}
	g.e.pos(kind, detail, w)
	g.kinds++
}

func (g *genreEval) against(detail string, w float64) {
	if w <= 0 {
		return
	}
	g.e.neg("negative_term", detail, w)
}

// distinct counts the different terms of a set found in the text. A term that
// lies inside another hit of the set ("shall" in "shall not") counts once.
func (g *genreEval) distinct(set string) int {
	return len(g.distinctPats(set))
}

func (g *genreEval) distinctPats(set string) []int {
	hs := g.hits(set)
	if len(hs) == 0 {
		return nil
	}
	var pats []int
	for i, h := range hs {
		contained := false
		for j := max(0, i-6); j < min(len(hs), i+7); j++ {
			o := hs[j]
			if j != i && o.Start <= h.Start && o.End >= h.End && (o.Start < h.Start || o.End > h.End) {
				contained = true
				break
			}
		}
		if contained {
			continue
		}
		seen := false
		for _, p := range pats {
			if p == h.Pat {
				seen = true
				break
			}
		}
		if !seen {
			pats = append(pats, h.Pat)
		}
	}
	return pats
}

// headings counts the different terms of a set that stand in a title or
// heading: on a heading line and covering a good part of it, or on the first
// lines of the document.
func (g *genreEval) headings(set string) int {
	hs := g.hits(set)
	if len(hs) == 0 {
		return 0
	}
	t := g.c.text
	var pats []int
	for _, h := range hs {
		li := g.lineIndex(h.Start)
		if li < 0 {
			continue
		}
		l := g.info.lines[li]
		if !l.heading || h.Start < l.a || h.End > l.b {
			continue
		}
		early := li-g.info.firstContent < 3
		covers := (h.End-h.Start)*100 >= (l.b-l.a)*25
		if !covers && !early {
			continue
		}
		if !covers && l.b-l.a > 70 {
			continue
		}
		_ = t
		seen := false
		for _, p := range pats {
			if p == h.Pat {
				seen = true
			}
		}
		if !seen {
			pats = append(pats, h.Pat)
		}
	}
	return len(pats)
}

// lead counts the different terms of a set that open the document: within the
// first 80 bytes, before the first sentence ends ("Probation review for J. Doe:
// ..."). It is weaker than a heading line.
func (g *genreEval) lead(set string) int {
	hs := g.hits(set)
	if len(hs) == 0 || g.info.firstContent < 0 {
		return 0
	}
	t := g.c.text
	base := g.info.lines[g.info.firstContent].a
	var pats []int
	for _, h := range hs {
		if h.Start < base || h.Start-base > 80 || strings.ContainsAny(t[base:h.Start], ".!?。！？\n") {
			continue
		}
		seen := false
		for _, p := range pats {
			if p == h.Pat {
				seen = true
			}
		}
		if !seen {
			pats = append(pats, h.Pat)
		}
	}
	return len(pats)
}

// title adds the evidence of a title: a heading line weighs most, an opening
// phrase less, a mention inside the text least. It returns whether a heading
// or opening phrase was found.
func (g *genreEval) title(set, what string, heading, lead, mention float64) bool {
	if n := g.headings(set); n > 0 {
		g.add("structure", "a heading names "+what, heading)
		return true
	}
	if n := g.lead(set); n > 0 {
		g.add("structure", "the text opens with "+what, lead)
		return true
	}
	if n := g.distinct(set); n > 0 && mention > 0 {
		g.add("context_term", "the text mentions "+what, mention)
	}
	return false
}

func (g *genreEval) lineIndex(p int) int {
	ls := g.c.s.Lines
	lo, hi := 0, min(len(ls), len(g.info.lines))
	for lo < hi {
		m := (lo + hi) / 2
		if ls[m] <= p {
			lo = m + 1
		} else {
			hi = m
		}
	}
	return lo - 1
}

// ramp returns the weight for n distinct terms from a table: ws[0] for one,
// ws[1] for two and so on, the last value for more.
func ramp(n int, ws ...float64) float64 {
	if n <= 0 {
		return 0
	}
	return ws[min(n, len(ws))-1]
}

// publicAgainst adds the common arguments against: public wording and
// unfilled templates.
func (g *genreEval) publicAgainst(sets ...string) {
	n := g.distinct("g.public")
	if n > 0 {
		g.against(itoa(n)+" wording typical of public texts (press releases, guides, advertisements)", ramp(n, 1.5, 2.8, 3.6))
	}
	if n := g.distinct("g.public.weak"); n > 0 {
		g.against(itoa(n)+" wording of articles, courses or guides", ramp(n, 0.6, 1.2, 1.8))
	}
	if n := g.distinct("g.legal.teaching"); n > 0 {
		g.against(itoa(n)+" wording of teaching about the law", ramp(n, 1.8, 3.0))
	}
	for _, s := range sets {
		if k := g.distinct(s); k > 0 {
			g.against(itoa(k)+" wording of published or generic material", ramp(k, 1.2, 2.4, 3.2))
		}
	}
	if p := g.info.placeholders; p >= 3 {
		g.against(itoa(p)+" empty fields: this is a template, not a filled document", ramp(p-2, 2.4, 3.2))
	}
}

// secrecyHits counts distinct secrecy terms.
func (g *genreEval) secrecy() int { return g.distinct("g.secrecy") }

// forward reports forward-looking wording.
func (g *genreEval) forward() int { return g.distinct("g.forward") }

// genreSpec is one document class judged by genreEval.
type genreSpec struct {
	class, id, title, explain string
	prior                     float64
	minBytes                  int
	minKinds                  int
	eval                      func(g *genreEval)
}

func genreDetector(sp genreSpec) *detector {
	return newDetector(sp.id, "context", sp.title, sp.explain, 0, []string{sp.class}, func(c *ctx, emit func(classify.Match)) {
		if c.in.Field != "" {
			// A column that names the class: the cell is the document.
			for _, v := range c.valueSpans(sp.class) {
				e := newEv(-2.0)
				c.fieldEvInfo(e, sp.class, false, v.f)
				c.testFieldEv(e)
				c.report(emit, sp.class, v.a, v.b, e, 0.9)
			}
		}
		if len(c.text) < sp.minBytes || !c.hasHits() || !c.anyGenreHit() {
			return
		}
		end := c.coreEnd()
		g := &genreEval{c: c, e: newEv(sp.prior + shortBoost(end)), info: c.genre(), end: end}
		sp.eval(g)
		if g.kinds < sp.minKinds {
			return
		}
		if c.field != nil && c.field.test {
			g.e.test("test_context", "field or container name marks sample data")
		}
		g.e.labelled = true
		a, b := trimSpan(c.text, 0, len(c.text))
		c.report(emit, sp.class, a, b, g.e, 0.95)
	})
}

// anyGenreHit reports whether any genre vocabulary occurs, a cheap test that
// keeps ordinary cells away from the line analysis.
func (c *ctx) anyGenreHit() bool {
	for i := range c.sets {
		if strings.HasPrefix(c.sets[i].name, "g.") && !strings.HasPrefix(c.sets[i].name, "g.public") && c.sets[i].name != "g.label.subject" {
			return true
		}
	}
	return false
}

func genreSpecs() []genreSpec {
	return []genreSpec{
		contractSpec(), privilegedSpec(), dealSpec(), forecastSpec(), researchSpec(), exportSpec(), performanceSpec(), healthDocSpec(),
	}
}

func contractSpec() genreSpec {
	return genreSpec{class: "legal.contract", id: "legal.contract/terms", title: "Contract", minBytes: 90, minKinds: 2, prior: -3.2,
		explain: "A title that names an agreement, the roles of the parties, operative clause language and numbered clauses or a signature block, together.",
		eval: func(g *genreEval) {
			g.title("g.contract.title", "the instrument (agreement, contract, lease)", 2.0, 1.4, 0.4)
			if n := g.distinct("g.contract.roles"); n > 0 {
				g.add("context_term", itoa(n)+" distinct party roles (disclosing party, supplier, tenant and so on)", ramp(n, 0.6, 1.3, 1.9))
			}
			if n := g.distinct("g.contract.operative"); n > 0 {
				g.add("context_term", itoa(n)+" distinct operative terms (shall, governed by, termination, liability and so on)", ramp(n, 0.5, 1.0, 1.5, 1.9, 2.3, 2.5, 2.7))
			}
			if n := g.info.clauses; n >= 3 {
				g.add("structure", itoa(n)+" numbered clauses or articles", ramp(n-2, 0.9, 1.1, 1.3, 1.4))
			}
			if g.info.signatures > 0 {
				g.add("structure", "a signature block", 0.9)
			}
			g.publicAgainst()
		}}
}

func privilegedSpec() genreSpec {
	return genreSpec{class: "legal.privileged", id: "legal.privileged/terms", title: "Privileged communication", minBytes: 80, minKinds: 2, prior: -3.2,
		explain: "Privilege wording or a lawyer as author or addressee, with the vocabulary of a legal matter and advice.",
		eval: func(g *genreEval) {
			mark := g.distinct("g.priv.marking")
			counsel := g.distinct("g.priv.counsel")
			if mark > 0 {
				g.add("context_term", itoa(mark)+" privilege terms (attorney-client, work product, legal advice and so on)", ramp(mark, 2.6, 3.4))
			}
			if counsel > 0 {
				g.add("context_term", itoa(counsel)+" terms for counsel as author or addressee", ramp(counsel, 0.7, 1.2))
			}
			if w := g.distinct("g.priv.word"); w > 0 && mark == 0 && counsel > 0 {
				g.add("context_term", "the word privileged beside a lawyer", 1.4)
				mark = 1
			}
			if n := g.distinct("g.priv.matter"); n > 0 && (mark > 0 || counsel > 0) {
				g.add("context_term", itoa(n)+" terms of a legal matter (litigation, settlement, liability and so on)", ramp(n, 0.4, 0.8, 1.2, 1.4, 1.6))
			}
			if n := g.distinct("g.priv.advice"); n > 0 && (mark > 0 || counsel > 0) {
				g.add("context_term", itoa(n)+" phrases of advice or assessment", ramp(n, 0.5, 0.9))
			}
			if n := g.secrecy(); n > 0 && (mark > 0 || counsel > 0) {
				g.add("context_term", "handling instruction (do not forward, confidential)", 0.5)
			}
			if g.info.memoHeader >= 2 && (mark > 0 || counsel > 0) {
				g.add("structure", "letter or e-mail header lines", 0.3)
			}
			if mark == 0 && counsel == 0 {
				g.kinds = 0
			}
			if n := g.distinct("g.priv.notadvice"); n > 0 {
				g.against("the text says it is not legal advice", 3.5)
			}
			g.publicAgainst()
		}}
}

// codename reports a "Project Falcon" style code name: the project word
// followed by a capitalised word or a quoted name.
func (g *genreEval) codename() bool {
	t := g.c.text
	for _, h := range g.hits("g.deal.codename") {
		p := h.End
		for p < len(t) && (t[p] == ' ' || t[p] == '"' || t[p] == '\'' || t[p] == ':' || strings.HasPrefix(t[p:], "“") || strings.HasPrefix(t[p:], "「")) {
			if t[p] >= 0x80 {
				_, w := utf8.DecodeRuneInString(t[p:])
				p += w
			} else {
				p++
			}
		}
		if p >= len(t) {
			continue
		}
		r, _ := utf8.DecodeRuneInString(t[p:])
		if !unicode.IsUpper(r) && (r < 0x30A0 || r > 0x30FF || p != h.End) {
			continue
		}
		w := p
		for w < len(t) && (isAlnum(t[w]) || t[w] >= 0x80) {
			w++
		}
		// "Project Plan" and "Project Manager" are ordinary phrases.
		switch strings.ToLower(t[p:w]) {
		case "plan", "manager", "management", "team", "update", "status", "report", "timeline", "schedule", "budget", "overview", "summary", "scope", "charter", "lead", "leader", "owner", "office", "name", "number", "title", "description", "page", "phase", "kickoff", "the", "and":
			continue
		}
		return true
	}
	return false
}

func dealSpec() genreSpec {
	return genreSpec{class: "business.merger_acquisition", id: "business.merger_acquisition/terms", title: "Deal material", minBytes: 100, minKinds: 2, prior: -3.4,
		explain: "A transaction (acquisition, merger, purchase price), the deal process (due diligence, closing, approvals), a code name, secrecy and dates ahead.",
		eval: func(g *genreEval) {
			tr := g.distinct("g.deal.transaction")
			pr := g.distinct("g.deal.process")
			if tr > 0 {
				g.add("context_term", itoa(tr)+" transaction terms (acquisition, purchase price, term sheet and so on)", ramp(tr, 0.8, 1.6, 2.2, 2.6))
			}
			if pr > 0 {
				g.add("context_term", itoa(pr)+" deal process terms (due diligence, closing, approvals, data room and so on)", ramp(pr, 0.5, 1.0, 1.5, 2.0, 2.3))
			}
			if tr+pr > 0 {
				hold := 0 // evidence that the deal is held back
				if g.codename() {
					g.add("structure", "a project code name", 1.0)
					hold++
				}
				if n := g.secrecy(); n > 0 {
					g.add("context_term", itoa(n)+" secrecy terms", ramp(n, 0.7, 1.1))
					hold++
				}
				if n := g.distinct("g.unreleased"); n > 0 {
					g.add("context_term", "the text says the matter is not yet public", 1.2)
					hold++
				}
				if tr+pr < 3 && hold == 0 {
					g.kinds = 0 // a couple of deal words in plain talk is not deal material
				}
				if g.forward() > 0 {
					g.add("context_term", "wording that looks ahead (to be announced, expected to close)", 0.7)
				}
				if g.info.memoHeader >= 2 {
					g.add("structure", "memo header (To, From, Re)", 0.5)
				}
			}
			if n := g.distinct("g.deal.completed"); n > 0 {
				g.against("the deal is reported as completed", ramp(n, 2.2, 3.4))
			}
			g.publicAgainst()
		}}
}

// metricLines counts short lines that name a measure and carry a number.
func (g *genreEval) metricLines() int {
	c := g.c
	t := c.text
	n := 0
	hs := g.hits("g.fc.metric")
	last := -1
	for _, h := range hs {
		li := g.lineIndex(h.Start)
		if li == last || li < 0 {
			continue
		}
		l := g.info.lines[li]
		if l.b-l.a > 120 {
			continue
		}
		if strings.ContainsAny(t[h.End:l.b], "0123456789") {
			n++
			last = li
		}
	}
	return n
}

func forecastSpec() genreSpec {
	return genreSpec{class: "business.financial_forecast", id: "business.financial_forecast/terms", title: "Unreleased financial results", minBytes: 100, minKinds: 2, prior: -3.4,
		explain: "Forecast, guidance or preliminary figures with financial measures in lines of numbers, held back from release.",
		eval: func(g *genreEval) {
			est := g.distinct("g.fc.estimate")
			met := g.distinct("g.fc.metric")
			// Measures and figures alone are any sales summary. Something has to
			// say that they are an estimate or held back.
			if est == 0 && g.secrecy() == 0 && g.distinct("g.unreleased") == 0 && g.forward() == 0 {
				return
			}
			if est > 0 {
				g.add("context_term", itoa(est)+" terms of estimate or pre-release (forecast, guidance, unaudited and so on)", ramp(est, 0.8, 1.5, 2.0, 2.4))
			}
			if met > 0 {
				g.add("context_term", itoa(met)+" financial measures (revenue, EBITDA, net income and so on)", ramp(met, 0.3, 0.7, 1.1, 1.3, 1.5))
			}
			if est+met > 0 {
				if n := g.metricLines(); n >= 3 {
					g.add("structure", itoa(n)+" lines pair a measure with a figure", ramp(n-2, 1.0, 1.2, 1.4))
				}
				if n := len(g.hits("money.cur")); n >= 2 && est > 0 {
					g.add("format", "amounts with currency", 0.4)
				}
				if n := g.secrecy(); n > 0 {
					g.add("context_term", itoa(n)+" secrecy terms (embargo, do not distribute)", ramp(n, 0.9, 1.2))
				}
				if n := g.distinct("g.unreleased"); n > 0 {
					g.add("context_term", "the text says the figures are not yet public", ramp(n, 1.8, 2.2))
				}
				if g.forward() > 0 {
					g.add("context_term", "wording that looks ahead", 0.5)
				}
			}
			g.publicAgainst("g.fc.published")
		}}
}

func researchSpec() genreSpec {
	return genreSpec{class: "ip.research", id: "ip.research/terms", title: "Research material", minBytes: 100, minKinds: 2, prior: -3.6,
		explain: "Unpublished or protected research (patent pending, lab notebook, trade secret) with the vocabulary of experiments and results.",
		eval: func(g *genreEval) {
			pro := g.distinct("g.res.protected")
			if pro > 0 {
				g.add("context_term", itoa(pro)+" terms of unpublished or protected work (unpublished, patent pending, lab notebook and so on)", ramp(pro, 1.2, 2.0, 2.6))
			}
			if n := g.distinct("g.res.method"); n > 0 && pro > 0 {
				g.add("context_term", itoa(n)+" terms of experiment and results", ramp(n, 0.4, 0.8, 1.2, 1.5, 1.7, 1.9, 2.0, 2.1))
			}
			if pro >= 3 {
				g.add("context_term", "three or more independent marks of protected or unpublished work", 0.6)
			}
			if pro > 0 {
				if n := g.distinct("g.unreleased"); n > 0 {
					g.add("context_term", "the text says the matter is not yet public", 0.8)
				}
				if n := g.headings("g.res.method"); n >= 3 {
					g.add("structure", "section headings of a paper (abstract, methods, results)", 1.0)
				}
				if n := g.secrecy(); n > 0 {
					g.add("context_term", "handling instruction (confidential, do not circulate)", 0.6)
				}
			}
			if n := g.distinct("g.res.published"); n > 0 {
				g.against(itoa(n)+" marks of a published paper (doi, journal, open access)", ramp(n, 1.5, 2.5, 3.2))
			}
			g.publicAgainst()
		}}
}

// eccnTokens counts export control classification numbers such as 3A001 or
// 9E515: a digit, a letter A to E and three digits.
func (g *genreEval) eccnTokens() int {
	n := 0
	t := g.c.text
	for _, tk := range g.c.s.Tokens {
		if tk.End-tk.Start == 5 && tk.Digits == 4 && tk.Letters == 1 {
			s := t[tk.Start:tk.End]
			if s[0] >= '0' && s[0] <= '9' && (s[1] >= 'A' && s[1] <= 'E' || s[1] >= 'a' && s[1] <= 'e') {
				n++
			}
		}
	}
	return n
}

func exportSpec() genreSpec {
	return genreSpec{class: "ip.export_controlled", id: "ip.export_controlled/terms", title: "Export controlled data", minBytes: 30, minKinds: 2, prior: -3.0,
		explain: "A control regime or classification (ITAR, EAR, ECCN, dual-use list) together with a restriction on release.",
		eval: func(g *genreEval) {
			reg := g.distinct("g.exp.regime")
			ecc := 0
			if reg > 0 {
				ecc = g.eccnTokens()
			}
			if reg > 0 {
				g.add("context_term", itoa(reg)+" export control terms (ITAR, EAR, ECCN, dual-use and so on)", ramp(reg, 2.0, 2.8, 3.4))
			}
			if ecc > 0 {
				// A bare 3A001 is also a part number; it counts fully only
				// beside the wording of a control regime.
				g.add("format", "a classification number in the ECCN layout", 2.0)
			}
			if n := g.distinct("g.exp.restriction"); n > 0 && reg+ecc > 0 {
				g.add("context_term", itoa(n)+" restrictions on release or export", ramp(n, 1.0, 1.5))
			}
			if n := g.distinct("g.exp.about"); n > 0 {
				g.against(itoa(n)+" wording of a guide or regulation about export control", ramp(n, 1.5, 2.8))
			}
			g.publicAgainst()
		}}
}

func performanceSpec() genreSpec {
	return genreSpec{class: "employment.performance", id: "employment.performance/terms", title: "Performance review", minBytes: 60, minKinds: 2, prior: -2.7,
		explain: "A review, appraisal or disciplinary document: a title, rating and assessment wording, and the fields of a review form.",
		eval: func(g *genreEval) {
			ti2 := g.distinct("g.perf.title")
			ti := 0
			switch {
			case g.headings("g.perf.title") > 0:
				g.add("structure", "a heading names a review, appraisal or warning", 2.0)
				ti = 1
			case ti2 > 0:
				w := ramp(ti2, 0.9, 1.5, 2.4)
				what := itoa(ti2) + " review or disciplinary terms in the text"
				if g.lead("g.perf.title") > 0 {
					w = max(w, 1.2)
					what = "the text opens with the name of a review, appraisal or warning"
				}
				g.add("context_term", what, w)
				ti = 1
			}
			if n := g.distinct("g.perf.assess"); n < 2 && g.headings("g.perf.title") == 0 {
				g.kinds = 0 // a title that only opens the text, with a single word of assessment, is a headline
				return
			} else if n > 0 {
				g.add("context_term", itoa(n)+" terms of rating and assessment", ramp(n, 0.3, 0.8, 1.2, 1.4, 1.6, 1.8, 2.0))
			}
			if forms := g.formLines(); forms >= 3 {
				g.add("structure", itoa(forms)+" labelled fields of a form (employee, manager, rating, period)", 0.9)
			}
			if ti+ti2 == 0 {
				g.kinds = 0
			}
			if n := g.distinct("g.perf.generic"); n > 0 {
				g.against(itoa(n)+" wording of job advertisements, policies or advice", ramp(n, 1.0, 2.5, 3.5))
			}
			g.publicAgainst()
		}}
}

var formLabels = []string{"employee", "name", "manager", "supervisor", "reviewer", "rating", "score", "period", "review period", "department", "position", "job title", "date", "mitarbeiter", "vorgesetzter", "bewertung", "beurteilungszeitraum", "abteilung", "position", "employé", "responsable", "note", "période", "service", "poste", "empleado", "responsable", "calificación", "periodo", "departamento", "puesto", "colaborador", "gestor", "avaliação", "período", "cargo", "dipendente", "responsabile", "valutazione", "periodo", "reparto", "ruolo", "medewerker", "leidinggevende", "beoordeling", "periode", "afdeling", "functie", "pracownik", "przełożony", "ocena", "okres", "dział", "stanowisko", "medarbetare", "chef", "bedömning", "period", "avdelning", "befattning", "従業員", "氏名", "上司", "評価", "期間", "部署", "役職", "员工", "姓名", "主管", "评分", "考核期间", "部门", "职位", "कर्मचारी", "प्रबंधक", "रेटिंग", "अवधि", "विभाग", "पद", "الموظف", "المدير", "التقييم", "الفترة", "القسم", "المنصب"}

// formLines counts lines of the form "Label: value" whose label belongs to a
// review form.
func (g *genreEval) formLines() int {
	n := 0
	t := g.c.text
	for _, l := range g.info.lines {
		if l.blank {
			continue
		}
		if lab, _ := labelPrefix(t[l.a:l.b]); lab != "" && containsFold(formLabels, lab) {
			n++
		}
	}
	return n
}

func healthDocSpec() genreSpec {
	return genreSpec{class: "health.condition", id: "health.condition/document", title: "Clinical document", minBytes: 80, minKinds: 2, prior: -3.9,
		explain: "A clinical note, discharge summary or lab report: its section headings and the wording of care about a patient.",
		eval: func(g *genreEval) {
			h := g.distinct("g.health.heading")
			hh := g.headings("g.health.heading")
			if hh > 0 || h >= 2 {
				g.add("structure", itoa(max(h, hh))+" clinical section terms (diagnosis, medications, allergies and so on)", ramp(max(h, hh), 1.0, 1.8, 2.4))
			} else if g.lead("g.health.heading") > 0 {
				g.add("structure", "the text opens with the name of a clinical document", 1.0)
			}
			if n := g.distinct("g.health.clinical"); n > 0 && h > 0 {
				g.add("context_term", itoa(n)+" terms of care (patient, prescribed, follow-up and so on)", ramp(n, 0.3, 0.7, 1.0, 1.2, 1.4, 1.6))
			}
			if h > 0 {
				// Known condition and medication names are evidence in every
				// language the dictionaries cover.
				if n := g.distinct(dictSetName("conditions")) + g.distinct(dictSetName("medications")); n > 0 {
					g.add("dictionary", itoa(n)+" known condition or medication names", ramp(n, 0.6, 1.0, 1.4))
				}
			}
			if h > 0 && g.healthFields() >= 2 {
				g.add("structure", "labelled fields about the patient", 0.8)
			}
			if n := g.distinct("g.priv.notadvice"); n > 0 {
				g.against("general information, not a patient record", 1.5)
			}
			g.publicAgainst()
		}}
}

// healthFields counts "Patient name:", "Date of birth:", "MRN:" style lines.
func (g *genreEval) healthFields() int {
	n := 0
	t := g.c.text
	for _, l := range g.info.lines {
		if l.blank {
			continue
		}
		lab, rest := labelPrefix(t[l.a:l.b])
		if lab == "" || rest >= l.b-l.a {
			continue
		}
		for _, h := range g.hits("g.health.heading") {
			if h.Start >= l.a && h.End <= l.a+len(lab)+1 {
				n++
				break
			}
		}
	}
	return n
}

func documentGenreDetectors() []*detector {
	var out []*detector
	for _, sp := range genreSpecs() {
		out = append(out, genreDetector(sp))
	}
	return out
}
