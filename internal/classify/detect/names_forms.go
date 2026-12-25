package detect

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Forms in which people write names without a label: with a surname particle
// ("Ludwig van Beethoven"), with initials ("J. R. Smith"), family name first
// ("Baker, Anna"), in a list of names (bullets, attendees, a column), alone
// under a closing line, and in Japanese, Chinese and Hindi lists. Each form is
// one kind of evidence; the dictionary of given and family names adds to it.

// surnameParticles are the lower-case words that join the parts of a family
// name in the languages the product supports.
var surnameParticles = toSet("van", "von", "de", "del", "della", "di", "da", "dos", "das", "du", "der", "den", "ter", "ten", "bin", "ibn", "al", "el", "le", "la", "les", "los", "las", "zu", "af", "av", "ben", "bint", "dei", "degli", "delle", "des")

// notNameLead are words that begin place, institution and product names with
// a particle ("Rio de Janeiro", "Banco de España", "Costa del Sol").
var notNameLead = toSet("rio", "costa", "palma", "ciudad", "santiago", "san", "santa", "santo", "isla", "isle", "cabo", "cape", "mount", "monte", "puerto", "playa", "bahía", "lago", "lake", "universidad", "university", "université", "universität", "universidade", "università", "banco", "bank", "banque", "teatro", "museo", "museu", "iglesia", "igreja", "chiesa", "parque", "parc", "plaza", "praça", "piazza", "calle", "carrer", "avenida", "estado", "estado", "provincia", "ministerio", "ministère", "république", "palais", "château", "tour", "port", "pont", "rue", "place", "gare", "hôtel", "hotel", "hospital", "ospedale", "hôpital", "colegio", "escuela", "école", "scuola", "instituto", "institut", "istituto", "centro", "centre", "center", "stadt", "bahnhof", "flughafen", "aeropuerto", "aéroport", "aeroporto", "estación", "estação", "stazione", "casa", "maison", "haus", "palacio", "palácio", "palazzo", "castillo", "castelo", "castello", "catedral", "cathedral", "cattedrale", "cathédrale", "notre", "nuestra", "nossa", "nostra", "nuestro")

var notInitialsAbbrev = toSet("U.S.", "U.K.", "E.U.", "P.O.", "A.M.", "P.M.", "U.N.", "D.C.", "N.Y.", "L.A.", "S.A.", "B.V.", "N.V.", "A.G.", "Co.", "Inc.")

// hindiSurnames are common family names written in Devanagari.
var hindiSurnames = toSet("शर्मा", "वर्मा", "पटेल", "कुमार", "सिंह", "गुप्ता", "जोशी", "यादव", "मिश्रा", "अग्रवाल", "रेड्डी", "नायर", "अय्यर", "खान", "देशमुख", "पांडेय", "पाण्डेय", "त्रिपाठी", "चौधरी", "मेहता", "कपूर", "सक्सेना", "श्रीवास्तव", "दुबे", "तिवारी", "भट्ट", "राव", "शेट्टी", "बनर्जी", "चटर्जी", "मुखर्जी", "दास", "घोष", "सेन", "बोस", "पिल्लई", "मेनन", "जैन", "बंसल", "सिन्हा", "ठाकुर", "चौहान", "राठौर")

// listLabels introduce a list of people.
var listLabels = toSet("attendees", "present", "participants", "members", "team", "authors", "author", "by", "from", "to", "cc", "bcc", "signed", "contact", "contacts", "speakers", "guests", "invitees", "owner", "owners", "reviewers", "approvers", "assignees", "reporter", "assignee",
	"teilnehmer", "anwesend", "mitglieder", "autoren", "unterzeichnet", "kontakt", "gäste", "teilnehmende", "participants", "présents", "membres", "auteurs", "signé", "invités", "asistentes", "presentes", "participantes", "miembros", "autores", "firmado", "invitados", "partecipanti", "presenti", "membri", "autori", "firmato", "ospiti",
	"participantes", "presentes", "membros", "autores", "assinado", "convidados", "deelnemers", "aanwezig", "leden", "auteurs", "ondertekend", "gasten", "deltagare", "närvarande", "medlemmar", "författare", "undertecknat", "uczestnicy", "obecni", "członkowie", "autorzy", "podpisano",
	"参加者", "出席者", "出席", "メンバー", "氏名", "名前", "担当者", "作成者", "著者", "宛先", "参会", "与会", "成员", "作者", "联系人", "负责人", "收件人", "发件人", "姓名", "उपस्थित", "सदस्य", "लेखक", "प्रतिभागी", "संपर्क", "नाम", "الحضور", "المشاركون", "الأعضاء")

type formCand struct {
	start, end int
	form       string
	weight     float64
}

func (c *ctx) formCands(put func(nameCand)) {
	t := c.text
	if len(t) < 5 || len(t) > 1<<16 {
		return
	}
	nd := names()
	emit := func(f formCand) {
		put(nameCand{start: f.start, end: f.end, form: f.form, formW: f.weight})
	}
	c.particleNames(nd, emit)
	c.initialNames(nd, emit)
	c.reversedNames(nd, emit)
	c.listNames(nd, emit)
	c.headerlessCell(nd, emit)
	c.cjkListNames(nd, emit)
	if len(c.s.Lines) > 1 {
		c.signatureNames(nd, emit)
	}
}

// signatureNames finds a name alone on a line under a line that ends in a
// comma ("Thanks for your help,"), the way letters and e-mails are signed.
func (c *ctx) signatureNames(nd nameDicts, emit func(formCand)) {
	t := c.text
	spans := c.lineSpans()
	prev := -1 // index of the previous non-empty line
	for i, ls := range spans {
		a, b := trimSpan(t, ls[0], ls[1])
		if a >= b {
			continue
		}
		if prev >= 0 {
			pa, pb := trimSpan(t, spans[prev][0], spans[prev][1])
			if pb-pa <= 90 && (t[pb-1] == ',' || strings.HasSuffix(t[pa:pb], "，")) {
				if ln, ok := listLineName(t, a, b); ok && strings.TrimSpace(t[ln[1]:b]) == "" {
					words := strings.Fields(strings.ToLower(t[ln[0]:ln[1]]))
					if nd.first[words[0]] || nd.last[words[len(words)-1]] || nd.first[strings.SplitN(words[0], "-", 2)[0]] {
						emit(formCand{ln[0], ln[1], "a name alone on the line under a closing line", 3.0})
					}
				}
			}
		}
		prev = i
	}
}

// particleNames finds "Maria de la Cruz", "Ludwig van Beethoven": capitalised
// words joined by one or two surname particles.
func (c *ctx) particleNames(nd nameDicts, emit func(formCand)) {
	t, low := c.text, c.s.Lower
	toks := c.s.Tokens
	for i := 1; i+1 < len(toks); i++ {
		tk := toks[i]
		if tk.Len() > 5 || tk.Letters != tk.Len() || !surnameParticles[low[tk.Start:tk.End]] || t[tk.Start] >= 'A' && t[tk.Start] <= 'Z' {
			continue
		}
		// The words before the particle: one or two capitalised words.
		j := i - 1
		prev := toks[j]
		if prev.End+1 != tk.Start || t[prev.End] != ' ' || !isCapWord(t, prev.Start, prev.End) || notNameLead[low[prev.Start:prev.End]] {
			continue
		}
		start := prev.Start
		if j >= 1 {
			pp := toks[j-1]
			if pp.End+1 == prev.Start && t[pp.End] == ' ' && isCapWord(t, pp.Start, pp.End) && !notNameLead[low[pp.Start:pp.End]] && (nd.first[low[pp.Start:pp.End]] || nd.first[low[prev.Start:prev.End]]) {
				start = pp.Start
			}
		}
		// A second particle ("de la", "van der"), then the capitalised family name.
		k := i + 1
		if k < len(toks) && toks[k].Len() <= 4 && toks[k].Start == tk.End+1 && surnameParticles[low[toks[k].Start:toks[k].End]] && t[toks[k].Start] >= 'a' {
			k++
		}
		if k >= len(toks) || toks[k].Start != toks[k-1].End+1 || t[toks[k-1].End] != ' ' || !isCapWord(t, toks[k].Start, toks[k].End) {
			continue
		}
		end := toks[k].End
		if end < len(t) && t[end] == '-' && end+1 < len(t) {
			if _, w := nameRunAt(t, toks[k].Start, 1); w == 1 {
				end, _ = nameRunAt(t, toks[k].Start, 1)
			}
		}
		emit(formCand{start, end, "a surname particle joins capitalised words", 3.4})
		i = k
	}
}

// initialNames finds "J. R. Smith" and "A.B. Carter".
func (c *ctx) initialNames(nd nameDicts, emit func(formCand)) {
	t, low := c.text, c.s.Lower
	toks := c.s.Tokens
	for i := 0; i < len(toks); i++ {
		tk := toks[i]
		if tk.Len() != 1 || t[tk.Start] < 'A' || t[tk.Start] > 'Z' || tk.End >= len(t) || t[tk.End] != '.' || tk.Start > 0 && (isAlnum(t[tk.Start-1]) || t[tk.Start-1] == '.') {
			continue
		}
		// Up to three initials, each followed by a full stop and at most one space.
		n := 1
		p := tk.End + 1
		j := i + 1
		for n < 3 && j < len(toks) && toks[j].Len() == 1 && t[toks[j].Start] >= 'A' && t[toks[j].Start] <= 'Z' && (toks[j].Start == p || toks[j].Start == p+1 && t[p] == ' ') && toks[j].End < len(t) && t[toks[j].End] == '.' {
			n++
			p = toks[j].End + 1
			j++
		}
		if j >= len(toks) {
			continue
		}
		sn := toks[j]
		if sn.Start != p && (sn.Start != p+1 || t[p] != ' ') || !isCapWord(t, sn.Start, sn.End) || notNameLead[low[sn.Start:sn.End]] || notInitialsAbbrev[t[tk.Start:p]] {
			continue
		}
		surname := low[sn.Start:sn.End]
		atLineStart := tk.Start == 0 || t[tk.Start-1] == '\n' || strings.TrimSpace(t[lineStart(t, tk.Start):tk.Start]) == ""
		if n < 2 && !nd.last[surname] && atLineStart {
			continue // "A. Introduction": an outline, not a person
		}
		if nonNameWords[surname] || businessWords[surname] {
			continue
		}
		end := sn.End
		emit(formCand{tk.Start, end, "initials followed by a family name", 3.2})
		i = j
	}
}

func lineStart(t string, p int) int {
	if k := strings.LastIndexByte(t[:p], '\n'); k >= 0 {
		return k + 1
	}
	return 0
}

// reversedNames finds "Baker, Anna" and "Müller, Hans-Peter": a family name, a
// comma and a common given name.
func (c *ctx) reversedNames(nd nameDicts, emit func(formCand)) {
	t, low := c.text, c.s.Lower
	toks := c.s.Tokens
	for i := 0; i+1 < len(toks); i++ {
		tk := toks[i]
		if tk.End+1 >= len(t) || t[tk.End] != ',' || t[tk.End+1] != ' ' || !isCapWord(t, tk.Start, tk.End) {
			continue
		}
		next := toks[i+1]
		if next.Start != tk.End+2 || !isCapWord(t, next.Start, next.End) || !nd.first[low[next.Start:next.End]] || nd.first[low[tk.Start:tk.End]] && !nd.last[low[tk.Start:tk.End]] {
			continue
		}
		if businessWords[low[tk.Start:tk.End]] || notNameLead[low[tk.Start:tk.End]] || nonNameWords[low[tk.Start:tk.End]] {
			continue
		}
		start := tk.Start
		if start >= 2 && t[start-1] == '\'' && isWordByteLetter(t[start-2]) { // O'Brien
			start--
			for start > 0 && isWordByteLetter(t[start-1]) {
				start--
			}
		}
		end := next.End
		if end+1 < len(t) && t[end] == '-' {
			if e2, w := nameRunAt(t, next.Start, 1); w == 1 && e2 > end {
				end = e2
			}
		}
		emit(formCand{start, end, "a family name, a comma and a given name", 3.0})
		i++
	}
}

// listNames finds names that stand together: one per line under bullets or
// before an amount, or in a comma list after a label such as "Attendees:".
func (c *ctx) listNames(nd nameDicts, emit func(formCand)) {
	t := c.text
	if !hasTwoCapitals(t) {
		return
	}
	ls := c.s.Lines
	if len(ls) < 2 {
		ls = nil
	}
	var run [][2]int
	flush := func() {
		if len(run) >= 2 && c.listLooksLikeNames(nd, run) {
			for _, r := range run {
				emit(formCand{r[0], r[1], "one of a list of names, one per line", 2.8})
			}
		}
		run = run[:0]
	}
	for i, start := range ls {
		if i >= 2000 {
			break
		}
		end := len(t)
		if i+1 < len(ls) {
			end = ls[i+1] - 1
		}
		a, b := trimSpan(t, start, end)
		ln, ok := listLineName(t, a, b)
		if !ok {
			flush()
			continue
		}
		run = append(run, ln)
	}
	flush()
	// Comma lists: "Anna Baker, Ben Okafor, Cleo Dubois and Dev Patel".
	toks := c.s.Tokens
	for i := 0; i < len(toks); i++ {
		tk := toks[i]
		if !isCapWord(t, tk.Start, tk.End) || tk.Digits > 0 || i > 0 && toks[i-1].End+1 == tk.Start && t[toks[i-1].End] == ' ' && isCapWord(t, toks[i-1].Start, toks[i-1].End) {
			continue
		}
		var members [][2]int
		p := tk.Start
		for len(members) < 12 {
			end, w := nameRunAt(t, p, 3)
			if w < 2 || end <= p {
				break
			}
			members = append(members, [2]int{p, end})
			q := end
			sep := listSeparator(t, q)
			if sep == 0 {
				break
			}
			p = q + sep
		}
		if len(members) >= 2 && (len(members) >= 3 || c.listIsLabelled(tk.Start) || c.listFillsLine(members)) {
			spans := make([][2]int, len(members))
			copy(spans, members)
			if c.listLooksLikeNames(nd, spans) {
				for _, m := range members {
					emit(formCand{m[0], m[1], "one of a list of names", 2.8})
				}
			}
			// Continue after the list.
			for i < len(toks) && toks[i].Start < members[len(members)-1][1] {
				i++
			}
			i--
		}
	}
}

// listSeparator returns the length of the separator that joins two items of a
// list at p, or 0.
func listSeparator(t string, p int) int {
	rest := t[p:]
	for _, s := range []string{", and ", ", ", " and ", " & ", " und ", " et ", " y ", " e ", " en ", " och ", " i ", "; ", " / ", "、", "，"} {
		if strings.HasPrefix(rest, s) {
			return len(s)
		}
	}
	return 0
}

// listLineName reads a line that holds a name and little else: after a bullet
// or number, before a parenthesis, an amount or a dash and a role.
func listLineName(t string, a, b int) ([2]int, bool) {
	if a >= b || b-a > 90 {
		return [2]int{}, false
	}
	p, _ := stripMarker(t, a, b)
	for p < b && (t[p] == '-' || t[p] == '*' || t[p] == ' ' || strings.HasPrefix(t[p:b], "•")) {
		if strings.HasPrefix(t[p:b], "•") {
			p += len("•")
		} else {
			p++
		}
	}
	end, w := nameRunAt(t, p, 4)
	if w < 2 || end <= p || end > b {
		return [2]int{}, false
	}
	rest := strings.TrimSpace(t[end:b])
	switch {
	case rest == "", strings.HasPrefix(rest, "("), strings.HasPrefix(rest, "-"), strings.HasPrefix(rest, "–"), strings.HasPrefix(rest, "—"), strings.HasPrefix(rest, ","):
		return [2]int{p, end}, true
	case strings.HasPrefix(rest, ":"):
		after := strings.TrimSpace(rest[1:])
		if after != "" && (after[0] >= '0' && after[0] <= '9' || strings.ContainsRune("$€£¥-+", rune(after[0]))) {
			return [2]int{p, end}, true
		}
	}
	return [2]int{}, false
}

// listLooksLikeNames decides whether the members of a list are names: most of
// them start with a common given name or end with a common family name, and
// none holds an organisation or place word.
func (c *ctx) listLooksLikeNames(nd nameDicts, spans [][2]int) bool {
	t := c.text
	known, bad := 0, 0
	for _, s := range spans {
		words := strings.Fields(strings.ToLower(t[s[0]:s[1]]))
		if len(words) == 0 {
			bad++
			continue
		}
		if nd.first[words[0]] || nd.last[words[len(words)-1]] || nd.first[strings.SplitN(words[0], "-", 2)[0]] {
			known++
		}
		for _, w := range words {
			if businessWords[strings.Trim(w, ".,")] || nonNameWords[w] {
				bad++
				break
			}
		}
	}
	return bad == 0 && known*2 >= len(spans) && known >= 1
}

// cjkListNames finds lists of Japanese and Chinese names written without
// spaces, and lists of Hindi names, after a label or with two or more members.
func (c *ctx) cjkListNames(nd nameDicts, emit func(formCand)) {
	t := c.text
	if !hasNonASCII(t) {
		return
	}
	for _, ls := range c.lineSpans() {
		line := t[ls[0]:ls[1]]
		if !hasNonASCII(line) {
			continue
		}
		labelled := false
		for k, r := range line {
			if r == ':' || r == '：' {
				if listLabels[strings.TrimSpace(line[:k])] {
					labelled = true
				}
				break
			}
		}
		var segs [][2]int
		pos := 0
		for pos < len(line) {
			end := pos
			for end < len(line) {
				r, w := utf8.DecodeRuneInString(line[end:])
				if strings.ContainsRune("、，,;；/・\t", r) || r == ' ' && !unicode.Is(unicode.Devanagari, nextRune(line, end+w)) {
					break
				}
				end += w
			}
			if s := strings.TrimSpace(line[pos:end]); s != "" {
				a := pos + strings.Index(line[pos:end], s)
				segs = append(segs, [2]int{ls[0] + a, ls[0] + a + len(s)})
			}
			_, w := utf8.DecodeRuneInString(line[min(end, len(line)-1):])
			pos = end + w
			if end >= len(line) {
				break
			}
		}
		var members [][2]int
		for _, sg := range segs {
			s := t[sg[0]:sg[1]]
			if cjkPersonName(nd, s, labelled) || hindiPersonName(s) {
				members = append(members, sg)
			}
		}
		if len(members) >= 2 || len(members) == 1 && labelled && len(segs) <= 2 {
			for _, m := range members {
				emit(formCand{m[0], m[1], "a family name and given name in a list of names", 3.5})
			}
		}
	}
}

func nextRune(s string, p int) rune {
	if p >= len(s) {
		return 0
	}
	r, _ := utf8.DecodeRuneInString(s[p:])
	return r
}

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// lineSpans returns the spans of the lines of the text, bounded.
func (c *ctx) lineSpans() [][2]int {
	ls := c.s.Lines
	if len(ls) > 2000 {
		ls = ls[:2000]
	}
	out := make([][2]int, 0, len(ls))
	for i, s := range ls {
		e := len(c.text)
		if i+1 < len(c.s.Lines) {
			e = c.s.Lines[i+1] - 1
		}
		out = append(out, [2]int{s, e})
	}
	return out
}

// cjkPersonName reports a run of two to four Han or kana characters that
// begins with a common family name and keeps to name characters. Words of two
// characters count only in a labelled list.
func cjkPersonName(nd nameDicts, s string, labelled bool) bool {
	runes := []rune(s)
	if len(runes) < 2 || len(runes) > 4 {
		return false
	}
	for _, r := range runes {
		if !isCJKRune(r) || strings.ContainsRune("はがをにでともの", r) {
			return false
		}
	}
	if len(runes) >= 3 && nd.cjk[string(runes[:2])] {
		return true
	}
	// Two characters are a family name and a one-character given name, or any
	// ordinary word that starts with such a character: only a label settles it.
	return len(runes) >= 3 && nd.cjk[string(runes[:1])] || len(runes) == 2 && labelled && nd.cjk[string(runes[:1])] && unicode.Is(unicode.Han, runes[1])
}

// hindiPersonName reports a given name and a common family name in Devanagari.
func hindiPersonName(s string) bool {
	words := strings.Fields(s)
	if len(words) != 2 || !unicode.Is(unicode.Devanagari, []rune(words[0])[0]) {
		return false
	}
	return hindiSurnames[words[1]] && !hindiFunctionWords[words[0]]
}

// listIsLabelled reports a label such as "Attendees:" right before a list at p.
func (c *ctx) listIsLabelled(p int) bool {
	t := c.text
	ls, _ := c.lineOf(p)
	head := strings.TrimRight(t[ls:p], " \t")
	if head == "" || head[len(head)-1] != ':' && !strings.HasSuffix(head, "：") {
		return false
	}
	head = strings.TrimSuffix(strings.TrimSuffix(head, ":"), "：")
	return listLabels[strings.ToLower(strings.TrimSpace(head))]
}

// listFillsLine reports a list that is all its line holds, so that it is not
// a pair of names in a sentence.
func (c *ctx) listFillsLine(members [][2]int) bool {
	t := c.text
	ls, le := c.lineOf(members[0][0])
	a, b := trimSpan(t, ls, le)
	return a == members[0][0] && b == members[len(members)-1][1]
}

// hasTwoCapitals is a cheap test that keeps cells without two capitalised
// words, which cannot hold a list of names, away from the list analysis.
func hasTwoCapitals(t string) bool {
	n := 0
	for i := 0; i < len(t); i++ {
		if c := t[i]; c >= 'A' && c <= 'Z' || c >= 0x80 {
			if n++; n >= 2 {
				return true
			}
		}
	}
	return false
}

// headerlessCell finds a given name and a family name that fill a cell of a
// table without a column name: a table dumped without its header row still
// holds people in its first columns.
func (c *ctx) headerlessCell(nd nameDicts, emit func(formCand)) {
	if c.in.Kind != "cell" && c.in.Kind != "field" {
		return
	}
	if f := c.field; f != nil && !f.empty && (len(f.classes) > 0 || len(f.classNeg) > 0 || f.generic != "" || f.other != "") {
		return // the column has a name, and the name decides
	}
	t := c.text
	a, b := c.trimmed()
	if b-a < 5 || b-a > 60 {
		return
	}
	end, words := nameRunAt(t, a, 4)
	if words < 2 || end != b {
		return
	}
	low := strings.Fields(strings.ToLower(t[a:b]))
	if !nd.first[low[0]] && !nd.last[low[len(low)-1]] {
		return
	}
	emit(formCand{a, b, "a given name and a family name fill the cell", 2.6})
}
