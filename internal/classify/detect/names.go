package detect

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/classify"
)

// Personal names are found from five kinds of evidence, in decreasing order of
// strength: a column or key that holds names, a label such as "Name:" or a
// salutation, an email address in angle brackets with a display name, a title
// or honorific, and a pair of dictionary names. Names in free text without any
// of these stay weak.

// nonNameWords are capitalised words that follow salutations and honorifics
// without being names.
var nonNameWords = toSet("damen", "herren", "herr", "frau", "sir", "madam", "madame", "monsieur", "señores", "senores", "señoras", "signori", "signore", "senhores", "senhoras",
	"all", "team", "everyone", "colleagues", "customer", "client", "support", "service", "hello", "hi", "thanks", "thank", "regards", "sincerely", "best", "kind",
	"vielen", "mit", "liebe", "lieber", "cordialement", "atentamente", "cordiali", "met", "med", "dear", "gentili", "estimados", "estimado", "exmos", "geachte", "madame,")

// jaStop are Japanese address words that precede an honorific without being a name.
var cjkNotNames = []string{"お客", "ご担当", "担当", "皆", "各位", "お客さま", "ご担当者", "関係者", "お世話", "ご連絡", "お問い合わせ", "客服", "客户", "用户", "您", "我们"}

var hindiFunctionWords = toSet("के", "की", "का", "को", "ने", "से", "में", "पर", "है", "हैं", "और", "वे", "वह", "भी", "तो", "लिए", "संबंध", "बारे")

func isLatinUpper(r rune) bool { return unicode.IsUpper(r) || unicode.IsTitle(r) }

// nameRunAt reads a name that starts at p and returns where it ends and how
// many words it holds. Latin, Cyrillic and Greek words must be capitalised;
// scripts without case (Devanagari, Han, kana, Hangul) are taken as written.
func nameRunAt(t string, p, maxWords int) (end, words int) {
	end = p
	for words < maxWords && p < len(t) {
		r, w := utf8.DecodeRuneInString(t[p:])
		start := p
		switch {
		case isCJKRune(r):
			q := p
			n := 0
			for q < len(t) {
				r2, w2 := utf8.DecodeRuneInString(t[q:])
				if !isCJKRune(r2) || strings.ContainsRune("はがをにでともさ様ですの", r2) && n >= 2 {
					break
				}
				q += w2
				n++
				if n >= 4 {
					break
				}
			}
			if n == 0 {
				return end, words
			}
			p = q
		case unicode.Is(unicode.Devanagari, r):
			q := p
			for q < len(t) {
				r2, w2 := utf8.DecodeRuneInString(t[q:])
				if !unicode.Is(unicode.Devanagari, r2) && !unicode.IsMark(r2) {
					break
				}
				q += w2
			}
			if hindiFunctionWords[t[p:q]] {
				return end, words
			}
			p = q
		case unicode.IsLetter(r):
			cased := unicode.IsUpper(r) || unicode.IsLower(r)
			if cased && !isLatinUpper(r) {
				return end, words
			}
			q := p + w
			for q < len(t) {
				r2, w2 := utf8.DecodeRuneInString(t[q:])
				if unicode.IsLetter(r2) || unicode.IsMark(r2) || (r2 == '\'' || r2 == '-' || r2 == '.' && q-start <= 2) && q+w2 < len(t) {
					q += w2
					continue
				}
				break
			}
			if q-start < 2 && !unicode.IsUpper(r) {
				return end, words
			}
			p = q
		default:
			return end, words
		}
		words++
		end = p
		// next word: a single space (or none for CJK followed by CJK handled above)
		if p < len(t) && t[p] == ' ' {
			r3, _ := utf8.DecodeRuneInString(t[p+1:])
			if p+1 < len(t) && (unicode.IsLetter(r3) || isCJKRune(r3)) {
				p++
				continue
			}
		}
		break
	}
	return end, words
}

type nameCand struct {
	start, end int
	title      bool
	adj        bool // right after a label, salutation or in front of an address
	record     bool
	solo       bool // the only content of a free-text field such as a log message
	why        string
	form       string  // the written form that makes this a name, see names_forms.go
	formW      float64 // its weight
}

func (c *ctx) nameCands() []nameCand {
	class := "personal.name"
	t := c.text
	low := c.s.Lower
	var byStart map[int]nameCand // allocated on the first candidate; most cells have none
	put := func(cd nameCand) {
		if cd.end <= cd.start {
			return
		}
		if byStart == nil {
			byStart = make(map[int]nameCand, 4)
		}
		if old, ok := byStart[cd.start]; !ok || cd.end > old.end || cd.record && !old.record {
			byStart[cd.start] = cd
		}
	}
	for _, sp := range c.valueSpans(class) {
		if !strings.ContainsAny(t[sp.a:sp.b], "0123456789@<>") && looksLikeName(t[sp.a:sp.b], sp.f) {
			put(nameCand{start: sp.a, end: sp.b, record: true})
		}
	}
	for _, pr := range c.pairs() {
		if pr.info != nil && pr.info.generic == "" && len(pr.info.classes) == 0 && messageKey(pr.key) {
			v := t[pr.vs:pr.ve]
			if !strings.ContainsAny(v, "0123456789@<>") && looksLikeName(v, pr.info) {
				if end, w := nameRunAt(t, pr.vs, 4); w >= 2 && end == pr.ve {
					put(nameCand{start: pr.vs, end: pr.ve, solo: true})
				}
			}
		}
	}
	skipSep := func(p int) int {
		for p < len(t) {
			ch := t[p]
			if ch == ' ' || ch == ':' || ch == '#' || ch == '=' || ch == '"' || ch == '\'' || ch == '\t' || ch == '-' && p+1 < len(t) && t[p+1] == ' ' {
				p++
				continue
			}
			r, w := utf8.DecodeRuneInString(t[p:])
			if r >= 0x80 && !unicode.IsLetter(r) && !unicode.IsDigit(r) || r == 'は' || r == '为' || r == '是' {
				p += w
				continue
			}
			break
		}
		return p
	}
	// Label and salutation led names.
	for _, h := range c.hitsOf(ctxSet(class)) {
		if c.chatSpeaker(h.Start, h.End) && !c.dictionaryNameAfter(h.End) {
			continue
		}
		p := skipSep(h.End)
		if p == h.End && wordAt(t, h.End) && h.End < len(t) && t[h.End] < 0x80 {
			continue
		}
		if w := fillerWordAt(c.s.Lower, p); w > 0 {
			p = skipSep(p + w)
		}
		end, w := nameRunAt(t, p, 4)
		if w > 0 && end > p && !nonNameWords[strings.ToLower(t[p:end])] && !startsWithAny(t[p:end], cjkNotNames) && !allCapsWord(t[p:end]) {
			put(nameCand{start: p, end: end, adj: true, why: "label"})
		}
	}
	// "regarding Name:" introductions need the colon to be sure.
	for _, h := range c.hitsOf("name.intro") {
		p := skipSep(h.End)
		end, w := nameRunAt(t, p, 4)
		if w > 0 && end > p && !nonNameWords[strings.ToLower(t[p:end])] {
			q := end
			for q < len(t) && t[q] == ' ' {
				q++
			}
			if q < len(t) && (t[q] == ':' || strings.HasPrefix(t[q:], "：") || strings.HasPrefix(t[q:], "の件") || strings.HasPrefix(t[q:], "的") || strings.HasPrefix(t[q:], "के ") || strings.HasPrefix(t[q:], "की ")) {
				put(nameCand{start: p, end: end, adj: true, why: "introduction"})
			}
		}
	}
	// "Display Name <address>".
	for _, at := range c.s.Ats {
		lt := strings.LastIndexByte(t[max(0, at-64):at], '<')
		if lt < 0 {
			continue
		}
		lt += max(0, at-64)
		q := lt
		for q > 0 && t[q-1] == ' ' {
			q--
		}
		s := q
		for s > 0 && q-s < 60 && t[s-1] != '\n' && t[s-1] != ':' && t[s-1] != '<' && t[s-1] != '>' && t[s-1] != '"' && t[s-1] != '[' && t[s-1] != ']' {
			s--
		}
		for s < q && (t[s] == ' ' || t[s] == '"') {
			s++
		}
		// Chat lines read "[10:02] Customer: Name <addr>" and "Chat with Name <addr>".
		if k := strings.Index(t[s:q], ": "); k >= 0 {
			s += k + 2
		}
		for _, lead := range []string{"chat with ", "from ", "to ", "cc ", "mit ", "avec ", "con ", "com ", "met "} {
			if len(t)-s >= len(lead) && strings.EqualFold(t[s:s+len(lead)], lead) {
				s += len(lead)
				break
			}
		}
		if s < q {
			if end, w := nameRunAt(t, s, 4); w > 0 && end > s && end <= q {
				put(nameCand{start: s, end: end, adj: true, why: "address"})
			}
		}
	}
	// Signatures: a closing phrase, then the name alone on the next line.
	for _, h := range c.hitsOf("name.closing") {
		p := h.End
		for p < len(t) {
			if t[p] == ',' || t[p] == '!' || t[p] == ' ' || t[p] == '\r' || t[p] == '\n' {
				p++
			} else if strings.HasPrefix(t[p:], "，") || strings.HasPrefix(t[p:], "。") || strings.HasPrefix(t[p:], "、") || strings.HasPrefix(t[p:], "！") {
				p += 3
			} else {
				break
			}
		}
		if end, w := nameRunAt(t, p, 4); w > 0 && end > p && (end >= len(t) || t[end] == '\n' || t[end] == '\r') && !nonNameWords[strings.ToLower(t[p:end])] && !allUpperShort(t[p:end]) {
			put(nameCand{start: p, end: end, adj: true, why: "signature"})
		}
	}
	// "Name, date, number" records.
	for _, r := range c.nameDateRecords() {
		put(nameCand{start: r.nameStart, end: r.nameEnd, adj: true, why: "record"})
	}
	// Titles and honorifics.
	for _, h := range c.hitsOf("person.title") {
		if h.Start > 0 && isAlnum(t[h.Start-1]) {
			continue
		}
		if !isASCII(t[h.Start:h.End]) {
			s := cjkBefore(t, h.Start, 4)
			if h.Start-s >= 6 && !startsWithAny(t[s:h.Start], cjkNotNames) {
				put(nameCand{start: s, end: h.Start, title: true, adj: true})
			}
			continue
		}
		p := h.End
		if p < len(t) && t[p] == '.' {
			p++
		}
		for p < len(t) && t[p] == ' ' {
			p++
		}
		if end, w := nameRunAt(t, p, 3); w > 0 && p > h.End-1 && !nonNameWords[strings.ToLower(t[p:end])] {
			put(nameCand{start: p, end: end, title: true})
		}
	}
	c.formCands(put)
	// Dictionary pairs.
	nd := names()
	toks := c.s.Tokens
	for i := 0; i+1 < len(toks); i++ {
		tk := toks[i]
		if tk.Digits > 0 || !isCapWord(t, tk.Start, tk.End) || !nd.first[low[tk.Start:tk.End]] {
			continue
		}
		next := toks[i+1]
		if next.Start != tk.End+1 || t[tk.End] != ' ' || !isCapWord(t, next.Start, next.End) || next.Digits > 0 {
			continue
		}
		end, _ := nameRunAt(t, tk.Start, 3)
		put(nameCand{start: tk.Start, end: end})
	}
	if len(byStart) == 0 {
		return nil
	}
	out := make([]nameCand, 0, len(byStart))
	for _, cd := range byStart {
		out = append(out, cd)
	}
	slices.SortFunc(out, func(a, b nameCand) int { return a.start - b.start })
	return out
}

func startsWithAny(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

var businessWords = toSet("inc", "llc", "ltd", "gmbh", "corp", "corporation", "co", "ag", "plc", "sa", "bv", "srl", "university", "bank", "company", "group", "institute", "association",
	"foundation", "hospital", "street", "avenue", "road", "lane", "bridge", "city", "county", "state", "church", "school", "department", "ministry", "agency", "services", "systems",
	"solutions", "technologies", "limited", "kg", "ohg", "sarl", "spa", "oy", "ab", "as", "nv", "forge", "labs", "lab", "works", "foods", "textiles", "logistics", "provisions", "partners",
	"industries", "holdings", "cafe", "café", "bakery", "studio", "studios", "trading", "supply", "supplies", "motors", "energy", "capital", "ventures", "consulting", "associates", "brothers",
	"mount", "mountain", "lake", "river", "valley", "hill", "hills", "forest", "island", "bay", "beach", "garden", "gardens", "summit", "peak", "ridge", "canyon", "desert", "trail", "falls", "creek", "harbor", "cove", "point", "field", "fields", "meadow", "grove", "heights", "springs",
	"jacket", "coat", "shirt", "pants", "boots", "shoes", "socks", "hat", "gloves", "bag", "backpack", "tent", "poles", "pole", "stove", "lamp", "bottle", "knife", "rope", "helmet", "sleeping", "down", "fleece", "trekking", "hiking", "camping", "climbing", "cooler", "kettle", "chair", "table", "desk", "bike", "bicycle", "watch", "headphones", "speaker", "charger", "cable", "keyboard", "mouse", "monitor", "laptop", "phone", "case", "cover", "mat", "pad", "kit", "set", "pack", "bundle", "deluxe", "premium", "pro", "plus", "max", "mini", "edition",
	"hotel", "restaurant", "market", "shop", "store", "mill", "farm", "farms", "garage", "pharmacy", "clinic", "center", "centre", "hall", "park", "square", "plaza", "tower", "harbor", "harbour", "valley")

func nameDetector() *detector {
	class := "personal.name"
	return newDetector(class+"/dictionary", "dictionary", "Personal name", "Capitalised words that look like a name, using short name lists, titles, labels, address displays and name columns; weak without context.", 96, []string{class}, cachedRun("name", nameRun))
}

func nameRun(c *ctx, emit func(classify.Match)) {
	class := "personal.name"
	nd := names()
	t := c.text
	for _, cd := range c.nameCands() {
		span := t[cd.start:cd.end]
		if len(span) < 2 || len(span) > 96 || !utf8.ValidString(span) {
			continue
		}
		words := strings.Fields(span)
		if len(words) > 5 {
			continue
		}
		lw := strings.ToLower(span)
		biz := false
		for _, w := range words {
			if businessWords[strings.ToLower(strings.Trim(w, ".,"))] {
				biz = true
			}
		}
		e := newEv(-3.0)
		if cd.record {
			e.logit = -2.0
		}
		if cd.title {
			e.pos("context_term", "a title or honorific precedes the name", 1.0)
		}
		if cd.solo {
			e.pos("structure", "the whole message is a capitalised personal-name-shaped phrase", 2.8)
			e.labelled = true
		}
		if cd.adj && !cd.record {
			e.pos("context_term", "the name follows a label, greeting or sits before an email address", 3.0)
			e.labelled = true
		}
		if cd.form != "" {
			e.pos("structure", cd.form, cd.formW)
			e.labelled = true
		}
		if nd.first[strings.ToLower(words[0])] {
			e.pos("dictionary", "first word is a common given name", 1.5)
		}
		if len(words) > 1 && nd.last[strings.ToLower(words[len(words)-1])] {
			e.pos("dictionary", "last word is a common family name", 1.0)
		}
		if len(words) >= 2 {
			e.pos("format", "two or more words", 0.4)
		}
		if cd.record || c.in.Field == "" || !restIsProse(t, cd.start, cd.end) {
			c.fieldEv(e, class, false)
		}
		if (cd.record || c.in.Field != "") && c.productContext() {
			e.neg("structure", "the table holds products (SKU, price, stock): a bare name is a product name", 3.8)
			e.labelled = false
		}
		if !cd.record && !cd.adj && cd.form == "" && c.in.Field != "" && restIsProse(t, cd.start, cd.end) {
			e.neg("structure", "a cell that holds a name followed by common words names an item, not a person", 3.0)
		}
		if !cd.record && !cd.adj && cd.form == "" && c.productText(cd.start) {
			e.neg("structure", "the text around the name lists products (SKU, price, stock)", 3.4)
		}
		c.ctxEv(e, class, cd.start, cd.end)
		if !e.labelled && !cd.title && !nd.first[strings.ToLower(words[0])] {
			continue
		}
		if biz {
			e.neg("negative_term", "contains an organisation or place word", 3.8)
		}
		if !cd.record && c.namesAThing(cd.start, cd.end) {
			e.neg("negative_term", "the text says the name is a company, a product, a ship or a room", 5.0)
			e.labelled = false
		}
		if !cd.record && !cd.adj && cd.form == "" && !biz && len(words) >= 2 && len(words) <= 3 && nd.first[strings.ToLower(words[0])] {
			if why := c.recordNeighbour(cd.start, cd.end); why != "" {
				e.pos("structure", why, 1.8)
				e.labelled = true
			}
		}
		if testNames[lw] {
			e.test("test_value", "well-known placeholder name")
		}
		if len(words) == 1 && !cd.record && !cd.adj && cd.form == "" {
			e.neg("format", "a single word is weak evidence of a name", 0.8)
		}
		c.testFieldEv(e)
		c.stateContext(e, cd.start, cd.end)
		c.report(emit, class, cd.start, cd.end, e, 0.9)
	}
}

var greetings = toSet("hello", "hi", "hey", "thanks", "thank you", "best regards", "kind regards", "regards", "sincerely", "goodbye", "yes", "no", "ok", "okay",
	"hallo", "guten tag", "guten morgen", "danke", "vielen dank", "mit freundlichen grüßen", "viele grüße", "tschüss", "bonjour", "salut", "merci", "cordialement", "au revoir", "bien cordialement",
	"hola", "gracias", "saludos", "atentamente", "buenos días", "olá", "obrigado", "obrigada", "com os melhores cumprimentos", "atenciosamente", "ciao", "salve", "buongiorno", "grazie", "cordiali saluti", "distinti saluti",
	"goedendag", "bedankt", "dank u", "met vriendelijke groet", "hej", "tack", "hälsningar", "cześć", "dziękuję", "pozdrawiam", "您好", "谢谢", "此致敬礼", "こんにちは", "ありがとうございます", "以上です", "नमस्ते", "धन्यवाद")

// looksLikeName vets the value of a name column: a short run of capitalised
// words (or unicameral script), not a greeting and not a sentence.
func looksLikeName(v string, f *fieldInfo) bool {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 80 || greetings[strings.ToLower(strings.Trim(v, ",.!:; "))] {
		return false
	}
	words := strings.Fields(v)
	if len(words) > 5 || strings.ContainsAny(v, ",;!?()[]{}<>@/\\") {
		return false
	}
	capped := 0
	for _, w := range words {
		r, _ := utf8.DecodeRuneInString(w)
		switch {
		case unicode.IsUpper(r):
			capped++
		case unicode.IsLower(r) && !nameParticles[strings.ToLower(w)]:
			return false
		}
	}
	if h, ok := f.get("personal.name"); ok && !h.strong {
		// A column that only usually holds names must show at least two words,
		// or a unicameral script, before its value counts.
		r, _ := utf8.DecodeRuneInString(v)
		if len(words) < 2 && !isCJKRune(r) && !unicode.IsUpper(r) && unicode.IsLetter(r) {
			return false
		}
		if len(words) < 2 && unicode.IsUpper(r) {
			return false
		}
	}
	return true
}

// allUpperShort recognises initialisms such as "HR" that sign letters.
func allUpperShort(s string) bool {
	if len(s) > 5 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

func messageKey(k string) bool {
	if i := strings.LastIndexAny(k, " "); i >= 0 {
		k = k[i+1:] // the last word of a multi-word key
	}
	switch k {
	case "msg", "message", "value", "text", "note", "notes", "comment", "remarks", "description", "detail", "details", "data", "payload", "subject", "title", "label":
		return true
	}
	return false
}

// allCapsWord recognises SQL keywords and abbreviations (FROM, NULL, HR) that
// follow the word "name" in code and forms.
func allCapsWord(s string) bool {
	letters := 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] >= 'a' && s[i] <= 'z':
			return false
		case s[i] >= 'A' && s[i] <= 'Z':
			letters++
		}
	}
	return letters >= 2
}

type nameDateRec struct{ nameStart, nameEnd, dateStart, dateEnd int }

// nameDateRecords finds "Name, date" rows: a run of name-like words, a comma
// and a plausible birth date, as people write them in lists and chat lines.
func (c *ctx) nameDateRecords() []nameDateRec {
	if c.recs != nil {
		return *c.recs
	}
	out := []nameDateRec{}
	c.recs = &out
	t := c.text
	if len(t) > 1<<16 {
		return out
	}
	for _, d := range c.datesIn(0, len(t), false) {
		if d.y < 1920 || d.y >= 2008 {
			continue
		}
		p := d.start
		for p > 0 && t[p-1] == ' ' {
			p--
		}
		if p == 0 || t[p-1] != ',' {
			continue
		}
		p--
		e := p
		s := e
		for s > 0 && e-s < 60 {
			r, w := utf8.DecodeLastRuneInString(t[:s])
			if r == '.' && s < len(t) && t[s] == ' ' && s-w > 0 && unicode.IsLower(rune(t[s-w-1])) {
				break // the end of the previous sentence
			}
			if unicode.IsLetter(r) || unicode.IsMark(r) || r == ' ' || r == '\'' || r == '-' || r == '.' {
				s -= w
				continue
			}
			break
		}
		for s < e && (t[s] == ' ' || t[s] == '.' || t[s] == '-') {
			s++
		}
		if s >= e {
			continue
		}
		if end, w := nameRunAt(t, s, 4); w > 0 && end == e && !greetings[strings.ToLower(t[s:e])] {
			out = append(out, nameDateRec{s, e, d.start, d.end})
		}
	}
	return out
}

// productNeighbors are column names that mark a table of goods.
var productNeighbors = toSet("sku", "price", "unit_price", "stock", "qty", "quantity", "category", "brand", "ean", "upc", "gtin", "barcode", "inventory", "weight", "color", "colour", "size", "model", "uom", "in_stock", "stock_level", "discount", "vat", "tax_rate", "preis", "bestand", "artikelnummer", "prix", "stock", "precio", "existencias", "prezzo", "giacenza", "preço", "prijs", "voorraad", "cena", "pris", "価格", "在庫", "价格", "库存")

// productContext reports that the table or file is about products: its name,
// or at least two of the columns beside the value.
func (c *ctx) productContext() bool {
	if containsAny(c.in.Container, "product", "catalog", "catalogue", "inventory", "sku", "stock", "goods", "articles", "menu", "items") {
		return true
	}
	n := 0
	for _, nb := range c.in.Neighbors {
		for _, seg := range strings.Split(nb, "_") {
			if productNeighbors[seg] || productNeighbors[nb] {
				n++
				break
			}
		}
	}
	return n >= 2
}

// chatSpeaker reports that the term is the speaker of a chat line, such as
// "[10:02] Customer: ...": it names who talks, and what follows is a message.
func (c *ctx) chatSpeaker(start, end int) bool {
	t := c.text
	if end >= len(t) || t[end] != ':' && !strings.HasPrefix(t[end:], "：") {
		return false
	}
	ls, _ := c.lineOf(start)
	pre := strings.TrimSpace(t[ls:start])
	if len(pre) < 5 || len(pre) > 12 || pre[0] != '[' && pre[0] != '(' && (pre[0] < '0' || pre[0] > '9') {
		return false
	}
	digits, colons := 0, 0
	for i := 0; i < len(pre); i++ {
		switch ch := pre[i]; {
		case ch >= '0' && ch <= '9':
			digits++
		case ch == ':':
			colons++
		case ch == '[' || ch == ']' || ch == '(' || ch == ')' || ch == ' ':
		default:
			return false
		}
	}
	return colons >= 1 && digits >= 3
}

// restIsProse reports that the text around a name candidate in a cell holds a
// lower-case word of four letters or more: the cell is a product name, a
// sentence or a note, so the name of its column says nothing about the
// candidate ("Clara Bell bookcase" in a column called name).
func restIsProse(t string, start, end int) bool {
	for _, part := range [2]string{t[:start], t[end:]} {
		for _, w := range strings.FieldsFunc(part, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsMark(r) }) {
			r, _ := utf8.DecodeRuneInString(w)
			if unicode.IsLower(r) && utf8.RuneCountInString(w) >= 4 && !nameParticles[w] && !surnameParticles[w] {
				return true
			}
		}
	}
	return false
}

// productText reports that at least two words of a product listing (SKU,
// price, stock) stand within a few hundred bytes of the position: a table that
// reached the detectors as one block of text, as HTML and PDF tables do. Only
// the tokens near the position are read.
func (c *ctx) productText(pos int) bool {
	toks := c.s.Tokens
	lo, _ := slices.BinarySearchFunc(toks, pos-400, func(tk classify.Token, p int) int { return tk.Start - p })
	n := 0
	for i := lo; i < len(toks) && toks[i].Start <= pos+400; i++ {
		if tk := toks[i]; tk.Len() >= 3 && tk.Len() <= 14 && productNeighbors[c.s.Lower[tk.Start:tk.End]] {
			if n++; n >= 2 {
				return true
			}
		}
	}
	return false
}

// dictionaryNameAfter reports a given name from the dictionary right after a
// speaker's label: then the message begins with a person.
func (c *ctx) dictionaryNameAfter(p int) bool {
	for p < len(c.text) && (c.text[p] == ':' || c.text[p] == ' ') {
		p++
	}
	q := p
	for q < len(c.text) && c.text[q] != ' ' && c.text[q] != ',' && c.text[q] != '\n' && q-p < 40 {
		q++
	}
	return q > p && names().first[c.s.Lower[p:q]]
}
