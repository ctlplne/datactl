package detect

import (
	"slices"
	"sort"
	"strings"
)

// Raw text carries its own labels: a CSV header over a column, a JSON or YAML
// key, an INI or env assignment, a key=value pair in a log line. pairs finds
// them, so a value in running text is judged by the name it sits under in the
// same way a value in a table cell is judged by its column name.

type pair struct {
	vs, ve int
	key    string // lower-case key or column name
	info   *fieldInfo
}

// span is a value together with the column or key name that labels it.
type span struct {
	a, b int
	f    *fieldInfo
}

func isKeyByte(b byte) bool {
	return isAlnum(b) || b == '_' || b == '-' || b == '.' || b == '[' || b == ']' || b >= 0x80
}

// pairs lists labelled values in text order.
func (c *ctx) pairs() []pair {
	if c.pr != nil {
		return *c.pr
	}
	out := []pair{}
	c.pr = &out
	if c.in.Field != "" || len(c.text) > 1<<20 {
		return out
	}
	t := c.text
	ls := c.s.Lines
	var header []string
	hdrSep := byte(0)
	for li := range ls {
		a := ls[li]
		b := len(t)
		if li+1 < len(ls) {
			b = ls[li+1] - 1
		}
		a, b = trimSpan(t, a, b)
		if a >= b {
			continue
		}
		line := t[a:b]
		if li == firstNonEmpty(c) {
			if sep, cells := headerCells(line); sep != 0 && li+1 < len(ls) {
				header, hdrSep = cells, sep
				continue
			}
		}
		if header != nil && strings.IndexByte(line, hdrSep) >= 0 {
			if n := tableRow(c, a, line, hdrSep, header, &out); n > 0 {
				continue
			}
		}
		n := len(out)
		keyValuePairs(c, a, line, &out)
		if len(out) == n {
			cellPair(c, li, a, b, &out)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].vs < out[j].vs })
	return out
}

func firstNonEmpty(c *ctx) int {
	for i, a := range c.s.Lines {
		b := len(c.text)
		if i+1 < len(c.s.Lines) {
			b = c.s.Lines[i+1] - 1
		}
		if a2, b2 := trimSpan(c.text, a, b); a2 < b2 {
			return i
		}
	}
	return -1
}

// headerCells recognises a delimited header line: at least two cells that all
// look like column names.
func headerCells(line string) (byte, []string) {
	for _, sep := range []byte{',', ';', '\t', '|'} {
		if strings.Count(line, string(sep)) < 1 {
			continue
		}
		cells := strings.Split(strings.Trim(line, string(sep)+" "), string(sep))
		ok := len(cells) >= 2
		for i, cell := range cells {
			cell = strings.Trim(strings.TrimSpace(cell), "\"'")
			cells[i] = cell
			if cell == "" || len(cell) > 40 || strings.ContainsAny(cell, "0123456789:/") && !strings.ContainsAny(cell, "_") && len(strings.Fields(cell)) > 1 {
				ok = false
			}
			hasLetter := false
			for j := 0; j < len(cell); j++ {
				if isUpper(cell[j]) || cell[j] >= 'a' && cell[j] <= 'z' || cell[j] >= 0x80 {
					hasLetter = true
				}
			}
			if !hasLetter {
				ok = false
			}
		}
		if ok {
			return sep, cells
		}
	}
	return 0, nil
}

func tableRow(c *ctx, base int, line string, sep byte, header []string, out *[]pair) int {
	n := 0
	col := 0
	start := 0
	inQuote := false
	flush := func(end int) {
		if col < len(header) {
			a, b := trimSpan(line, start, end)
			if a < b && line[a] == '"' && b-a >= 2 && line[b-1] == '"' {
				a, b = a+1, b-1
			}
			if a < b {
				*out = append(*out, pair{vs: base + a, ve: base + b, key: strings.ToLower(header[col]), info: c.ix.fields.lookup(header[col], "")})
				n++
			}
		}
		col++
		start = end + 1
	}
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] == '"':
			inQuote = !inQuote
		case line[i] == sep && !inQuote:
			flush(i)
		}
	}
	flush(len(line))
	return n
}

// keyValuePairs finds "key=value", "key: value" and "\"key\": \"value\"" in a
// line.
func keyValuePairs(c *ctx, base int, line string, out *[]pair) {
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if ch != '=' && ch != ':' {
			continue
		}
		if ch == ':' && (i+1 >= len(line) || line[i+1] != ' ' && line[i+1] != '"' && line[i+1] != '\'') {
			continue
		}
		// key before the separator
		k := i
		for k > 0 && (line[k-1] == ' ' || line[k-1] == '"' || line[k-1] == '\'') {
			k--
		}
		ke := k
		for k > 0 && isKeyByte(line[k-1]) {
			k--
		}
		key := line[k:ke]
		if len(key) == 0 || len(key) > 48 || !hasLetter(key) || i-ke > 3 {
			continue
		}
		// A label in running text can be several words ("IP address:",
		// "numéro de routage :"); take up to three words before the last.
		for words := 0; words < 3 && k >= 2 && line[k-1] == ' '; words++ {
			j := k - 1
			for j > 0 && (isAlnum(line[j-1]) || line[j-1] == '_' || line[j-1] >= 0x80) {
				j--
			}
			if j == k-1 || k-1-j > 24 || strings.HasSuffix(strings.TrimRight(line[:j], " "), ".") && j > 0 && line[j-1] != ' ' {
				break
			}
			if j > 0 && line[j-1] == '.' || j > 0 && line[j-1] == ',' {
				break
			}
			k = j
		}
		key = line[k:ke]
		// value after the separator
		v := i + 1
		spaced := v < len(line) && line[v] == ' '
		for v < len(line) && (line[v] == ' ' || line[v] == '=') {
			v++
		}
		if v >= len(line) {
			continue
		}
		var vs, ve int
		switch q := line[v]; q {
		case '"', '\'', '`':
			vs = v + 1
			ve = strings.IndexByte(line[vs:], q)
			if ve < 0 {
				ve = len(line)
			} else {
				ve += vs
			}
		default:
			vs = v
			ve = len(line)
			if !spaced || ch == '=' && strings.Contains(line[vs:], "=") {
				ve = vs
				for ve < len(line) && line[ve] != ' ' && line[ve] != ',' && line[ve] != '\t' {
					ve++
				}
			}
			for ve > vs && strings.IndexByte(",;}] \t\r", line[ve-1]) >= 0 {
				ve--
			}
		}
		if ve > vs {
			*out = append(*out, pair{vs: base + vs, ve: base + ve, key: strings.ToLower(key), info: c.ix.fields.lookup(key, "")})
		}
	}
}

func hasLetter(s string) bool {
	for i := 0; i < len(s); i++ {
		if isUpper(s[i]) || s[i] >= 'a' && s[i] <= 'z' || s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// fieldAt returns the name evidence for the value at start: the input's own
// field, or the key or column the value sits under in raw text.
func (c *ctx) fieldAt(start int) *fieldInfo {
	if c.in.Field != "" {
		return c.field
	}
	ps := c.pairs()
	i := sort.Search(len(ps), func(i int) bool { return ps[i].ve > start })
	if i < len(ps) && ps[i].vs <= start {
		return ps[i].info
	}
	return nil
}

// valueSpans returns the values that carry a field or key name for class. The
// whole input counts when the pipeline supplied a field name.
func (c *ctx) valueSpans(class string) []span {
	if c.in.Field != "" {
		if _, ok := c.field.get(class); ok && c.isRecordValue() {
			a, b := c.trimmed()
			if a < b && !emptyField(c.text[a:b]) && !excludedByShape(class, c.text[a:b]) {
				return []span{{a, b, c.field}}
			}
		}
		return nil
	}
	var out []span
	for _, p := range c.pairs() {
		if _, ok := p.info.get(class); ok {
			if _, neg := p.info.negFor(class); !neg && !emptyField(c.text[p.vs:p.ve]) && !bracketed(c.text, p.vs, p.ve) && !excludedByShape(class, c.text[p.vs:p.ve]) {
				out = append(out, span{p.vs, p.ve, p.info})
			}
		}
	}
	return out
}

// fieldEvInfo adds the column-name evidence from f for class.
func (c *ctx) fieldEvInfo(e *ev, class string, strict bool, f *fieldInfo) {
	if f == nil || f.empty {
		return
	}
	if neg, ok := f.negFor(class); ok {
		e.neg("field_name", "field name "+neg+" is not a "+shortClass(class), wNegClassField)
		e.labelled = false
		return
	}
	if h, ok := f.get(class); ok {
		switch {
		case h.strong:
			e.pos("field_name", "field name matches "+h.term, wFieldStrong)
		case h.medium:
			e.pos("field_name", "field name usually holds this class ("+h.term+")", wFieldMedium)
		default:
			e.pos("field_name", "field name suggests "+h.term, wFieldWeak)
		}
		e.labelled = true
		return
	}
	if f.shared != "" && slices.Contains(genericContext(class), f.shared) {
		e.pos("field_name", "field name "+f.term+" names this kind of identifier", wFieldShared)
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

var strictClass = func() map[string]bool {
	m := map[string]bool{}
	for _, l := range lexicon {
		m[l.class] = l.strict
	}
	return m
}()

// pairEv applies the key or column name of the value at start to e.
func (c *ctx) pairEv(e *ev, class string, start int) {
	if c.in.Field != "" {
		return
	}
	if f := c.fieldAt(start); f != nil && (!strictClass[class] || c.startsValue(start)) {
		c.fieldEvInfo(e, class, strictClass[class], f)
	}
}

// fieldKey returns the lower-case key or column name of the value at start.
func (c *ctx) fieldKey(start int) string {
	ps := c.pairs()
	i := sort.Search(len(ps), func(i int) bool { return ps[i].ve > start })
	if i < len(ps) && ps[i].vs <= start {
		return ps[i].key
	}
	return ""
}

// emptyField reports a value that is a field left empty in a template:
// "[NAME]", "<name>", "{{date}}", a run of underscores or dots, or "xxx".
func emptyField(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return false
	}
	switch s[0] {
	case '[':
		return s[len(s)-1] == ']' && len(s) <= 40 && !strings.ContainsAny(s, "0123456789")
	case '<':
		return s[len(s)-1] == '>' && len(s) <= 40 && !strings.ContainsAny(s, "@/:") && !strings.Contains(s, " ") || strings.HasPrefix(s, "<<") && strings.HasSuffix(s, ">>")
	case '{':
		return strings.HasPrefix(s, "{{") && strings.HasSuffix(s, "}}")
	}
	if strings.Trim(s, "_.-– ") == "" {
		return true
	}
	return len(s) >= 3 && strings.Trim(strings.ToLower(s), "x") == ""
}

// bracketed reports a value that sits inside [ ], < > or { } on its line and is
// a single capitalised or upper-case label, the shape of a template field whose
// brackets the pair reader has trimmed.
func bracketed(t string, vs, ve int) bool {
	if vs == 0 || ve >= len(t) {
		return false
	}
	pair := t[vs-1 : ve+1]
	if (pair[0] == '[' && pair[len(pair)-1] == ']') || (pair[0] == '<' && pair[len(pair)-1] == '>') || (pair[0] == '{' && pair[len(pair)-1] == '}') {
		v := t[vs:ve]
		return len(v) <= 40 && !strings.ContainsAny(v, "0123456789@/:")
	}
	return false
}

// cellPair reads a table that has lost its lines: a label and its value in two
// cells of a row ("Applicant<tab>Jane Roe", "| Annual base | 83 000 |"), or a
// label alone on a line with its value alone on the next. The label must be one
// that names a kind of data, and the value short and no sentence.
func cellPair(c *ctx, li, a, b int, out *[]pair) {
	t := c.text
	line := t[a:b]
	var label string
	vs, ve := 0, 0
	trimmed := strings.Trim(line, "| \t")
	switch cut := strings.IndexAny(trimmed, "|\t"); {
	case cut > 0:
		rest := strings.Trim(trimmed[cut+1:], "| \t")
		if rest == "" || strings.ContainsAny(rest, "|\t") {
			return
		}
		label = trimmed[:cut]
		vs = a + strings.LastIndex(line, rest)
		ve = vs + len(rest)
	default:
		label = trimmed
		for n := li + 1; n < len(c.s.Lines) && n <= li+2 && vs == ve; n++ {
			x, y := c.s.Lines[n], len(t)
			if n+1 < len(c.s.Lines) {
				y = c.s.Lines[n+1] - 1
			}
			x, y = trimSpan(t, x, y)
			for x < y && (t[x] == '|' || t[x] == ' ' || t[x] == '\t') {
				x++
			}
			for y > x && (t[y-1] == '|' || t[y-1] == ' ' || t[y-1] == '\t') {
				y--
			}
			vs, ve = x, y
		}
	}
	label = strings.Trim(label, " *:#_")
	if label == "" || len(label) > 40 || len(strings.Fields(label)) > 4 || vs >= ve || ve-vs > 64 {
		return
	}
	v := t[vs:ve]
	if strings.ContainsAny(label, "0123456789") || strings.Contains(v, "  ") || strings.HasPrefix(v, "-----") {
		return // a row of figures, not a heading; or a block that its own detector reads
	}
	if strings.HasSuffix(v, ".") && len(strings.Fields(v)) > 3 || strings.HasSuffix(v, ":") {
		return
	}
	info := c.ix.fields.lookup(label, "")
	if len(info.classes) == 0 {
		at := a + strings.Index(line, label)
		if li2 := c.proseLabel(at, at+len(label)); li2 != nil {
			info = li2
		}
	}
	if len(info.classes) == 0 || len(c.ix.fields.lookup(v, "").classes) > 0 {
		return // no label above, or two headings in a row
	}
	*out = append(*out, pair{vs: vs, ve: ve, key: strings.ToLower(label), info: info})
}

// proseLabel reads a heading that is, as a whole, the words a class is
// introduced with in running text ("Staff no.", "Driver licence").
func (c *ctx) proseLabel(a, b int) *fieldInfo {
	var info *fieldInfo
	for i := range lexicon {
		class := lexicon[i].class
		for _, h := range c.hitsOf(ctxSet(class)) {
			if h.Start == a && (h.End == b || h.End == b-1 && c.text[b-1] == '.') {
				if info == nil {
					info = &fieldInfo{}
				}
				info.setClass(class, fieldHit{term: c.s.Lower[h.Start:h.End], strong: true})
				break
			}
		}
	}
	return info
}
