package parse

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/ascii85"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// This is a bounded reader for the text of PDF files. It locates objects by
// scanning, so damaged cross reference tables do not matter, reads object
// streams, decodes the common filters and maps character codes through
// ToUnicode maps. Nothing is rendered, executed or fetched.

type (
	pdfName string
	pdfStr  []byte
	pdfKw   string
	pdfArr  []any
	pdfDict map[string]any
	pdfRef  struct{ num, gen int }
)

type pdfStream struct {
	dict pdfDict
	raw  []byte
}

func isPDFSpace(c byte) bool {
	return c == 0 || c == 9 || c == 10 || c == 12 || c == 13 || c == 32
}

func isPDFDelim(c byte) bool { return strings.IndexByte("()<>[]{}/%", c) >= 0 }

const pdfMaxNest = 48

type pdfLex struct {
	b   []byte
	pos int
}

func (l *pdfLex) skip() {
	for l.pos < len(l.b) {
		c := l.b[l.pos]
		switch {
		case isPDFSpace(c):
			l.pos++
		case c == '%':
			for l.pos < len(l.b) && l.b[l.pos] != '\n' && l.b[l.pos] != '\r' {
				l.pos++
			}
		default:
			return
		}
	}
}

var errPDFSyntax = errors.New("pdf syntax")

// readObj reads one object or keyword.
func (l *pdfLex) readObj(depth int) (any, error) {
	l.skip()
	if l.pos >= len(l.b) {
		return nil, io.EOF
	}
	if depth > pdfMaxNest {
		return nil, errPDFSyntax
	}
	c := l.b[l.pos]
	switch {
	case c == '/':
		l.pos++
		start := l.pos
		for l.pos < len(l.b) && !isPDFSpace(l.b[l.pos]) && !isPDFDelim(l.b[l.pos]) {
			l.pos++
		}
		return pdfName(unescapeName(l.b[start:l.pos])), nil
	case c == '(':
		return l.literal()
	case c == '<' && l.pos+1 < len(l.b) && l.b[l.pos+1] == '<':
		l.pos += 2
		d := pdfDict{}
		for {
			l.skip()
			if l.pos >= len(l.b) {
				return d, io.ErrUnexpectedEOF
			}
			if l.b[l.pos] == '>' {
				if l.pos+1 < len(l.b) && l.b[l.pos+1] == '>' {
					l.pos += 2
				} else {
					l.pos++
				}
				return d, nil
			}
			k, err := l.readObj(depth + 1)
			if err != nil {
				return d, err
			}
			key, ok := k.(pdfName)
			if !ok {
				if kw, isKw := k.(pdfKw); isKw && (kw == "endobj" || kw == "stream") {
					return d, errPDFSyntax
				}
				continue
			}
			v, err := l.readObj(depth + 1)
			if err != nil {
				return d, err
			}
			if _, isName := v.(pdfName); !isName {
				if kw, isKw := v.(pdfKw); isKw && kw == ">" {
					continue
				}
			}
			if len(d) < 4096 {
				d[string(key)] = v
			}
		}
	case c == '<':
		l.pos++
		start := l.pos
		for l.pos < len(l.b) && l.b[l.pos] != '>' {
			l.pos++
		}
		raw := l.b[start:min(l.pos, len(l.b))]
		l.pos = min(l.pos+1, len(l.b))
		return pdfStr(decodeHexString(raw)), nil
	case c == '[':
		l.pos++
		var a pdfArr
		for {
			l.skip()
			if l.pos >= len(l.b) {
				return a, io.ErrUnexpectedEOF
			}
			if l.b[l.pos] == ']' {
				l.pos++
				return a, nil
			}
			v, err := l.readObj(depth + 1)
			if err != nil {
				return a, err
			}
			if kw, ok := v.(pdfKw); ok && (kw == "endobj" || kw == "stream") {
				return a, errPDFSyntax
			}
			a = append(a, v)
		}
	case c == ')' || c == ']' || c == '>' || c == '{' || c == '}':
		l.pos++
		return pdfKw(string(c)), nil
	}
	start := l.pos
	for l.pos < len(l.b) && !isPDFSpace(l.b[l.pos]) && !isPDFDelim(l.b[l.pos]) {
		l.pos++
	}
	tok := string(l.b[start:l.pos])
	if c == '+' || c == '-' || c == '.' || (c >= '0' && c <= '9') {
		if n, err := strconv.ParseInt(tok, 10, 64); err == nil {
			// An indirect reference is "num gen R".
			save := l.pos
			l.skip()
			s2 := l.pos
			for l.pos < len(l.b) && l.b[l.pos] >= '0' && l.b[l.pos] <= '9' {
				l.pos++
			}
			if l.pos > s2 && l.pos-s2 <= 5 {
				gen, _ := strconv.Atoi(string(l.b[s2:l.pos]))
				l.skip()
				if l.pos < len(l.b) && l.b[l.pos] == 'R' && (l.pos+1 >= len(l.b) || isPDFSpace(l.b[l.pos+1]) || isPDFDelim(l.b[l.pos+1])) {
					l.pos++
					if n >= 0 && n < 1<<31 {
						return pdfRef{int(n), gen}, nil
					}
				}
			}
			l.pos = save
			return n, nil
		}
		if f, err := strconv.ParseFloat(tok, 64); err == nil && !math.IsNaN(f) {
			return f, nil
		}
		if f, err := strconv.ParseFloat(strings.TrimLeft(tok, "-+")+"", 64); err == nil {
			return f, nil
		}
		return pdfKw(tok), nil
	}
	switch tok {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null":
		return nil, nil
	}
	return pdfKw(tok), nil
}

func unescapeName(b []byte) string {
	if bytes.IndexByte(b, '#') < 0 {
		return string(b)
	}
	var out []byte
	for i := 0; i < len(b); i++ {
		if b[i] == '#' && i+2 < len(b) {
			if v, err := strconv.ParseUint(string(b[i+1:i+3]), 16, 8); err == nil {
				out = append(out, byte(v))
				i += 2
				continue
			}
		}
		out = append(out, b[i])
	}
	return string(out)
}

func decodeHexString(raw []byte) []byte {
	clean := make([]byte, 0, len(raw))
	for _, c := range raw {
		if !isPDFSpace(c) {
			clean = append(clean, c)
		}
	}
	if len(clean)%2 == 1 {
		clean = append(clean, '0')
	}
	out := make([]byte, hex.DecodedLen(len(clean)))
	n, _ := hex.Decode(out, clean)
	return out[:n]
}

func (l *pdfLex) literal() (any, error) {
	l.pos++ // (
	var out []byte
	depth := 1
	for l.pos < len(l.b) {
		c := l.b[l.pos]
		l.pos++
		switch c {
		case '(':
			depth++
			out = append(out, c)
		case ')':
			depth--
			if depth == 0 {
				return pdfStr(out), nil
			}
			out = append(out, c)
		case '\\':
			if l.pos >= len(l.b) {
				return pdfStr(out), io.ErrUnexpectedEOF
			}
			e := l.b[l.pos]
			l.pos++
			switch e {
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case '\r':
				if l.pos < len(l.b) && l.b[l.pos] == '\n' {
					l.pos++
				}
			case '\n':
			case '0', '1', '2', '3', '4', '5', '6', '7':
				v := int(e - '0')
				for i := 0; i < 2 && l.pos < len(l.b) && l.b[l.pos] >= '0' && l.b[l.pos] <= '7'; i++ {
					v = v*8 + int(l.b[l.pos]-'0')
					l.pos++
				}
				out = append(out, byte(v))
			default:
				out = append(out, e)
			}
		default:
			out = append(out, c)
		}
	}
	return pdfStr(out), io.ErrUnexpectedEOF
}

// --- document ---------------------------------------------------------------------

type pdfDoc struct {
	r        *run
	data     []byte
	offsets  map[int]int
	inStm    map[int]stmRef
	cache    map[int]any
	trailer  pdfDict
	stmCache map[int][]byte
	resolve  int
	warned   map[string]bool
}

type stmRef struct{ stm, idx int }

var (
	reObjHeader = regexp.MustCompile(`/Type\s*/(XRef|ObjStm)\b`)
)

func (d *pdfDoc) warn(code, where, detail string) {
	if d.warned[code] {
		return
	}
	d.warned[code] = true
	d.r.degrade(code, where, detail)
}

// scan finds every "N G obj" in the file; the last definition of a number
// wins, which matches incremental updates.
func (d *pdfDoc) scan() {
	b := d.data
	i := 0
	limit := int(min(d.r.lim.MaxEntries*40, 1<<24))
	for {
		k := bytes.Index(b[i:], []byte("obj"))
		if k < 0 {
			return
		}
		if len(d.offsets) >= limit {
			d.warn("max_entries", "", "more objects than the limit; the rest were not read")
			return
		}
		p := i + k
		i = p + 3
		if p >= 3 && string(b[p-3:p]) == "end" {
			continue
		}
		if p+3 < len(b) && (b[p+3] >= 'a' && b[p+3] <= 'z' || b[p+3] >= 'A' && b[p+3] <= 'Z') {
			continue
		}
		q := p
		for q > 0 && isPDFSpace(b[q-1]) {
			q--
		}
		g := q
		for g > 0 && b[g-1] >= '0' && b[g-1] <= '9' {
			g--
		}
		if g == q || g == 0 || !isPDFSpace(b[g-1]) {
			continue
		}
		n := g
		for n > 0 && isPDFSpace(b[n-1]) {
			n--
		}
		s := n
		for s > 0 && b[s-1] >= '0' && b[s-1] <= '9' {
			s--
		}
		if s == n || n-s > 9 {
			continue
		}
		num, _ := strconv.Atoi(string(b[s:n]))
		d.offsets[num] = p + 3
	}
}

func (d *pdfDoc) loadTrailers() {
	b := d.data
	i := 0
	for n := 0; n < 4096; n++ {
		k := bytes.Index(b[i:], []byte("trailer"))
		if k < 0 {
			break
		}
		lx := &pdfLex{b: b, pos: i + k + 7}
		i += k + 7
		if v, _ := lx.readObj(0); v != nil {
			if dict, ok := v.(pdfDict); ok {
				d.mergeTrailer(dict)
			}
		}
	}
	for n, m := range reObjHeader.FindAllIndex(b, 2048) {
		_ = n
		from := max(0, m[0]-4096)
		idx := bytes.LastIndex(b[from:m[0]], []byte("obj"))
		if idx < 0 {
			continue
		}
		lx := &pdfLex{b: b, pos: from + idx + 3}
		v, _ := lx.readObj(0)
		if dict, ok := v.(pdfDict); ok && dict["Type"] == pdfName("XRef") {
			d.mergeTrailer(dict)
		}
	}
}

func (d *pdfDoc) mergeTrailer(t pdfDict) {
	for _, k := range []string{"Root", "Encrypt", "Info"} {
		if v, ok := t[k]; ok {
			d.trailer[k] = v
		}
	}
}

// loadObjStreams indexes compressed objects.
func (d *pdfDoc) loadObjStreams() {
	b := d.data
	matches := reObjHeader.FindAllIndex(b, 4096)
	if len(matches) == 0 {
		return
	}
	byOffset := make(map[int]int, len(d.offsets))
	for n, o := range d.offsets {
		byOffset[o] = n
	}
	for _, m := range matches {
		from := max(0, m[0]-4096)
		idx := bytes.LastIndex(b[from:m[0]], []byte("obj"))
		if idx < 0 {
			continue
		}
		num, ok := byOffset[from+idx+3]
		if !ok {
			continue
		}
		o, ok := d.get(num).(*pdfStream)
		if !ok || o.dict["Type"] != pdfName("ObjStm") {
			continue
		}
		data := d.stmData(num)
		cnt, _ := toInt(d.res(o.dict["N"]))
		first, _ := toInt(d.res(o.dict["First"]))
		lx := &pdfLex{b: data}
		for i := 0; i < cnt && i < 1<<20; i++ {
			a, err1 := lx.readObj(0)
			_, err2 := lx.readObj(0)
			if err1 != nil || err2 != nil {
				break
			}
			on, ok := a.(int64)
			if !ok {
				break
			}
			if _, top := d.offsets[int(on)]; !top {
				d.inStm[int(on)] = stmRef{stm: num, idx: i}
			}
		}
		_ = first
	}
}

func toInt(v any) (int, bool) {
	switch n := v.(type) {
	case int64:
		if n < math.MaxInt32 && n > math.MinInt32 {
			return int(n), true
		}
	case float64:
		if n < math.MaxInt32 && n > math.MinInt32 {
			return int(n), true
		}
	}
	return 0, false
}

func toFloat(v any) float64 {
	switch n := v.(type) {
	case int64:
		return float64(n)
	case float64:
		return n
	}
	return 0
}

// get returns the parsed indirect object num, or nil.
func (d *pdfDoc) get(num int) any {
	if o, ok := d.cache[num]; ok {
		return o
	}
	d.cache[num] = nil // breaks reference cycles
	if len(d.cache) > 2_000_000 {
		return nil
	}
	var obj any
	if off, ok := d.offsets[num]; ok {
		obj = d.parseAt(off)
	} else if sr, ok := d.inStm[num]; ok {
		obj = d.fromObjStm(sr)
	}
	d.cache[num] = obj
	return obj
}

func (d *pdfDoc) fromObjStm(sr stmRef) any {
	st, ok := d.get(sr.stm).(*pdfStream)
	if !ok {
		return nil
	}
	data := d.stmData(sr.stm)
	first, _ := toInt(d.res(st.dict["First"]))
	lx := &pdfLex{b: data}
	for i := 0; i <= sr.idx; i++ {
		a, e1 := lx.readObj(0)
		b, e2 := lx.readObj(0)
		if e1 != nil || e2 != nil {
			return nil
		}
		_ = a
		if i == sr.idx {
			off, ok := b.(int64)
			if !ok || first+int(off) > len(data) || off < 0 {
				return nil
			}
			ol := &pdfLex{b: data, pos: first + int(off)}
			obj, _ := ol.readObj(0)
			return obj
		}
	}
	return nil
}

func (d *pdfDoc) parseAt(off int) any {
	lx := &pdfLex{b: d.data, pos: off}
	obj, err := lx.readObj(0)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil
	}
	dict, ok := obj.(pdfDict)
	if !ok {
		if kw, isKw := obj.(pdfKw); isKw && kw == "endobj" {
			return nil
		}
		return obj
	}
	lx.skip()
	if !bytes.HasPrefix(d.data[lx.pos:], []byte("stream")) {
		return dict
	}
	p := lx.pos + 6
	if p < len(d.data) && d.data[p] == '\r' {
		p++
	}
	if p < len(d.data) && d.data[p] == '\n' {
		p++
	}
	raw := []byte(nil)
	if d.resolve < 8 {
		d.resolve++
		length, ok := toInt(d.res(dict["Length"]))
		d.resolve--
		if ok && length >= 0 && p+length <= len(d.data) {
			rest := d.data[p+length:]
			rest = bytes.TrimLeft(rest[:min(len(rest), 16)], "\r\n \t")
			if bytes.HasPrefix(rest, []byte("endstream")) || bytes.HasPrefix(rest, []byte("endobj")) {
				raw = d.data[p : p+length]
			}
		}
	}
	if raw == nil {
		end := bytes.Index(d.data[p:], []byte("endstream"))
		if end < 0 {
			d.warn("truncated", "", "a stream ended unexpectedly")
			raw = d.data[p:]
		} else {
			raw = bytes.TrimSuffix(bytes.TrimSuffix(d.data[p:p+end], []byte("\n")), []byte("\r"))
		}
	}
	return &pdfStream{dict: dict, raw: raw}
}

// res resolves references, bounded.
func (d *pdfDoc) res(v any) any {
	for i := 0; i < 16; i++ {
		ref, ok := v.(pdfRef)
		if !ok {
			return v
		}
		v = d.get(ref.num)
	}
	return nil
}

func (d *pdfDoc) dictOf(v any) pdfDict {
	switch t := d.res(v).(type) {
	case pdfDict:
		return t
	case *pdfStream:
		return t.dict
	}
	return nil
}

func (d *pdfDoc) arrOf(v any) pdfArr {
	a, _ := d.res(v).(pdfArr)
	return a
}

func (d *pdfDoc) nameOf(v any) string {
	n, _ := d.res(v).(pdfName)
	return string(n)
}

// stmData decodes the object stream num, cached.
func (d *pdfDoc) stmData(num int) []byte {
	if b, ok := d.stmCache[num]; ok {
		return b
	}
	st, ok := d.get(num).(*pdfStream)
	if !ok {
		return nil
	}
	b, _ := d.decode(st, fmt.Sprintf("object %d", num))
	if len(d.stmCache) < 64 {
		d.stmCache[num] = b
	}
	return b
}

// decode applies the stream filters. ok is false when a filter is not
// supported, in which case nothing is returned.
func (d *pdfDoc) decode(st *pdfStream, part string) ([]byte, bool) {
	var filters []string
	switch f := d.res(st.dict["Filter"]).(type) {
	case pdfName:
		filters = []string{string(f)}
	case pdfArr:
		for _, x := range f {
			filters = append(filters, d.nameOf(x))
		}
	}
	var parms []pdfDict
	switch p := d.res(st.dict["DecodeParms"]).(type) {
	case pdfDict:
		parms = []pdfDict{p}
	case pdfArr:
		for _, x := range p {
			parms = append(parms, d.dictOf(x))
		}
	}
	data := st.raw
	if len(filters) > 8 {
		return nil, false
	}
	for i, f := range filters {
		var p pdfDict
		if i < len(parms) {
			p = parms[i]
		}
		var err error
		switch f {
		case "FlateDecode", "Fl":
			data, err = d.inflate(data, part)
			if err == nil && p != nil {
				data = d.predict(data, p)
			}
		case "ASCIIHexDecode", "AHx":
			end := bytes.IndexByte(data, '>')
			if end >= 0 {
				data = data[:end]
			}
			data = decodeHexString(data)
		case "ASCII85Decode", "A85":
			clean := bytes.TrimSpace(data)
			clean = bytes.TrimPrefix(clean, []byte("<~"))
			if end := bytes.Index(clean, []byte("~>")); end >= 0 {
				clean = clean[:end]
			}
			dec := ascii85.NewDecoder(bytes.NewReader(clean))
			data, err = io.ReadAll(io.LimitReader(dec, d.r.lim.MaxExtractedBytes))
		case "RunLengthDecode", "RL":
			data = runLength(data, d.r.lim.MaxExtractedBytes)
		case "Crypt":
		default:
			return nil, false // LZW and image codecs
		}
		if err != nil && len(data) == 0 {
			if !errors.Is(err, errLimit) && !errors.Is(err, errHalt) {
				d.warn("pdf_stream_error", part, "a stream could not be decoded")
			}
			return nil, true
		}
	}
	return data, true
}

func (d *pdfDoc) inflate(data []byte, part string) ([]byte, error) {
	var rd io.Reader
	zr, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		rd = flate.NewReader(bytes.NewReader(data)) // tolerate a missing zlib header
	} else {
		rd = zr
	}
	size := int64(len(data))
	g := d.r.guard(rd, part, func() int64 { return size })
	out, err := io.ReadAll(g)
	if err != nil && len(out) > 0 && !errors.Is(err, errLimit) && !errors.Is(err, errHalt) {
		d.warn("pdf_stream_error", part, "a stream ended unexpectedly")
		return out, nil // keep what was decoded
	}
	return out, err
}

func runLength(b []byte, limit int64) []byte {
	var out []byte
	for i := 0; i < len(b); {
		n := int(b[i])
		i++
		switch {
		case n == 128:
			return out
		case n < 128:
			end := min(i+n+1, len(b))
			out = append(out, b[i:end]...)
			i = end
		default:
			if i >= len(b) {
				return out
			}
			out = append(out, bytes.Repeat([]byte{b[i]}, 257-n)...)
			i++
		}
		if int64(len(out)) > limit {
			return out
		}
	}
	return out
}

func (d *pdfDoc) predict(data []byte, p pdfDict) []byte {
	pred, _ := toInt(d.res(p["Predictor"]))
	if pred < 10 {
		return data
	}
	cols, ok := toInt(d.res(p["Columns"]))
	if !ok {
		cols = 1
	}
	colors, ok := toInt(d.res(p["Colors"]))
	if !ok {
		colors = 1
	}
	bpc, ok := toInt(d.res(p["BitsPerComponent"]))
	if !ok {
		bpc = 8
	}
	if cols <= 0 || cols > 1<<20 || colors <= 0 || colors > 32 || bpc <= 0 || bpc > 16 {
		return data
	}
	rowLen := (cols*colors*bpc + 7) / 8
	bpp := max(1, colors*bpc/8)
	out := make([]byte, 0, len(data))
	prev := make([]byte, rowLen)
	for i := 0; i+1 <= len(data); i += rowLen + 1 {
		ft := data[i]
		row := make([]byte, rowLen)
		copy(row, data[i+1:min(i+1+rowLen, len(data))])
		for j := range row {
			var a, b, c byte
			if j >= bpp {
				a = row[j-bpp]
				c = prev[j-bpp]
			}
			b = prev[j]
			switch ft {
			case 1:
				row[j] += a
			case 2:
				row[j] += b
			case 3:
				row[j] += byte((int(a) + int(b)) / 2)
			case 4:
				pa, pb, pc := abs(int(b)-int(c)), abs(int(a)-int(c)), abs(int(a)+int(b)-2*int(c))
				switch {
				case pa <= pb && pa <= pc:
					row[j] += a
				case pb <= pc:
					row[j] += b
				default:
					row[j] += c
				}
			}
		}
		out = append(out, row...)
		prev = row
	}
	return out
}

func abs(a int) int {
	if a < 0 {
		return -a
	}
	return a
}

// --- text strings --------------------------------------------------------------------

func pdfTextString(b []byte) string {
	switch {
	case len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF:
		u := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
		}
		return string(utf16.Decode(u))
	case len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF:
		return strings.ToValidUTF8(string(b[3:]), "�")
	}
	rs := make([]rune, 0, len(b))
	for _, c := range b {
		rs = append(rs, rtfByte(c))
	}
	return string(rs)
}

// --- fonts -----------------------------------------------------------------------------

type pdfFont struct {
	toUni    map[uint32]string
	codeLen  int
	table    [256]rune
	ucs2     bool
	unmapped bool
}

var winAnsi = func() (t [256]rune) {
	for i := 0x20; i < 256; i++ {
		t[i] = rtfByte(byte(i))
	}
	t[0x7f] = 0
	t[0xad] = '-'
	for _, c := range []int{0x81, 0x8d, 0x8f, 0x90, 0x9d} {
		t[c] = 0
	}
	return t
}()

var glyphNames = map[string]rune{
	"space": ' ', "exclam": '!', "quotedbl": '"', "numbersign": '#', "dollar": '$', "percent": '%', "ampersand": '&',
	"quotesingle": '\'', "parenleft": '(', "parenright": ')', "asterisk": '*', "plus": '+', "comma": ',', "hyphen": '-',
	"minus": '-', "period": '.', "slash": '/', "zero": '0', "one": '1', "two": '2', "three": '3', "four": '4', "five": '5',
	"six": '6', "seven": '7', "eight": '8', "nine": '9', "colon": ':', "semicolon": ';', "less": '<', "equal": '=',
	"greater": '>', "question": '?', "at": '@', "bracketleft": '[', "backslash": '\\', "bracketright": ']',
	"asciicircum": '^', "underscore": '_', "grave": '`', "braceleft": '{', "bar": '|', "braceright": '}',
	"asciitilde": '~', "endash": '–', "emdash": '—', "bullet": '•', "quoteleft": '‘', "quoteright": '’',
	"quotedblleft": '“', "quotedblright": '”', "ellipsis": '…', "fi": 'ﬁ', "fl": 'ﬂ', "copyright": '©', "registered": '®',
	"trademark": '™', "degree": '°', "Euro": '€', "sterling": '£', "yen": '¥', "cent": '¢', "section": '§',
	"eacute": 'é', "egrave": 'è', "agrave": 'à', "aacute": 'á', "ccedilla": 'ç', "udieresis": 'ü', "odieresis": 'ö',
	"adieresis": 'ä', "germandbls": 'ß', "ntilde": 'ñ', "oacute": 'ó', "iacute": 'í', "uacute": 'ú', "ecircumflex": 'ê',
	"Eacute": 'É', "Udieresis": 'Ü', "Odieresis": 'Ö', "Adieresis": 'Ä', "nbspace": ' ', "nonbreakingspace": ' ',
}

func glyphRune(name string) rune {
	if r, ok := glyphNames[name]; ok {
		return r
	}
	if utf8.RuneCountInString(name) == 1 {
		r, _ := utf8.DecodeRuneInString(name)
		return r
	}
	if strings.HasPrefix(name, "uni") && len(name) >= 7 {
		if v, err := strconv.ParseUint(name[3:7], 16, 32); err == nil {
			return rune(v)
		}
	}
	if strings.HasPrefix(name, "u") && len(name) >= 5 && len(name) <= 7 {
		if v, err := strconv.ParseUint(name[1:], 16, 32); err == nil {
			return rune(v)
		}
	}
	return 0
}

func (d *pdfDoc) loadFont(fd pdfDict) *pdfFont {
	f := &pdfFont{codeLen: 1, table: winAnsi}
	sub := d.nameOf(fd["Subtype"])
	enc := d.res(fd["Encoding"])
	encName := ""
	switch e := enc.(type) {
	case pdfName:
		encName = string(e)
	case pdfDict:
		encName = d.nameOf(e["BaseEncoding"])
		if diffs := d.arrOf(e["Differences"]); diffs != nil {
			code := 0
			for _, x := range diffs {
				switch v := d.res(x).(type) {
				case int64:
					code = int(v)
				case pdfName:
					if code >= 0 && code < 256 {
						if r := glyphRune(string(v)); r != 0 {
							f.table[code] = r
						} else {
							f.table[code] = 0
						}
					}
					code++
				}
			}
		}
	}
	if sub == "Type0" {
		f.codeLen = 2
		f.table = [256]rune{}
		if strings.Contains(encName, "UCS2") || strings.Contains(encName, "UTF16") {
			f.ucs2 = true
		}
	}
	if st, ok := d.res(fd["ToUnicode"]).(*pdfStream); ok {
		if data, ok := d.decode(st, "font map"); ok {
			f.toUni, f.codeLen = parseCMap(data, f.codeLen)
		}
	}
	if f.toUni == nil && sub == "Type0" && !f.ucs2 {
		f.unmapped = true
	}
	return f
}

func parseCMap(data []byte, defLen int) (map[uint32]string, int) {
	m := map[uint32]string{}
	codeLen := defLen
	lx := &pdfLex{b: data}
	var stack []any
	utf := func(b pdfStr) string {
		u := make([]uint16, 0, len(b)/2)
		for i := 0; i+1 < len(b); i += 2 {
			u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
		}
		if len(b) == 1 {
			return string(rune(b[0]))
		}
		return string(utf16.Decode(u))
	}
	code := func(b pdfStr) uint32 {
		var v uint32
		for _, c := range b {
			v = v<<8 | uint32(c)
		}
		return v
	}
	for n := 0; n < 4_000_000; n++ {
		o, err := lx.readObj(0)
		if err != nil {
			break
		}
		kw, isKw := o.(pdfKw)
		if !isKw {
			stack = append(stack, o)
			if len(stack) > 4096 {
				stack = stack[len(stack)-8:]
			}
			continue
		}
		switch kw {
		case "endcodespacerange":
			if len(stack) >= 2 {
				if lo, ok := stack[len(stack)-2].(pdfStr); ok && len(lo) > 0 && len(lo) <= 4 {
					codeLen = len(lo)
				}
			}
		case "endbfchar":
			for i := 0; i+1 < len(stack); i += 2 {
				s, ok1 := stack[i].(pdfStr)
				dst, ok2 := stack[i+1].(pdfStr)
				if ok1 && ok2 && len(m) < 1<<20 {
					m[code(s)] = utf(dst)
				}
			}
		case "endbfrange":
			for i := 0; i+2 < len(stack); i += 3 {
				lo, ok1 := stack[i].(pdfStr)
				hi, ok2 := stack[i+1].(pdfStr)
				if !ok1 || !ok2 {
					continue
				}
				a, b := code(lo), code(hi)
				if b < a || b-a > 65535 {
					continue
				}
				switch dst := stack[i+2].(type) {
				case pdfStr:
					base := []rune(utf(dst))
					for c := a; c <= b && len(m) < 1<<20; c++ {
						rs := append([]rune(nil), base...)
						if len(rs) > 0 {
							rs[len(rs)-1] += rune(c - a)
						}
						m[c] = string(rs)
					}
				case pdfArr:
					for k, x := range dst {
						if s, ok := x.(pdfStr); ok && a+uint32(k) <= b && len(m) < 1<<20 {
							m[a+uint32(k)] = utf(s)
						}
					}
				}
			}
		}
		if strings.HasPrefix(string(kw), "end") || strings.HasPrefix(string(kw), "begin") {
			stack = stack[:0]
		}
	}
	return m, codeLen
}

// decode maps a shown string to text and counts codes it could not map.
func (f *pdfFont) decode(s []byte, b *strings.Builder) (unmapped int) {
	if f.codeLen >= 2 {
		for i := 0; i+1 < len(s); i += 2 {
			c := uint32(s[i])<<8 | uint32(s[i+1])
			if t, ok := f.toUni[c]; ok {
				b.WriteString(t)
			} else if f.ucs2 {
				b.WriteRune(rune(c))
			} else {
				unmapped++
			}
		}
		return unmapped
	}
	for _, c := range s {
		if t, ok := f.toUni[uint32(c)]; ok {
			b.WriteString(t)
			continue
		}
		if r := f.table[c]; r != 0 {
			b.WriteRune(r)
		} else if c == ' ' {
			b.WriteByte(' ')
		} else if c >= 0x20 {
			unmapped++
		}
	}
	return unmapped
}

// --- content streams ---------------------------------------------------------------------

type pageText struct {
	b        strings.Builder
	images   [][]byte // JPEG data of images shown on the page, for optional OCR
	hasImage bool
	unmapped int
	lastY    float64
	haveY    bool
}

func (p *pageText) newline() {
	if s := p.b.String(); len(s) > 0 && s[len(s)-1] != '\n' {
		p.b.WriteByte('\n')
	}
}

func (p *pageText) space() {
	if s := p.b.String(); len(s) > 0 && s[len(s)-1] != '\n' && s[len(s)-1] != ' ' {
		p.b.WriteByte(' ')
	}
}

type pdfInterp struct {
	d      *pdfDoc
	page   *pageText
	fonts  map[string]*pdfFont
	cur    *pdfFont
	leadng float64
	seen   map[int]bool
	budget int
}

func (d *pdfDoc) interpret(it *pdfInterp, content []byte, res pdfDict, depth int, part string) error {
	lx := &pdfLex{b: content}
	var st []any
	fontRes := d.dictOf(res["Font"])
	xobjs := d.dictOf(res["XObject"])
	getFont := func(name string) *pdfFont {
		key := fmt.Sprintf("%p/%s", fontRes, name)
		if f, ok := it.fonts[key]; ok {
			return f
		}
		var f *pdfFont
		if ref, ok := fontRes[name]; ok {
			if fd := d.dictOf(ref); fd != nil {
				f = d.loadFont(fd)
			}
		}
		it.fonts[key] = f
		return f
	}
	show := func(s pdfStr) {
		if it.cur == nil {
			(&pdfFont{codeLen: 1, table: winAnsi}).decode(s, &it.page.b)
			return
		}
		it.page.unmapped += it.cur.decode(s, &it.page.b)
		if it.cur.unmapped {
			it.page.unmapped += len(s) / 2
		}
	}
	for n := 0; ; n++ {
		if n&0xfff == 0 {
			if err := d.r.ctxErr(); err != nil {
				return err
			}
		}
		o, err := lx.readObj(0)
		if err != nil && !errors.Is(err, io.EOF) {
			d.warn("malformed_content", part, "a content stream could not be read to the end")
		}
		if err != nil && o == nil {
			return nil
		}
		kw, isKw := o.(pdfKw)
		if !isKw {
			if len(st) < 64 {
				st = append(st, o)
			}
			continue
		}
		top := func(i int) any {
			if len(st)-1-i >= 0 {
				return st[len(st)-1-i]
			}
			return nil
		}
		switch kw {
		case "BT":
			it.page.space()
		case "ET":
		case "Tf":
			if nm, ok := top(1).(pdfName); ok {
				it.cur = getFont(string(nm))
			}
		case "TL":
			it.leadng = toFloat(top(0))
		case "Td", "TD":
			ty := toFloat(top(0))
			tx := toFloat(top(1))
			if kw == "TD" {
				it.leadng = -ty
			}
			if math.Abs(ty) > 0.5 {
				it.page.newline()
			} else if tx != 0 {
				it.page.space()
			}
		case "Tm":
			y := toFloat(top(0))
			if it.page.haveY && math.Abs(y-it.page.lastY) > 1 {
				it.page.newline()
			} else {
				it.page.space()
			}
			it.page.lastY, it.page.haveY = y, true
		case "T*":
			it.page.newline()
		case "Tj":
			if s, ok := top(0).(pdfStr); ok {
				show(s)
			}
		case "'", "\"":
			it.page.newline()
			if s, ok := top(0).(pdfStr); ok {
				show(s)
			}
		case "TJ":
			if arr, ok := top(0).(pdfArr); ok {
				for _, e := range arr {
					switch v := e.(type) {
					case pdfStr:
						show(v)
					case int64:
						if v < -250 {
							it.page.space()
						}
					case float64:
						if v < -250 {
							it.page.space()
						}
					}
				}
			}
		case "Do":
			nm, ok := top(0).(pdfName)
			if !ok || depth >= 6 {
				break
			}
			ref, hasRef := xobjs[string(nm)].(pdfRef)
			xo, ok := d.res(xobjs[string(nm)]).(*pdfStream)
			if !ok {
				break
			}
			switch d.nameOf(xo.dict["Subtype"]) {
			case "Image":
				it.page.hasImage = true
				if f := d.nameOf(xo.dict["Filter"]); f == "DCTDecode" || f == "DCT" {
					if len(it.page.images) < 4 {
						it.page.images = append(it.page.images, xo.raw)
					}
				}
			case "Form":
				if hasRef && it.seen[ref.num] {
					break
				}
				if hasRef {
					it.seen[ref.num] = true
				}
				it.budget--
				if it.budget < 0 {
					break
				}
				data, ok := d.decode(xo, part)
				if !ok {
					d.warn("unsupported_filter", part, "a content stream uses an unsupported filter")
					break
				}
				sub := d.dictOf(xo.dict["Resources"])
				if sub == nil {
					sub = res
				}
				if err := d.interpret(it, data, sub, depth+1, part); err != nil {
					return err
				}
			}
		case "BI":
			it.page.hasImage = true
			// skip the inline image dictionary and data
			for {
				k, err := lx.readObj(0)
				if err != nil {
					return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
				}
				if kw2, ok := k.(pdfKw); ok && kw2 == "ID" {
					break
				}
			}
			lx.pos++ // single whitespace after ID
			for lx.pos < len(lx.b) {
				i := bytes.Index(lx.b[lx.pos:], []byte("EI"))
				if i < 0 {
					lx.pos = len(lx.b)
					break
				}
				p := lx.pos + i
				if (p == 0 || isPDFSpace(lx.b[p-1])) && (p+2 >= len(lx.b) || isPDFSpace(lx.b[p+2])) {
					lx.pos = p + 2
					break
				}
				lx.pos = p + 2
			}
		}
		st = st[:0]
	}
}

// --- the document ----------------------------------------------------------------------------

func (r *run) parsePDF(br *bufio.Reader) error {
	data := r.loadBytes(br, "")
	if r.status != "" || len(data) == 0 {
		return nil
	}
	if i := bytes.Index(data[:min(len(data), 1024)], []byte("%PDF-")); i > 0 {
		data = data[i:]
	}
	d := &pdfDoc{r: r, data: data, offsets: map[int]int{}, inStm: map[int]stmRef{}, cache: map[int]any{},
		trailer: pdfDict{}, stmCache: map[int][]byte{}, warned: map[string]bool{}}
	d.scan()
	if len(d.offsets) == 0 {
		r.fail(StatusCorrupt, "corrupt_document", "", "no objects were found")
		return nil
	}
	d.loadTrailers()
	if d.trailer["Encrypt"] != nil {
		r.prop("encrypted", "true")
		r.fail(StatusEncrypted, "encrypted_document", "", "the document needs a password")
		return nil
	}
	d.loadObjStreams()
	if !bytes.Contains(data[max(0, len(data)-2048):], []byte("%%EOF")) {
		d.warn("truncated", "", "the file does not end with an end-of-file marker")
	}
	if d.trailer["Root"] == nil && len(d.inStm) == 0 && len(d.offsets) < 3 {
		r.fail(StatusCorrupt, "corrupt_document", "", "no document catalog was found")
		return nil
	}
	if err := d.emitInfo(); err != nil {
		return err
	}
	pages := d.pageList()
	r.prop("pages", strconv.Itoa(len(pages)))
	it := &pdfInterp{d: d, fonts: map[string]*pdfFont{}}
	for i, pg := range pages {
		part := fmt.Sprintf("page %d", i+1)
		if err := r.entry(part); err != nil {
			return err
		}
		if err := d.pageContent(it, pg, part); err != nil {
			return err
		}
	}
	return d.attached()
}

func (d *pdfDoc) emitInfo() error {
	info := d.dictOf(d.trailer["Info"])
	keys := make([]string, 0, len(info))
	for k := range info {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s, ok := d.res(info[k]).(pdfStr)
		if !ok {
			continue
		}
		if err := d.r.meta("properties", k, pdfTextString(s)); err != nil {
			return err
		}
	}
	if root := d.dictOf(d.trailer["Root"]); root != nil {
		if xmp, ok := d.res(root["Metadata"]).(*pdfStream); ok {
			if data, ok := d.decode(xmp, "metadata"); ok {
				dec := newXMLDecoder(bytes.NewReader(data))
				return d.r.propsXML(dec, "properties")
			}
		}
	}
	return nil
}

type pdfPage struct {
	dict pdfDict
	res  pdfDict
}

func (d *pdfDoc) pageList() []pdfPage {
	var out []pdfPage
	seen := map[int]bool{}
	limit := int(d.r.lim.MaxEntries)
	var walk func(v any, inherited pdfDict, depth int)
	walk = func(v any, inherited pdfDict, depth int) {
		if len(out) >= limit || depth > 40 {
			return
		}
		if ref, ok := v.(pdfRef); ok {
			if seen[ref.num] {
				return
			}
			seen[ref.num] = true
		}
		nd := d.dictOf(v)
		if nd == nil {
			return
		}
		res := inherited
		if rd := d.dictOf(nd["Resources"]); rd != nil {
			res = rd
		}
		if kids := d.arrOf(nd["Kids"]); kids != nil || d.nameOf(nd["Type"]) == "Pages" {
			for _, k := range kids {
				walk(k, res, depth+1)
			}
			return
		}
		out = append(out, pdfPage{dict: nd, res: res})
	}
	if root := d.dictOf(d.trailer["Root"]); root != nil {
		walk(root["Pages"], nil, 0)
	}
	if len(out) == 0 {
		// Damaged catalog: take every page object in file order.
		nums := make([]int, 0, len(d.offsets)+len(d.inStm))
		for n := range d.offsets {
			nums = append(nums, n)
		}
		for n := range d.inStm {
			nums = append(nums, n)
		}
		sort.Ints(nums)
		for _, n := range nums {
			if len(out) >= limit {
				break
			}
			if nd, ok := d.get(n).(pdfDict); ok && d.nameOf(nd["Type"]) == "Page" {
				out = append(out, pdfPage{dict: nd, res: d.dictOf(nd["Resources"])})
			}
		}
		if len(out) > 0 {
			d.warn("pdf_page_tree_damaged", "", "pages were found by scanning")
		}
	}
	return out
}

func (d *pdfDoc) pageContent(it *pdfInterp, pg pdfPage, part string) error {
	r := d.r
	it.page = &pageText{}
	it.seen = map[int]bool{}
	it.budget = 64
	it.cur = nil
	var streams []any
	switch c := d.res(pg.dict["Contents"]).(type) {
	case *pdfStream:
		streams = append(streams, c)
	case pdfArr:
		for _, x := range c {
			streams = append(streams, d.res(x))
		}
	}
	res := pg.res
	if res == nil {
		res = pdfDict{}
	}
	for i, s := range streams {
		st, ok := s.(*pdfStream)
		if !ok || i >= 4096 {
			continue
		}
		data, ok := d.decode(st, part)
		if !ok {
			d.warn("unsupported_filter", part, "a content stream uses an unsupported filter")
			continue
		}
		if err := d.interpret(it, data, res, 0, part); err != nil {
			return err
		}
		it.page.newline()
		if r.halted {
			return errHalt
		}
	}
	text := it.page.b.String()
	if strings.TrimSpace(text) != "" {
		if err := r.emit(Segment{Kind: KindText, Text: text, Loc: Location{Part: part}}); err != nil {
			return err
		}
	}
	if it.page.unmapped > 0 {
		d.warn("pdf_font_unmapped", part, "some characters have no Unicode mapping and were not read")
	}
	if strings.TrimSpace(text) == "" && it.page.hasImage {
		recognised := false
		if r.opts.OCR != nil {
			for _, img := range it.page.images {
				if txt, err := r.opts.OCR.Recognize(r.ctx, "image/jpeg", img); err == nil && strings.TrimSpace(txt) != "" {
					recognised = true
					if err := r.emit(Segment{Kind: KindOCR, Text: txt, Loc: Location{Part: part}}); err != nil {
						return err
					}
				}
			}
		}
		if !recognised {
			r.degrade("image_only_page", part, "the page has images and no text layer")
		}
	}
	return d.annotations(pg, part)
}

func (d *pdfDoc) annotations(pg pdfPage, part string) error {
	for i, a := range d.arrOf(pg.dict["Annots"]) {
		if i >= 1000 {
			d.warn("max_entries", part, "annotation limit reached")
			break
		}
		ad := d.dictOf(a)
		if ad == nil {
			continue
		}
		sub := d.nameOf(ad["Subtype"])
		var val string
		switch v := d.res(ad["V"]).(type) {
		case pdfStr:
			val = pdfTextString(v)
		case pdfName:
			val = string(v)
		}
		name := ""
		for n, cur := 0, ad; cur != nil && n < 8; n++ {
			if t, ok := d.res(cur["T"]).(pdfStr); ok {
				if name == "" {
					name = normalizeKey(pdfTextString(t))
				} else {
					name = normalizeKey(pdfTextString(t)) + "." + name
				}
			}
			cur = d.dictOf(cur["Parent"])
		}
		if val == "" {
			if p := d.dictOf(ad["Parent"]); p != nil {
				switch v := d.res(p["V"]).(type) {
				case pdfStr:
					val = pdfTextString(v)
				case pdfName:
					val = string(v)
				}
			}
		}
		if sub == "Widget" || val != "" {
			if val != "" && val != "Off" {
				if err := d.r.emit(Segment{Kind: KindField, Field: name, Text: val, Loc: Location{Part: part}}); err != nil {
					return err
				}
			}
		}
		if c, ok := d.res(ad["Contents"]).(pdfStr); ok {
			if err := d.r.emit(Segment{Kind: KindText, Text: pdfTextString(c), Loc: Location{Part: part + " annotations"}}); err != nil {
				return err
			}
			if t, ok := d.res(ad["T"]).(pdfStr); ok && sub != "Widget" {
				if err := d.r.meta(part, "comment_author", pdfTextString(t)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
