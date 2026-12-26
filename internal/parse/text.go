package parse

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// parseTextual handles every format whose bytes are text in some encoding.
func (r *run) parseTextual(br *bufio.Reader, d detected) error {
	tr := newTextReader(br, d.charset)
	r.prop("charset", d.charset.name)
	r.prop("charset_evidence", d.charset.evidence)
	var err error
	switch d.f {
	case fmtCSV:
		err = r.parseCSV(tr, d.delim)
	case fmtJSON:
		err = r.parseJSON(tr)
	case fmtNDJSON:
		err = r.parseNDJSON(tr)
	case fmtXML:
		err = r.parseXML(tr)
	case fmtHTML:
		err = r.parseHTML(tr, "body")
	case fmtYAML:
		err = r.parseYAML(tr)
	case fmtKV:
		err = r.parseKV(tr, d.lang)
	case fmtRTF:
		err = r.parseRTF(tr)
	case fmtCode:
		r.prop("language", d.lang)
		if d.lang == "sql" {
			err = r.parseSQL(tr)
		} else {
			err = r.plainText(tr, KindCode)
		}
	default:
		err = r.plainText(tr, KindText)
	}
	if tr.bad && err == nil {
		r.degrade("undecodable_bytes", "", "some bytes could not be decoded in "+d.charset.name)
	}
	if d.charset.unsure {
		r.degrade("uncertain_charset", "", "the character set is not known, so letters outside ASCII may be wrong")
	}
	return err
}

// plainText streams text in segments cut on line boundaries. A single huge
// line is split by emit.
func (r *run) plainText(rd io.Reader, kind Kind) error {
	const part = "body"
	chunk := min(r.lim.MaxSegmentBytes, 32<<10)
	tmp := make([]byte, chunk)
	buf := make([]byte, 0, chunk*2)
	line := 1
	eof := false
	any := false
	var sealed cutter
	defer func() { r.sealed += sealed.found }()
	for !eof {
		n, err := fillBuffer(rd, tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				r.readFailure(err, part)
			}
			eof = true
		}
		cut := len(buf)
		if !eof {
			if i := bytes.LastIndexByte(buf, '\n'); i >= 0 {
				cut = i + 1
			} else {
				for cut > 0 && cut < len(buf) && !utf8.RuneStart(buf[cut]) {
					cut--
				}
				if cut == 0 {
					cut = len(buf)
				}
			}
		}
		if cut > 0 {
			text := string(buf[:cut])
			readable := sealed.cut(text)
			if strings.TrimSpace(readable) != "" {
				any = true
			}
			if err := r.emit(Segment{Kind: kind, Text: readable, Loc: Location{Part: part, Line: line}}); err != nil {
				return err
			}
			line += strings.Count(text, "\n")
			buf = append(buf[:0], buf[cut:]...)
		}
	}
	if !any && r.res.Segments == 0 && r.status == "" && !r.partial {
		r.status = StatusEmpty
	}
	return nil
}

// fillBuffer reads until p is full or the reader fails. Unlike io.ReadFull it
// keeps a genuine io.ErrUnexpectedEOF from a decompressor apart from a short
// final read.
func fillBuffer(rd io.Reader, p []byte) (int, error) {
	n := 0
	for n < len(p) {
		m, err := rd.Read(p[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// readFailure classifies a read error that is not a normal end of input.
func (r *run) readFailure(err error, part string) {
	switch {
	case errors.Is(err, errLimit), errors.Is(err, errHalt), r.ctx.Err() != nil:
	case errors.Is(err, errDependency):
		r.degrade("corrupt_entry", part, "the decoder failed on this content")
	case errors.Is(err, io.ErrUnexpectedEOF):
		r.degrade("truncated", part, "content ended unexpectedly")
	default:
		r.degrade("read_error", part, "content could not be read to the end")
	}
}

// --- delimited text ---------------------------------------------------------

var numberLike = func(s string) bool {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "$€£¥%")
	s = strings.ReplaceAll(s, ",", "")
	if s == "" {
		return false
	}
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

func digitHeavy(s string) bool {
	d := 0
	for _, c := range s {
		if c >= '0' && c <= '9' {
			d++
		}
	}
	return d*2 > len(s) && d > 0
}

// looksLikeHeader decides whether the first row names columns. A single row
// is data: it is better to read a header as a value than to drop a value as a
// header.
func looksLikeHeader(first, second []string) bool {
	if len(second) == 0 || len(first) == 0 {
		return false
	}
	seen := map[string]bool{}
	nonEmpty := 0
	labelLike := true
	for _, c := range first {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		nonEmpty++
		if numberLike(c) || digitHeavy(c) || strings.Contains(c, "@") || len(c) > 80 {
			return false
		}
		k := strings.ToLower(c)
		if seen[k] {
			return false
		}
		seen[k] = true
		if len(strings.Fields(c)) > 4 {
			labelLike = false
		}
	}
	if nonEmpty == 0 || nonEmpty*2 < len(first) {
		return false
	}
	for _, c := range second {
		if numberLike(c) || digitHeavy(c) || strings.Contains(c, "@") {
			return true
		}
	}
	return labelLike
}

type rowWriter struct {
	r    *run
	keys []string
	part string
}

func (w *rowWriter) key(i int) string {
	if i < len(w.keys) {
		return w.keys[i]
	}
	return "column_" + strconv.Itoa(i+1)
}

func (w *rowWriter) writeRow(rec []string, line int, rowNo int64) error {
	id := w.r.nextRecord()
	for i, v := range rec {
		if strings.TrimSpace(v) == "" {
			continue
		}
		if err := w.r.emit(Segment{Kind: KindCell, Field: w.key(i), Text: v, Record: id,
			Loc: Location{Part: w.part, Row: rowNo, Line: line}}); err != nil {
			return err
		}
	}
	return nil
}

func (w *rowWriter) writeHeader(rec []string, line int) error {
	for i, v := range rec {
		if strings.TrimSpace(v) == "" {
			continue
		}
		if err := w.r.emit(Segment{Kind: KindHeader, Field: w.key(i), Text: v, Loc: Location{Part: w.part, Line: line}}); err != nil {
			return err
		}
	}
	return nil
}

func (r *run) parseCSV(rd io.Reader, delim rune) error {
	cr := csv.NewReader(rd)
	cr.Comma = delim
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.ReuseRecord = false
	readRec := func() ([]string, int, error) {
		rec, err := cr.Read()
		line := 0
		if len(rec) > 0 { // FieldPos panics for a record without fields
			line, _ = cr.FieldPos(0)
		}
		return rec, line, err
	}
	type recd struct {
		f    []string
		line int
	}
	var pend []recd // records read ahead, in order
	var rerr error
	next := func() (recd, bool) {
		if len(pend) > 0 {
			x := pend[0]
			pend = pend[1:]
			return x, true
		}
		if rerr != nil {
			return recd{}, false
		}
		rec, line, err := readRec()
		if err != nil {
			rerr = err
			return recd{}, false
		}
		return recd{rec, line}, true
	}
	// Look ahead for title lines above the header: single-cell rows that
	// precede a row of several cells. A title with a comma in it ("Pay review,
	// draft") reads as two cells, above a header of at least twice as many.
	var head []recd
	for len(head) < 5 {
		rec, line, err := readRec()
		if err != nil {
			rerr = err
			break
		}
		head = append(head, recd{rec, line})
	}
	if len(head) == 0 {
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			r.csvFailure(rerr)
		} else {
			r.status = StatusEmpty
		}
		return nil
	}
	titles := 0
	isTitle := func(k int) bool {
		n := nonEmptyCells(head[k].f)
		return n == 1 || n == 2 && nonEmptyCells(head[k+1].f) >= 4 && looksLikeHeader(head[k+1].f, head[k+2].f)
	}
	for titles < len(head)-2 && titles < 3 && isTitle(titles) {
		titles++
	}
	if titles > 0 && nonEmptyCells(head[titles].f) < 3 {
		titles = 0
	}
	w := &rowWriter{r: r, part: "body"}
	var rowNo int64
	for k := 0; k < titles; k++ {
		rowNo++
		if err := w.writeRow(head[k].f, head[k].line, rowNo); err != nil {
			return err
		}
	}
	first := head[titles]
	pend = head[titles+1:]
	var second recd
	hasSecond := false
	if len(pend) > 0 {
		second, hasSecond = pend[0], true
		pend = pend[1:]
	} else if rerr == nil {
		second, hasSecond = next()
	}
	hasHeader := hasSecond && looksLikeHeader(first.f, second.f)
	if hasHeader {
		w.keys = uniqueKeys(first.f, "column")
		r.prop("header_row", "true")
		if err := w.writeHeader(first.f, first.line); err != nil {
			return err
		}
	} else {
		rowNo++
		if err := w.writeRow(first.f, first.line, rowNo); err != nil {
			return err
		}
	}
	for x, ok := second, hasSecond; ok; x, ok = next() {
		rowNo++
		if werr := w.writeRow(x.f, x.line, rowNo); werr != nil {
			return werr
		}
	}
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		r.csvFailure(rerr)
	}
	r.prop("rows", strconv.FormatInt(rowNo, 10))
	return nil
}

func (r *run) csvFailure(err error) {
	var pe *csv.ParseError
	if errors.As(err, &pe) {
		r.degrade("malformed_csv", "", "the delimited text could not be parsed to the end")
		return
	}
	r.readFailure(err, "body")
}

// --- JSON -------------------------------------------------------------------

type jframe struct {
	obj    bool
	path   string
	key    string
	hasKey bool
	name   string   // for an array: the key it is the value of
	idx    int      // for an array: elements begun so far
	cols   []string // for an object: field names given by a "columns" array
	row    bool     // an array that is one row of a columns and rows table
	keyVal bool     // the current key of an object reads as a person name
}

// titleCaseKey reports a key written as two to four capitalised words and
// nothing else, such as "Anna Berger": an object whose keys look like this is
// a map from a person or a title to a record, and the key is content.
func titleCaseKey(k string) bool {
	if len(k) < 5 || len(k) > 60 {
		return false
	}
	words := 0
	for _, w := range strings.Split(k, " ") {
		r, n := utf8.DecodeRuneInString(w)
		if n == 0 || !unicode.IsUpper(r) || len([]rune(w)) < 2 {
			return false
		}
		for _, c := range w[n:] {
			if !unicode.IsLetter(c) && !unicode.IsMark(c) && c != '\'' && c != '-' {
				return false
			}
		}
		words++
	}
	return words >= 2 && words <= 4
}

// jsonColumnKeys and jsonRowKeys name the two halves of a table that is
// written as {"columns": [...], "rows": [[...], ...]}, a common shape for
// exports from reporting and ticketing tools. The names decide nothing about
// what a value is; they only tell the parser to read each row by column so that
// a column is judged as a column.
var jsonColumnKeys = map[string]bool{"columns": true, "headers": true, "header": true, "fields": true, "cols": true, "column_names": true, "keys": true}
var jsonRowKeys = map[string]bool{"rows": true, "data": true, "records": true, "values": true, "items": true, "entries": true}

// maxJSONColumns bounds the header names kept for one table.
const maxJSONColumns = 256

// jsonWalker flattens one stream of JSON values into field segments.
type jsonWalker struct {
	r      *run
	stack  []jframe
	skip   int // depth of a subtree being skipped
	warned bool
	rec    int64
	row    int64
	line   int
	part   string
	// topArrayRecords makes every element of a top-level array a record.
}

func (r *run) newJSONWalker(line int) *jsonWalker {
	return &jsonWalker{r: r, line: line, part: "body"}
}

func (w *jsonWalker) valuePath() string {
	if len(w.stack) == 0 {
		return ""
	}
	f := w.stack[len(w.stack)-1]
	if f.obj {
		return joinPath(f.path, f.key)
	}
	return f.path
}

// beginValue assigns records: each element of a top-level array, each top
// level object and each NDJSON line is one record.
func (w *jsonWalker) beginValue() {
	if n := len(w.stack); n > 0 && !w.stack[n-1].obj {
		w.stack[n-1].idx++
	}
	switch {
	case len(w.stack) == 0:
		w.rec = w.r.nextRecord()
		w.row++
	case len(w.stack) == 1 && !w.stack[0].obj:
		w.rec = w.r.nextRecord()
		w.row++
	}
}

func (w *jsonWalker) scalar(text string) error {
	if n := len(w.stack); n >= 2 && w.stack[0].obj && !w.stack[n-1].obj {
		top, head := &w.stack[n-1], &w.stack[0]
		switch {
		case top.row && n == 3 && len(head.cols) > 0:
			// A cell of a row: its column name stands in for the key.
			if strings.TrimSpace(text) == "" {
				return nil
			}
			field := "column_" + strconv.Itoa(top.idx)
			if top.idx >= 1 && top.idx <= len(head.cols) {
				field = head.cols[top.idx-1]
			}
			return w.r.emit(Segment{Kind: KindCell, Field: field, Text: text,
				Record: w.rec, Loc: Location{Part: w.part, Row: w.row, Line: w.line}})
		case n == 2 && jsonColumnKeys[top.name] && len(head.cols) < maxJSONColumns:
			if _, isData := fieldKey(text); !isData && strings.TrimSpace(text) != "" {
				k := normalizeKey(text)
				if k == "" {
					k = "column_" + strconv.Itoa(len(head.cols)+1)
				}
				head.cols = append(head.cols, k)
				return w.r.emit(Segment{Kind: KindHeader, Field: k, Text: text,
					Loc: Location{Part: w.part, Line: w.line}})
			}
		}
	}
	return w.r.emit(Segment{Kind: KindField, Field: w.valuePath(), Text: text,
		Record: w.rec, Loc: Location{Part: w.part, Row: w.row, Line: w.line}})
}

// walk consumes tokens until the stream ends or one top-level value is
// complete when single is set.
func (w *jsonWalker) walk(dec *json.Decoder, single bool) error {
	for {
		if err := w.r.ctxErr(); err != nil {
			return err
		}
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(w.stack) == 0 {
					return io.EOF
				}
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if w.skip > 0 {
			if d, ok := tok.(json.Delim); ok {
				switch d {
				case '{', '[':
					w.skip++
				default:
					w.skip--
				}
			}
			if w.skip == 0 && w.afterValue() && single {
				return nil
			}
			continue
		}
		if len(w.stack) > 0 {
			f := &w.stack[len(w.stack)-1]
			if f.obj && !f.hasKey {
				if d, ok := tok.(json.Delim); ok && d == '}' {
					w.stack = w.stack[:len(w.stack)-1]
					if w.afterValue() && single {
						return nil
					}
					continue
				}
				s, _ := tok.(string)
				f.key, f.hasKey = s, true
				f.keyVal = len(w.stack) == 1 && titleCaseKey(s)
				if _, isData := fieldKey(s); isData {
					if err := w.scalar(s); err != nil {
						return err
					}
				}
				continue
			}
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				w.beginValue()
				if len(w.stack) >= w.r.lim.MaxDepth {
					if !w.warned {
						w.r.degrade("max_depth", w.part, "nesting deeper than the limit was skipped")
						w.warned = true
					}
					w.skip = 1
					continue
				}
				fr := jframe{obj: v == '{', path: w.valuePath()}
				if n := len(w.stack); n > 0 {
					top := &w.stack[n-1]
					if top.obj {
						fr.name = normalizeKey(top.key)
						if top.keyVal && v == '{' {
							// A record filed under a person's name: the name is a
							// value of the record, not part of the path of its fields.
							fr.path = joinPath(top.path, anyKey)
							w.rec = w.r.nextRecord()
							w.row++
							if err := w.r.emit(Segment{Kind: KindField, Field: fr.path, Text: top.key,
								Record: w.rec, Loc: Location{Part: w.part, Row: w.row, Line: w.line}}); err != nil {
								return err
							}
						}
					} else if n == 2 && w.stack[0].obj {
						// An element of a list under a top-level key is a
						// record of its own, as an element of a top-level list.
						w.rec = w.r.nextRecord()
						w.row++
						fr.row = v == '[' && jsonRowKeys[top.name] && len(w.stack[0].cols) > 0
					}
				}
				w.stack = append(w.stack, fr)
				if len(w.stack) > 1 {
					// the value consumed the parent's key
					w.stack[len(w.stack)-2].hasKey = false
				}
			default:
				if len(w.stack) == 0 {
					return io.ErrUnexpectedEOF
				}
				w.stack = w.stack[:len(w.stack)-1]
				if w.afterValue() && single {
					return nil
				}
			}
		case string:
			w.beginValue()
			if err := w.scalar(v); err != nil {
				return err
			}
			if w.afterValue() && single {
				return nil
			}
		case json.Number:
			w.beginValue()
			if err := w.scalar(v.String()); err != nil {
				return err
			}
			if w.afterValue() && single {
				return nil
			}
		default: // bool and null carry no text
			w.beginValue()
			if w.afterValue() && single {
				return nil
			}
		}
	}
}

// afterValue clears the key of the enclosing object once its value is done
// and reports whether a top-level value just ended.
func (w *jsonWalker) afterValue() bool {
	if len(w.stack) == 0 {
		return true
	}
	if f := &w.stack[len(w.stack)-1]; f.obj {
		f.hasKey = false
	}
	return false
}

func (r *run) parseJSON(rd io.Reader) error {
	dec := json.NewDecoder(rd)
	dec.UseNumber()
	w := r.newJSONWalker(0)
	err := w.walk(dec, false)
	if err == nil || errors.Is(err, io.EOF) {
		if r.res.Segments == 0 && w.row == 0 && !r.partial {
			r.status = StatusEmpty
		}
		return nil
	}
	return r.jsonFailure(err, "malformed_json")
}

func (r *run) jsonFailure(err error, code string) error {
	if errors.Is(err, errHalt) || r.ctx.Err() != nil {
		return err
	}
	if errors.Is(err, errLimit) {
		return nil
	}
	if r.res.Segments == 0 {
		r.fail(StatusCorrupt, code, "", "the content could not be parsed")
	} else {
		r.degrade(code, "", "the content could not be parsed to the end")
	}
	return nil
}

func (r *run) parseNDJSON(rd io.Reader) error {
	br := bufio.NewReaderSize(rd, 64<<10)
	maxLine := int(min(r.lim.MaxInputBytes, 64<<20))
	line := 0
	var rows int64
	bad := false
	for {
		raw, tooLong, err := readLine(br, maxLine)
		if len(raw) > 0 || tooLong {
			line++
			trimmed := bytes.TrimSpace(raw)
			switch {
			case tooLong:
				r.degrade("line_too_long", fmt.Sprintf("line %d", line), "a line exceeded the limit and was skipped")
			case len(trimmed) > 0:
				rows++
				if !json.Valid(trimmed) {
					// Application logs mix JSON events with plain lines; a line
					// that is not JSON is read as text rather than lost.
					// A line that opens like an event and does not parse is a broken
					// event: it is still read as text, and the result says so.
					if (trimmed[0] == '{' || bytes.HasPrefix(trimmed, []byte("[{")) || bytes.HasPrefix(trimmed, []byte(`["`))) && !bad {
						r.degrade("malformed_json", fmt.Sprintf("line %d", line), "a line could not be parsed")
						bad = true
					}
					if err := r.emit(Segment{Kind: KindText, Text: string(trimmed), Loc: Location{Part: "body", Line: line}}); err != nil {
						return err
					}
					continue
				}
				dec := json.NewDecoder(bytes.NewReader(trimmed))
				dec.UseNumber()
				w := r.newJSONWalker(line)
				w.row = rows - 1
				if werr := w.walk(dec, true); werr != nil && !errors.Is(werr, io.EOF) {
					if errors.Is(werr, errHalt) || r.ctx.Err() != nil {
						return werr
					}
					if !bad {
						r.degrade("malformed_json", fmt.Sprintf("line %d", line), "a line could not be parsed")
						bad = true
					}
				}
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				r.readFailure(err, "body")
			}
			break
		}
	}
	if rows == 0 && !r.partial {
		r.status = StatusEmpty
	}
	r.prop("rows", strconv.FormatInt(rows, 10))
	return nil
}

// readLine reads one line of at most max bytes; longer lines are drained and
// reported.
func readLine(br *bufio.Reader, max int) ([]byte, bool, error) {
	var out []byte
	tooLong := false
	for {
		part, err := br.ReadSlice('\n')
		if !tooLong {
			if len(out)+len(part) > max {
				tooLong = true
				out = nil
			} else {
				out = append(out, part...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return out, tooLong, err
	}
}

// --- key value formats ------------------------------------------------------

func splitDotted(s string) []string {
	var parts []string
	var cur strings.Builder
	var quote rune
	for _, c := range s {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				cur.WriteRune(c)
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '.':
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(c)
		}
	}
	return append(parts, cur.String())
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		inner := v[1 : len(v)-1]
		if v[0] == '"' {
			if u, err := strconv.Unquote(v); err == nil {
				return u
			}
		}
		return inner
	}
	return v
}

func stripInlineComment(v string) string {
	var quote byte
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case quote != 0:
			if c == quote && (i == 0 || v[i-1] != '\\') {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && (i == 0 || v[i-1] == ' ' || v[i-1] == '\t'):
			return strings.TrimSpace(v[:i])
		}
	}
	return v
}

// parseKV reads ini, TOML, .env and properties files with one forgiving line
// parser. Structure that it cannot interpret is emitted as raw value text.
func (r *run) parseKV(rd io.Reader, flavour string) error {
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 64<<10), int(min(r.lim.MaxInputBytes, 64<<20)))
	section := ""
	var rec int64
	line := 0
	emitKV := func(key, val string, ln int) error {
		if strings.TrimSpace(val) == "" {
			return nil
		}
		if rec == 0 {
			rec = r.nextRecord()
		}
		field := section
		parts := splitDotted(key)
		if _, isData := fieldKey(key); isData {
			if err := r.emit(Segment{Kind: KindField, Field: joinPath(section, key), Text: key, Record: rec, Loc: Location{Part: "body", Line: ln}}); err != nil {
				return err
			}
			parts = []string{key} // the dots of an address do not nest
		}
		for _, p := range parts {
			field = joinPath(field, p)
		}
		return r.emit(Segment{Kind: KindField, Field: field, Text: val, Record: rec, Loc: Location{Part: "body", Line: ln}})
	}
	for sc.Scan() {
		line++
		raw := sc.Text()
		if line == 1 {
			raw = strings.TrimPrefix(raw, "\ufeff")
		}
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if t[0] == '#' || t[0] == ';' {
			if err := r.emit(Segment{Kind: KindText, Field: "comment", Text: strings.TrimLeft(t, "#; "), Loc: Location{Part: "comment", Line: line}}); err != nil {
				return err
			}
			continue
		}
		if t[0] == '[' && strings.HasSuffix(t, "]") && !strings.Contains(t, "=") {
			name := strings.Trim(t, "[] ")
			section = ""
			for _, p := range splitDotted(name) {
				section = joinPath(section, p)
			}
			rec = 0
			continue
		}
		t = strings.TrimPrefix(t, "export ")
		idx := strings.IndexAny(t, "=:")
		if flavour == "toml" || flavour == "env" || flavour == "ini" {
			idx = strings.IndexByte(t, '=')
			if idx < 0 && flavour == "ini" {
				idx = strings.IndexByte(t, ':')
			}
		}
		if idx <= 0 {
			// A line without an assignment (a router command, a directive)
			// is text. Calling it a field named "line" would make the lines
			// of the file one column in which a single password is rare.
			if err := r.emit(Segment{Kind: KindText, Text: t, Loc: Location{Part: "body", Line: line}}); err != nil {
				return err
			}
			continue
		}
		key, val := strings.TrimSpace(t[:idx]), strings.TrimSpace(t[idx+1:])
		start := line
		switch {
		case strings.HasPrefix(val, `"""`) || strings.HasPrefix(val, `'''`):
			q := val[:3]
			body := strings.TrimPrefix(val, q)
			for !strings.Contains(body, q) && sc.Scan() {
				line++
				body += "\n" + sc.Text()
				if len(body) > 1<<20 {
					break
				}
			}
			val = strings.TrimSuffix(strings.TrimSpace(body), q)
			if i := strings.Index(val, q); i >= 0 {
				val = val[:i]
			}
		case flavour == "toml" && strings.HasPrefix(val, "[") && strings.Count(val, "[") > strings.Count(val, "]"):
			for n := 0; strings.Count(val, "[") > strings.Count(val, "]") && n < 256 && sc.Scan(); n++ {
				line++
				val += " " + strings.TrimSpace(sc.Text())
			}
		case flavour == "properties":
			for strings.HasSuffix(val, `\`) && !strings.HasSuffix(val, `\\`) && sc.Scan() {
				line++
				val = strings.TrimSuffix(val, `\`) + strings.TrimSpace(sc.Text())
				if len(val) > 1<<20 {
					break
				}
			}
		default:
			if flavour != "properties" {
				val = stripInlineComment(val)
			}
			val = unquote(val)
		}
		if err := emitKV(key, val, start); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			r.degrade("line_too_long", fmt.Sprintf("line %d", line+1), "a line exceeded the limit; the rest was not read")
		} else {
			r.readFailure(err, "body")
		}
	}
	r.prop("format", flavour)
	if line == 0 {
		r.status = StatusEmpty
	}
	return nil
}

// --- RTF ---------------------------------------------------------------------

var rtfSkipDest = map[string]bool{
	"fonttbl": true, "colortbl": true, "stylesheet": true, "pict": true, "object": true, "generator": true,
	"filetbl": true, "listtable": true, "listoverridetable": true, "rsidtbl": true, "themedata": true,
	"colorschememapping": true, "datastore": true, "latentstyles": true, "xmlnstbl": true, "fldinst": true,
	"bkmkstart": true, "bkmkend": true, "datafield": true, "blipuid": true, "template": true, "mmathPr": true,
	"revtbl": true, "fchars": true, "lchars": true, "pgptbl": true, "wgrffmtfilter": true,
}

var rtfMeta = map[string]string{"author": "author", "title": "title", "subject": "subject", "company": "company",
	"manager": "manager", "operator": "last_modified_by", "keywords": "keywords", "doccomm": "comments", "category": "category"}

type rtfGroup struct {
	skip bool
	meta string
	uc   int
}

func (r *run) parseRTF(rd io.Reader) error {
	br := bufio.NewReaderSize(rd, 64<<10)
	ch := r.newChunker(KindText, "", Location{Part: "body"})
	maxDepth := r.lim.MaxDepth * 16
	cur := rtfGroup{uc: 1}
	var stack []rtfGroup
	var metaBuf strings.Builder
	skipChars := 0
	put := func(s string) error {
		if cur.skip {
			return nil
		}
		if cur.meta != "" {
			metaBuf.WriteString(s)
			return nil
		}
		return ch.add(s)
	}
	for {
		if len(stack)&0x3ff == 0 {
			if err := r.ctxErr(); err != nil {
				return err
			}
		}
		c, err := br.ReadByte()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				r.readFailure(err, "body")
			}
			break
		}
		if skipChars > 0 && c != '\\' && c != '{' && c != '}' {
			skipChars--
			continue
		}
		switch c {
		case '{':
			if len(stack) >= maxDepth {
				r.degrade("max_depth", "body", "nesting deeper than the limit; the rest was not read")
				return ch.flush()
			}
			stack = append(stack, cur)
			cur.meta = ""
		case '}':
			if cur.meta != "" {
				if err := r.meta("properties", cur.meta, metaBuf.String()); err != nil {
					return err
				}
				metaBuf.Reset()
			}
			if len(stack) == 0 {
				continue
			}
			cur = stack[len(stack)-1]
			stack = stack[:len(stack)-1]
		case '\\':
			nb, err := br.ReadByte()
			if err != nil {
				break
			}
			switch {
			case nb == '\\' || nb == '{' || nb == '}':
				if err := put(string(rune(nb))); err != nil {
					return err
				}
			case nb == '\'':
				h1, _ := br.ReadByte()
				h2, _ := br.ReadByte()
				v, perr := strconv.ParseUint(string([]byte{h1, h2}), 16, 8)
				if perr == nil {
					if err := put(string(rtfByte(byte(v)))); err != nil {
						return err
					}
				}
			case nb == '*':
				cur.skip = true
			case nb == '~':
				if err := put(" "); err != nil {
					return err
				}
			case nb == '_' || nb == '-':
				if err := put("-"); err != nil {
					return err
				}
			case nb == '\n' || nb == '\r':
				if err := put("\n"); err != nil {
					return err
				}
			case nb >= 'a' && nb <= 'z' || nb >= 'A' && nb <= 'Z':
				word := []byte{nb}
				for len(word) < 32 {
					b, err := br.ReadByte()
					if err != nil {
						break
					}
					if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') {
						word = append(word, b)
						continue
					}
					_ = br.UnreadByte()
					break
				}
				param, hasParam := 0, false
				neg := false
				if b, err := br.ReadByte(); err == nil {
					if b == '-' {
						neg = true
					} else {
						_ = br.UnreadByte()
					}
					digits := 0
					for digits < 10 {
						b, err := br.ReadByte()
						if err != nil {
							break
						}
						if b >= '0' && b <= '9' {
							param = param*10 + int(b-'0')
							hasParam = true
							digits++
							continue
						}
						if b != ' ' {
							_ = br.UnreadByte()
						}
						break
					}
				}
				if neg {
					param = -param
				}
				w := string(word)
				switch {
				case w == "par" || w == "line" || w == "sect" || w == "page" || w == "row":
					if err := put("\n"); err != nil {
						return err
					}
				case w == "tab" || w == "cell":
					if err := put("\t"); err != nil {
						return err
					}
				case w == "u" && hasParam:
					if param < 0 {
						param += 65536
					}
					if err := put(string(rune(param))); err != nil {
						return err
					}
					skipChars = cur.uc
				case w == "uc" && hasParam:
					cur.uc = param
				case w == "bin" && hasParam:
					_, _ = io.CopyN(io.Discard, br, int64(max(param, 0)))
				case rtfSkipDest[w]:
					cur.skip = true
				default:
					if f, ok := rtfMeta[w]; ok && !cur.skip && len(stack) <= 3 {
						cur.meta = f
					}
				}
			}
		case '\r', '\n':
		default:
			if c < 0x80 {
				if err := put(string(rune(c))); err != nil {
					return err
				}
			} else if err := put(string(rtfByte(c))); err != nil {
				return err
			}
		}
	}
	if len(stack) > 0 {
		r.degrade("truncated", "body", "the document ended inside a group")
	}
	return ch.flush()
}

func rtfByte(b byte) rune {
	if b >= 0x80 && b < 0xA0 {
		// Windows-1252 punctuation block
		if v := cp1252High[b-0x80]; v != 0 {
			return v
		}
	}
	return rune(b)
}

var cp1252High = [32]rune{0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
	0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178}
