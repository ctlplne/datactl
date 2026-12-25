package parse

import (
	"archive/zip"
	"encoding/xml"
	"fmt"
	"math"
	"path"
	"strconv"
	"strings"
	"time"
)

// --- rows of a sheet -------------------------------------------------------------

const maxSheetColumns = 16384

// sheetWriter turns the rows of one sheet into segments. The first non-empty
// row is a header when it looks like one; the original header text is kept as
// a KindHeader segment and cells use normalised column names.
type sheetWriter struct {
	r         *run
	part      string
	state     int // 0 nothing yet, 1 first row pending, 2 streaming
	first     []string
	title     []string // a one-cell row above the table
	titleRow  int
	firstRow  int
	keys      []string
	headerRow int
	warned    bool
}

func (w *sheetWriter) keyFor(col int) string {
	if col < len(w.keys) && w.keys[col] != "" {
		return w.keys[col]
	}
	return "column_" + strings.ToLower(colName(col))
}

func (w *sheetWriter) addRow(rowNum int, dense []string) error {
	empty := true
	for _, c := range dense {
		if strings.TrimSpace(c) != "" {
			empty = false
			break
		}
	}
	if empty {
		return nil
	}
	switch w.state {
	case 0:
		w.first, w.firstRow, w.state = dense, rowNum, 1
		return nil
	case 1:
		if nonEmptyCells(w.first) == 1 && nonEmptyCells(dense) >= 3 {
			// A title above the table: the next row may name the columns.
			w.title, w.titleRow = w.first, w.firstRow
			w.first, w.firstRow, w.state = dense, rowNum, 5
			return nil
		}
		w.state = 2
		return w.settle(dense, rowNum)
	case 5:
		w.state = 2
		if err := w.write(w.titleRow, w.title); err != nil {
			return err
		}
		return w.settle(dense, rowNum)
	}
	return w.write(rowNum, dense)
}

func nonEmptyCells(row []string) int {
	n := 0
	for _, c := range row {
		if strings.TrimSpace(c) != "" {
			n++
		}
	}
	return n
}

// settle decides whether the pending first row names the columns, given the
// row that follows it, and writes the rows accordingly.
func (w *sheetWriter) settle(dense []string, rowNum int) error {
	if looksLikeHeader(w.first, dense) {
		w.headerRow = w.firstRow
		w.keys = make([]string, len(w.first))
		seen := map[string]int{}
		for i, h := range w.first {
			k := normalizeKey(h)
			if _, isData := fieldKey(h); isData || k == "" {
				continue // keyFor names the column by its position
			}
			seen[k]++
			if seen[k] > 1 {
				k = fmt.Sprintf("%s_%d", k, seen[k])
			}
			w.keys[i] = k
		}
		for i, h := range w.first {
			if strings.TrimSpace(h) == "" {
				continue
			}
			if err := w.r.emit(Segment{Kind: KindHeader, Field: w.keyFor(i), Text: h, Loc: Location{Part: w.part, Row: 0}}); err != nil {
				return err
			}
		}
	} else if err := w.write(w.firstRow, w.first); err != nil {
		return err
	}
	return w.write(rowNum, dense)
}

func (w *sheetWriter) write(rowNum int, dense []string) error {
	id := w.r.nextRecord()
	row := int64(rowNum - w.headerRow)
	for i, c := range dense {
		if strings.TrimSpace(c) == "" {
			continue
		}
		if err := w.r.emit(Segment{Kind: KindCell, Field: w.keyFor(i), Text: c, Record: id,
			Loc: Location{Part: w.part, Row: row}}); err != nil {
			return err
		}
	}
	return nil
}

func (w *sheetWriter) finish() error {
	if w.state == 5 {
		w.state = 2
		if err := w.write(w.titleRow, w.title); err != nil {
			return err
		}
		return w.write(w.firstRow, w.first)
	}
	if w.state == 1 {
		w.state = 2
		return w.write(w.firstRow, w.first)
	}
	return nil
}

type sheetCell struct {
	col  int
	text string
}

func (w *sheetWriter) addCells(rowNum int, cells []sheetCell) error {
	maxCol := -1
	for _, c := range cells {
		maxCol = max(maxCol, c.col)
	}
	if maxCol >= maxSheetColumns {
		if !w.warned {
			w.r.degrade("max_columns", w.part, "columns beyond the limit were skipped")
			w.warned = true
		}
		maxCol = maxSheetColumns - 1
	}
	dense := make([]string, maxCol+1)
	for _, c := range cells {
		if c.col < len(dense) {
			dense[c.col] = c.text
		}
	}
	return w.addRow(rowNum, dense)
}

// --- workbook ----------------------------------------------------------------------

type xlsxSheetRef struct {
	name, state, rid, file string
}

func colIndex(ref string) int {
	n := 0
	i := 0
	for ; i < len(ref); i++ {
		c := ref[i]
		switch {
		case c >= 'A' && c <= 'Z':
			n = n*26 + int(c-'A'+1)
		case c >= 'a' && c <= 'z':
			n = n*26 + int(c-'a'+1)
		default:
			return n - 1
		}
		if n > 1<<20 {
			return 1 << 20
		}
	}
	return n - 1
}

func (r *run) readRels(f *zip.File, base string) map[string]string {
	out := map[string]string{}
	dec, closeFn := r.partDecoder(f, "relationships")
	if dec == nil {
		return out
	}
	defer closeFn()
	for {
		tok, err := dec.Token()
		if err != nil {
			return out
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "Relationship" {
			if strings.EqualFold(attrOf(se, "TargetMode"), "External") {
				continue // never followed
			}
			t := attrOf(se, "Target")
			if strings.HasPrefix(t, "/") {
				t = strings.TrimPrefix(t, "/")
			} else {
				t = path.Join(base, t)
			}
			out[attrOf(se, "Id")] = path.Clean(t)
		}
	}
}

func (r *run) xlsxBody(files []*zip.File, byName map[string]*zip.File) error {
	var sheets []xlsxSheetRef
	date1904 := false
	if dec, closeFn := r.partDecoder(byName["xl/workbook.xml"], "workbook"); dec != nil {
		for {
			tok, err := dec.Token()
			if err != nil {
				if ferr := r.xmlFault(err, "workbook"); ferr != nil {
					closeFn()
					return ferr
				}
				break
			}
			if se, ok := tok.(xml.StartElement); ok {
				switch se.Name.Local {
				case "sheet":
					sheets = append(sheets, xlsxSheetRef{name: attrOf(se, "name"), state: attrOf(se, "state"), rid: attrOf(se, "id")})
				case "workbookPr":
					date1904 = attrOf(se, "date1904") == "1" || attrOf(se, "date1904") == "true"
				}
			}
		}
		closeFn()
	}
	rels := r.readRels(byName["xl/_rels/workbook.xml.rels"], "xl")
	used := map[string]bool{}
	for i := range sheets {
		sheets[i].file = rels[sheets[i].rid]
		used[sheets[i].file] = true
	}
	for _, f := range sortedMatches(files, "xl/worksheets/sheet") {
		if !used[f.Name] {
			sheets = append(sheets, xlsxSheetRef{name: "unlisted " + strconv.Itoa(numberOf(f.Name)), file: f.Name})
			r.degradeNote("unlisted_sheet", f.Name)
		}
	}
	sst, err := r.sharedStrings(byName["xl/sharedStrings.xml"])
	if err != nil {
		return err
	}
	st := r.xlsxStyles(byName["xl/styles.xml"])
	hidden := 0
	sheetOfFile := map[string]string{}
	for _, sh := range sheets {
		f := byName[sh.file]
		part := "sheet " + sh.name
		if f == nil {
			if sh.file != "" && !strings.Contains(sh.file, "chartsheet") {
				r.degrade("missing_part", part, "the sheet part is not in the package")
			}
			continue
		}
		sheetOfFile[sh.file] = sh.name
		if sh.state == "hidden" || sh.state == "veryHidden" {
			hidden++
		}
		dec, closeFn := r.partDecoder(f, part)
		if dec == nil {
			continue
		}
		err := r.xlsxSheet(dec, part, sst, st, date1904)
		closeFn()
		if err != nil {
			return err
		}
	}
	if hidden > 0 {
		r.prop("hidden_sheets", strconv.Itoa(hidden))
	}
	r.prop("sheets", strconv.Itoa(len(sheets)))
	return r.xlsxAuxiliary(files, byName, sheetOfFile)
}

// degradeNote records an informational reason without degrading: the content
// was still read.
func (r *run) degradeNote(code, where string) {
	r.res.AddReason(code, r.where(where), "")
}

func (r *run) sharedStrings(f *zip.File) ([]string, error) {
	dec, closeFn := r.partDecoder(f, "shared strings")
	if dec == nil {
		return nil, nil
	}
	defer closeFn()
	var out []string
	var cur strings.Builder
	inT, inPh := false, false
	for {
		if err := r.ctxErr(); err != nil {
			return out, err
		}
		tok, err := dec.Token()
		if err != nil {
			return out, r.xmlFault(err, "shared strings")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "si":
				cur.Reset()
			case "t":
				inT = true
			case "rPh":
				inPh = true
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "si":
				if int64(len(out)) >= r.lim.MaxEntries*40 {
					r.degrade("max_entries", "shared strings", "more shared strings than the limit; the rest were not read")
					return out, nil
				}
				out = append(out, cur.String())
			case "t":
				inT = false
			case "rPh":
				inPh = false
			}
		case xml.CharData:
			if inT && !inPh {
				cur.Write(t)
			}
		}
	}
}

type xlsxStyleTable struct {
	xfFmt  []int
	custom map[int]string
}

func (s *xlsxStyleTable) code(style int) string {
	if s == nil || style < 0 || style >= len(s.xfFmt) {
		return ""
	}
	id := s.xfFmt[style]
	if c, ok := s.custom[id]; ok {
		return c
	}
	return builtinFormat(id)
}

func (r *run) xlsxStyles(f *zip.File) *xlsxStyleTable {
	st := &xlsxStyleTable{custom: map[int]string{}}
	dec, closeFn := r.partDecoder(f, "styles")
	if dec == nil {
		return st
	}
	defer closeFn()
	inXfs := false
	for {
		tok, err := dec.Token()
		if err != nil {
			return st
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "numFmt":
				if id, err := strconv.Atoi(attrOf(t, "numFmtId")); err == nil {
					st.custom[id] = attrOf(t, "formatCode")
				}
			case "cellXfs":
				inXfs = true
			case "xf":
				if inXfs && len(st.xfFmt) < 65536 {
					id, _ := strconv.Atoi(attrOf(t, "numFmtId"))
					st.xfFmt = append(st.xfFmt, id)
				}
			}
		case xml.EndElement:
			if t.Name.Local == "cellXfs" {
				inXfs = false
			}
		}
	}
}

func (r *run) xlsxSheet(dec *xml.Decoder, part string, sst []string, st *xlsxStyleTable, date1904 bool) error {
	w := &sheetWriter{r: r, part: part}
	var (
		rowNum, prevCol int
		cells           []sheetCell
		inCell          bool
		cellType        string
		cellStyle       int
		col             int
		vbuf            strings.Builder
		inV, inT, inPh  bool
	)
	for {
		if err := r.ctxErr(); err != nil {
			return err
		}
		tok, err := dec.Token()
		if err != nil {
			if ferr := r.xmlFault(err, part); ferr != nil {
				return ferr
			}
			return w.finish()
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "row":
				if n, err := strconv.Atoi(attrOf(t, "r")); err == nil && n > 0 {
					rowNum = n
				} else {
					rowNum++
				}
				cells, prevCol = cells[:0], -1
			case "c":
				inCell = true
				cellType = attrOf(t, "t")
				cellStyle, _ = strconv.Atoi(attrOf(t, "s"))
				if ref := attrOf(t, "r"); ref != "" {
					col = colIndex(ref)
				} else {
					col = prevCol + 1
				}
				prevCol = col
				vbuf.Reset()
			case "v":
				inV = true
			case "t":
				if inCell {
					inT = true
				}
			case "rPh":
				inPh = true
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "v":
				inV = false
			case "t":
				inT = false
			case "rPh":
				inPh = false
			case "c":
				inCell = false
				if text := renderCell(vbuf.String(), cellType, cellStyle, sst, st, date1904); text != "" && col >= 0 {
					cells = append(cells, sheetCell{col, text})
				}
			case "row":
				if err := w.addCells(rowNum, cells); err != nil {
					return err
				}
				cells = cells[:0]
			}
		case xml.CharData:
			if inV || (inT && !inPh) {
				vbuf.Write(t)
			}
		}
	}
}

func renderCell(raw, typ string, style int, sst []string, st *xlsxStyleTable, date1904 bool) string {
	switch typ {
	case "s":
		i, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || i < 0 || i >= len(sst) {
			return ""
		}
		return sst[i]
	case "str", "inlineStr", "e", "d":
		return strings.TrimSpace(raw)
	case "b":
		if strings.TrimSpace(raw) == "1" {
			return "TRUE"
		}
		return "FALSE"
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return raw
	}
	return formatExcel(v, st.code(style), date1904)
}

// xlsxAuxiliary reads comments, drawings and charts.
func (r *run) xlsxAuxiliary(files []*zip.File, byName map[string]*zip.File, sheetOfFile map[string]string) error {
	commentSheet := map[string]string{}
	for file, name := range sheetOfFile {
		relName := path.Join(path.Dir(file), "_rels", path.Base(file)+".rels")
		for _, target := range r.readRels(byName[relName], path.Dir(file)) {
			if strings.Contains(target, "comments") || strings.Contains(target, "threadedComment") {
				commentSheet[target] = name
			}
		}
	}
	for _, f := range files {
		n := f.Name
		isXML := strings.HasSuffix(n, ".xml")
		switch {
		case strings.HasPrefix(n, "xl/comments") && isXML, strings.HasPrefix(n, "xl/threadedComments/") && isXML:
			part := "comments"
			if s := commentSheet[n]; s != "" {
				part = "comments " + s
			}
			dec, closeFn := r.partDecoder(f, part)
			if dec == nil {
				continue
			}
			err := r.xlsxComments(dec, part)
			closeFn()
			if err != nil {
				return err
			}
		case strings.HasPrefix(n, "xl/persons/") && isXML:
			dec, closeFn := r.partDecoder(f, "comments")
			if dec != nil {
				err := r.peopleXML(dec, "comments")
				closeFn()
				if err != nil {
					return err
				}
			}
		case strings.HasPrefix(n, "xl/drawings/drawing") && isXML, strings.HasPrefix(n, "xl/diagrams/data") && isXML:
			dec, closeFn := r.partDecoder(f, "drawing")
			if dec != nil {
				err := r.officeText(dec, "drawing", docOpts)
				closeFn()
				if err != nil {
					return err
				}
			}
		case strings.HasPrefix(n, "xl/charts/chart") && isXML:
			dec, closeFn := r.partDecoder(f, "chart")
			if dec != nil {
				err := r.officeText(dec, "chart", chartOpts)
				closeFn()
				if err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// xlsxComments emits comment text and the names of comment authors.
func (r *run) xlsxComments(dec *xml.Decoder, part string) error {
	var stack []string
	text := r.newChunker(KindText, "", Location{Part: part})
	for {
		tok, err := dec.Token()
		if err != nil {
			if ferr := r.xmlFault(err, part); ferr != nil {
				return ferr
			}
			return text.flush()
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			if n := attrOf(t, "displayName"); n != "" {
				if err := r.meta(part, "comment_author", n); err != nil {
					return err
				}
			}
		case xml.EndElement:
			if len(stack) > 0 {
				name := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if name == "comment" || name == "threadedComment" {
					if err := text.add("\n"); err != nil {
						return err
					}
				}
			}
		case xml.CharData:
			if len(stack) == 0 {
				continue
			}
			switch stack[len(stack)-1] {
			case "t", "text":
				if s := string(t); strings.TrimSpace(s) != "" || stack[len(stack)-1] == "t" {
					if err := text.add(s); err != nil {
						return err
					}
				}
			case "author":
				if err := r.meta(part, "comment_author", string(t)); err != nil {
					return err
				}
			}
		}
	}
}

// --- number formats --------------------------------------------------------------------

func builtinFormat(id int) string {
	switch id {
	case 0:
		return "General"
	case 1:
		return "0"
	case 2:
		return "0.00"
	case 3:
		return "#,##0"
	case 4:
		return "#,##0.00"
	case 9:
		return "0%"
	case 10:
		return "0.00%"
	case 11:
		return "0.00E+00"
	case 14:
		return "m/d/yyyy"
	case 15:
		return "d-mmm-yy"
	case 16:
		return "d-mmm"
	case 17:
		return "mmm-yy"
	case 18:
		return "h:mm AM/PM"
	case 19:
		return "h:mm:ss AM/PM"
	case 20:
		return "h:mm"
	case 21:
		return "h:mm:ss"
	case 22:
		return "m/d/yyyy h:mm"
	case 37:
		return "#,##0;(#,##0)"
	case 38:
		return "#,##0;(#,##0)"
	case 39:
		return "#,##0.00;(#,##0.00)"
	case 40:
		return "#,##0.00;(#,##0.00)"
	case 45:
		return "mm:ss"
	case 46:
		return "[h]:mm:ss"
	case 47:
		return "mm:ss.0"
	case 49:
		return "@"
	}
	return "General"
}

func generalNumber(v float64) string {
	if v == math.Trunc(v) && math.Abs(v) < 1e15 {
		return strconv.FormatInt(int64(v), 10)
	}
	return strconv.FormatFloat(v, 'g', 15, 64)
}

// splitSections splits a format on semicolons outside quotes.
func splitSections(code string) []string {
	var out []string
	var cur strings.Builder
	inQ := false
	esc := false
	for _, c := range code {
		switch {
		case esc:
			esc = false
			cur.WriteRune(c)
		case c == '\\':
			esc = true
			cur.WriteRune(c)
		case c == '"':
			inQ = !inQ
			cur.WriteRune(c)
		case c == ';' && !inQ:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(c)
		}
	}
	return append(out, cur.String())
}

// formatToken is one element of a parsed number format.
type formatToken struct {
	lit string // literal text, or empty
	sym string // a format symbol such as "yyyy", "0", "#", ".", ","
}

func tokenize(section string) []formatToken {
	var toks []formatToken
	rs := []rune(section)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case c == '"':
			j := i + 1
			for j < len(rs) && rs[j] != '"' {
				j++
			}
			toks = append(toks, formatToken{lit: string(rs[i+1 : min(j, len(rs))])})
			i = j
		case c == '\\' && i+1 < len(rs):
			toks = append(toks, formatToken{lit: string(rs[i+1])})
			i++
		case c == '_' && i+1 < len(rs):
			toks = append(toks, formatToken{lit: " "})
			i++
		case c == '*' && i+1 < len(rs):
			i++
		case c == '[':
			j := i + 1
			for j < len(rs) && rs[j] != ']' {
				j++
			}
			inner := string(rs[i+1 : min(j, len(rs))])
			low := strings.ToLower(inner)
			switch {
			case strings.HasPrefix(inner, "$"):
				cur := strings.TrimPrefix(inner, "$")
				if k := strings.IndexByte(cur, '-'); k >= 0 {
					cur = cur[:k]
				}
				toks = append(toks, formatToken{lit: cur})
			case low == "h" || low == "hh" || low == "m" || low == "mm" || low == "s" || low == "ss":
				toks = append(toks, formatToken{sym: "[" + low + "]"})
			}
			i = j
		case strings.ContainsRune("ymdhsYMDHS", c):
			j := i
			lc := rune(strings.ToLower(string(c))[0])
			for j+1 < len(rs) && strings.ToLower(string(rs[j+1])) == string(lc) {
				j++
			}
			toks = append(toks, formatToken{sym: strings.ToLower(string(rs[i : j+1]))})
			i = j
		case (c == 'A' || c == 'a') && i+4 < len(rs)+0 && strings.EqualFold(string(rs[i:min(i+5, len(rs))]), "am/pm"):
			toks = append(toks, formatToken{sym: "am/pm"})
			i += 4
		case (c == 'A' || c == 'a') && i+2 < len(rs) && strings.EqualFold(string(rs[i:i+3]), "a/p"):
			toks = append(toks, formatToken{sym: "a/p"})
			i += 2
		case c == 'E' && i+1 < len(rs) && (rs[i+1] == '+' || rs[i+1] == '-'):
			toks = append(toks, formatToken{sym: "e" + string(rs[i+1])})
			i++
		case strings.ContainsRune("0#?.,%@", c):
			toks = append(toks, formatToken{sym: string(c)})
		default:
			toks = append(toks, formatToken{lit: string(c)})
		}
	}
	return toks
}

func isDateFormat(toks []formatToken) bool {
	for _, t := range toks {
		if t.sym == "" {
			continue
		}
		switch t.sym[0] {
		case 'y', 'd', 'h', 's', '[':
			return true
		case 'm':
			return true
		case 'a':
			if t.sym == "am/pm" || t.sym == "a/p" {
				return true
			}
		}
	}
	return false
}

// formatExcel renders a number the way Excel shows it for the given format.
func formatExcel(v float64, code string, date1904 bool) string {
	if code == "" || strings.EqualFold(code, "general") || math.IsNaN(v) || math.IsInf(v, 0) {
		return generalNumber(v)
	}
	sections := splitSections(code)
	sec := sections[0]
	neg := v < 0
	switch {
	case neg && len(sections) >= 2:
		sec, v, neg = sections[1], -v, false
	case v == 0 && len(sections) >= 3:
		sec = sections[2]
	}
	toks := tokenize(sec)
	if len(toks) == 0 {
		return generalNumber(v)
	}
	if isDateFormat(toks) {
		if s, ok := formatDate(v, toks, date1904); ok {
			return s
		}
		return generalNumber(v)
	}
	return formatNumberTokens(v, neg, toks)
}

func formatNumberTokens(v float64, neg bool, toks []formatToken) string {
	abs := math.Abs(v)
	percent := 0
	for _, t := range toks {
		if t.sym == "%" {
			percent++
		}
	}
	for i := 0; i < percent; i++ {
		abs *= 100
	}
	// locate the numeric block and decimal point
	first, last, point := -1, -1, -1
	for i, t := range toks {
		switch t.sym {
		case "0", "#", "?":
			if first < 0 {
				first = i
			}
			last = i
		case ".":
			if point < 0 && first >= 0 {
				point = i
			}
		case "e+", "e-":
			return generalNumber(v)
		}
	}
	if first < 0 {
		// text-only or literal-only formats
		var b strings.Builder
		for _, t := range toks {
			b.WriteString(t.lit)
			if t.sym == "@" {
				b.WriteString(generalNumber(v))
			}
		}
		if b.Len() == 0 {
			return generalNumber(v)
		}
		return b.String()
	}
	thousands := false
	scale := 0
	minInt, decimals, minDec := 0, 0, 0
	for i := first; i <= last; i++ {
		switch toks[i].sym {
		case ",":
			thousands = true
		case "0", "?", "#":
			if point >= 0 && i > point {
				decimals++
				if toks[i].sym == "0" {
					minDec = decimals
				}
			} else if toks[i].sym == "0" {
				minInt++
			}
		}
	}
	for i := last + 1; i < len(toks) && toks[i].sym == ","; i++ { // trailing commas scale by 1000
		scale++
	}
	for i := 0; i < scale; i++ {
		abs /= 1000
	}
	s := strconv.FormatFloat(abs, 'f', decimals, 64)
	intPart, frac := s, ""
	if k := strings.IndexByte(s, '.'); k >= 0 {
		intPart, frac = s[:k], s[k+1:]
	}
	for len(frac) > minDec && strings.HasSuffix(frac, "0") {
		frac = frac[:len(frac)-1]
	}
	if intPart == "0" && minInt == 0 {
		intPart = ""
	}
	for len(intPart) < minInt {
		intPart = "0" + intPart
	}
	if thousands && len(intPart) > 3 {
		var b strings.Builder
		for i, c := range intPart {
			if i > 0 && (len(intPart)-i)%3 == 0 {
				b.WriteByte(',')
			}
			b.WriteRune(c)
		}
		intPart = b.String()
	}
	num := intPart
	if frac != "" {
		num += "." + frac
	}
	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	done := false
	for i, t := range toks {
		switch {
		case i >= first && i <= last+scale:
			if !done {
				b.WriteString(num)
				done = true
			}
		case t.sym == "%":
			b.WriteByte('%')
		case t.sym == "," || t.sym == "." || t.sym == "0" || t.sym == "#" || t.sym == "?":
		default:
			b.WriteString(t.lit)
		}
	}
	return b.String()
}

var monthNames = []string{"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"}
var dayNames = []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}

func formatDate(serial float64, toks []formatToken, date1904 bool) (string, bool) {
	if serial < 0 || serial > 2958465 {
		return "", false
	}
	days := math.Floor(serial)
	frac := serial - days
	var base time.Time
	switch {
	case date1904:
		base = time.Date(1904, 1, 1, 0, 0, 0, 0, time.UTC)
	case days < 61:
		base = time.Date(1899, 12, 31, 0, 0, 0, 0, time.UTC)
	default:
		base = time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC)
	}
	ms := int64(math.Round(frac * 86400 * 1000))
	t := base.AddDate(0, 0, int(days)).Add(time.Duration(ms) * time.Millisecond)
	ampm := false
	for _, k := range toks {
		if k.sym == "am/pm" || k.sym == "a/p" {
			ampm = true
		}
	}
	totalSec := int64(days)*86400 + ms/1000
	var b strings.Builder
	fd := 0
	for i, k := range toks {
		if k.sym == "" {
			b.WriteString(k.lit)
			continue
		}
		if k.sym != "0" {
			fd = 0
		}
		switch k.sym {
		case "yyyy", "yyy":
			fmt.Fprintf(&b, "%04d", t.Year())
		case "yy", "y":
			fmt.Fprintf(&b, "%02d", t.Year()%100)
		case "mmmmm":
			b.WriteString(monthNames[t.Month()-1][:1])
		case "mmmm":
			b.WriteString(monthNames[t.Month()-1])
		case "mmm":
			b.WriteString(monthNames[t.Month()-1][:3])
		case "mm", "m":
			if isMinute(toks, i) {
				if k.sym == "mm" {
					fmt.Fprintf(&b, "%02d", t.Minute())
				} else {
					fmt.Fprintf(&b, "%d", t.Minute())
				}
			} else if k.sym == "mm" {
				fmt.Fprintf(&b, "%02d", int(t.Month()))
			} else {
				fmt.Fprintf(&b, "%d", int(t.Month()))
			}
		case "dddd", "ddd", "dddd+":
			name := dayNames[t.Weekday()]
			if k.sym == "ddd" {
				name = name[:3]
			}
			b.WriteString(name)
		case "dd":
			fmt.Fprintf(&b, "%02d", t.Day())
		case "d":
			fmt.Fprintf(&b, "%d", t.Day())
		case "hh", "h":
			h := t.Hour()
			if ampm {
				h %= 12
				if h == 0 {
					h = 12
				}
			}
			if k.sym == "hh" {
				fmt.Fprintf(&b, "%02d", h)
			} else {
				fmt.Fprintf(&b, "%d", h)
			}
		case "ss":
			fmt.Fprintf(&b, "%02d", t.Second())
		case "s":
			fmt.Fprintf(&b, "%d", t.Second())
		case "[h]", "[hh]":
			fmt.Fprintf(&b, "%d", totalSec/3600)
		case "[m]", "[mm]":
			fmt.Fprintf(&b, "%d", totalSec/60)
		case "[s]", "[ss]":
			fmt.Fprintf(&b, "%d", totalSec)
		case "am/pm":
			if t.Hour() < 12 {
				b.WriteString("AM")
			} else {
				b.WriteString("PM")
			}
		case "a/p":
			if t.Hour() < 12 {
				b.WriteString("A")
			} else {
				b.WriteString("P")
			}
		case "0":
			// fractional seconds after "ss."
			div := 100_000_000
			for j := 0; j < fd && div > 1; j++ {
				div /= 10
			}
			fmt.Fprintf(&b, "%d", (t.Nanosecond()/div)%10)
			fd++
		case ".", ",":
			b.WriteString(k.sym)
		case "#", "?", "%", "@":
		}
	}
	return b.String(), true
}

// isMinute reports whether an "m" token at i is minutes: it follows an hour
// token or precedes a seconds token.
func isMinute(toks []formatToken, i int) bool {
	for j := i - 1; j >= 0; j-- {
		if toks[j].sym == "" {
			if strings.TrimSpace(toks[j].lit) == "" || toks[j].lit == ":" {
				continue
			}
			break
		}
		return toks[j].sym == "h" || toks[j].sym == "hh" || toks[j].sym == "[h]" || toks[j].sym == "[hh]"
	}
	for j := i + 1; j < len(toks); j++ {
		if toks[j].sym == "" {
			if strings.TrimSpace(toks[j].lit) == "" || toks[j].lit == ":" {
				continue
			}
			return false
		}
		return toks[j].sym == "s" || toks[j].sym == "ss"
	}
	return false
}
