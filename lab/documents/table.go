package documents

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/docfmt"
)

// Table is a grid of strings written as a spreadsheet, delimited text, JSON,
// XML, YAML or SQL. Preamble and Trailer are report lines around the grid.
type Table struct {
	Name     string
	Cols     []string
	Rows     [][]string
	Preamble []string
	Trailer  []string
}

func csvField(s string, delim rune, force bool) string {
	if force || strings.ContainsAny(s, "\"\n\r") || strings.ContainsRune(s, delim) {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

func renderDelimited(t *Table, delim rune, quoteAll, header bool, eol string) string {
	var sb strings.Builder
	for _, p := range t.Preamble {
		sb.WriteString(p + eol)
	}
	line := func(cells []string) {
		for i, c := range cells {
			if i > 0 {
				sb.WriteRune(delim)
			}
			sb.WriteString(csvField(c, delim, quoteAll))
		}
		sb.WriteString(eol)
	}
	if header {
		line(t.Cols)
	}
	for _, r := range t.Rows {
		line(r)
	}
	for _, p := range t.Trailer {
		sb.WriteString(p + eol)
	}
	return sb.String()
}

func jsonBytes(v any, indent bool) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if indent {
		e.SetIndent("", "  ")
	}
	if err := e.Encode(v); err != nil {
		panic(err)
	}
	return b.Bytes()
}

func rowMap(t *Table, r []string) map[string]any {
	m := make(map[string]any, len(r))
	for i, c := range t.Cols {
		if i < len(r) {
			m[c] = r[i]
		}
	}
	return m
}

func nested(t *Table, r []string) map[string]any {
	m := map[string]any{}
	for i, c := range t.Cols {
		if i >= len(r) {
			break
		}
		a, b, ok := strings.Cut(c, "_")
		if !ok {
			m[c] = r[i]
			continue
		}
		sub, _ := m[a].(map[string]any)
		if sub == nil {
			sub = map[string]any{}
			m[a] = sub
		}
		sub[b] = r[i]
	}
	return m
}

// renderJSON writes the table in one of five layouts.
func renderJSON(t *Table, mode int, indent bool) []byte {
	switch mode % 5 {
	case 0:
		var rows []map[string]any
		for _, r := range t.Rows {
			rows = append(rows, rowMap(t, r))
		}
		return jsonBytes(rows, indent)
	case 1:
		var rows []map[string]any
		for i, r := range t.Rows {
			rows = append(rows, map[string]any{"id": i + 1, "attributes": nested(t, r)})
		}
		return jsonBytes(map[string]any{"meta": map[string]any{"count": len(rows), "source": t.Name}, "data": map[string]any{"records": rows}}, indent)
	case 2:
		m := map[string]any{}
		for i, r := range t.Rows {
			k := r[0]
			if _, dup := m[k]; dup {
				k = fmt.Sprintf("%s#%d", k, i)
			}
			m[k] = rowMap(&Table{Cols: t.Cols[1:]}, r[1:])
		}
		return jsonBytes(m, indent)
	case 3:
		return jsonBytes(map[string]any{"columns": t.Cols, "rows": t.Rows}, indent)
	}
	var rows []map[string]any
	for _, r := range t.Rows {
		rows = append(rows, nested(t, r))
	}
	return jsonBytes(map[string]any{t.Name: rows}, indent)
}

func renderNDJSON(t *Table) []byte {
	var b bytes.Buffer
	for _, r := range t.Rows {
		b.Write(jsonBytes(rowMap(t, r), false))
	}
	return b.Bytes()
}

var xmlName = regexp.MustCompile(`[^A-Za-z0-9_]`)

func tag(s string) string {
	s = xmlName.ReplaceAllString(s, "_")
	if s == "" || (s[0] >= '0' && s[0] <= '9') {
		s = "f_" + s
	}
	return s
}

func renderXML(t *Table, attrs bool) string {
	var sb strings.Builder
	sb.WriteString(xmlHdr + "<" + tag(t.Name) + "s>\n")
	for i, r := range t.Rows {
		if attrs {
			fmt.Fprintf(&sb, `  <%s n="%d"`, tag(t.Name), i+1)
			for j, c := range t.Cols {
				fmt.Fprintf(&sb, ` %s="%s"`, tag(c), xesc(r[j]))
			}
			sb.WriteString("/>\n")
			continue
		}
		fmt.Fprintf(&sb, "  <%s>\n", tag(t.Name))
		for j, c := range t.Cols {
			fmt.Fprintf(&sb, "    <%s>%s</%s>\n", tag(c), xesc(r[j]), tag(c))
		}
		fmt.Fprintf(&sb, "  </%s>\n", tag(t.Name))
	}
	sb.WriteString("</" + tag(t.Name) + "s>\n")
	return sb.String()
}

var yamlPlain = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9 ._@/-]*$`)

func yamlScalar(s string) string {
	switch strings.ToLower(s) {
	case "", "null", "yes", "no", "true", "false", "on", "off", "~":
		return `"` + s + `"`
	}
	if yamlPlain.MatchString(s) && !strings.HasSuffix(s, " ") {
		return s
	}
	return `"` + s + `"`
}

func renderYAML(t *Table) string {
	var sb strings.Builder
	sb.WriteString("---\n")
	for _, r := range t.Rows {
		for j, c := range t.Cols {
			p := "  "
			if j == 0 {
				p = "- "
			}
			fmt.Fprintf(&sb, "%s%s: %s\n", p, tag(c), yamlScalar(r[j]))
		}
	}
	return sb.String()
}

func sqlQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func renderSQL(t *Table, mysql bool) string {
	var sb strings.Builder
	q := func(s string) string {
		if mysql {
			return "`" + s + "`"
		}
		return `"` + s + `"`
	}
	sb.WriteString("-- dump of table " + t.Name + "\n")
	fmt.Fprintf(&sb, "CREATE TABLE %s (\n", q(t.Name))
	for i, c := range t.Cols {
		sep := ","
		if i == len(t.Cols)-1 {
			sep = ""
		}
		fmt.Fprintf(&sb, "  %s varchar(255)%s\n", q(tag(c)), sep)
	}
	sb.WriteString(");\n")
	if !mysql {
		fmt.Fprintf(&sb, "COPY %s FROM stdin;\n", q(t.Name))
		for _, r := range t.Rows {
			sb.WriteString(strings.Join(r, "\t") + "\n")
		}
		sb.WriteString("\\.\n")
		return sb.String()
	}
	for _, r := range t.Rows {
		q2 := make([]string, len(r))
		for i, c := range r {
			q2[i] = sqlQuote(c)
		}
		fmt.Fprintf(&sb, "INSERT INTO %s VALUES (%s);\n", q(t.Name), strings.Join(q2, ","))
	}
	return sb.String()
}

func renderTableHTML(t *Table) string {
	var sb strings.Builder
	sb.WriteString("<html><body><table border=1>\n<tr>")
	for _, c := range t.Cols {
		sb.WriteString("<th>" + xesc(c) + "</th>")
	}
	sb.WriteString("</tr>\n")
	for _, r := range t.Rows {
		sb.WriteString("<tr>")
		for _, c := range r {
			sb.WriteString("<td>" + xesc(c) + "</td>")
		}
		sb.WriteString("</tr>\n")
	}
	sb.WriteString("</table></body></html>\n")
	return sb.String()
}

var numCell = regexp.MustCompile(`^-?[1-9][0-9]{0,8}(\.[0-9]+)?$`)

func colRef(i int) string {
	s := ""
	for i++; i > 0; i = (i - 1) / 26 {
		s = string(rune('A'+(i-1)%26)) + s
	}
	return s
}

// Sheet is one worksheet: rows of cells, with the title row merged across.
type Sheet struct {
	Name       string
	Rows       [][]string
	MergeTitle bool
}

func (s Sheet) width() int {
	w := 0
	for _, r := range s.Rows {
		w = max(w, len(r))
	}
	return w
}

func renderXLSX(sheets []Sheet, shared bool) []byte {
	var sst []string
	idx := map[string]int{}
	var ct, wb, wrels strings.Builder
	var entries []docfmt.Entry
	for si, sh := range sheets {
		var sd strings.Builder
		sd.WriteString(xmlHdr + `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>`)
		for ri, row := range sh.Rows {
			fmt.Fprintf(&sd, `<row r="%d">`, ri+1)
			for ci, c := range row {
				if c == "" {
					continue
				}
				ref := fmt.Sprintf("%s%d", colRef(ci), ri+1)
				switch {
				case numCell.MatchString(c):
					fmt.Fprintf(&sd, `<c r="%s"><v>%s</v></c>`, ref, c)
				case shared:
					i, ok := idx[c]
					if !ok {
						i = len(sst)
						idx[c] = i
						sst = append(sst, c)
					}
					fmt.Fprintf(&sd, `<c r="%s" t="s"><v>%d</v></c>`, ref, i)
				default:
					fmt.Fprintf(&sd, `<c r="%s" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>`, ref, xesc(c))
				}
			}
			sd.WriteString("</row>")
		}
		sd.WriteString("</sheetData>")
		if w := sh.width(); sh.MergeTitle && len(sh.Rows) > 1 && len(sh.Rows[0]) == 1 && w > 1 {
			fmt.Fprintf(&sd, `<mergeCells count="1"><mergeCell ref="A1:%s1"/></mergeCells>`, colRef(w-1))
		}
		sd.WriteString("</worksheet>")
		entries = append(entries, docfmt.Entry{Name: fmt.Sprintf("xl/worksheets/sheet%d.xml", si+1), Data: []byte(sd.String())})
		fmt.Fprintf(&ct, `<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`, si+1)
		fmt.Fprintf(&wb, `<sheet name="%s" sheetId="%d" r:id="rId%d"/>`, xesc(sh.Name), si+1, si+1)
		fmt.Fprintf(&wrels, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>`, si+1, si+1)
	}
	if shared {
		var s strings.Builder
		fmt.Fprintf(&s, xmlHdr+`<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="%d" uniqueCount="%d">`, len(sst), len(sst))
		for _, c := range sst {
			s.WriteString(`<si><t xml:space="preserve">` + xesc(c) + `</t></si>`)
		}
		s.WriteString("</sst>")
		entries = append(entries, docfmt.Entry{Name: "xl/sharedStrings.xml", Data: []byte(s.String())})
		ct.WriteString(`<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>`)
		fmt.Fprintf(&wrels, `<Relationship Id="rId99" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>`)
	}
	head := []docfmt.Entry{
		{Name: "[Content_Types].xml", Data: []byte(xmlHdr + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` + ct.String() + `</Types>`)},
		{Name: "_rels/.rels", Data: []byte(xmlHdr + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`)},
		{Name: "xl/workbook.xml", Data: []byte(xmlHdr + `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>` + wb.String() + `</sheets></workbook>`)},
		{Name: "xl/_rels/workbook.xml.rels", Data: []byte(xmlHdr + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` + wrels.String() + `</Relationships>`)},
	}
	return docfmt.Zip(append(head, entries...)...)
}

func renderODS(sheets []Sheet) []byte {
	var sb strings.Builder
	for _, sh := range sheets {
		fmt.Fprintf(&sb, `<table:table table:name="%s">`, xesc(sh.Name))
		for ri, row := range sh.Rows {
			sb.WriteString("<table:table-row>")
			for _, c := range row {
				span := ""
				if sh.MergeTitle && ri == 0 && len(row) == 1 && len(sh.Rows) > 1 {
					span = fmt.Sprintf(` table:number-columns-spanned="%d"`, sh.width())
				}
				if numCell.MatchString(c) {
					fmt.Fprintf(&sb, `<table:table-cell office:value-type="float" office:value="%s"%s><text:p>%s</text:p></table:table-cell>`, c, span, c)
				} else {
					fmt.Fprintf(&sb, `<table:table-cell office:value-type="string"%s><text:p>%s</text:p></table:table-cell>`, span, xesc(c))
				}
			}
			sb.WriteString("</table:table-row>")
		}
		sb.WriteString("</table:table>")
	}
	return docfmt.Zip(
		docfmt.Entry{Name: "mimetype", Data: []byte("application/vnd.oasis.opendocument.spreadsheet"), Store: true},
		docfmt.Entry{Name: "META-INF/manifest.xml", Data: []byte(xmlHdr + `<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.2"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.spreadsheet"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>`)},
		docfmt.Entry{Name: "content.xml", Data: []byte(xmlHdr + `<office:document-content ` + odfNS + ` office:version="1.2"><office:body><office:spreadsheet>` + sb.String() + `</office:spreadsheet></office:body></office:document-content>`)},
	)
}

// sheetOf converts a table into a worksheet, preamble first.
func sheetOf(t *Table, name string, merge bool) Sheet {
	var rows [][]string
	for _, p := range t.Preamble {
		rows = append(rows, []string{p})
	}
	rows = append(rows, t.Cols)
	rows = append(rows, t.Rows...)
	for _, p := range t.Trailer {
		rows = append(rows, []string{p})
	}
	return Sheet{Name: name, Rows: rows, MergeTitle: merge && len(t.Preamble) > 0}
}
