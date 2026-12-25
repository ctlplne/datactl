package documents

import (
	"bytes"
	"fmt"
	"html"
	"strings"
	"unicode/utf8"

	"github.com/ctlplne/datactl/lab/dataset/docfmt"
)

// Block is one piece of a document: a heading (h1, h2), paragraph (p, with
// line breaks inside), list item (li), quotation (quote) or table.
type Block struct {
	K    string
	T    string
	Rows [][]string
}

// Doc is a document before it is written in a particular format.
type Doc struct {
	Title, Header, Footer string
	Foot                  []string
	Blocks                []Block
}

// Doc expands a frame written in a small markup into a document: "# " and
// "## " headings, "> " quotes, "- " list items, "| a | b |" table rows,
// "@header " and "@footer " lines, "[^n]: " footnotes, and blank lines between
// paragraphs. Every token is expanded with the region of its place recorded.
func (g *G) Doc(frame string) *Doc {
	d := &Doc{}
	var para []string
	var table [][]string
	flushPara := func() {
		if len(para) > 0 {
			g.region = "body"
			d.Blocks = append(d.Blocks, Block{K: "p", T: g.S(strings.Join(para, "\n"))})
			para = nil
		}
	}
	flushTable := func() {
		if len(table) > 0 {
			d.Blocks = append(d.Blocks, Block{K: "table", Rows: table})
			table = nil
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(frame), "\n") {
		line = strings.TrimRight(line, " \t")
		switch {
		case line == "":
			flushPara()
			flushTable()
		case strings.HasPrefix(line, "@header "):
			g.region = "header"
			d.Header = g.S(line[8:])
		case strings.HasPrefix(line, "@footer "):
			g.region = "footer"
			d.Footer = g.S(line[8:])
		case strings.HasPrefix(line, "[^") && strings.Contains(line, "]: "):
			g.region = "footnote"
			_, t, _ := strings.Cut(line, "]: ")
			d.Foot = append(d.Foot, g.S(t))
		case strings.HasPrefix(line, "| "):
			flushPara()
			g.region = "table"
			cells := strings.Split(strings.Trim(line, "| "), " | ")
			for i := range cells {
				cells[i] = g.S(strings.TrimSpace(cells[i]))
			}
			table = append(table, cells)
		case strings.HasPrefix(line, "## "):
			flushPara()
			flushTable()
			g.region = "body"
			d.Blocks = append(d.Blocks, Block{K: "h2", T: g.S(line[3:])})
		case strings.HasPrefix(line, "# "):
			flushPara()
			flushTable()
			g.region = "body"
			t := g.S(line[2:])
			if d.Title == "" {
				d.Title = t
			}
			d.Blocks = append(d.Blocks, Block{K: "h1", T: t})
		case strings.HasPrefix(line, "> "):
			flushPara()
			flushTable()
			g.region = "quote"
			d.Blocks = append(d.Blocks, Block{K: "quote", T: g.S(line[2:])})
		case strings.HasPrefix(line, "- "):
			flushPara()
			flushTable()
			g.region = "body"
			d.Blocks = append(d.Blocks, Block{K: "li", T: g.S(line[2:])})
		default:
			flushTable()
			para = append(para, line)
		}
	}
	flushPara()
	flushTable()
	g.region = "body"
	return d
}

func (d *Doc) plainLines(quotePrefix string) []string {
	var out []string
	for _, b := range d.Blocks {
		switch b.K {
		case "table":
			for _, r := range b.Rows {
				out = append(out, strings.Join(r, " | "))
			}
		case "li":
			out = append(out, "- "+b.T)
		case "quote":
			out = append(out, quotePrefix+b.T)
		case "h1", "h2":
			out = append(out, b.T)
		default:
			out = append(out, strings.Split(b.T, "\n")...)
		}
		out = append(out, "")
	}
	return out
}

func renderTXT(d *Doc) string {
	var sb strings.Builder
	if d.Header != "" {
		sb.WriteString(d.Header + "\n\n")
	}
	for _, l := range d.plainLines("> ") {
		sb.WriteString(l + "\n")
	}
	for i, f := range d.Foot {
		fmt.Fprintf(&sb, "[%d] %s\n", i+1, f)
	}
	if d.Footer != "" {
		sb.WriteString("\n-- \n" + d.Footer + "\n")
	}
	return sb.String()
}

func renderMD(d *Doc) string {
	var sb strings.Builder
	if d.Header != "" {
		sb.WriteString("_" + d.Header + "_\n\n")
	}
	for _, b := range d.Blocks {
		switch b.K {
		case "h1":
			sb.WriteString("# " + b.T + "\n\n")
		case "h2":
			sb.WriteString("## " + b.T + "\n\n")
		case "li":
			sb.WriteString("- " + b.T + "\n")
		case "quote":
			sb.WriteString("> " + b.T + "\n\n")
		case "table":
			for i, r := range b.Rows {
				sb.WriteString("| " + strings.Join(r, " | ") + " |\n")
				if i == 0 {
					sb.WriteString("|" + strings.Repeat(" --- |", len(r)) + "\n")
				}
			}
			sb.WriteString("\n")
		default:
			sb.WriteString(strings.ReplaceAll(b.T, "\n", "  \n") + "\n\n")
		}
	}
	for i, f := range d.Foot {
		fmt.Fprintf(&sb, "[^%d]: %s\n", i+1, f)
	}
	if d.Footer != "" {
		sb.WriteString("\n---\n" + d.Footer + "\n")
	}
	return sb.String()
}

func renderHTML(d *Doc, g *G) string {
	var sb strings.Builder
	dir := ""
	if g.L.RTL {
		dir = ` dir="rtl"`
	}
	lang := strings.SplitN(g.L.Tag, "-", 2)[0]
	fmt.Fprintf(&sb, "<!DOCTYPE html>\n<html lang=%q%s>\n<head>\n<meta charset=\"utf-8\">\n<title>%s</title>\n", lang, dir, html.EscapeString(d.Title))
	if g.R.Chance(1, 2) {
		sb.WriteString("<style>body{font-family:Georgia,serif;max-width:46em;margin:2em auto}td,th{border:1px solid #bbb;padding:2px 6px}</style>\n")
	}
	sb.WriteString("</head>\n<body>\n")
	if d.Header != "" {
		fmt.Fprintf(&sb, "<header>%s</header>\n", html.EscapeString(d.Header))
	}
	inList := false
	for _, b := range d.Blocks {
		if b.K != "li" && inList {
			sb.WriteString("</ul>\n")
			inList = false
		}
		switch b.K {
		case "h1":
			fmt.Fprintf(&sb, "<h1>%s</h1>\n", html.EscapeString(b.T))
		case "h2":
			fmt.Fprintf(&sb, "<h2>%s</h2>\n", html.EscapeString(b.T))
		case "li":
			if !inList {
				sb.WriteString("<ul>\n")
				inList = true
			}
			fmt.Fprintf(&sb, "<li>%s</li>\n", html.EscapeString(b.T))
		case "quote":
			fmt.Fprintf(&sb, "<blockquote>%s</blockquote>\n", html.EscapeString(b.T))
		case "table":
			sb.WriteString("<table>\n")
			for i, r := range b.Rows {
				tag := "td"
				if i == 0 {
					tag = "th"
				}
				sb.WriteString("<tr>")
				for _, c := range r {
					fmt.Fprintf(&sb, "<%s>%s</%s>", tag, html.EscapeString(c), tag)
				}
				sb.WriteString("</tr>\n")
			}
			sb.WriteString("</table>\n")
		default:
			fmt.Fprintf(&sb, "<p>%s</p>\n", strings.ReplaceAll(html.EscapeString(b.T), "\n", "<br>\n"))
		}
	}
	if inList {
		sb.WriteString("</ul>\n")
	}
	for i, f := range d.Foot {
		fmt.Fprintf(&sb, "<p class=\"fn\"><sup>%d</sup> %s</p>\n", i+1, html.EscapeString(f))
	}
	if d.Footer != "" {
		fmt.Fprintf(&sb, "<footer>%s</footer>\n", html.EscapeString(d.Footer))
	}
	sb.WriteString("</body>\n</html>\n")
	return sb.String()
}

func rtfEscape(s string) string {
	var sb strings.Builder
	for _, r := range s {
		switch {
		case r == '\\' || r == '{' || r == '}':
			sb.WriteByte('\\')
			sb.WriteRune(r)
		case r == '\n':
			sb.WriteString("\\line ")
		case r == '\t':
			sb.WriteString("\\tab ")
		case r < 0x80:
			sb.WriteRune(r)
		default:
			if b, ok := cp1252Byte(r); ok && r < 0x250 {
				fmt.Fprintf(&sb, "\\'%02x", b)
			} else if r > 0xFFFF {
				r -= 0x10000
				fmt.Fprintf(&sb, "\\u%d?\\u%d?", int16(0xD800+(r>>10)), int16(0xDC00+(r&0x3FF)))
			} else {
				fmt.Fprintf(&sb, "\\u%d?", int16(r))
			}
		}
	}
	return sb.String()
}

func renderRTF(d *Doc) string {
	var sb strings.Builder
	sb.WriteString("{\\rtf1\\ansi\\ansicpg1252\\deff0{\\fonttbl{\\f0\\fswiss Arial;}}\\viewkind4\\uc1\\pard\\f0\\fs22 ")
	if d.Header != "" {
		sb.WriteString("{\\header\\pard " + rtfEscape(d.Header) + "\\par}")
	}
	if d.Footer != "" {
		sb.WriteString("{\\footer\\pard " + rtfEscape(d.Footer) + "\\par}")
	}
	for _, b := range d.Blocks {
		switch b.K {
		case "h1", "h2":
			sb.WriteString("\\pard\\b " + rtfEscape(b.T) + "\\b0\\par\n")
		case "table":
			for _, r := range b.Rows {
				sb.WriteString(rtfEscape(strings.Join(r, "\t")) + "\\par\n")
			}
		case "li":
			sb.WriteString("\\bullet  " + rtfEscape(b.T) + "\\par\n")
		default:
			sb.WriteString(rtfEscape(b.T) + "\\par\n")
		}
	}
	for i, f := range d.Foot {
		fmt.Fprintf(&sb, "{\\footnote %d %s}\n", i+1, rtfEscape(f))
	}
	sb.WriteString("}")
	return sb.String()
}

const (
	wNS    = `xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"`
	xmlHdr = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n"
)

func xesc(s string) string {
	var b bytes.Buffer
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		default:
			if r == utf8.RuneError || (r < 0x20 && r != '\n' && r != '\t') {
				b.WriteRune('?')
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

func wRuns(s string) string {
	lines := strings.Split(s, "\n")
	var sb strings.Builder
	sb.WriteString("<w:r>")
	for i, l := range lines {
		if i > 0 {
			sb.WriteString("<w:br/>")
		}
		sb.WriteString(`<w:t xml:space="preserve">` + xesc(l) + `</w:t>`)
	}
	sb.WriteString("</w:r>")
	return sb.String()
}

func wPara(style, s string) string {
	ppr := ""
	if style != "" {
		ppr = `<w:pPr><w:pStyle w:val="` + style + `"/></w:pPr>`
	}
	return "<w:p>" + ppr + wRuns(s) + "</w:p>"
}

func renderDOCX(d *Doc, g *G) []byte {
	var body strings.Builder
	for _, b := range d.Blocks {
		switch b.K {
		case "h1":
			body.WriteString(wPara("Heading1", b.T))
		case "h2":
			body.WriteString(wPara("Heading2", b.T))
		case "li":
			body.WriteString(wPara("ListParagraph", "• "+b.T))
		case "quote":
			body.WriteString(wPara("Quote", b.T))
		case "table":
			body.WriteString("<w:tbl><w:tblPr><w:tblBorders><w:top w:val=\"single\" w:sz=\"4\"/><w:bottom w:val=\"single\" w:sz=\"4\"/></w:tblBorders></w:tblPr>")
			for _, r := range b.Rows {
				body.WriteString("<w:tr>")
				for _, c := range r {
					body.WriteString("<w:tc>" + wPara("", c) + "</w:tc>")
				}
				body.WriteString("</w:tr>")
			}
			body.WriteString("</w:tbl>")
		default:
			body.WriteString(wPara("", b.T))
		}
	}
	for i := range d.Foot {
		fmt.Fprintf(&body, `<w:p><w:r><w:footnoteReference w:id="%d"/></w:r></w:p>`, i+1)
	}
	sect := `<w:sectPr>`
	ct := `<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>`
	rels := ""
	if d.Header != "" {
		sect += `<w:headerReference w:type="default" r:id="rId10"/>`
		rels += `<Relationship Id="rId10" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header1.xml"/>`
		ct += `<Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>`
	}
	if d.Footer != "" {
		sect += `<w:footerReference w:type="default" r:id="rId11"/>`
		rels += `<Relationship Id="rId11" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>`
		ct += `<Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>`
	}
	if len(d.Foot) > 0 {
		rels += `<Relationship Id="rId12" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footnotes" Target="footnotes.xml"/>`
		ct += `<Override PartName="/word/footnotes.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footnotes+xml"/>`
	}
	sect += `</w:sectPr>`
	entries := []docfmt.Entry{
		{Name: "[Content_Types].xml", Data: []byte(xmlHdr + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>` + ct + `<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>`)},
		{Name: "_rels/.rels", Data: []byte(xmlHdr + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>`)},
		{Name: "docProps/core.xml", Data: []byte(xmlHdr + `<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>` + xesc(d.Title) + `</dc:title><dc:creator>` + xesc(g.Org) + `</dc:creator></cp:coreProperties>`)},
		{Name: "word/_rels/document.xml.rels", Data: []byte(xmlHdr + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` + rels + `</Relationships>`)},
		{Name: "word/document.xml", Data: []byte(xmlHdr + `<w:document ` + wNS + `><w:body>` + body.String() + sect + `</w:body></w:document>`)},
	}
	if d.Header != "" {
		entries = append(entries, docfmt.Entry{Name: "word/header1.xml", Data: []byte(xmlHdr + `<w:hdr ` + wNS + `>` + wPara("Header", d.Header) + `</w:hdr>`)})
	}
	if d.Footer != "" {
		entries = append(entries, docfmt.Entry{Name: "word/footer1.xml", Data: []byte(xmlHdr + `<w:ftr ` + wNS + `>` + wPara("Footer", d.Footer) + `</w:ftr>`)})
	}
	if len(d.Foot) > 0 {
		var fn strings.Builder
		for i, f := range d.Foot {
			fmt.Fprintf(&fn, `<w:footnote w:id="%d">%s</w:footnote>`, i+1, wPara("FootnoteText", f))
		}
		entries = append(entries, docfmt.Entry{Name: "word/footnotes.xml", Data: []byte(xmlHdr + `<w:footnotes ` + wNS + `>` + fn.String() + `</w:footnotes>`)})
	}
	return docfmt.Zip(entries...)
}

const odfNS = `xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"`

func odfPara(s string) string {
	return "<text:p>" + strings.ReplaceAll(xesc(s), "\n", "<text:line-break/>") + "</text:p>"
}

func renderODT(d *Doc) []byte {
	var body strings.Builder
	for i, b := range d.Blocks {
		switch b.K {
		case "h1", "h2":
			body.WriteString(`<text:h text:outline-level="1">` + xesc(b.T) + `</text:h>`)
		case "li":
			body.WriteString(`<text:list><text:list-item>` + odfPara(b.T) + `</text:list-item></text:list>`)
		case "table":
			fmt.Fprintf(&body, `<table:table table:name="T%d"><table:table-column table:number-columns-repeated="%d"/>`, i, len(b.Rows[0]))
			for _, r := range b.Rows {
				body.WriteString("<table:table-row>")
				for _, c := range r {
					body.WriteString(`<table:table-cell office:value-type="string">` + odfPara(c) + `</table:table-cell>`)
				}
				body.WriteString("</table:table-row>")
			}
			body.WriteString("</table:table>")
		default:
			body.WriteString(odfPara(b.T))
		}
	}
	for i, f := range d.Foot {
		fmt.Fprintf(&body, `<text:p><text:note text:id="ftn%d" text:note-class="footnote"><text:note-citation>%d</text:note-citation><text:note-body>%s</text:note-body></text:note></text:p>`, i, i+1, odfPara(f))
	}
	var hf strings.Builder
	if d.Header != "" {
		hf.WriteString("<style:header>" + odfPara(d.Header) + "</style:header>")
	}
	if d.Footer != "" {
		hf.WriteString("<style:footer>" + odfPara(d.Footer) + "</style:footer>")
	}
	return docfmt.Zip(
		docfmt.Entry{Name: "mimetype", Data: []byte("application/vnd.oasis.opendocument.text"), Store: true},
		docfmt.Entry{Name: "META-INF/manifest.xml", Data: []byte(xmlHdr + `<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.2"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/><manifest:file-entry manifest:full-path="styles.xml" manifest:media-type="text/xml"/></manifest:manifest>`)},
		docfmt.Entry{Name: "styles.xml", Data: []byte(xmlHdr + `<office:document-styles ` + odfNS + ` office:version="1.2"><office:master-styles><style:master-page style:name="Standard">` + hf.String() + `</style:master-page></office:master-styles></office:document-styles>`)},
		docfmt.Entry{Name: "content.xml", Data: []byte(xmlHdr + `<office:document-content ` + odfNS + ` office:version="1.2"><office:body><office:text>` + body.String() + `</office:text></office:body></office:document-content>`)},
	)
}

func renderPPTX(d *Doc) []byte {
	type slide struct {
		title string
		lines []string
	}
	var slides []slide
	cur := slide{title: d.Title}
	if d.Header != "" {
		cur.lines = append(cur.lines, d.Header)
	}
	for _, b := range d.Blocks {
		switch b.K {
		case "h1", "h2":
			if len(cur.lines) > 0 || len(slides) > 0 {
				slides = append(slides, cur)
			}
			cur = slide{title: b.T}
		case "table":
			for _, r := range b.Rows {
				cur.lines = append(cur.lines, strings.Join(r, " | "))
			}
		default:
			cur.lines = append(cur.lines, strings.Split(b.T, "\n")...)
		}
	}
	slides = append(slides, cur)
	if d.Footer != "" {
		slides[len(slides)-1].lines = append(slides[len(slides)-1].lines, d.Footer)
	}
	const pNS = `xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"`
	var entries []docfmt.Entry
	var ct, ids, prels strings.Builder
	for i, s := range slides {
		var tx strings.Builder
		for _, l := range s.lines {
			tx.WriteString(`<a:p><a:r><a:t>` + xesc(l) + `</a:t></a:r></a:p>`)
		}
		entries = append(entries,
			docfmt.Entry{Name: fmt.Sprintf("ppt/slides/slide%d.xml", i+1), Data: []byte(xmlHdr + `<p:sld ` + pNS + `><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>` +
				`<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:p><a:r><a:t>` + xesc(s.title) + `</a:t></a:r></a:p></p:txBody></p:sp>` +
				`<p:sp><p:nvSpPr><p:cNvPr id="3" name="Body"/><p:cNvSpPr/><p:nvPr><p:ph idx="1"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/>` + tx.String() + `</p:txBody></p:sp></p:spTree></p:cSld></p:sld>`)},
			docfmt.Entry{Name: fmt.Sprintf("ppt/slides/_rels/slide%d.xml.rels", i+1), Data: []byte(xmlHdr + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/></Relationships>`)})
		fmt.Fprintf(&ct, `<Override PartName="/ppt/slides/slide%d.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>`, i+1)
		fmt.Fprintf(&ids, `<p:sldId id="%d" r:id="rId%d"/>`, 256+i, 10+i)
		fmt.Fprintf(&prels, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide%d.xml"/>`, 10+i, i+1)
	}
	base := []docfmt.Entry{
		{Name: "[Content_Types].xml", Data: []byte(xmlHdr + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/><Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/><Override PartName="/ppt/slideLayouts/slideLayout1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/>` + ct.String() + `</Types>`)},
		{Name: "_rels/.rels", Data: []byte(xmlHdr + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>`)},
		{Name: "ppt/presentation.xml", Data: []byte(xmlHdr + `<p:presentation ` + pNS + `><p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId1"/></p:sldMasterIdLst><p:sldIdLst>` + ids.String() + `</p:sldIdLst><p:sldSz cx="9144000" cy="6858000"/></p:presentation>`)},
		{Name: "ppt/_rels/presentation.xml.rels", Data: []byte(xmlHdr + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="slideMasters/slideMaster1.xml"/>` + prels.String() + `</Relationships>`)},
		{Name: "ppt/slideMasters/slideMaster1.xml", Data: []byte(xmlHdr + `<p:sldMaster ` + pNS + `><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld><p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/></p:sldLayoutIdLst></p:sldMaster>`)},
		{Name: "ppt/slideMasters/_rels/slideMaster1.xml.rels", Data: []byte(xmlHdr + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/></Relationships>`)},
		{Name: "ppt/slideLayouts/slideLayout1.xml", Data: []byte(xmlHdr + `<p:sldLayout ` + pNS + ` type="obj"><p:cSld name="Title and Content"><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld></p:sldLayout>`)},
		{Name: "ppt/slideLayouts/_rels/slideLayout1.xml.rels", Data: []byte(xmlHdr + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="../slideMasters/slideMaster1.xml"/></Relationships>`)},
	}
	return docfmt.Zip(append(base, entries...)...)
}

// pdfEsc escapes a line for a PDF string written in Windows-1252.
func pdfEsc(s string) ([]byte, error) {
	enc, err := encodeText(s, "cp1252")
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, c := range enc {
		if c == '(' || c == ')' || c == '\\' {
			out = append(out, '\\')
		}
		out = append(out, c)
	}
	return out, nil
}

func wrapWords(s string) []string {
	const width = 92
	var out []string
	for _, para := range strings.Split(s, "\n") {
		cur := ""
		for _, w := range strings.Fields(para) {
			if cur != "" && utf8.RuneCountInString(cur)+1+utf8.RuneCountInString(w) > width {
				out = append(out, cur)
				cur = w
				continue
			}
			if cur != "" {
				cur += " "
			}
			cur += w
		}
		out = append(out, cur)
	}
	return out
}

// renderPDF writes a text PDF in Helvetica with WinAnsi encoding. Lines wrap
// at spaces, so a checker must treat line breaks as spaces. The header is
// printed on the first page and the footer on the last page.
func renderPDF(d *Doc) ([]byte, error) {
	var lines []string
	if d.Header != "" {
		lines = append(lines, wrapWords(d.Header)...)
		lines = append(lines, "")
	}
	for _, b := range d.Blocks {
		switch b.K {
		case "h1", "h2":
			lines = append(lines, strings.ToUpper(b.T), "")
			continue
		case "table":
			for _, r := range b.Rows {
				lines = append(lines, wrapWords(strings.Join(r, "   |   "))...)
			}
		case "li":
			lines = append(lines, wrapWords("- "+b.T)...)
		default:
			lines = append(lines, wrapWords(b.T)...)
		}
		lines = append(lines, "")
	}
	for i, f := range d.Foot {
		lines = append(lines, wrapWords(fmt.Sprintf("%d  %s", i+1, f))...)
	}
	if d.Footer != "" {
		lines = append(lines, "", d.Footer)
	}
	const perPage = 54
	var pages [][]string
	for len(lines) > perPage {
		pages, lines = append(pages, lines[:perPage]), lines[perPage:]
	}
	pages = append(pages, lines)
	objs := []string{"<< /Type /Catalog /Pages 2 0 R >>", "", "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"}
	kids := make([]string, len(pages))
	for i := range pages {
		kids[i] = fmt.Sprintf("%d 0 R", 4+2*i)
	}
	objs[1] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(pages))
	for i, p := range pages {
		var cs bytes.Buffer
		cs.WriteString("BT /F1 10 Tf 13 TL 48 780 Td\n")
		for _, l := range p {
			e, err := pdfEsc(l)
			if err != nil {
				return nil, err
			}
			cs.WriteString("(")
			cs.Write(e)
			cs.WriteString(") '\n")
		}
		fmt.Fprintf(&cs, "ET\nBT /F1 8 Tf 280 24 Td (Page %d of %d) Tj ET", i+1, len(pages))
		objs = append(objs, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 800] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>", 5+2*i),
			fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", cs.Len(), cs.String()))
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offs := make([]int, len(objs))
	for i, o := range objs {
		offs[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	x := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, o := range offs {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, x)
	return b.Bytes(), nil
}
