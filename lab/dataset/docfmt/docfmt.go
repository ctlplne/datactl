// Package docfmt writes small, valid documents with the standard library
// only: zip archives, XLSX, DOCX, ODT and plain text PDF. Output is
// byte-for-byte deterministic: entries keep the given order and every
// timestamp is the fixed lab clock.
package docfmt

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Clock is the instant stamped into every zip entry and document.
var Clock = time.Date(2025, 10, 1, 9, 0, 0, 0, time.UTC)

// Entry is one file inside an archive. Store keeps it uncompressed.
type Entry struct {
	Name  string
	Data  []byte
	Store bool
}

// Zip builds an archive from entries in the given order.
func Zip(entries ...Entry) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.Name, Method: zip.Deflate, Modified: Clock}
		if e.Store {
			h.Method = zip.Store
		}
		f, err := w.CreateHeader(h)
		if err != nil {
			panic(err) // an in-memory zip writer fails only on programmer error
		}
		f.Write(e.Data)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func esc(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(strings.ToValidUTF8(s, "?")))
	return b.String()
}

const xmlHead = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n"

// Cell is a spreadsheet value: text, or a number when Num is set.
type Cell struct {
	V   string
	Num bool
}

// T is a text cell and N a numeric cell.
func T(s string) Cell { return Cell{V: s} }

// N is a numeric cell.
func N(s string) Cell { return Cell{V: s, Num: true} }

func colName(i int) string {
	s := ""
	for i++; i > 0; i = (i - 1) / 26 {
		s = string(rune('A'+(i-1)%26)) + s
	}
	return s
}

// XLSX writes a one sheet workbook.
func XLSX(sheet string, rows [][]Cell) []byte {
	var sb strings.Builder
	sb.WriteString(xmlHead + `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>`)
	for ri, row := range rows {
		fmt.Fprintf(&sb, `<row r="%d">`, ri+1)
		for ci, c := range row {
			ref := fmt.Sprintf("%s%d", colName(ci), ri+1)
			if c.Num {
				fmt.Fprintf(&sb, `<c r="%s"><v>%s</v></c>`, ref, esc(c.V))
			} else {
				fmt.Fprintf(&sb, `<c r="%s" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>`, ref, esc(c.V))
			}
		}
		sb.WriteString("</row>")
	}
	sb.WriteString("</sheetData></worksheet>")
	return Zip(
		Entry{Name: "[Content_Types].xml", Data: []byte(xmlHead + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>`)},
		Entry{Name: "_rels/.rels", Data: []byte(xmlHead + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`)},
		Entry{Name: "xl/workbook.xml", Data: []byte(xmlHead + `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="` + esc(sheet) + `" sheetId="1" r:id="rId1"/></sheets></workbook>`)},
		Entry{Name: "xl/_rels/workbook.xml.rels", Data: []byte(xmlHead + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`)},
		Entry{Name: "xl/worksheets/sheet1.xml", Data: []byte(sb.String())},
	)
}

// DOCX writes a document with one paragraph per string.
func DOCX(paragraphs []string) []byte {
	var sb strings.Builder
	sb.WriteString(xmlHead + `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>`)
	for _, p := range paragraphs {
		sb.WriteString(`<w:p><w:r><w:t xml:space="preserve">` + esc(p) + `</w:t></w:r></w:p>`)
	}
	sb.WriteString(`</w:body></w:document>`)
	return Zip(
		Entry{Name: "[Content_Types].xml", Data: []byte(xmlHead + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`)},
		Entry{Name: "_rels/.rels", Data: []byte(xmlHead + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`)},
		Entry{Name: "word/document.xml", Data: []byte(sb.String())},
	)
}

// ODT writes an OpenDocument text file with one paragraph per string.
func ODT(paragraphs []string) []byte {
	var sb strings.Builder
	sb.WriteString(xmlHead + `<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" office:version="1.2"><office:body><office:text>`)
	for _, p := range paragraphs {
		sb.WriteString(`<text:p>` + esc(p) + `</text:p>`)
	}
	sb.WriteString(`</office:text></office:body></office:document-content>`)
	return Zip(
		Entry{Name: "mimetype", Data: []byte("application/vnd.oasis.opendocument.text"), Store: true},
		Entry{Name: "META-INF/manifest.xml", Data: []byte(xmlHead + `<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.2"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>`)},
		Entry{Name: "content.xml", Data: []byte(sb.String())},
	)
}

func pdfText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '(' || r == ')' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 32 || r > 126:
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// PDF writes a text PDF set in Helvetica, 50 lines to a page. Characters
// outside printable ASCII become '?', which keeps the file valid without fonts.
func PDF(lines []string) []byte {
	const perPage = 50
	var pages [][]string
	for len(lines) > perPage {
		pages, lines = append(pages, lines[:perPage]), lines[perPage:]
	}
	pages = append(pages, lines)
	var objs []string
	kids := make([]string, len(pages))
	for i := range pages {
		kids[i] = fmt.Sprintf("%d 0 R", 4+2*i)
	}
	objs = append(objs, "<< /Type /Catalog /Pages 2 0 R >>",
		fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(pages)),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	for i, p := range pages {
		var cs strings.Builder
		cs.WriteString("BT /F1 10 Tf 14 TL 50 780 Td\n")
		for _, l := range p {
			cs.WriteString("(" + pdfText(l) + ") '\n")
		}
		cs.WriteString("ET")
		objs = append(objs, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 800] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>", 5+2*i),
			fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", cs.Len(), cs.String()))
	}
	return pdfAssemble(objs, "")
}

// EncryptedPDF writes a PDF whose content stream is opaque bytes and whose
// trailer carries an Encrypt dictionary, so a scanner must report it as
// encrypted rather than empty.
func EncryptedPDF(opaque []byte) []byte {
	objs := []string{"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [4 0 R] /Count 1 >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 800] /Resources << /Font << /F1 3 0 R >> >> /Contents 5 0 R >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(opaque), opaque),
		"<< /Filter /Standard /V 4 /R 4 /Length 128 /P -3904 /O <00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff> /U <ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100> >>"}
	return pdfAssemble(objs, " /Encrypt 6 0 R /ID [<0123456789abcdef0123456789abcdef> <0123456789abcdef0123456789abcdef>]")
}

func pdfAssemble(objs []string, trailerExtra string) []byte {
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
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R%s >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, trailerExtra, x)
	return b.Bytes()
}

// Truncate cuts data to n bytes, which corrupts a zip based document.
func Truncate(data []byte, n int) []byte {
	if n > len(data) {
		n = len(data)
	}
	return append([]byte(nil), data[:n]...)
}

// ValidUTF8 reports whether b is valid UTF-8, used by tests of text exports.
func ValidUTF8(b []byte) bool { return utf8.Valid(b) }
