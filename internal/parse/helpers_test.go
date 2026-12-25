package parse

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"fmt"
	"strings"
	"testing"
)

type parsed struct {
	res  Result
	segs []Segment
}

func (p parsed) text() string {
	var b strings.Builder
	for _, s := range p.segs {
		b.WriteString(s.Text)
		b.WriteByte('\n')
	}
	return b.String()
}

func (p parsed) find(kind Kind, field string) []Segment {
	var out []Segment
	for _, s := range p.segs {
		if (kind == "" || s.Kind == kind) && (field == "" || s.Field == field) {
			out = append(out, s)
		}
	}
	return out
}

func (p parsed) has(kind Kind, field, text string) bool {
	for _, s := range p.find(kind, field) {
		if strings.Contains(s.Text, text) {
			return true
		}
	}
	return false
}

func (p parsed) hasReason(code string) bool {
	for _, r := range p.res.Reasons {
		if r.Code == code {
			return true
		}
	}
	return false
}

func testLimits() Limits {
	l := DefaultLimits()
	l.MaxInputBytes = 64 << 20
	l.MaxExtractedBytes = 64 << 20
	return l
}

func parseBytes(t testing.TB, name string, data []byte) parsed {
	t.Helper()
	return parseWith(t, name, data, testLimits(), Options{})
}

func parseWith(t testing.TB, name string, data []byte, lim Limits, opts Options) parsed {
	t.Helper()
	var p parsed
	res, err := ParseWith(context.Background(), name, bytes.NewReader(data), lim, opts, func(s Segment) error {
		p.segs = append(p.segs, s)
		return nil
	})
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	p.res = res
	checkInvariants(t, p, lim)
	return p
}

// checkInvariants holds for every parse: the budget is respected and a clean
// result is never reported with a reason that says content was dropped.
func checkInvariants(t testing.TB, p parsed, lim Limits) {
	t.Helper()
	var total int64
	for _, s := range p.segs {
		total += int64(len(s.Text))
		if len(s.Text) > lim.MaxSegmentBytes {
			t.Fatalf("segment of %d bytes exceeds MaxSegmentBytes", len(s.Text))
		}
	}
	if total > lim.MaxExtractedBytes {
		t.Fatalf("emitted %d bytes over the %d budget", total, lim.MaxExtractedBytes)
	}
	if total != p.res.ExtractedBytes || int64(len(p.segs)) != p.res.Segments {
		t.Fatalf("result counters disagree: %d/%d vs %d/%d", total, len(p.segs), p.res.ExtractedBytes, p.res.Segments)
	}
	if p.res.Status == StatusComplete {
		for _, r := range p.res.Reasons {
			switch r.Code {
			case "unlisted_sheet":
			default:
				t.Fatalf("complete result carries reason %q", r.Code)
			}
		}
	}
}

type file struct {
	name string
	data string
}

func zipOf(t testing.TB, files ...file) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		w, err := zw.Create(f.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(f.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func gzipOf(t testing.TB, name string, data []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Name = name
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	zw.Close()
	return buf.Bytes()
}

func tarOf(t testing.TB, files ...file) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Size: int64(len(f.data)), Mode: 0o600, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(f.data))
	}
	tw.Close()
	return buf.Bytes()
}

const (
	nsW = `xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"`
	nsR = `xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"`
)

func docxOf(t testing.TB, body string, extra ...file) []byte {
	files := []file{
		{"[Content_Types].xml", `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>`},
		{"word/document.xml", `<?xml version="1.0"?><w:document ` + nsW + `><w:body>` + body + `</w:body></w:document>`},
		{"docProps/core.xml", `<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Ada Example</dc:creator><cp:lastModifiedBy>Bob Sample</cp:lastModifiedBy><dc:title>Quarterly plan</dc:title></cp:coreProperties>`},
	}
	return zipOf(t, append(files, extra...)...)
}

func para(s string) string { return `<w:p><w:r><w:t xml:space="preserve">` + s + `</w:t></w:r></w:p>` }

func xlsxOf(t testing.TB, sheets map[string]string, order []string, hidden map[string]bool, shared []string, styles string) []byte {
	var wb, rels strings.Builder
	wb.WriteString(`<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" ` + nsR + `><sheets>`)
	rels.WriteString(`<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)
	files := []file{{"[Content_Types].xml", `<Types/>`}}
	for i, n := range order {
		state := ""
		if hidden[n] {
			state = ` state="hidden"`
		}
		fmt.Fprintf(&wb, `<sheet name="%s" sheetId="%d"%s r:id="rId%d"/>`, n, i+1, state, i+1)
		fmt.Fprintf(&rels, `<Relationship Id="rId%d" Type="worksheet" Target="worksheets/sheet%d.xml"/>`, i+1, i+1)
		files = append(files, file{fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1),
			`<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>` + sheets[n] + `</sheetData></worksheet>`})
	}
	wb.WriteString(`</sheets></workbook>`)
	rels.WriteString(`</Relationships>`)
	files = append(files, file{"xl/workbook.xml", wb.String()}, file{"xl/_rels/workbook.xml.rels", rels.String()})
	if shared != nil {
		var ss strings.Builder
		ss.WriteString(`<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">`)
		for _, s := range shared {
			ss.WriteString("<si><t>" + s + "</t></si>")
		}
		ss.WriteString("</sst>")
		files = append(files, file{"xl/sharedStrings.xml", ss.String()})
	}
	if styles != "" {
		files = append(files, file{"xl/styles.xml", styles})
	}
	return zipOf(t, files...)
}

// pdfOf builds a PDF whose pages hold the given text lines. Compress
// switches the content streams to Flate.
func pdfOf(pages [][]string, compress bool, extra ...string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	objs := []string{}
	add := func(s string) int { objs = append(objs, s); return len(objs) }
	add("<< /Type /Catalog /Pages 2 0 R >>")
	add("") // pages, patched below
	font := add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	var kids []string
	for _, lines := range pages {
		var cs strings.Builder
		cs.WriteString("BT /F1 12 Tf 72 720 Td 14 TL\n")
		for _, l := range lines {
			esc := strings.NewReplacer(`\`, `\\`, `(`, `\(`, `)`, `\)`).Replace(l)
			cs.WriteString("(" + esc + ") Tj T*\n")
		}
		cs.WriteString("ET")
		stream := cs.String()
		filter := ""
		if compress {
			var zb bytes.Buffer
			zw := zlib.NewWriter(&zb)
			zw.Write([]byte(stream))
			zw.Close()
			stream, filter = zb.String(), "/Filter /FlateDecode "
		}
		c := add(fmt.Sprintf("<< %s/Length %d >>\nstream\n%s\nendstream", filter, len(stream), stream))
		p := add(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 %d 0 R >> >> /Contents %d 0 R >>", font, c))
		kids = append(kids, fmt.Sprintf("%d 0 R", p))
	}
	objs[1] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(kids))
	for _, e := range extra {
		add(e)
	}
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	x := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, o := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, x)
	return b.Bytes()
}
