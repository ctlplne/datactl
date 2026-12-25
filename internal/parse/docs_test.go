package parse

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

func vbaRaw(data []byte) []byte {
	out := []byte{1}
	for len(data) > 0 {
		n := min(len(data), 4096)
		chunk := make([]byte, 4096)
		copy(chunk, data[:n])
		data = data[n:]
		out = binary.LittleEndian.AppendUint16(out, 0x3000|0xFFF)
		out = append(out, chunk...)
	}
	return out
}

func rec(id uint16, val []byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, id)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(val)))
	return append(b, val...)
}

func vbaProject(module, source string, prefix string) []byte {
	var dir []byte
	dir = append(dir, rec(0x0003, []byte{0xE4, 0x04})...)
	dir = append(dir, rec(0x0019, []byte(module))...)
	dir = append(dir, rec(0x001A, []byte(module))...)
	dir = append(dir, rec(0x0031, binary.LittleEndian.AppendUint32(nil, 10))...)
	dir = append(dir, rec(0x002B, nil)...)
	mod := append(make([]byte, 10), vbaRaw([]byte(source))...)
	return cfbOf(map[string][]byte{prefix + "VBA/dir": vbaRaw(dir), prefix + "VBA/" + module: mod, prefix + "VBA/_VBA_PROJECT": {0xCC, 0x61}})
}

func TestDOCX(t *testing.T) {
	body := para("First paragraph with Alice") +
		`<w:p><w:ins w:id="1" w:author="Carol Tracker" w:date="2024-01-01T00:00:00Z"><w:r><w:t>inserted text</w:t></w:r></w:ins><w:del w:id="2" w:author="Carol Tracker"><w:r><w:delText>deleted secret</w:delText></w:r></w:del></w:p>` +
		`<w:tbl><w:tr><w:tc>` + para("cell one") + `</w:tc><w:tc>` + para("cell two") + `</w:tc></w:tr></w:tbl>`
	data := docxOf(t, body,
		file{"word/header1.xml", `<w:hdr ` + nsW + `>` + para("Header text") + `</w:hdr>`},
		file{"word/footer1.xml", `<w:ftr ` + nsW + `>` + para("Footer text") + `</w:ftr>`},
		file{"word/footnotes.xml", `<w:footnotes ` + nsW + `><w:footnote>` + para("Footnote text") + `</w:footnote></w:footnotes>`},
		file{"word/comments.xml", `<w:comments ` + nsW + `><w:comment w:id="0" w:author="Dave Reviewer">` + para("Comment text") + `</w:comment></w:comments>`},
		file{"docProps/custom.xml", `<Properties xmlns:vt="x"><property name="Employee ID"><vt:lpwstr>E-1234</vt:lpwstr></property></Properties>`},
		file{"word/vbaProject.bin", string(vbaProject("Module1", "Sub Hello()\r\n  Dim pw As String\r\n  pw = \"macro-secret\"\r\nEnd Sub", ""))},
	)
	p := parseBytes(t, "plan.docx", data)
	if !strings.HasPrefix(p.res.MediaType, "application/vnd.") || p.res.Properties["has_macros"] != "true" {
		t.Errorf("media %q props %v", p.res.MediaType, p.res.Properties)
	}
	for _, want := range []struct {
		part, text string
	}{
		{"body", "First paragraph with Alice"}, {"body", "inserted text"}, {"body (tracked deletions)", "deleted secret"},
		{"header", "Header text"}, {"footer", "Footer text"}, {"footnotes", "Footnote text"}, {"comments", "Comment text"},
		{"body", "cell two"},
	} {
		found := false
		for _, s := range p.segs {
			if s.Loc.Part == want.part && strings.Contains(s.Text, want.text) {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %q in part %q", want.text, want.part)
		}
	}
	for _, m := range []struct{ field, text string }{{"creator", "Ada Example"}, {"last_modified_by", "Bob Sample"}, {"title", "Quarterly plan"},
		{"custom.employee_id", "E-1234"}, {"comment_author", "Dave Reviewer"}, {"tracked_change_author", "Carol Tracker"}} {
		if !p.has(KindMetadata, m.field, m.text) {
			t.Errorf("missing metadata %s=%s", m.field, m.text)
		}
	}
	if !p.has(KindCode, "macro", "macro-secret") {
		t.Errorf("macro text not extracted: %+v", p.find(KindCode, ""))
	}
	for k, v := range p.res.Properties {
		if strings.Contains(v, "Ada") || strings.Contains(v, "Bob") || strings.Contains(k, "author") {
			t.Errorf("personal data in Properties: %s=%s", k, v)
		}
	}
}

func TestXLSX(t *testing.T) {
	styles := `<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><numFmts count="2"><numFmt numFmtId="164" formatCode="yyyy-mm-dd hh:mm"/><numFmt numFmtId="165" formatCode="&quot;$&quot;#,##0.00"/></numFmts><cellXfs count="5"><xf numFmtId="0"/><xf numFmtId="14"/><xf numFmtId="164"/><xf numFmtId="165"/><xf numFmtId="10"/></cellXfs></styleSheet>`
	sheet1 := `<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c><c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>4</v></c></row>` +
		`<row r="2"><c r="A2" t="s"><v>5</v></c><c r="B2" s="1"><v>45292</v></c><c r="C2" s="2"><v>45292.5625</v></c><c r="D2" s="3"><v>1234.5</v></c><c r="E2" s="4"><v>0.256</v></c></row>` +
		`<row r="3"><c r="A3" t="inlineStr"><is><t>Bob Hidden</t></is></c><c r="D3"><v>0.1</v></c></row>`
	sheet2 := `<row r="1"><c r="A1" t="inlineStr"><is><t>secret sheet value</t></is></c></row>`
	data := xlsxOf(t, map[string]string{"People": sheet1, "Hidden": sheet2}, []string{"People", "Hidden"}, map[string]bool{"Hidden": true},
		[]string{"Full Name", "Joined", "Login Time", "Salary", "Rate", "Ada Lovelace"}, styles)
	p := parseBytes(t, "x.xlsx", data)
	checks := []struct {
		kind        Kind
		field, text string
	}{
		{KindHeader, "full_name", "Full Name"}, {KindCell, "full_name", "Ada Lovelace"}, {KindCell, "joined", "1/1/2024"},
		{KindCell, "login_time", "2024-01-01 13:30"}, {KindCell, "salary", "$1,234.50"}, {KindCell, "rate", "25.60%"},
		{KindCell, "full_name", "Bob Hidden"}, {KindCell, "column_a", "secret sheet value"},
	}
	for _, c := range checks {
		if !p.has(c.kind, c.field, c.text) {
			t.Errorf("missing %s %s=%q in %+v", c.kind, c.field, c.text, p.segs)
		}
	}
	if p.res.Properties["hidden_sheets"] != "1" {
		t.Errorf("hidden_sheets %v", p.res.Properties)
	}
	var row1 []Segment
	for _, s := range p.find(KindCell, "") {
		if s.Loc.Part == "sheet People" && s.Loc.Row == 1 {
			row1 = append(row1, s)
		}
	}
	if len(row1) != 5 || row1[0].Record != row1[4].Record {
		t.Errorf("row 1 cells %d", len(row1))
	}
}

func TestNumberFormats(t *testing.T) {
	tests := []struct {
		v    float64
		code string
		want string
	}{
		{1234567.891, "#,##0.00", "1,234,567.89"}, {0.5, "0%", "50%"}, {5, "0.00", "5.00"}, {45292, "yyyy-mm-dd", "2024-01-01"},
		{45292.75, "h:mm AM/PM", "6:00 PM"}, {45292, "dddd, mmmm d, yyyy", "Monday, January 1, 2024"}, {-5.5, "0.0", "-5.5"},
		{3, "General", "3"}, {0.1 + 0.2, "General", "0.3"}, {1500, `#,##0" units"`, "1,500 units"}, {45292.5, "mm/dd/yy hh:mm:ss", "01/01/24 12:00:00"},
		{1234, "0.0,", "1.2"}, {-3, "0;(0)", "(3)"}, {0.00123, "0.00%", "0.12%"}, {7, "00000", "00007"}, {2.5, "#.##", "2.5"},
	}
	for _, tc := range tests {
		if got := formatExcel(tc.v, tc.code, false); got != tc.want {
			t.Errorf("formatExcel(%v, %q) = %q, want %q", tc.v, tc.code, got, tc.want)
		}
	}
}

func TestPPTX(t *testing.T) {
	ns := `xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"`
	data := zipOf(t,
		file{"[Content_Types].xml", `<Types/>`},
		file{"ppt/presentation.xml", `<p:presentation ` + ns + `/>`},
		file{"ppt/slides/slide1.xml", `<p:sld ` + ns + `><a:p><a:r><a:t>Slide one title</a:t></a:r></a:p></p:sld>`},
		file{"ppt/slides/slide2.xml", `<p:sld ` + ns + `><a:p><a:r><a:t>Second slide Alice</a:t></a:r></a:p></p:sld>`},
		file{"ppt/notesSlides/notesSlide2.xml", `<p:notes ` + ns + `><a:p><a:r><a:t>Speaker notes secret</a:t></a:r></a:p></p:notes>`},
		file{"ppt/comments/comment1.xml", `<p:cmLst ` + ns + `><p:cm authorId="0"><p:text>Please review</p:text></p:cm></p:cmLst>`},
		file{"ppt/commentAuthors.xml", `<p:cmAuthorLst ` + ns + `><p:cmAuthor id="0" name="Eve Commenter" initials="EC"/></p:cmAuthorLst>`},
	)
	p := parseBytes(t, "deck.pptx", data)
	for _, c := range []struct{ part, text string }{{"slide 1", "Slide one title"}, {"slide 2", "Second slide Alice"}, {"slide 2 notes", "Speaker notes secret"}, {"comments", "Please review"}} {
		ok := false
		for _, s := range p.segs {
			ok = ok || (s.Loc.Part == c.part && strings.Contains(s.Text, c.text))
		}
		if !ok {
			t.Errorf("missing %q in %q", c.text, c.part)
		}
	}
	if !p.has(KindMetadata, "comment_author", "Eve Commenter") {
		t.Error("missing comment author")
	}
}

func odfZip(t *testing.T, mime, content string, extra ...file) []byte {
	files := []file{{"mimetype", mime}, {"content.xml", content}, {"META-INF/manifest.xml", `<manifest/>`},
		{"meta.xml", `<office:document-meta xmlns:office="o" xmlns:dc="d" xmlns:meta="m"><office:meta><dc:creator>Odf Author</dc:creator><meta:user-defined meta:name="Badge">B-77</meta:user-defined></office:meta></office:document-meta>`}}
	return zipOf(t, append(files, extra...)...)
}

const odfNS = `xmlns:office="urn:o" xmlns:text="urn:t" xmlns:table="urn:tb" xmlns:draw="urn:d" xmlns:dc="urn:dc" xmlns:presentation="urn:p"`

func TestODF(t *testing.T) {
	t.Run("odt", func(t *testing.T) {
		c := `<office:document-content ` + odfNS + `><office:body><office:text><text:p>Hello <text:span>Ada</text:span><text:s text:c="2"/>there</text:p><text:p>Second<text:line-break/>line</text:p>` +
			`<text:p><office:annotation><dc:creator>Frank</dc:creator><text:p>annotation words</text:p></office:annotation>after</text:p>` +
			`<text:tracked-changes><text:changed-region><text:deletion><office:change-info><dc:creator>Gina</dc:creator></office:change-info><text:p>removed words</text:p></text:deletion></text:changed-region></text:tracked-changes></office:text></office:body></office:document-content>`
		p := parseBytes(t, "x.odt", odfZip(t, "application/vnd.oasis.opendocument.text", c))
		if p.res.MediaType != "application/vnd.oasis.opendocument.text" {
			t.Errorf("media %s", p.res.MediaType)
		}
		for _, w := range []string{"Hello Ada  there", "Second\nline", "annotation words", "removed words"} {
			if !strings.Contains(p.text(), w) {
				t.Errorf("missing %q in %q", w, p.text())
			}
		}
		for _, m := range []struct{ f, v string }{{"creator", "Odf Author"}, {"custom.badge", "B-77"}, {"comment_author", "Frank"}, {"tracked_change_author", "Gina"}} {
			if !p.has(KindMetadata, m.f, m.v) {
				t.Errorf("missing metadata %s", m.f)
			}
		}
	})
	t.Run("ods", func(t *testing.T) {
		c := `<office:document-content ` + odfNS + `><office:body><office:spreadsheet>` +
			`<table:table table:name="Staff"><table:table-row><table:table-cell office:value-type="string"><text:p>Name</text:p></table:table-cell><table:table-cell office:value-type="string"><text:p>Pay</text:p></table:table-cell></table:table-row>` +
			`<table:table-row><table:table-cell><text:p>Ada</text:p></table:table-cell><table:table-cell office:value-type="float" office:value="1500"><text:p>$1,500.00</text:p></table:table-cell></table:table-row>` +
			`<table:table-row table:number-rows-repeated="1000000"><table:table-cell table:number-columns-repeated="16000"/></table:table-row></table:table>` +
			`<table:table table:name="Old" table:display="false"><table:table-row><table:table-cell><text:p>hidden cell</text:p></table:table-cell></table:table-row></table:table>` +
			`</office:spreadsheet></office:body></office:document-content>`
		p := parseBytes(t, "x.ods", odfZip(t, "application/vnd.oasis.opendocument.spreadsheet", c))
		if !p.has(KindCell, "pay", "$1,500.00") || !p.has(KindHeader, "name", "Name") || !p.has(KindCell, "column_a", "hidden cell") {
			t.Errorf("ods cells: %+v", p.segs)
		}
		if p.res.Properties["hidden_sheets"] != "1" {
			t.Errorf("props %v", p.res.Properties)
		}
	})
	t.Run("odp", func(t *testing.T) {
		c := `<office:document-content ` + odfNS + `><office:body><office:presentation><draw:page draw:name="a"><text:p>Slide A text</text:p><presentation:notes><text:p>Notes A</text:p></presentation:notes></draw:page><draw:page draw:name="b"><text:p>Slide B text</text:p></draw:page></office:presentation></office:body></office:document-content>`
		p := parseBytes(t, "x.odp", odfZip(t, "application/vnd.oasis.opendocument.presentation", c))
		ok := map[string]bool{}
		for _, s := range p.segs {
			ok[s.Loc.Part+"|"+strings.TrimSpace(s.Text)] = true
		}
		for _, k := range []string{"slide 1|Slide A text", "slide 1 notes|Notes A", "slide 2|Slide B text"} {
			if !ok[k] {
				t.Errorf("missing %s in %v", k, ok)
			}
		}
	})
	t.Run("encrypted", func(t *testing.T) {
		d := zipOf(t, file{"mimetype", "application/vnd.oasis.opendocument.text"}, file{"content.xml", "<x/>"}, file{"META-INF/manifest.xml", `<manifest><file-entry><encryption-data/></file-entry></manifest>`})
		if p := parseBytes(t, "e.odt", d); p.res.Status != StatusEncrypted {
			t.Errorf("status %s", p.res.Status)
		}
	})
}

func TestOLE(t *testing.T) {
	t.Run("encrypted office", func(t *testing.T) {
		d := cfbOf(map[string][]byte{"EncryptionInfo": {4, 0, 4, 0}, "EncryptedPackage": bytes.Repeat([]byte{7}, 5000)})
		p := parseBytes(t, "x.xlsx", d)
		if p.res.Status != StatusEncrypted {
			t.Errorf("status %s %v", p.res.Status, p.res.Reasons)
		}
	})
	t.Run("legacy doc is never clean", func(t *testing.T) {
		summary := make([]byte, 0)
		// minimal property set with author (id 4) as VT_LPSTR
		str := []byte("Legacy Author\x00")
		set := binary.LittleEndian.AppendUint32(nil, 0)
		set = binary.LittleEndian.AppendUint32(set, 1)
		set = binary.LittleEndian.AppendUint32(set, 4)
		set = binary.LittleEndian.AppendUint32(set, 16)
		set = binary.LittleEndian.AppendUint16(set, 0x1E)
		set = binary.LittleEndian.AppendUint16(set, 0)
		set = binary.LittleEndian.AppendUint32(set, uint32(len(str)))
		set = append(set, str...)
		summary = append(summary, 0xFE, 0xFF, 0, 0)
		summary = append(summary, make([]byte, 4+16)...)
		summary = binary.LittleEndian.AppendUint32(summary, 1)
		summary = append(summary, make([]byte, 16)...)
		summary = binary.LittleEndian.AppendUint32(summary, 48)
		summary = append(summary, set...)
		d := cfbOf(map[string][]byte{"WordDocument": bytes.Repeat([]byte{1}, 6000), "\x05SummaryInformation": summary})
		p := parseBytes(t, "old.doc", d)
		if p.res.Status != StatusUnsupported || !p.hasReason("legacy_office") {
			t.Errorf("status %s %v", p.res.Status, p.res.Reasons)
		}
		if !p.has(KindMetadata, "author", "Legacy Author") {
			t.Errorf("author metadata missing: %+v", p.segs)
		}
	})
	t.Run("macros in legacy file", func(t *testing.T) {
		streams := map[string][]byte{"Workbook": bytes.Repeat([]byte{1}, 5000)}
		for k, v := range cfbToStreams(vbaProject("ThisWorkbook", "Sub Auto_Open()\r\n x = 1\r\nEnd Sub", "")) {
			streams["_VBA_PROJECT_CUR/"+k] = v
		}
		p := parseBytes(t, "old.xls", cfbOf(streams))
		if p.res.Properties["has_macros"] != "true" || !p.has(KindCode, "macro", "Auto_Open") {
			t.Errorf("props %v segs %+v", p.res.Properties, p.segs)
		}
	})
	t.Run("msg", func(t *testing.T) {
		u := func(s string) []byte {
			var b []byte
			for _, c := range s {
				b = binary.LittleEndian.AppendUint16(b, uint16(c))
			}
			return b
		}
		d := cfbOf(map[string][]byte{
			"__properties_version1.0":                            make([]byte, 32),
			"__substg1.0_0037001F":                               u("Quarterly numbers"),
			"__substg1.0_0C1A001F":                               u("Sender Person"),
			"__substg1.0_1000001F":                               u("Body text of the message"),
			"__recip_version1.0_#00000000/__substg1.0_3001001F":  u("Recipient Name"),
			"__attach_version1.0_#00000000/__substg1.0_3707001F": u("note.txt"),
			"__attach_version1.0_#00000000/__substg1.0_37010102": []byte("attached file content here"),
		})
		p := parseBytes(t, "m.msg", d)
		if p.res.MediaType != "application/vnd.ms-outlook" || !p.has(KindMetadata, "subject", "Quarterly numbers") || !p.has(KindMetadata, "recipient", "Recipient Name") ||
			!p.has(KindText, "", "Body text") || !p.has(KindText, "", "attached file content") {
			t.Errorf("msg: %+v", p.segs)
		}
		for _, s := range p.segs {
			if strings.Contains(s.Text, "attached file") && (len(s.Loc.Container) != 1 || s.Loc.Container[0] != "note.txt") {
				t.Errorf("container %v", s.Loc.Container)
			}
		}
	})
}

// cfbToStreams re-reads a compound file written by cfbOf.
func cfbToStreams(b []byte) map[string][]byte {
	c, err := openCFB(b)
	if err != nil {
		panic(err)
	}
	out := map[string][]byte{}
	for _, i := range c.order {
		if c.entries[i].typ == 2 {
			out[c.entries[i].path] = c.stream(i, 1<<20)
		}
	}
	return out
}

func TestPDF(t *testing.T) {
	t.Run("pages", func(t *testing.T) {
		for _, compress := range []bool{false, true} {
			p := parseBytes(t, "x.pdf", pdfOf([][]string{{"Alice Smith lives at (1) Main St", "Phone 555-0100"}, {"Second page ssn 000-00-0000"}}, compress))
			if p.res.Status != StatusComplete || p.res.Properties["pages"] != "2" {
				t.Fatalf("status %s props %v %v", p.res.Status, p.res.Properties, p.res.Reasons)
			}
			if !p.has(KindText, "", "Alice Smith lives at (1) Main St") || !p.has(KindText, "", "555-0100") {
				t.Errorf("text %q", p.text())
			}
			parts := map[string]bool{}
			for _, s := range p.segs {
				parts[s.Loc.Part] = true
			}
			if !parts["page 1"] || !parts["page 2"] {
				t.Errorf("parts %v", parts)
			}
		}
	})
	t.Run("encrypted", func(t *testing.T) {
		d := pdfOf([][]string{{"x"}}, false, "<< /Filter /Standard /V 4 /R 4 >>")
		d = bytes.Replace(d, []byte("/Root 1 0 R"), []byte("/Root 1 0 R /Encrypt 5 0 R"), 1)
		if p := parseBytes(t, "e.pdf", d); p.res.Status != StatusEncrypted {
			t.Errorf("status %s", p.res.Status)
		}
	})
	t.Run("image only page", func(t *testing.T) {
		img := "<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 1 >>\nstream\n\x00\nendstream"
		d := pdfOf([][]string{{"text page"}}, false, img)
		scan := "BT ET q 100 0 0 100 0 0 cm /Im1 Do Q"
		page := fmt.Sprintf("7 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im1 6 0 R >> >> /Contents 8 0 R >>\nendobj\n8 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n", len(scan), scan)
		d = bytes.Replace(d, []byte("/Kids [5 0 R]"), []byte("/Kids [5 0 R 7 0 R]"), 1)
		d = bytes.Replace(d, []byte("xref\n"), []byte(page+"xref\n"), 1)
		p := parseBytes(t, "scan.pdf", d)
		if p.res.Status != StatusPartial || !p.hasReason("image_only_page") {
			t.Fatalf("status %s %v", p.res.Status, p.res.Reasons)
		}
		for _, r := range p.res.Reasons {
			if r.Code == "image_only_page" && !strings.Contains(r.Where, "page 2") {
				t.Errorf("reason where %q", r.Where)
			}
		}
	})
	t.Run("tounicode and info", func(t *testing.T) {
		cmap := "/CIDInit /ProcSet findresource begin 12 dict begin begincmap 1 begincodespacerange <0000> <FFFF> endcodespacerange 2 beginbfchar <0001> <0048> <0002> <0069> endbfchar 1 beginbfrange <0003> <0005> <0041> endbfrange endcmap"
		objs := []string{
			"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /DescendantFonts [] /ToUnicode 7 0 R >>",
			fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(cmap), cmap),
			"<< /Author (Ada Example) /Title (Report) >>",
		}
		d := pdfOf([][]string{{"x"}}, false, objs...)
		d = bytes.Replace(d, []byte("/F1 3 0 R"), []byte("/F1 6 0 R"), 1)
		d = bytes.Replace(d, []byte("(x) Tj"), []byte("<000100020003000400050001> Tj"), 1)
		d = bytes.Replace(d, []byte("/Root 1 0 R"), []byte("/Root 1 0 R /Info 8 0 R"), 1)
		p := parseBytes(t, "u.pdf", d)
		if !p.has(KindText, "", "HiABCH") {
			t.Errorf("text %q reasons %v", p.text(), p.res.Reasons)
		}
		if !p.has(KindMetadata, "author", "Ada Example") {
			t.Errorf("metadata %+v", p.find(KindMetadata, ""))
		}
	})
	t.Run("form field and annotation", func(t *testing.T) {
		annot := "<< /Type /Annot /Subtype /Widget /FT /Tx /T (home_phone) /V (555-0199) /Rect [0 0 1 1] >>"
		d := pdfOf([][]string{{"form"}}, false, annot)
		d = bytes.Replace(d, []byte("/Contents 4 0 R >>"), []byte("/Contents 4 0 R /Annots [6 0 R] >>"), 1)
		p := parseBytes(t, "f.pdf", d)
		if !p.has(KindField, "home_phone", "555-0199") {
			t.Errorf("segments %+v", p.segs)
		}
	})
	t.Run("object stream", func(t *testing.T) {
		inner := "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> /Contents 4 0 R >>"
		hdr := "9 0 "
		body := hdr + inner
		stm := fmt.Sprintf("<< /Type /ObjStm /N 1 /First %d /Length %d >>\nstream\n%s\nendstream", len(hdr), len(body), body)
		d := pdfOf([][]string{{"orig"}}, false, stm)
		d = bytes.Replace(d, []byte("/Kids [5 0 R]"), []byte("/Kids [9 0 R]"), 1)
		d = bytes.Replace(d, []byte("5 0 obj\n<< /Type /Page"), []byte("14 0 obj\n<< /Type /Page"), 1)
		p := parseBytes(t, "o.pdf", d)
		if !p.has(KindText, "", "orig") {
			t.Errorf("text %q %v", p.text(), p.res.Reasons)
		}
	})
}
