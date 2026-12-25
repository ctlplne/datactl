package parse

import (
	"strings"
	"testing"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	"golang.org/x/text/encoding/unicode"
)

func enc(t *testing.T, e encoding.Encoding, s string) []byte {
	t.Helper()
	out, err := e.NewEncoder().Bytes([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCharsets(t *testing.T) {
	jp := "お名前は山田太郎です。住所は東京都新宿区です。ありがとうございます。"
	zhS := "我们的公司在这里，他说这个是不对的，你可以来看看。我是一个人。"
	zhT := "我們的公司在這裡，他說這個是不對的，你可以來看看。我是一個人。"
	ko := "안녕하세요. 저는 홍길동입니다. 서울에 살고 있습니다."
	ru := "Привет, меня зовут Иван Петров. Я живу в Москве и работаю инженером."
	fr := "Café crème, déjà vu, voilà l'été à Zürich avec Æsop."
	tests := []struct {
		name    string
		data    []byte
		charset string
		want    string
	}{
		{"utf8", []byte(fr), "utf-8", "Zürich"},
		{"utf8 bom", append([]byte{0xEF, 0xBB, 0xBF}, fr...), "utf-8", "Zürich"},
		{"utf16le bom", enc(t, unicode.UTF16(unicode.LittleEndian, unicode.UseBOM), fr), "utf-16le", "Zürich"},
		{"utf16be bom", enc(t, unicode.UTF16(unicode.BigEndian, unicode.UseBOM), fr), "utf-16be", "Zürich"},
		{"utf16le no bom", enc(t, unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM), fr), "utf-16le", "Zürich"},
		{"utf16be no bom", enc(t, unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM), fr), "utf-16be", "Zürich"},
		{"windows1252", enc(t, charmap.Windows1252, fr+" “quoted” €5"), "windows-1252", "“quoted” €5"},
		{"shift_jis", enc(t, japanese.ShiftJIS, jp), "shift_jis", jp},
		{"euc-jp", enc(t, japanese.EUCJP, jp), "euc-jp", jp},
		{"gb18030", enc(t, simplifiedchinese.GB18030, zhS), "gb18030", zhS},
		{"big5", enc(t, traditionalchinese.Big5, zhT), "big5", zhT},
		{"euc-kr", enc(t, korean.EUCKR, ko), "euc-kr", ko},
		{"koi8-r", enc(t, charmap.KOI8R, ru), "koi8-r", ru},
		{"windows-1251", enc(t, charmap.Windows1251, ru), "windows-1251", ru},
		{"iso-8859-2 declared", append([]byte(`<html><head><meta charset="iso-8859-2"></head><body>`), append(enc(t, charmap.ISO8859_2, "Zażółć gęślą jaźń"), []byte("</body></html>")...)...), "iso-8859-2", "Zażółć gęślą jaźń"},
		{"iso-8859-15 declared", append([]byte(`<?xml version="1.0" encoding="ISO-8859-15"?><a>`), append(enc(t, charmap.ISO8859_15, "Preis 5€ naïve"), []byte("</a>")...)...), "iso-8859-15", "Preis 5€ naïve"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := parseBytes(t, "sample.txt", tc.data)
			if got := p.res.Properties["charset"]; got != tc.charset {
				t.Errorf("charset %q, want %q (status %s)", got, tc.charset, p.res.Status)
			}
			if !strings.Contains(p.text(), tc.want) {
				t.Errorf("text %q does not contain %q", p.text(), tc.want)
			}
			if p.res.Status != StatusComplete {
				t.Errorf("status %s reasons %v", p.res.Status, p.res.Reasons)
			}
		})
	}
}

func TestInvalidUTF8DegradesToPartial(t *testing.T) {
	data := []byte("hello world, this is mostly text \xff\xfe and more text follows here for a while ok")
	p := parseBytes(t, "x.txt", data)
	if p.res.Status != StatusPartial && p.res.Status != StatusComplete {
		t.Fatalf("status %s", p.res.Status)
	}
	if p.res.Status == StatusComplete {
		// decoded as a legacy charset without loss is acceptable; otherwise it must be partial
		if strings.Contains(p.text(), "�") {
			t.Fatal("replacement characters in a complete result")
		}
	}
	data = []byte(strings.Repeat("Καλημέρα κόσμε, καλή σας μέρα\n", 10) + "\xff\xfe broken\n")
	p = parseBytes(t, "x.txt", data)
	if p.res.Status != StatusPartial || !p.hasReason("undecodable_bytes") {
		t.Fatalf("want partial with undecodable_bytes, got %s %v", p.res.Status, p.res.Reasons)
	}
}

func TestTextFormats(t *testing.T) {
	type check struct {
		kind  Kind
		field string
		text  string
	}
	tests := []struct {
		name   string
		file   string
		data   string
		media  string
		checks []check
	}{
		{"plain", "notes.txt", "Meeting notes\nCall Alice at 555-0100\n", "text/plain", []check{{KindText, "", "Alice"}}},
		{"markdown", "README.md", "# Title\n\nSome *text* here.\n", "text/markdown", []check{{KindText, "", "Some *text*"}}},
		{"log", "app.log", "2024-01-01 INFO user=bob@example.com logged in\n", "text/plain", []check{{KindText, "", "bob@example.com"}}},
		{"csv comma", "people.csv", "Name,Email,Age\nAda,ada@example.com,36\nBob,bob@example.com,41\n", "text/csv",
			[]check{{KindHeader, "email", "Email"}, {KindCell, "email", "ada@example.com"}, {KindCell, "age", "41"}}},
		{"csv semicolon", "p.csv", "name;city\nAda;Paris\nBob;Rome\n", "text/csv", []check{{KindCell, "city", "Rome"}}},
		{"csv pipe", "p.txt", "id|first|last\n1|Ada|Lovelace\n2|Bob|Marley\n3|Cy|Young\n", "text/csv", []check{{KindCell, "last", "Marley"}}},
		{"tsv", "p.tsv", "id\tname\n1\tAda\n2\tBob\n", "text/tab-separated-values", []check{{KindCell, "name", "Bob"}}},
		{"csv quoted newline", "q.csv", "id,note\n1,\"line one\nline two, with comma\"\n2,plain\n", "text/csv", []check{{KindCell, "note", "line two, with comma"}}},
		{"csv camel header", "q.csv", "firstName,Home Address\nAda,1 Main St\nBob,2 Side St\n", "text/csv", []check{{KindCell, "first_name", "Ada"}, {KindCell, "home_address", "2 Side St"}}},
		{"json", "d.json", `{"customer":{"name":"Ada","address":{"city":"Paris"},"tags":["a","b"]},"n":12}`, "application/json",
			[]check{{KindField, "customer.address.city", "Paris"}, {KindField, "customer.tags", "b"}, {KindField, "n", "12"}}},
		{"json array of records", "d.json", `[{"id":1,"email":"a@example.com"},{"id":2,"email":"b@example.com"}]`, "application/json",
			[]check{{KindField, "email", "b@example.com"}}},
		{"ndjson", "d.ndjson", "{\"user\":{\"id\":1}}\n{\"user\":{\"id\":2}}\n", "application/x-ndjson", []check{{KindField, "user.id", "2"}}},
		{"xml", "d.xml", `<?xml version="1.0"?><root><person id="7"><name>Ada</name><phoneNumber>555-0100</phoneNumber></person></root>`, "application/xml",
			[]check{{KindField, "root.person.name", "Ada"}, {KindField, "root.person.phone_number", "555-0100"}, {KindField, "root.person.@id", "7"}}},
		{"html", "p.html", `<html><head><title>Hi</title><style>p{color:red}</style></head><body><p>Hello <b>world</b></p><a href="mailto:ada@example.com">mail</a><a href="https://example.com/x">link</a><input name="x" value="secret-value"><script>var k="abc";</script></body></html>`, "text/html",
			[]check{{KindText, "", "Hello"}, {KindField, "a.@href", "mailto:ada@example.com"}, {KindField, "input.@value", "secret-value"}, {KindCode, "", "var k"}, {KindCode, "", "color:red"}}},
		{"yaml", "c.yaml", "db:\n  host: localhost\n  password: hunter2\nusers:\n  - name: ada\n  - name: bob\n", "application/yaml",
			[]check{{KindField, "db.password", "hunter2"}, {KindField, "users.name", "bob"}}},
		{"toml", "c.toml", "title = \"x\"\n[server]\nhost = \"10.0.0.1\"\n[[users]]\nname = \"ada\" # comment\n", "application/toml",
			[]check{{KindField, "server.host", "10.0.0.1"}, {KindField, "users.name", "ada"}}},
		{"ini", "c.ini", "[database]\nuser = admin\npass = s3cret\n", "text/x-ini", []check{{KindField, "database.pass", "s3cret"}}},
		{"env", ".env", "API_KEY=abc123\nexport DB_URL=\"postgres://x\"\n", "text/x-env", []check{{KindField, "api_key", "abc123"}, {KindField, "db_url", "postgres://x"}}},
		{"properties", "a.properties", "db.url=jdbc:x\ndb.user=root\n", "text/x-java-properties", []check{{KindField, "db.url", "jdbc:x"}}},
		{"rtf", "d.rtf", `{\rtf1\ansi{\fonttbl{\f0 Arial;}}{\info{\author Ada Example}}\f0 Hello \b world\b0\par Caf\'e9 ` + "\\" + `u8364? done}`, "text/rtf",
			[]check{{KindText, "", "Hello world"}, {KindText, "", "Café"}, {KindText, "", "€"}, {KindMetadata, "author", "Ada Example"}}},
		{"go code", "main.go", "package main\n\nfunc main() {}\n", "text/x-go", []check{{KindCode, "", "func main"}}},
		{"python shebang", "script", "#!/usr/bin/env python3\nprint('hi')\n", "text/x-script", []check{{KindCode, "", "print"}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := parseBytes(t, tc.file, []byte(tc.data))
			if p.res.MediaType != tc.media {
				t.Errorf("media %q, want %q", p.res.MediaType, tc.media)
			}
			if p.res.Status != StatusComplete {
				t.Errorf("status %s %v", p.res.Status, p.res.Reasons)
			}
			for _, c := range tc.checks {
				if !p.has(c.kind, c.field, c.text) {
					t.Errorf("missing %s %q containing %q in %+v", c.kind, c.field, c.text, p.segs)
				}
			}
		})
	}
}

func TestCSVRowsAndRecords(t *testing.T) {
	p := parseBytes(t, "a.csv", []byte("name,ssn\nAda,111\nBob,222\n"))
	cells := p.find(KindCell, "")
	if len(cells) != 4 {
		t.Fatalf("cells %d", len(cells))
	}
	if cells[0].Loc.Row != 1 || cells[2].Loc.Row != 2 {
		t.Errorf("rows %d %d", cells[0].Loc.Row, cells[2].Loc.Row)
	}
	if cells[0].Record == 0 || cells[0].Record != cells[1].Record || cells[1].Record == cells[2].Record {
		t.Errorf("records %d %d %d", cells[0].Record, cells[1].Record, cells[2].Record)
	}
	// without a header the first row is data
	p = parseBytes(t, "b.csv", []byte("1,2,3\n4,5,6\n"))
	if !p.has(KindCell, "column_1", "1") || len(p.find(KindHeader, "")) != 0 {
		t.Errorf("headerless csv: %+v", p.segs)
	}
}

func TestMisleadingExtensions(t *testing.T) {
	zipBytes := zipOf(t, file{"a.txt", "hello from inside"})
	tests := []struct {
		name  string
		file  string
		data  []byte
		media string
		text  string
	}{
		{"txt that is zip", "report.txt", zipBytes, "application/zip", "hello from inside"},
		{"csv that is xlsx", "data.csv", xlsxOf(t, map[string]string{"S": `<row r="1"><c r="A1" t="inlineStr"><is><t>x</t></is></c></row>`}, []string{"S"}, nil, nil, ""), mediaXLSX, "x"},
		{"jpg that is pdf", "photo.jpg", pdfOf([][]string{{"Hello PDF"}}, false), "application/pdf", "Hello PDF"},
		{"pdf that is text", "doc.pdf", []byte("just some plain text, not a pdf at all\n"), "text/plain", "plain text"},
		{"json that is csv", "x.json", []byte("a,b,c\n1,2,3\n4,5,6\n"), "text/csv", "5"},
		{"docx named zip", "x.zip", docxOf(t, para("Docx body")), mediaDOCX, "Docx body"},
		{"gz named txt", "x.txt", gzipOf(t, "n", []byte("zipped words")), "application/gzip", "zipped words"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := parseBytes(t, tc.file, tc.data)
			if p.res.MediaType != tc.media {
				t.Errorf("media %q, want %q", p.res.MediaType, tc.media)
			}
			if !strings.Contains(p.text(), tc.text) {
				t.Errorf("text %q missing %q (status %s %v)", p.text(), tc.text, p.res.Status, p.res.Reasons)
			}
		})
	}
}

func TestEmptyAndBinary(t *testing.T) {
	if p := parseBytes(t, "e.txt", nil); p.res.Status != StatusEmpty {
		t.Errorf("empty status %s", p.res.Status)
	}
	if p := parseBytes(t, "e.txt", []byte("   \n\n  ")); p.res.Status != StatusEmpty {
		t.Errorf("blank status %s", p.res.Status)
	}
	p := parseBytes(t, "x.bin", []byte("\x00\x01\x02\x03\x04random\x00\xff\xfe binary"))
	if p.res.Status != StatusUnsupported || !p.hasReason("unrecognised_format") {
		t.Errorf("binary status %s %v", p.res.Status, p.res.Reasons)
	}
}
