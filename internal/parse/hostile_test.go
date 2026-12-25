package parse

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

func timed(t *testing.T, d time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("did not finish within %s", d)
	}
}

func TestZipBomb(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("zeros.txt")
	zero := make([]byte, 1<<20)
	for i := 0; i < 100; i++ { // 100 MiB of zeros compresses to about 100 KiB
		w.Write(zero)
	}
	zw.Close()
	timed(t, 20*time.Second, func() {
		p := parseBytes(t, "bomb.zip", buf.Bytes())
		if p.res.Status == StatusComplete || !p.hasReason("max_ratio") {
			t.Errorf("status %s %v", p.res.Status, p.res.Reasons)
		}
	})
}

func TestNestedZipBomb(t *testing.T) {
	data := zipOf(t, file{"leaf.txt", "leaf"})
	for i := 0; i < 30; i++ {
		data = zipOf(t, file{"n.zip", string(data)})
	}
	timed(t, 20*time.Second, func() {
		p := parseBytes(t, "n.zip", data)
		if p.res.Status != StatusPartial || !p.hasReason("max_depth") {
			t.Errorf("status %s %v", p.res.Status, p.res.Reasons)
		}
	})
	// fan-out: 8 copies per level over 6 levels must stop at the entry budget
	data = zipOf(t, file{"leaf.txt", "x"})
	for i := 0; i < 6; i++ {
		var files []file
		for k := 0; k < 8; k++ {
			files = append(files, file{fmt.Sprintf("c%d.zip", k), string(data)})
		}
		data = zipOf(t, files...)
	}
	lim := testLimits()
	lim.MaxEntries = 500
	p := parseWith(t, "fan.zip", data, lim, Options{})
	if p.res.Status != StatusPartial || !p.hasReason("max_entries") || p.res.Entries > 501 {
		t.Errorf("status %s entries %d %v", p.res.Status, p.res.Entries, p.res.Reasons)
	}
}

func TestCumulativeBudgetAcrossNesting(t *testing.T) {
	big := strings.Repeat("0123456789abcdef\n", 1000) // 17000 bytes
	data := zipOf(t, file{"a.txt", big}, file{"b.txt", big}, file{"c.txt", big})
	lim := testLimits()
	lim.MaxExtractedBytes = 40000
	p := parseWith(t, "x.zip", data, lim, Options{})
	if p.res.Status != StatusPartial || !p.hasReason("max_extracted_bytes") || p.res.ExtractedBytes > 40000 {
		t.Errorf("status %s extracted %d %v", p.res.Status, p.res.ExtractedBytes, p.res.Reasons)
	}
}

func TestBillionLaughs(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">`)
	prev := "lol"
	for i := 1; i <= 9; i++ {
		fmt.Fprintf(&b, `<!ENTITY lol%d "%s">`, i, strings.Repeat("&"+prev+";", 10))
		prev = fmt.Sprintf("lol%d", i)
	}
	b.WriteString(`]><lolz>&lol9;</lolz>`)
	timed(t, 5*time.Second, func() {
		p := parseBytes(t, "x.xml", []byte(b.String()))
		if p.res.Status != StatusPartial || !p.hasReason("xml_entities_not_expanded") || p.res.ExtractedBytes > 1000 {
			t.Errorf("status %s extracted %d %v", p.res.Status, p.res.ExtractedBytes, p.res.Reasons)
		}
	})
	// external entity: never fetched, never read
	p := parseBytes(t, "x.xml", []byte(`<?xml version="1.0"?><!DOCTYPE d [<!ENTITY x SYSTEM "file:///etc/hostname">]><d>&x;</d>`))
	if p.res.Status == StatusComplete {
		t.Error("external entity reported as complete")
	}
	if strings.Contains(p.text(), "/etc") {
		t.Error("entity text appeared")
	}
}

func TestDeepNesting(t *testing.T) {
	n := 10000
	tests := map[string]string{
		"x.json": strings.Repeat("[", n) + "1" + strings.Repeat("]", n),
		"y.json": strings.Repeat(`{"a":`, n) + `"deepvalue"` + strings.Repeat("}", n),
		"z.xml":  strings.Repeat("<a>", n) + "text" + strings.Repeat("</a>", n),
		"w.yaml": "k: " + strings.Repeat("[", n) + strings.Repeat("]", n),
		"v.html": strings.Repeat("<div>", n) + "html text" + strings.Repeat("</div>", n),
	}
	for name, doc := range tests {
		t.Run(name, func(t *testing.T) {
			timed(t, 10*time.Second, func() {
				p := parseBytes(t, name, []byte(doc))
				if name != "v.html" && name != "w.yaml" && p.res.Status == StatusComplete {
					t.Errorf("deep structure reported complete: %v", p.res.Reasons)
				}
			})
		})
	}
	rtf := `{\rtf1 ` + strings.Repeat("{", 5000) + `x` + strings.Repeat("}", 5000) + `}`
	p := parseBytes(t, "d.rtf", []byte(rtf))
	if p.res.Status == StatusComplete {
		t.Error("deep rtf complete")
	}
}

func TestHugeSingleLine(t *testing.T) {
	line := bytes.Repeat([]byte("abcdefgh "), 3<<20) // 27 MB, no newline
	timed(t, 20*time.Second, func() {
		p := parseBytes(t, "big.txt", line)
		if p.res.Status != StatusComplete || p.res.ExtractedBytes < int64(len(line))-int64(len(line)/100) {
			t.Errorf("status %s extracted %d", p.res.Status, p.res.ExtractedBytes)
		}
		csv := "a,b\n1," + string(line[:5<<20]) + "\n2,x\n"
		p = parseBytes(t, "big.csv", []byte(csv))
		if p.res.Status != StatusComplete {
			t.Errorf("csv status %s %v", p.res.Status, p.res.Reasons)
		}
		js := `{"k":"` + string(line[:5<<20]) + `"}`
		p = parseBytes(t, "big.json", []byte(js))
		if p.res.Status != StatusComplete {
			t.Errorf("json status %s %v", p.res.Status, p.res.Reasons)
		}
	})
}

func TestRandomBytesNeverPanic(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	prefixes := [][]byte{nil, []byte("%PDF-1.4\n"), []byte("PK\x03\x04"), []byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"), []byte("\x1f\x8b\x08"), []byte("PAR1"),
		[]byte("Obj\x01"), []byte("\x89PNG\r\n\x1a\n"), []byte("\xFF\xD8\xFF"), []byte("{\\rtf1"), []byte("7z\xBC\xAF\x27\x1C"), []byte("BZh9"), []byte("\xFD7zXZ\x00"), []byte("RIFF\x00\x00\x00\x00WAVE"), []byte("ID3\x03")}
	for i := 0; i < 300; i++ {
		b := make([]byte, rng.IntN(5000))
		for j := range b {
			b[j] = byte(rng.IntN(256))
		}
		data := append(append([]byte(nil), prefixes[i%len(prefixes)]...), b...)
		p := parseBytes(t, "r.bin", data)
		for _, r := range p.res.Reasons {
			if r.Code == "parser_panic" {
				t.Fatalf("panic on random input %d with prefix %q", i, prefixes[i%len(prefixes)])
			}
		}
	}
}

func fixtures(t testing.TB) map[string][]byte {
	styles := `<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><cellXfs><xf numFmtId="14"/></cellXfs></styleSheet>`
	return map[string][]byte{
		"text.txt":  []byte(strings.Repeat("some plain text line\n", 200)),
		"data.csv":  []byte("a,b,c\n" + strings.Repeat("1,two,three\n", 200)),
		"data.json": []byte(`{"a":[` + strings.Repeat(`{"k":"value","n":12},`, 100) + `{"k":"last"}]}`),
		"data.xml":  []byte(`<?xml version="1.0"?><r>` + strings.Repeat(`<i a="1">text</i>`, 100) + `</r>`),
		"page.html": []byte(`<html><body>` + strings.Repeat(`<p>para <b>bold</b></p>`, 100) + `</body></html>`),
		"doc.docx":  docxOf(t, strings.Repeat(para("paragraph text"), 50)),
		"book.xlsx": xlsxOf(t, map[string]string{"S": strings.Repeat(`<row r="1"><c r="A1" s="0"><v>45292</v></c></row>`, 50)}, []string{"S"}, nil, nil, styles),
		"doc.pdf":   pdfOf([][]string{{"page one text"}, {"page two text"}}, true),
		"a.zip":     zipOf(t, file{"a.txt", strings.Repeat("zip text ", 100)}, file{"b.txt", "second"}),
		"a.tar":     tarOf(t, file{"a.txt", strings.Repeat("tar text ", 100)}),
		"a.gz":      gzipOf(t, "a", []byte(strings.Repeat("gzip text ", 500))),
		"a.parquet": parquetBytes(t, 50),
		"a.eml":     []byte("From: a@example.com\r\nTo: b@example.com\r\nSubject: s\r\nContent-Type: text/plain\r\n\r\n" + strings.Repeat("mail text\r\n", 100)),
		"a.bin":     cfbOf(map[string][]byte{"EncryptionInfo": {1, 2, 3}, "EncryptedPackage": bytes.Repeat([]byte{1}, 6000)}),
		"a.png":     pngWithText(5, 5, map[string]string{"Author": "x"}),
		"a.rtf":     []byte(`{\rtf1\ansi Hello world\par Second paragraph}`),
		"a.yaml":    []byte("a:\n  b: c\n  d:\n    - e\n    - f\n"),
		"a.wav":     wavOf(1, "artist"),
	}
}

func TestTruncatedFilesNeverCleanAndNeverPanic(t *testing.T) {
	mustNotBeComplete := map[string]bool{"doc.docx": true, "book.xlsx": true, "doc.pdf": true, "a.zip": true, "a.gz": true, "a.parquet": true, "data.json": true, "data.xml": true, "a.bin": true}
	for name, data := range fixtures(t) {
		cuts := []int{0, 1, 4, 20, len(data) / 4, len(data) / 2, len(data) - 100, len(data) - 8, len(data) - 1}
		for _, cut := range cuts {
			if cut < 0 || cut >= len(data) {
				continue
			}
			p := parseBytes(t, name, data[:cut])
			for _, r := range p.res.Reasons {
				if r.Code == "parser_panic" {
					t.Errorf("%s cut at %d: panic", name, cut)
				}
			}
			if name == "doc.pdf" && cut == len(data)-1 {
				continue // only the final newline is missing
			}
			if mustNotBeComplete[name] && cut > 0 && cut >= len(data)/2 && p.res.Status == StatusComplete {
				t.Errorf("%s truncated to %d of %d reported complete (%d segments)", name, cut, len(data), len(p.segs))
			}
		}
	}
}

func TestLimitsNeverReportCompleteAfterDropping(t *testing.T) {
	for name, data := range fixtures(t) {
		full := parseBytes(t, name, data)
		for _, budget := range []int64{10, 100, 1000, 5000} {
			lim := testLimits()
			lim.MaxExtractedBytes = budget
			p := parseWith(t, name, data, lim, Options{})
			if p.res.ExtractedBytes > budget {
				t.Errorf("%s: emitted %d over budget %d", name, p.res.ExtractedBytes, budget)
			}
			if p.res.Status == StatusComplete && p.res.ExtractedBytes < full.res.ExtractedBytes {
				t.Errorf("%s: complete after dropping content (%d of %d bytes at budget %d)", name, p.res.ExtractedBytes, full.res.ExtractedBytes, budget)
			}
		}
		lim := testLimits()
		lim.MaxSegments = 3
		p := parseWith(t, name, data, lim, Options{})
		if p.res.Segments > 3 || (p.res.Status == StatusComplete && p.res.ExtractedBytes < full.res.ExtractedBytes) {
			t.Errorf("%s: segment limit: %d segments, status %s", name, p.res.Segments, p.res.Status)
		}
		lim = testLimits()
		lim.MaxInputBytes = int64(len(data) / 2)
		if lim.MaxInputBytes > 0 {
			p = parseWith(t, name, data, lim, Options{})
			if p.res.Status == StatusComplete {
				t.Errorf("%s: complete with half the input", name)
			}
		}
	}
}

func TestContextAndSink(t *testing.T) {
	data := fixtures(t)["text.txt"]
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Parse(ctx, "x.txt", bytes.NewReader(data), testLimits(), func(Segment) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled context: %v", err)
	}
	boom := errors.New("sink failed")
	res, err := Parse(context.Background(), "x.txt", bytes.NewReader(data), testLimits(), func(Segment) error { return boom })
	if !errors.Is(err, boom) {
		t.Errorf("sink error not propagated: %v", err)
	}
	if res.Status == StatusComplete {
		t.Error("complete after sink failure")
	}
	res, err = Parse(context.Background(), "x.txt", bytes.NewReader(data), testLimits(), func(Segment) error { return ErrStop })
	if err != nil || res.Status != StatusPartial || !strings.Contains(fmt.Sprint(res.Reasons), "sink_stopped") {
		t.Errorf("ErrStop: %v %s %v", err, res.Status, res.Reasons)
	}
	if _, err := Parse(context.Background(), "x", bytes.NewReader(nil), Limits{}, nil); err == nil {
		t.Error("invalid limits accepted")
	}
}

func TestPanicIsContained(t *testing.T) {
	r := newRun(context.Background(), testLimits(), Options{}, func(Segment) error { return nil }, &Result{})
	func() {
		defer func() {
			if recover() != nil {
				t.Fatal("panic escaped parseStream")
			}
		}()
		_ = r.parseStream("x", newBufReader(panicReader{}))
	}()
	r.finish()
	if r.res.Status != StatusCorrupt || !r.panicked() {
		t.Errorf("status %s %v", r.res.Status, r.res.Reasons)
	}
}

type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("synthetic parser failure with secret-content") }

func TestPDFObjectFlood(t *testing.T) {
	var b strings.Builder
	b.WriteString("%PDF-1.4\n")
	for i := 1; i <= 400000; i++ {
		fmt.Fprintf(&b, "%d 0 obj\n", i)
	}
	lim := testLimits()
	lim.MaxEntries = 1000
	timed(t, 20*time.Second, func() {
		p := parseWith(t, "flood.pdf", []byte(b.String()), lim, Options{})
		if p.res.Status == StatusComplete || !p.hasReason("max_entries") {
			t.Errorf("status %s %v", p.res.Status, p.res.Reasons)
		}
	})
}

func TestPDFMalformedContentIsReported(t *testing.T) {
	d := pdfOf([][]string{{"x"}}, false)
	d = bytes.Replace(d, []byte("BT /F1 12 Tf"), []byte(strings.Repeat("[", 200)+" BT /F1 12 Tf"), 1)
	p := parseBytes(t, "bad.pdf", d)
	if p.res.Status == StatusComplete {
		t.Errorf("a content stream that could not be read reported complete: %v", p.res.Reasons)
	}
}
