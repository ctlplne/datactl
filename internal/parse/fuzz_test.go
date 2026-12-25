package parse

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func fuzzLimits() Limits {
	return Limits{
		MaxInputBytes:     4 << 20,
		MaxExtractedBytes: 8 << 20,
		MaxSegmentBytes:   4096,
		MaxSegments:       20000,
		MaxDepth:          8,
		MaxEntries:        2000,
		MaxRatio:          100,
	}
}

// runAs runs one format's parser directly, without the dispatcher's recover
// guard, so that a fuzzer sees panics as failures.
func runAs(t testing.TB, f format, data []byte) {
	t.Helper()
	lim := fuzzLimits()
	var res Result
	var total int64
	r := newRun(context.Background(), lim, Options{}, func(s Segment) error {
		total += int64(len(s.Text))
		if len(s.Text) > lim.MaxSegmentBytes {
			t.Fatalf("segment of %d bytes over MaxSegmentBytes", len(s.Text))
		}
		return nil
	}, &res)
	head := data[:min(len(data), headSize)]
	d := detected{f: f, delim: ',', lang: "ini", charset: detectCharset(head)}
	if d.charset.binary {
		d.charset = charsetInfo{name: "utf-8"}
	}
	start := time.Now()
	_ = r.runFormat("fuzz", newBufReader(bytes.NewReader(data)), d)
	r.res.InputBytes = int64(len(data))
	r.finish()
	if total > lim.MaxExtractedBytes {
		t.Fatalf("emitted %d bytes over the budget", total)
	}
	if time.Since(start) > 20*time.Second {
		t.Fatalf("took %s", time.Since(start))
	}
	if res.Status == "" {
		t.Fatal("no status")
	}
}

func seedAll(f *testing.F, names ...string) {
	for n, d := range fixtures(f) {
		if len(names) == 0 || contains(names, n) {
			f.Add(d)
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func FuzzParse(f *testing.F) {
	seedAll(f)
	f.Add(zipOf(f, file{"a.txt", "hello"}))
	f.Add([]byte("PK\x03\x04"))
	f.Add([]byte("%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>"))
	f.Fuzz(func(t *testing.T, data []byte) {
		lim := fuzzLimits()
		var total int64
		start := time.Now()
		res, err := ParseWith(context.Background(), "fuzz.bin", bytes.NewReader(data), lim, Options{}, func(s Segment) error {
			total += int64(len(s.Text))
			if len(s.Text) > lim.MaxSegmentBytes {
				t.Fatalf("segment of %d bytes over MaxSegmentBytes", len(s.Text))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range res.Reasons {
			if r.Code == "parser_panic" {
				t.Fatalf("parser panic (%s)", r.Where)
			}
		}
		if total > lim.MaxExtractedBytes || total != res.ExtractedBytes {
			t.Fatalf("emitted %d, counted %d", total, res.ExtractedBytes)
		}
		if res.Status == "" {
			t.Fatal("no status")
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("took %s", time.Since(start))
		}
	})
}

func fuzzFormat(f *testing.F, kind format, seeds ...[]byte) {
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) { runAs(t, kind, data) })
}

func FuzzPDF(f *testing.F) {
	fuzzFormat(f, fmtPDF, pdfOf([][]string{{"hello world"}, {"page two"}}, true), pdfOf([][]string{{"plain"}}, false),
		[]byte("%PDF-1.5\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] >>\nendobj\n3 0 obj\n<< /Type /Page /Contents 4 0 R >>\nendobj\n4 0 obj\n<< /Length 20 >>\nstream\nBT (x) Tj ET\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF"))
}

func FuzzZipFamily(f *testing.F) {
	fx := fixtures(f)
	fuzzFormat(f, fmtZip, fx["a.zip"], fx["doc.docx"], fx["book.xlsx"],
		zipOf(f, file{"mimetype", "application/vnd.oasis.opendocument.text"}, file{"content.xml", `<office:document-content xmlns:office="o" xmlns:text="t"><text:p>x</text:p></office:document-content>`}))
}

func FuzzOLE(f *testing.F) {
	fuzzFormat(f, fmtOLE, cfbOf(map[string][]byte{"WordDocument": bytes.Repeat([]byte{1}, 6000)}),
		cfbOf(map[string][]byte{"__properties_version1.0": make([]byte, 32), "__substg1.0_0037001F": []byte("s\x00u\x00")}),
		vbaProject("M", "Sub A()\r\nEnd Sub", ""))
}

func FuzzParquet(f *testing.F) { fuzzFormat(f, fmtParquet, parquetBytes(f, 5)) }

func FuzzAvro(f *testing.F) {
	fuzzFormat(f, fmtAvro, avroBytes(f))
}

func FuzzMail(f *testing.F) {
	eml := []byte("From: a@example.com\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b\r\nContent-Disposition: attachment; filename=x.txt\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b--\r\n")
	for _, s := range [][]byte{eml, []byte("From a@b.c Mon Jan 1 00:00:00 2024\nSubject: x\n\nbody\n")} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		runAs(t, fmtEML, data)
		runAs(t, fmtMBOX, data)
	})
}

func FuzzImageAndAudio(f *testing.F) {
	for _, s := range [][]byte{pngWithText(3, 3, map[string]string{"Author": "x"}), jpegWith(exifOf(), "c"), wavOf(1, "a"), []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00\x21\xfe\x01a\x00\x3b"), []byte("RIFF\x00\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x01\x00\x00")} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, k := range []format{fmtImage, fmtAudio} {
			lim := fuzzLimits()
			var res Result
			r := newRun(context.Background(), lim, Options{}, func(Segment) error { return nil }, &res)
			media := "image/png"
			switch {
			case len(data) > 2 && data[0] == 0xFF && data[1] == 0xD8:
				media = "image/jpeg"
			case bytes.HasPrefix(data, []byte("GIF8")):
				media = "image/gif"
			case bytes.HasPrefix(data, []byte("RIFF")) && len(data) > 11 && string(data[8:12]) == "WEBP":
				media = "image/webp"
			case bytes.HasPrefix(data, []byte("II*")), bytes.HasPrefix(data, []byte("MM\x00*")):
				media = "image/tiff"
			case k == fmtAudio:
				media = []string{"audio/wav", "audio/mpeg", "audio/flac", "audio/ogg", "audio/mp4"}[len(data)%5]
			}
			if k == fmtImage {
				_ = r.parseImage(newBufReader(bytes.NewReader(data)), media)
			} else {
				_ = r.parseAudio(newBufReader(bytes.NewReader(data)), media)
			}
		}
	})
}

func FuzzCompressed(f *testing.F) {
	fx := fixtures(f)
	f.Add(fx["a.gz"])
	f.Add(fx["a.tar"])
	f.Add(bzip2Bytes(&testing.T{}))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, k := range []format{fmtGzip, fmtBzip2, fmtXz, fmtZstd, fmtTar, fmt7z} {
			runAs(t, k, data)
		}
	})
}

func FuzzTextFormats(f *testing.F) {
	for _, s := range []string{"a,b\n1,2\n", `{"a":[1,{"b":"c"}]}`, "<r a='1'><i>t</i></r>", "<p>hi<script>x</script></p>", "a: b\nc:\n  - d\n", "[s]\nk=v\n", `{\rtf1 hi\par}`, "x\ny\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, k := range []format{fmtText, fmtCSV, fmtJSON, fmtNDJSON, fmtXML, fmtHTML, fmtYAML, fmtKV, fmtRTF, fmtCode} {
			runAs(t, k, data)
		}
	})
}

func avroBytes(t testing.TB) []byte {
	// a tiny container with the schema "string" and two values, written by hand
	var b bytes.Buffer
	b.WriteString("Obj\x01")
	meta := map[string]string{"avro.schema": `"string"`, "avro.codec": "null"}
	b.WriteByte(byte(len(meta) * 2)) // zigzag count
	for k, v := range meta {
		b.WriteByte(byte(len(k) * 2))
		b.WriteString(k)
		b.WriteByte(byte(len(v) * 2))
		b.WriteString(v)
	}
	b.WriteByte(0)
	sync := bytes.Repeat([]byte{0xAB}, 16)
	b.Write(sync)
	data := []byte{6, 'a', 'b', 'c', 6, 'x', 'y', 'z'}
	b.WriteByte(4) // two objects
	b.WriteByte(byte(len(data) * 2))
	b.Write(data)
	b.Write(sync)
	return b.Bytes()
}

func TestAvroHandWrittenContainer(t *testing.T) {
	p := parseBytes(t, "x.avro", avroBytes(t))
	if !strings.Contains(p.text(), "abc") || !strings.Contains(p.text(), "xyz") {
		t.Errorf("text %q status %s %v", p.text(), p.res.Status, p.res.Reasons)
	}
}
