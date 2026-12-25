package parse

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/hamba/avro/v2/ocf"
	"github.com/parquet-go/parquet-go"
)

type pqAddress struct {
	City string `parquet:"city"`
	Zip  string `parquet:"zip,optional"`
}

type pqPerson struct {
	FullName string    `parquet:"fullName"`
	Email    *string   `parquet:"email,optional"`
	Age      int32     `parquet:"age"`
	Address  pqAddress `parquet:"address"`
	Tags     []string  `parquet:"tags"`
	Raw      []byte    `parquet:"raw"`
}

func parquetBytes(t testing.TB, n int) []byte {
	var buf bytes.Buffer
	w := parquet.NewGenericWriter[pqPerson](&buf)
	rows := make([]pqPerson, 0, n)
	for i := 0; i < n; i++ {
		e := "user" + string(rune('a'+i%26)) + "@example.com"
		p := pqPerson{FullName: "Person Number", Age: int32(20 + i), Address: pqAddress{City: "Lyon"}, Tags: []string{"x", "y"}, Raw: []byte{0, 1, 2, 0xff}}
		if i%2 == 0 {
			p.Email = &e
		}
		rows = append(rows, p)
	}
	if _, err := w.Write(rows); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParquet(t *testing.T) {
	p := parseBytes(t, "x.parquet", parquetBytes(t, 4))
	if p.res.Status != StatusComplete || p.res.MediaType != "application/vnd.apache.parquet" {
		t.Fatalf("status %s media %s %v", p.res.Status, p.res.MediaType, p.res.Reasons)
	}
	for _, c := range []struct {
		kind  Kind
		field string
		text  string
	}{{KindHeader, "full_name", "fullName"}, {KindCell, "full_name", "Person Number"}, {KindCell, "email", "usera@example.com"},
		{KindCell, "address.city", "Lyon"}, {KindCell, "tags", "y"}, {KindCell, "age", "23"}} {
		if !p.has(c.kind, c.field, c.text) {
			t.Errorf("missing %s %s=%s", c.kind, c.field, c.text)
		}
	}
	// nulls and binary produce no segments
	for _, s := range p.find(KindCell, "raw") {
		t.Errorf("binary column emitted: %q", s.Text)
	}
	cells := p.find(KindCell, "email")
	if len(cells) != 2 {
		t.Errorf("optional column cells %d, want 2 (nulls skipped)", len(cells))
	}
	// sampling: the sink stops early
	var n int
	res, err := Parse(context.Background(), "x.parquet", bytes.NewReader(parquetBytes(t, 500)), testLimits(), func(Segment) error {
		n++
		if n >= 10 {
			return ErrStop
		}
		return nil
	})
	if err != nil || res.Status != StatusPartial || n != 10 {
		t.Errorf("early stop: n=%d status=%s err=%v", n, res.Status, err)
	}
}

func TestAvro(t *testing.T) {
	schema := `{"type":"record","name":"Person","fields":[{"name":"fullName","type":"string"},{"name":"nick","type":["null","string"]},{"name":"address","type":{"type":"record","name":"Addr","fields":[{"name":"city","type":"string"}]}},{"name":"phones","type":{"type":"array","items":"string"}}]}`
	var buf bytes.Buffer
	enc, err := ocf.NewEncoder(schema, &buf)
	if err != nil {
		t.Fatal(err)
	}
	rec := func(name string, nick any) map[string]any {
		return map[string]any{"fullName": name, "nick": nick, "address": map[string]any{"city": "Oslo"}, "phones": []string{"555-0101", "555-0102"}}
	}
	if err := enc.Encode(rec("Ada Lovelace", "ada")); err != nil {
		t.Fatal(err)
	}
	if err := enc.Encode(rec("Bob Marley", nil)); err != nil {
		t.Fatal(err)
	}
	enc.Close()
	p := parseBytes(t, "x.avro", buf.Bytes())
	if p.res.Status != StatusComplete {
		t.Fatalf("status %s %v", p.res.Status, p.res.Reasons)
	}
	for _, c := range []struct{ field, text string }{{"full_name", "Bob Marley"}, {"address.city", "Oslo"}, {"phones", "555-0102"}, {"nick", "ada"}} {
		if !p.has(KindCell, c.field, c.text) {
			t.Errorf("missing %s=%s in %+v", c.field, c.text, p.segs)
		}
	}
	if n := len(p.find(KindCell, "nick")); n != 1 {
		t.Errorf("null nick emitted: %d", n)
	}
}

func TestORCIsUnsupported(t *testing.T) {
	data := append([]byte("ORC"), bytes.Repeat([]byte{0x08}, 100)...)
	p := parseBytes(t, "x.orc", data)
	if p.res.Status != StatusUnsupported || !p.hasReason("orc_reader_unavailable") {
		t.Errorf("status %s %v", p.res.Status, p.res.Reasons)
	}
}

type fakeRecognizer struct {
	text  string
	err   error
	calls []string
}

func (f *fakeRecognizer) Recognize(_ context.Context, mediaType string, data []byte) (string, error) {
	f.calls = append(f.calls, mediaType)
	return f.text, f.err
}

func pngWithText(w, h uint32, kv map[string]string) []byte {
	chunk := func(typ string, data []byte) []byte {
		b := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
		b = append(b, typ...)
		b = append(b, data...)
		return binary.BigEndian.AppendUint32(b, 0)
	}
	out := []byte("\x89PNG\r\n\x1a\n")
	ihdr := binary.BigEndian.AppendUint32(nil, w)
	ihdr = binary.BigEndian.AppendUint32(ihdr, h)
	ihdr = append(ihdr, 8, 2, 0, 0, 0)
	out = append(out, chunk("IHDR", ihdr)...)
	for k, v := range kv {
		out = append(out, chunk("tEXt", append(append([]byte(k), 0), v...))...)
	}
	out = append(out, chunk("IDAT", []byte{1, 2, 3})...)
	return append(out, chunk("IEND", nil)...)
}

// exifOf builds a little-endian TIFF structure with text tags and GPS.
func exifOf() []byte {
	le := binary.LittleEndian
	type ent struct {
		tag  uint16
		typ  uint16
		cnt  uint32
		val  []byte
		long uint32
	}
	build := func(entries []ent, base int, extraStart int) ([]byte, []byte) {
		ifd := le.AppendUint16(nil, uint16(len(entries)))
		var extra []byte
		for _, e := range entries {
			ifd = le.AppendUint16(ifd, e.tag)
			ifd = le.AppendUint16(ifd, e.typ)
			ifd = le.AppendUint32(ifd, e.cnt)
			switch {
			case len(e.val) > 4:
				ifd = le.AppendUint32(ifd, uint32(extraStart+len(extra)))
				extra = append(extra, e.val...)
				if len(extra)%2 == 1 {
					extra = append(extra, 0)
				}
			case e.val != nil:
				v := append([]byte(nil), e.val...)
				for len(v) < 4 {
					v = append(v, 0)
				}
				ifd = append(ifd, v...)
			default:
				ifd = le.AppendUint32(ifd, e.long)
			}
		}
		ifd = le.AppendUint32(ifd, 0)
		return ifd, extra
	}
	rat := func(vals ...uint32) []byte {
		var b []byte
		for _, v := range vals {
			b = le.AppendUint32(b, v)
			b = le.AppendUint32(b, 1)
		}
		return b
	}
	xp := func(s string) []byte {
		var b []byte
		for _, c := range s {
			b = le.AppendUint16(b, uint16(c))
		}
		return append(b, 0, 0)
	}
	// layout: header(8) | IFD0 | extra0 | GPS IFD | extraGPS
	gps := []ent{{1, 2, 2, []byte("N\x00"), 0}, {2, 5, 3, rat(48, 51, 30), 0}, {3, 2, 2, []byte("W\x00"), 0}, {4, 5, 3, rat(2, 21, 7), 0}}
	ifd0n := 5
	ifd0Size := 2 + 12*ifd0n + 4
	mk := func(gpsOff uint32) []ent {
		return []ent{{0x010F, 2, 8, []byte("ACME Cam\x00"), 0}, {0x013B, 2, 10, []byte("Jane Roe\x00\x00"), 0}, {0x9C9D, 1, 24, xp("Jane Q Roe"), 0},
			{0x010E, 2, 14, []byte("Home at dusk\x00\x00"), 0}, {0x8825, 4, 1, nil, gpsOff}}
	}
	_, extra0 := build(mk(0), 0, 8+ifd0Size)
	gpsOff := uint32(8 + ifd0Size + len(extra0))
	ifd0, extra0 := build(mk(gpsOff), 0, 8+ifd0Size)
	gpsIFD, gpsExtra := build(gps, 0, int(gpsOff)+2+12*len(gps)+4)
	out := []byte("II*\x00")
	out = le.AppendUint32(out, 8)
	out = append(out, ifd0...)
	out = append(out, extra0...)
	out = append(out, gpsIFD...)
	return append(out, gpsExtra...)
}

func jpegWith(exif []byte, comment string) []byte {
	seg := func(marker byte, body []byte) []byte {
		b := []byte{0xFF, marker}
		b = binary.BigEndian.AppendUint16(b, uint16(len(body)+2))
		return append(b, body...)
	}
	out := []byte{0xFF, 0xD8}
	out = append(out, seg(0xE1, append([]byte("Exif\x00\x00"), exif...))...)
	out = append(out, seg(0xFE, []byte(comment))...)
	out = append(out, seg(0xC0, []byte{8, 0, 20, 0, 30, 3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1})...)
	return append(out, 0xFF, 0xDA, 0, 2, 0xFF, 0xD9)
}

func TestImages(t *testing.T) {
	t.Run("png without OCR", func(t *testing.T) {
		p := parseBytes(t, "a.png", pngWithText(40, 30, map[string]string{"Author": "Png Author", "Comment": "private comment"}))
		if p.res.Status != StatusUnsupported || !p.hasReason("ocr_unavailable") {
			t.Fatalf("status %s %v", p.res.Status, p.res.Reasons)
		}
		if p.res.Properties["width"] != "40" || p.res.Properties["height"] != "30" {
			t.Errorf("dims %v", p.res.Properties)
		}
		if !p.has(KindMetadata, "author", "Png Author") || !p.has(KindMetadata, "comment", "private comment") {
			t.Errorf("metadata %+v", p.segs)
		}
		for k, v := range p.res.Properties {
			if strings.Contains(v, "Png Author") || strings.Contains(v, "private") {
				t.Errorf("personal data in property %s", k)
			}
		}
	})
	t.Run("jpeg exif", func(t *testing.T) {
		p := parseBytes(t, "a.jpg", jpegWith(exifOf(), "jpeg comment text"))
		if p.res.Properties["width"] != "30" || p.res.Properties["height"] != "20" {
			t.Errorf("dims %v", p.res.Properties)
		}
		for _, c := range []struct{ f, v string }{{"make", "ACME Cam"}, {"artist", "Jane Roe"}, {"xp_author", "Jane Q Roe"}, {"image_description", "Home at dusk"},
			{"gps_latitude", "48.858333"}, {"gps_longitude", "-2.351944"}, {"comment", "jpeg comment text"}} {
			if !p.has(KindMetadata, c.f, c.v) {
				t.Errorf("missing %s=%s in %+v", c.f, c.v, p.find(KindMetadata, ""))
			}
		}
	})
	t.Run("with OCR", func(t *testing.T) {
		rec := &fakeRecognizer{text: "Recognised words on the image"}
		p := parseWith(t, "a.png", pngWithText(10, 10, nil), testLimits(), Options{OCR: rec})
		if p.res.Status != StatusComplete || !p.has(KindOCR, "", "Recognised words") || len(rec.calls) != 1 || rec.calls[0] != "image/png" {
			t.Errorf("status %s calls %v segs %+v", p.res.Status, rec.calls, p.segs)
		}
		rec = &fakeRecognizer{err: errors.New("boom words")}
		p = parseWith(t, "a.png", pngWithText(10, 10, nil), testLimits(), Options{OCR: rec})
		if p.res.Status != StatusPartial || !p.hasReason("ocr_failed") {
			t.Errorf("status %s %v", p.res.Status, p.res.Reasons)
		}
		for _, r := range p.res.Reasons {
			if strings.Contains(r.Detail, "boom") {
				t.Error("recogniser error text leaked into a reason")
			}
		}
	})
	t.Run("gif and webp and bmp dims", func(t *testing.T) {
		gif := append([]byte("GIF89a"), 7, 0, 9, 0, 0, 0, 0, 0x21, 0xFE, 5, 'h', 'e', 'l', 'l', 'o', 0, 0x3B)
		p := parseBytes(t, "a.gif", gif)
		if p.res.Properties["width"] != "7" || !p.has(KindMetadata, "comment", "hello") {
			t.Errorf("gif %v %+v", p.res.Properties, p.segs)
		}
		webp := append([]byte("RIFF\x00\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00"), 0, 0, 0, 0, 99, 0, 0, 49, 0, 0)
		p = parseBytes(t, "a.webp", webp)
		if p.res.Properties["width"] != "100" || p.res.Properties["height"] != "50" {
			t.Errorf("webp %v", p.res.Properties)
		}
	})
}

func wavOf(seconds int, info string) []byte {
	le := binary.LittleEndian
	rate := uint32(8000)
	data := make([]byte, int(rate)*seconds)
	b := []byte("RIFF")
	b = le.AppendUint32(b, 0)
	b = append(b, "WAVEfmt "...)
	b = le.AppendUint32(b, 16)
	b = le.AppendUint16(b, 1)
	b = le.AppendUint16(b, 1)
	b = le.AppendUint32(b, rate)
	b = le.AppendUint32(b, rate)
	b = le.AppendUint16(b, 1)
	b = le.AppendUint16(b, 8)
	if info != "" {
		body := append([]byte("INFO"), "IART"...)
		body = le.AppendUint32(body, uint32(len(info)))
		body = append(body, info...)
		if len(info)%2 == 1 {
			body = append(body, 0)
		}
		b = append(b, "LIST"...)
		b = le.AppendUint32(b, uint32(len(body)))
		b = append(b, body...)
	}
	b = append(b, "data"...)
	b = le.AppendUint32(b, uint32(len(data)))
	return append(b, data...)
}

func TestAudio(t *testing.T) {
	p := parseBytes(t, "a.wav", wavOf(3, "Singer Name"))
	if p.res.Status != StatusUnsupported || !p.hasReason("transcription_unavailable") || p.res.Properties["duration_seconds"] != "3.0" {
		t.Errorf("wav status %s %v %v", p.res.Status, p.res.Reasons, p.res.Properties)
	}
	if !p.has(KindMetadata, "info_iart", "Singer Name") {
		t.Errorf("wav metadata %+v", p.segs)
	}
	rec := &fakeRecognizer{text: "spoken words transcript"}
	p = parseWith(t, "a.wav", wavOf(1, ""), testLimits(), Options{Transcribe: rec})
	if p.res.Status != StatusComplete || !p.has(KindTranscript, "", "spoken words") {
		t.Errorf("transcribe %s %+v", p.res.Status, p.segs)
	}
	// MP3 with ID3v2 title and artist, then one 128 kbps frame header
	frame := func(s string) []byte {
		f := []byte("TIT2")
		body := append([]byte{3}, s...)
		f = binary.BigEndian.AppendUint32(f, uint32(len(body)))
		f = append(f, 0, 0)
		return append(f, body...)
	}
	tags := append(frame("Song Title"), append([]byte("TPE1"), 0, 0, 0, 12, 0, 0, 3)...)
	tags = append(tags, "Band Name!"...)
	tags = append(tags, 0)
	hdr := []byte("ID3\x03\x00\x00")
	n := len(tags)
	hdr = append(hdr, byte(n>>21&0x7f), byte(n>>14&0x7f), byte(n>>7&0x7f), byte(n&0x7f))
	mp3 := append(append(hdr, tags...), 0xFF, 0xFB, 0x90, 0x00)
	mp3 = append(mp3, make([]byte, 16000*2)...)
	p = parseBytes(t, "a.mp3", mp3)
	if !p.has(KindMetadata, "title", "Song Title") || !p.has(KindMetadata, "artist", "Band Name") || p.res.Properties["duration_seconds"] != "2.0" || p.res.Properties["duration_estimated"] != "true" {
		t.Errorf("mp3 %v %+v", p.res.Properties, p.segs)
	}
}
