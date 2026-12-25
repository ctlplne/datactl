package parse

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

// bzip2Bytes is "bzip2 compressed invented text for tests alice@example.com"
// compressed by the bzip2 tool; the standard library has no bzip2 writer.
func bzip2Bytes(t *testing.T) []byte {
	b, err := base64.StdEncoding.DecodeString("QlpoOTFBWSZTWYDrdhcAAAZdgAAQQAEQAEAAPyfdUCAAVEQaaAaBiEU/Uj1MjbUjZT0hdYvAMDqe8twqPktJp6LVGsPoBsFJp8i1v5ZOtkBgIN8XckU4UJCA63YX")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMail(t *testing.T) {
	eml := "From: Ada Example <ada@example.com>\r\nTo: Bob <bob@example.com>, carol@example.com\r\nCc: dave@example.com\r\nSubject: =?UTF-8?B?UXVhcnRlcmx5IHBsYW4gw6k=?=\r\nDate: Mon, 1 Jan 2024 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n" +
		"--b1\r\nContent-Type: multipart/alternative; boundary=\"b2\"\r\n\r\n" +
		"--b2\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nPlain body caf=E9 text\r\n" +
		"--b2\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body><p>HTML body <a href=\"mailto:x@example.com\">mail</a></p></body></html>\r\n--b2--\r\n" +
		"--b1\r\nContent-Type: text/plain; name=\"notes.txt\"\r\nContent-Disposition: attachment; filename=\"notes.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString([]byte("attachment words here")) + "\r\n" +
		"--b1\r\nContent-Type: application/zip; name=\"a.zip\"\r\nContent-Disposition: attachment; filename=\"a.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString(zipOf(t, file{"inner/deep.txt", "deep zipped words"})) + "\r\n--b1--\r\n"
	p := parseBytes(t, "m.eml", []byte(eml))
	if p.res.MediaType != "message/rfc822" || p.res.Status != StatusComplete {
		t.Fatalf("media %s status %s %v", p.res.MediaType, p.res.Status, p.res.Reasons)
	}
	for _, m := range []struct{ f, v string }{{"from", "ada@example.com"}, {"to", "carol@example.com"}, {"cc", "dave@example.com"}, {"subject", "Quarterly plan é"}, {"date", "1 Jan 2024"}} {
		if !p.has(KindMetadata, m.f, m.v) {
			t.Errorf("missing header %s", m.f)
		}
	}
	for _, w := range []string{"Plain body café text", "HTML body", "attachment words here", "deep zipped words"} {
		if !strings.Contains(p.text(), w) {
			t.Errorf("missing %q", w)
		}
	}
	for _, s := range p.segs {
		if strings.Contains(s.Text, "deep zipped") && strings.Join(s.Loc.Container, ">") != "a.zip>inner/deep.txt" {
			t.Errorf("container %v", s.Loc.Container)
		}
	}
}

func TestMBOX(t *testing.T) {
	mbox := "From alice@example.com Mon Jan  1 10:00:00 2024\nFrom: Alice <alice@example.com>\nSubject: one\nContent-Type: text/plain\n\nfirst message body\n>From escaped line\n\nFrom bob@example.com Tue Jan  2 10:00:00 2024\nFrom: Bob <bob@example.com>\nSubject: two\n\nsecond message body\n"
	p := parseBytes(t, "box.mbox", []byte(mbox))
	if p.res.MediaType != "application/mbox" {
		t.Fatalf("media %s", p.res.MediaType)
	}
	for _, w := range []string{"first message body", "From escaped line", "second message body"} {
		if !strings.Contains(p.text(), w) {
			t.Errorf("missing %q in %q", w, p.text())
		}
	}
	containers := map[string]bool{}
	for _, s := range p.segs {
		containers[strings.Join(s.Loc.Container, ">")] = true
	}
	if !containers["message 1"] || !containers["message 2"] {
		t.Errorf("containers %v", containers)
	}
}

func sevenZipOf(name, content string) []byte {
	crc := func(b []byte) uint32 { return crc32.ChecksumIEEE(b) }
	data := []byte(content)
	var h []byte
	h = append(h, 0x01, 0x04, 0x06, 0x00, 0x01, 0x09, byte(len(data)), 0x00)
	h = append(h, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C, byte(len(data)), 0x0A, 0x01)
	h = binary.LittleEndian.AppendUint32(h, crc(data))
	h = append(h, 0x00, 0x00)
	var names []byte
	for _, c := range utf16.Encode([]rune(name + "\x00")) {
		names = binary.LittleEndian.AppendUint16(names, c)
	}
	h = append(h, 0x05, 0x01, 0x11, byte(len(names)+1), 0x00)
	h = append(h, names...)
	h = append(h, 0x00, 0x00)
	start := make([]byte, 20)
	binary.LittleEndian.PutUint64(start[0:], uint64(len(data)))
	binary.LittleEndian.PutUint64(start[8:], uint64(len(h)))
	binary.LittleEndian.PutUint32(start[16:], crc(h))
	out := []byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4}
	out = binary.LittleEndian.AppendUint32(out, crc(start))
	out = append(out, start...)
	out = append(out, data...)
	return append(out, h...)
}

func TestArchives(t *testing.T) {
	var xzBuf bytes.Buffer
	xw, _ := xz.NewWriter(&xzBuf)
	xw.Write([]byte("xz compressed words"))
	xw.Close()
	var zBuf bytes.Buffer
	zw, _ := zstd.NewWriter(&zBuf)
	zw.Write([]byte("zstd compressed words"))
	zw.Close()
	tests := []struct {
		name string
		file string
		data []byte
		want string
		cont string
	}{
		{"zip", "a.zip", zipOf(t, file{"dir/a.txt", "zip entry one"}, file{"b.csv", "k,v\nx,1\ny,2\n"}), "zip entry one", "dir/a.txt"},
		{"tar", "a.tar", tarOf(t, file{"x/y.txt", "tar entry words"}), "tar entry words", "x/y.txt"},
		{"gzip", "a.txt.gz", gzipOf(t, "", []byte("gzip entry words")), "gzip entry words", "a.txt"},
		{"tar.gz", "a.tgz", gzipOf(t, "", tarOf(t, file{"n.txt", "tgz words"})), "tgz words", "a>n.txt"},
		{"xz", "a.txt.xz", xzBuf.Bytes(), "xz compressed words", "a.txt"},
		{"zstd", "a.txt.zst", zBuf.Bytes(), "zstd compressed words", "a.txt"},
		{"7z", "a.7z", sevenZipOf("seven.txt", "seven zip words here"), "seven zip words", "seven.txt"},
		{"zip in zip", "n.zip", zipOf(t, file{"inner.zip", string(zipOf(t, file{"leaf.txt", "leaf words"}))}), "leaf words", "inner.zip>leaf.txt"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := parseBytes(t, tc.file, tc.data)
			if !strings.Contains(p.text(), tc.want) || p.res.Status != StatusComplete {
				t.Fatalf("status %s %v text %q", p.res.Status, p.res.Reasons, p.text())
			}
			ok := false
			for _, s := range p.segs {
				if strings.Contains(s.Text, tc.want) && strings.Join(s.Loc.Container, ">") == tc.cont {
					ok = true
				}
			}
			if !ok {
				t.Errorf("container mismatch: %+v", p.segs)
			}
		})
	}
	t.Run("bzip2 via system tool bytes", func(t *testing.T) {
		raw := bzip2Bytes(t)
		p := parseBytes(t, "a.txt.bz2", raw)
		if !strings.Contains(p.text(), "bzip2 compressed invented text") {
			t.Fatalf("text %q status %s", p.text(), p.res.Status)
		}
	})
	t.Run("path names are sanitised", func(t *testing.T) {
		p := parseBytes(t, "a.zip", zipOf(t, file{"../../etc/passwd\x07", "evil entry text"}))
		for _, s := range p.segs {
			for _, c := range s.Loc.Container {
				if strings.Contains(c, "..") || strings.ContainsRune(c, 7) || strings.HasPrefix(c, "/") {
					t.Errorf("unsafe container %q", c)
				}
			}
		}
	})
	t.Run("encrypted zip entry", func(t *testing.T) {
		d := zipOf(t, file{"a.txt", "plain"}, file{"b.txt", "secret"})
		// set the encryption flag on the second entry's central directory record
		i := bytes.LastIndex(d, []byte("PK\x01\x02"))
		binary.LittleEndian.PutUint16(d[i+8:], binary.LittleEndian.Uint16(d[i+8:])|1)
		p := parseBytes(t, "e.zip", d)
		if p.res.Status != StatusPartial || !p.hasReason("encrypted_entry") || !strings.Contains(p.text(), "plain") {
			t.Errorf("status %s %v", p.res.Status, p.res.Reasons)
		}
	})
}

func TestEncryptedOfficeInsideZip(t *testing.T) {
	enc := cfbOf(map[string][]byte{"EncryptionInfo": {4, 0, 4, 0}, "EncryptedPackage": bytes.Repeat([]byte{7}, 5000)})
	p := parseBytes(t, "x.zip", zipOf(t, file{"ok.txt", "fine"}, file{"locked.xlsx", string(enc)}))
	if p.res.Status != StatusPartial || !p.hasReason("encrypted_entry") {
		t.Errorf("status %s %v", p.res.Status, p.res.Reasons)
	}
}
