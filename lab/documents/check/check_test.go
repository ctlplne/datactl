package check

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCountingBoundaries(t *testing.T) {
	cases := []struct {
		text, v string
		want    int
	}{
		{"id 4242 and 14242", "4242", 1},
		{"Anna Berg, Anna Berg.", "Anna Berg", 2},
		{"مريم العتيبي و ريم العتيبي", "ريم العتيبي", 1},
		{"佐伯 陽翔さん", "佐伯 陽翔", 1},
		{"x", "", 0},
	}
	for _, c := range cases {
		if got := countValue(c.text, c.v); got != c.want {
			t.Errorf("countValue(%q, %q) = %d, want %d", c.text, c.v, got, c.want)
		}
	}
}

func TestDecoders(t *testing.T) {
	rtf := "{\\rtf1\\ansi {\\fonttbl{\\f0 Arial;}}Gr\\'fc\\'dfe \\u" + strconv.Itoa(20304) + "?\\u" + strconv.Itoa(-10179) + "?\\u" + strconv.Itoa(-8704) + "?x\\par}"
	if got := rtfText(rtf); !strings.Contains(got, "Grüße") || !strings.Contains(got, "佐") || !strings.Contains(got, "😀") {
		t.Errorf("rtf: %q", got)
	}
	pdf := []byte("%PDF-1.4\n1 0 obj\n<< /Length 30 >>\nstream\nBT (Zu\\(sa\\)tz \\344) Tj ET\nendstream\nendobj\n")
	if got := strings.Join(Extract("a.pdf", pdf, 0), ""); got != "Zu(sa)tz ä" {
		t.Errorf("pdf: %q", got)
	}
	eml := "From: =?utf-8?q?J=C3=B6rg?= <j@example.com>\r\nSubject: hi\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nGr=C3=BC=C3=9Fe\r\n"
	if got := strings.Join(Extract("a.eml", []byte(eml), 0), "|"); !strings.Contains(got, "Jörg") || !strings.Contains(got, "Grüße") {
		t.Errorf("eml: %q", got)
	}
	if got := decodeText([]byte{0xFF, 0xFE, 'h', 0, 0xE4, 0}); got != "hä" {
		t.Errorf("utf16: %q", got)
	}
	if got := decodeText([]byte{'a', 0xFC, 0x80}); got != "aü€" {
		t.Errorf("cp1252: %q", got)
	}
}

// The checker must fail when a label is wrong, or it proves nothing.
func TestWrongLabelsAreCaught(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.txt", "mail anna@example.com and anna@example.com again; card 4111 1111 1111 1111")
	l := Label{Path: "a.txt", Format: "txt"}
	l.Expected = append(l.Expected, struct {
		Class  string `json:"class"`
		Count  int    `json:"count"`
		Values []struct {
			Value string `json:"value"`
			Count int    `json:"count"`
		} `json:"values"`
	}{Class: "personal.email", Count: 1, Values: []struct {
		Value string `json:"value"`
		Count int    `json:"count"`
	}{{"anna@example.com", 1}}})
	probs := File(dir, l)
	if len(probs) == 0 {
		t.Fatal("a label with the wrong count and the wrong hash was accepted")
	}
	var sawCount bool
	for _, p := range probs {
		if strings.Contains(p, "appears 2 times, label says 1") {
			sawCount = true
		}
	}
	if !sawCount {
		t.Errorf("the count mismatch was not reported: %v", probs)
	}
}

func TestCheckDigitValidators(t *testing.T) {
	if validate("payment.pan", "4111 1111 1111 1111") != "" || validate("payment.pan", "4111 1111 1111 1112") == "" {
		t.Error("Luhn validator")
	}
	if validate("financial.iban", "GB82 WEST 1234 5698 7654 32") != "" || validate("financial.iban", "GB82 WEST 1234 5698 7654 33") == "" {
		t.Error("IBAN validator")
	}
	if validate("personal.gov_id.uk_nhs", "943 476 5919") != "" || validate("personal.gov_id.uk_nhs", "943 476 5918") == "" {
		t.Error("NHS validator")
	}
	if validate("personal.gov_id.es_dni", "12345678Z") != "" || validate("personal.gov_id.es_dni", "12345678A") == "" {
		t.Error("DNI validator")
	}
}
