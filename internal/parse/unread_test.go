package parse

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
)

// The files here hold content that nobody without a key or the right program
// can read. Reporting one of them as complete would call it clean.

func noise(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, 7))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.UintN(256))
	}
	return b
}

func lines64(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	for len(s) > 64 {
		out.WriteString(s[:64] + "\n")
		s = s[64:]
	}
	return out.String() + s + "\n"
}

// armor builds a block at run time, so that no scanner takes this file for one
// that holds a message.
func armor(kind string, b []byte) string {
	return "-----BEGIN " + kind + "-----\n\n" + lines64(b) + "-----END " + kind + "-----\n"
}

// pgpTo is an OpenPGP message for one public key: the packet with the wrapped
// session key, then the sealed data.
func pgpTo(n int) []byte {
	b := append([]byte{0x85, 0x01, 0x0c, 0x03}, noise(1, 8)...) // old format, two-byte length, version 3
	b = append(b, 0x01)                                         // RSA
	b = append(b, noise(2, 0x10c-10)...)
	return append(append(b, 0xd2, 0xc0, 0x40, 0x01), noise(3, n)...)
}

// pgpWord is an OpenPGP message under a password.
func pgpWord(n int) []byte {
	b := []byte{0x8c, 0x0d, 0x04, 0x09, 0x03, 0x02}
	b = append(b, noise(4, 9)...)
	return append(append(b, 0xd2, 0xc0, 0x40, 0x01), noise(5, n)...)
}

// der writes one element with a definite length.
func der(tag byte, body ...[]byte) []byte {
	b := bytes.Join(body, nil)
	switch n := len(b); {
	case n < 0x80:
		return append([]byte{tag, byte(n)}, b...)
	case n < 0x100:
		return append([]byte{tag, 0x81, byte(n)}, b...)
	case n < 0x10000:
		return append([]byte{tag, 0x82, byte(n >> 8), byte(n)}, b...)
	default:
		return append([]byte{tag, 0x83, byte(n >> 16), byte(n >> 8), byte(n)}, b...)
	}
}

// ber writes one element of unknown length, as programs do that sign a stream.
func ber(tag byte, body ...[]byte) []byte {
	return append(append([]byte{tag, 0x80}, bytes.Join(body, nil)...), 0, 0)
}

func oid(t testing.TB, hexText string) []byte {
	t.Helper()
	b, err := hex.DecodeString(hexText)
	if err != nil {
		t.Fatal(err)
	}
	return der(0x06, b)
}

const (
	hexData      = "2a864886f70d010701"
	hexSigned    = "2a864886f70d010702"
	hexEnveloped = "2a864886f70d010703"
	hexAuth      = "2a864886f70d0109100117"
)

// enveloped is S/MIME or CMS content for a recipient.
func enveloped(t testing.TB, kind string, n int) []byte {
	return der(0x30, oid(t, kind), der(0xa0, der(0x30, []byte{2, 1, 0}, der(0x31, der(0x30, noise(6, 200))), der(0x30, oid(t, hexData), der(0x30, noise(7, 20)), der(0x80, noise(8, n))))))
}

// signed wraps content the way a .p7m file and opaque signed mail do. Chunked
// is the form of unknown length with the content in pieces.
func signed(t testing.TB, content []byte, chunked bool) []byte {
	algs := der(0x31, der(0x30, oid(t, "608648016503040201")))
	tail := der(0x31, der(0x30, noise(9, 120)))
	if !chunked {
		return der(0x30, oid(t, hexSigned), der(0xa0, der(0x30, []byte{2, 1, 1}, algs, der(0x30, oid(t, hexData), der(0xa0, der(0x04, content))), tail)))
	}
	var pieces [][]byte
	for c := content; len(c) > 0; {
		n := min(len(c), 100)
		pieces = append(pieces, der(0x04, c[:n]))
		c = c[n:]
	}
	return ber(0x30, oid(t, hexSigned), ber(0xa0, ber(0x30, []byte{2, 1, 1}, algs, ber(0x30, oid(t, hexData), ber(0xa0, ber(0x24, pieces...))), tail)))
}

func TestWhatNobodyCanReadIsNeverComplete(t *testing.T) {
	vault := "$ANSIBLE_VAULT;1.1;AES256\n" + hex.EncodeToString(noise(10, 40)) + "\n" + hex.EncodeToString(noise(11, 40)) + "\n"
	for _, tc := range []struct {
		name string
		data []byte
		want Status
	}{
		{"openpgp for a key", pgpTo(3000), StatusEncrypted},
		{"openpgp for a key, short", pgpTo(60), StatusEncrypted},
		{"openpgp under a password", pgpWord(500), StatusEncrypted},
		{"openpgp under a password, short", pgpWord(40), StatusEncrypted},
		{"openpgp as text", []byte(armor("PGP MESSAGE", pgpTo(900))), StatusEncrypted},
		{"cms for a recipient", enveloped(t, hexEnveloped, 2000), StatusEncrypted},
		{"cms for a recipient, authenticated", enveloped(t, hexAuth, 2000), StatusEncrypted},
		{"cms for a recipient, short", enveloped(t, hexEnveloped, 30), StatusEncrypted},
		{"cms as text", []byte(armor("PKCS7", enveloped(t, hexEnveloped, 400))), StatusEncrypted},
		{"cms as text, newer label", []byte(armor("CMS", enveloped(t, hexEnveloped, 400))), StatusEncrypted},
		{"cms as bare base64", []byte(lines64(enveloped(t, hexEnveloped, 400))), StatusEncrypted},
		{"vault", []byte(vault), StatusEncrypted},
		{"age", append([]byte("age-encryption.org/v1\n-> X25519 "+strings.Repeat("a", 43)+"\n"+strings.Repeat("b", 43)+"\n--- "+strings.Repeat("c", 43)+"\n"), noise(12, 300)...), StatusEncrypted},
		{"age as text", []byte(armor("AGE ENCRYPTED FILE", noise(13, 300))), StatusEncrypted},
		{"openssl enc", append([]byte("Salted__"), noise(14, 200)...), StatusEncrypted},
		{"openssl enc as text", []byte(lines64(append([]byte("Salted__"), noise(15, 200)...))), StatusEncrypted},
		{"luks", append([]byte("LUKS\xba\xbe\x00\x02"), noise(16, 2000)...), StatusEncrypted},
		{"keepass", append([]byte("\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x01\x00\x04\x00"), noise(17, 700)...), StatusEncrypted},
		{"pkcs12", der(0x30, []byte{2, 1, 3}, der(0x30, oid(t, hexData), der(0xa0, der(0x04, noise(18, 600))))), StatusEncrypted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := parseBytes(t, "attachment", tc.data)
			if p.res.Status != tc.want || len(p.res.Reasons) == 0 {
				t.Errorf("status %q, reasons %v, want %q with a reason", p.res.Status, p.res.Reasons, tc.want)
			}
			if len(p.segs) != 0 {
				t.Errorf("%d pieces of ciphertext were passed on as text", len(p.segs))
			}
		})
	}
}

// TestNoiseIsNeverText: an unknown binary format, or a key, holds bytes that
// happen to be letters in some old character set.
func TestNoiseIsNeverText(t *testing.T) {
	for _, n := range []int{16, 32, 64, 100, 256, 1000, 5000} {
		wrong := 0
		const rounds = 400
		for i := range uint64(rounds) {
			b := bytes.ReplaceAll(noise(i+uint64(n)<<20, n), []byte{0}, []byte{0x9d}) // a zero byte would give it away
			if st := parseBytes(t, "blob.dat", b).res.Status; st == StatusComplete || st == StatusEmpty {
				wrong++
			}
		}
		// Sixteen random bytes can look like a word or two. More cannot.
		if allowed := map[int]int{16: rounds / 20, 32: rounds / 200}[n]; wrong > allowed {
			t.Errorf("%d of %d blobs of %d bytes were read as text", wrong, rounds, n)
		}
	}
	// Numbers of two bytes each have the zeros of UTF-16 text.
	pcm := make([]byte, 0, 8000)
	r := rand.New(rand.NewPCG(3, 3))
	for range 4000 {
		pcm = append(pcm, byte(r.UintN(256)), 0)
	}
	if st := parseBytes(t, "samples.raw", pcm).res.Status; st != StatusUnsupported {
		t.Errorf("small numbers of two bytes: %q", st)
	}
}

// TestOldCharacterSetsAreStillRead guards the rule above against going too far.
func TestOldCharacterSetsAreStillRead(t *testing.T) {
	de := "Sehr geehrte Frau Müller, für Ihre Prüfung in Köln überweisen wir 120 € zurück. Schöne Grüße, Jürgen Weiß\r\n"
	pl := "Szanowna Pani, zamówienie zostało wysłane do Łodzi. Proszę o kontakt, Żaneta Śliwińska\r\n"
	ru := "Уважаемая Мария, договор подписан, оплата придёт завтра. С уважением, Иван Петров\r\n"
	for _, tc := range []struct {
		name string
		enc  encoding.Encoding
		text string
		find string
	}{
		{"windows-1252", charmap.Windows1252, de, "120 €"},
		{"windows-1252, one line", charmap.Windows1252, "Grüße aus Köln", "Grüße aus Köln"},
		{"windows-1252, one word", charmap.Windows1252, "Café", "Café"},
		{"windows-1252, a price", charmap.Windows1252, "£5", "£5"},
		{"windows-1252 with word breaks", charmap.Windows1252, "Zeile\x0bzwei für Jörg\r\n\x1a", "für Jörg"},
		{"windows-1252, spanish", charmap.Windows1252, "Señora Núñez, ¿vendrá mañana? El niño está bien.", "Señora Núñez, ¿vendrá"},
		{"windows-1250", charmap.Windows1250, pl, "Żaneta Śliwińska"},
		{"windows-1250, czech", charmap.Windows1250, "Příští schůzka s paní Novákovou je v úterý v Žďáru, děkuji.", "Příští schůzka"},
		{"iso-8859-2", charmap.ISO8859_2, pl, "Żaneta Śliwińska"},
		{"windows-1254", charmap.Windows1254, "Sayın Işıl Yıldız, sözleşme bugün imzalandı. Teşekkürler, Çağrı Şahin", "Çağrı Şahin"},
		{"dos 850", charmap.CodePage850, strings.ReplaceAll(de, "€", "EUR"), "Jürgen Weiß"},
		{"macintosh", charmap.Macintosh, strings.ReplaceAll(de, "€", "EUR"), "Jürgen Weiß"},
		{"windows-1251", charmap.Windows1251, ru, "Иван Петров"},
		{"windows-1251 with english", charmap.Windows1251, "Dear Mr. Smith, the contract with Мария Соколова is signed. Please send the invoice to our office in Moscow.", "Мария Соколова"},
		{"koi8-r", charmap.KOI8R, ru, "Иван Петров"},
		{"dos 866", charmap.CodePage866, ru, "Иван Петров"},
		{"windows-1253", charmap.Windows1253, "Αγαπητή Μαρία, η σύμβαση υπογράφηκε χθες. Με εκτίμηση, Νίκος Παπαδόπουλος", "Νίκος Παπαδόπουλος"},
		{"windows-1255", charmap.Windows1255, "שלום מרים, החוזה נחתם אתמול. בברכה, יוסף לוי", "יוסף לוי"},
		{"windows-1256", charmap.Windows1256, "عزيزتي مريم، تم توقيع العقد أمس. مع التحية، يوسف الحداد", "يوسف الحداد"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := parseBytes(t, "letter.txt", enc(t, tc.enc, tc.text))
			if p.res.Status != StatusComplete || !strings.Contains(p.text(), tc.find) {
				t.Errorf("status %q reasons %v, read as %s: %q", p.res.Status, p.res.Reasons, p.res.Properties["charset"], p.text())
			}
		})
	}
	// A few bytes that nobody can place spoil no text, but it is not complete.
	p := parseBytes(t, "form.txt", []byte("Name: Mara Lindqvist\r\nPhone: +46 46 555 01 23\r\nChecked \x9d by hand, box \x8d and box \x8f stay empty.\r\n"+strings.Repeat("The rest is plain text. ", 20)))
	if p.res.Status != StatusPartial || !p.hasReason("uncertain_charset") || !strings.Contains(p.text(), "+46 46 555 01 23") {
		t.Errorf("status %q reasons %v", p.res.Status, p.res.Reasons)
	}
}

// TestReadableTextAroundASealedPart: what can be read is read, and the rest is
// named.
func TestReadableTextAroundASealedPart(t *testing.T) {
	for _, tc := range []struct {
		name, file, data, code string
	}{
		{"mail with a sealed quote", "note.txt", "Hello Mara Lindqvist, see below.\n\n" + armor("PGP MESSAGE", pgpTo(400)) + "\nRegards, Tom\n", "encrypted_block"},
		{"field of a record", "rows.json", `{"to":"Mara Lindqvist","body":"` + strings.ReplaceAll(armor("PGP MESSAGE", pgpTo(200)), "\n", `\n`) + `","end":"Regards, Tom"}`, "encrypted_block"},
		{"vault value in yaml", "vars.yml", "owner: Mara Lindqvist\npassword: !vault |\n          $ANSIBLE_VAULT;1.1;AES256\n          " + hex.EncodeToString(noise(20, 40)) + "\n          " + hex.EncodeToString(noise(21, 40)) + "\nnote: Regards, Tom\n", "encrypted_block"},
		{"sops", "secrets.yaml", "owner: Mara Lindqvist\npassword: ENC[AES256_GCM,data:" + base64.StdEncoding.EncodeToString(noise(22, 20)) + ",iv:AAAA,tag:BBBB,type:str]\nnote: Regards, Tom\n", "encrypted_block"},
		{"openssl value", "app.env", "OWNER=Mara Lindqvist\nTOKEN=" + base64.StdEncoding.EncodeToString(append([]byte("Salted__"), noise(23, 40)...)) + "\nNOTE=Regards, Tom\n", "encrypted_block"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := parseBytes(t, tc.file, []byte(tc.data))
			if p.res.Status != StatusPartial || !p.hasReason(tc.code) {
				t.Errorf("status %q reasons %v", p.res.Status, p.res.Reasons)
			}
			text := p.text()
			if !strings.Contains(text, "Mara Lindqvist") || !strings.Contains(text, "Regards, Tom") {
				t.Errorf("the readable part is missing: %q", text)
			}
			for _, s := range p.segs {
				if strings.Contains(s.Text, "BEGIN PGP") || strings.Contains(s.Text, "AES256") || strings.Contains(s.Text, "U2FsdGVk") {
					t.Errorf("ciphertext was passed on as text: %.60q", s.Text)
				}
			}
		})
	}
}

// A text that only speaks about encryption is a text.
func TestTalkingAboutEncryptionIsNotEncryption(t *testing.T) {
	text := "A message starts with -----BEGIN PGP MESSAGE----- and a vault with $ANSIBLE_VAULT;1.1;AES256.\nSOPS writes ENC[...] in front of a value.\nThis key signs the file:\n" +
		armor("PGP SIGNATURE", noise(30, 60)) + armor("PGP PUBLIC KEY BLOCK", noise(31, 60)) + armor("CERTIFICATE", noise(32, 60)) + "The end.\n"
	p := parseBytes(t, "howto.md", []byte(text))
	if p.res.Status != StatusComplete || !strings.Contains(p.text(), "The end.") || !strings.Contains(p.text(), "a vault with") {
		t.Errorf("status %q reasons %v text %q", p.res.Status, p.res.Reasons, p.text())
	}
}

// TestSignedContentIsRead: a signature is no lock. Invoices, contracts and mail
// travel inside a signed envelope.
func TestSignedContentIsRead(t *testing.T) {
	letter := "Contract with Mara Lindqvist, Storgatan 5, Lund.\n" + strings.Repeat("More of the contract. ", 40) + "\nThe end of it.\n"
	page := zipOf(t, file{"readme.txt", letter})
	for _, tc := range []struct {
		name, file string
		data       []byte
	}{
		{"document", "contract.txt.p7m", signed(t, []byte(letter), false)},
		{"document of unknown length", "contract.txt.p7m", signed(t, []byte(letter), true)},
		{"archive", "contract.zip.p7m", signed(t, page, false)},
		{"archive in pieces", "contract.zip.p7m", signed(t, page, true)},
		{"signed twice", "contract.txt.p7m.p7m", signed(t, signed(t, []byte(letter), false), true)},
		{"as text", "contract.p7m", []byte(armor("PKCS7", signed(t, []byte(letter), false)))},
		{"as bare base64", "contract.p7m", []byte(lines64(signed(t, []byte(letter), true)))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := parseBytes(t, tc.file, tc.data)
			if p.res.Status != StatusComplete || !strings.Contains(p.text(), "Mara Lindqvist") || !strings.Contains(p.text(), "The end of it.") {
				t.Errorf("status %q reasons %v, %d pieces", p.res.Status, p.res.Reasons, len(p.segs))
			}
		})
	}
	// A signature that travels next to its document holds nothing to read.
	apart := der(0x30, oid(t, hexSigned), der(0xa0, der(0x30, []byte{2, 1, 1}, der(0x31, der(0x30, oid(t, "608648016503040201"))), der(0x30, oid(t, hexData)), der(0x31, der(0x30, noise(9, 120))))))
	if p := parseBytes(t, "smime.p7s", apart); p.res.Status != StatusComplete || len(p.segs) != 0 {
		t.Errorf("a separate signature: %q %v", p.res.Status, p.res.Reasons)
	}
	// Damage is damage, and never an endless loop.
	whole := signed(t, []byte(letter), true)
	for _, cut := range []int{40, 90, len(whole) / 2, len(whole) - 3} {
		if st := parseBytes(t, "cut.p7m", whole[:cut]).res.Status; st == StatusComplete || st == StatusEmpty {
			t.Errorf("cut at %d of %d: %q", cut, len(whole), st)
		}
	}
}

func emlOf(headers, body string) []byte {
	return []byte(strings.ReplaceAll("From: Tom <tom@halden.example>\nTo: Ana <ana@halden.example>\nSubject: Quarter\nMIME-Version: 1.0\n"+headers+"\n"+body, "\n", "\r\n"))
}

func TestMailThatHidesItsContent(t *testing.T) {
	inner := "Content-Type: text/plain; charset=utf-8\n\nCall Mara Lindqvist, please.\n"
	b64 := func(b []byte) string { return lines64(b) }
	for _, tc := range []struct {
		name    string
		data    []byte
		status  Status
		reason  string
		visible string
	}{
		{"s/mime for a recipient", emlOf("Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\nContent-Transfer-Encoding: base64\n", b64(enveloped(t, hexEnveloped, 800))), StatusPartial, "encrypted_entry", ""},
		{"s/mime signed in one piece", emlOf("Content-Type: application/pkcs7-mime; smime-type=signed-data; name=smime.p7m\nContent-Transfer-Encoding: base64\n", b64(signed(t, []byte(strings.ReplaceAll(inner, "\n", "\r\n")), true))), StatusComplete, "", "Mara Lindqvist"},
		{"pgp/mime", emlOf("Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=b\n", "--b\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n\n--b\nContent-Type: application/octet-stream; name=encrypted.asc\n\n"+armor("PGP MESSAGE", pgpTo(500))+"\n--b--\n"), StatusPartial, "encrypted_entry", ""},
		{"pgp in the text", emlOf("Content-Type: text/plain\n", "Hi Ana, as discussed with Mara Lindqvist:\n\n"+armor("PGP MESSAGE", pgpTo(500))), StatusPartial, "encrypted_block", "Mara Lindqvist"},
		{"character set nobody knows", emlOf("Content-Type: text/plain; charset=utf-7\n", "+AE0-ara Lindqvist\n"), StatusPartial, "unknown_charset", ""},
		{"character set that does not exist", emlOf("Content-Type: text/plain; charset=\"x-made-up\"\n", "Call Mara Lindqvist\n"), StatusPartial, "unknown_charset", "Mara Lindqvist"},
		{"packing nobody knows", emlOf("Content-Type: text/plain\nContent-Transfer-Encoding: x-uuencode\n", "begin 644 a.txt\n#0V%T\n`\nend\n"), StatusPartial, "unknown_transfer_encoding", ""},
		{"plain", emlOf("Content-Type: text/plain; charset=us-ascii\nContent-Transfer-Encoding: 7bit\n", "Call Mara Lindqvist\n"), StatusComplete, "", "Mara Lindqvist"},
		{"quoted printable", emlOf("Content-Type: text/plain; charset=iso-8859-1\nContent-Transfer-Encoding: Quoted-Printable\n", "Gr=FC=DFe an Mara Lindqvist\n"), StatusComplete, "", "Grüße an Mara"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := parseBytes(t, "message.eml", tc.data)
			if p.res.MediaType != "message/rfc822" {
				t.Fatalf("read as %s", p.res.MediaType)
			}
			if p.res.Status != tc.status || tc.reason != "" && !p.hasReason(tc.reason) {
				t.Errorf("status %q reasons %v, want %q with %q", p.res.Status, p.res.Reasons, tc.status, tc.reason)
			}
			if !strings.Contains(p.text(), "Quarter") || !strings.Contains(p.text(), tc.visible) {
				t.Errorf("the readable part is missing: %q", p.text())
			}
		})
	}
}

// A sealed part of an archive is named with its place.
func TestASealedFileInAnArchive(t *testing.T) {
	p := parseBytes(t, "bundle.zip", zipOf(t, file{"plain.txt", "Mara Lindqvist"}, file{"sealed.gpg", string(pgpTo(700))}, file{"noise.bin", string(noise(40, 700))}))
	if p.res.Status != StatusPartial || !strings.Contains(p.text(), "Mara Lindqvist") {
		t.Fatalf("status %q", p.res.Status)
	}
	got := fmt.Sprint(p.res.Reasons)
	for _, want := range []string{"encrypted_entry sealed.gpg", "unrecognised_format noise.bin"} {
		code, where, _ := strings.Cut(want, " ")
		found := false
		for _, r := range p.res.Reasons {
			found = found || r.Code == code && strings.Contains(r.Where, where)
		}
		if !found {
			t.Errorf("no reason %s for %s in %s", code, where, got)
		}
	}
}

// TestFilesInsideAPDFAreRead: invoices carry their data as an attached file, and
// portfolios are nothing but attachments.
func TestFilesInsideAPDFAreRead(t *testing.T) {
	stream := func(dict, data string) string {
		return fmt.Sprintf("<< %s /Length %d >>\nstream\n%s\nendstream", dict, len(data), data)
	}
	book := string(zipOf(t, file{"list.csv", "name,city\nMara Lindqvist,Lund\nTom Berg,Oslo\n"}))
	// One page is five objects: catalog, pages, font, content, page. The next is 6.
	page := [][]string{{"See the attachment."}}
	for _, tc := range []struct {
		name   string
		extra  []string
		status Status
		want   string
		reason string
	}{
		{"in the list of files", []string{"<< /Names [(list.zip) 7 0 R] >>", "<< /Type /Filespec /F (list.zip) /EF << /F 8 0 R >> >>", stream("/Type /EmbeddedFile", book)}, StatusComplete, "Mara Lindqvist", ""},
		{"behind a note", []string{"<< /Type /Annot /Subtype /FileAttachment /FS << /UF (list.zip) /EF << /UF 7 0 R /F 7 0 R >> >> >>", stream("", book)}, StatusComplete, "Mara Lindqvist", ""},
		{"named by nothing", []string{"<< /Kind /Forgotten /Spec [<< /EF << /F 7 0 R >> >>] >>", stream("", "Call Mara Lindqvist.")}, StatusComplete, "Mara Lindqvist", ""},
		{"sealed", []string{"<< /Type /Filespec /F (list.gpg) /EF << /F 7 0 R >> >>", stream("", string(pgpTo(300)))}, StatusPartial, "", "encrypted_entry"},
		{"packed in an unknown way", []string{"<< /Type /Filespec /F (list.zip) /EF << /F 7 0 R >> >>", stream("/Filter /JBIG2Decode", "xyz")}, StatusPartial, "", "unsupported_filter"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := parseBytes(t, "invoice.pdf", pdfOf(page, false, tc.extra...))
			text := p.text()
			if p.res.Status != tc.status || !strings.Contains(text, "See the attachment") || !strings.Contains(text, tc.want) || tc.reason != "" && !p.hasReason(tc.reason) {
				t.Errorf("status %q reasons %v text %q", p.res.Status, p.res.Reasons, text)
			}
			if tc.want != "" && strings.Count(text, tc.want) != 1 {
				t.Errorf("the file was read %d times", strings.Count(text, tc.want))
			}
		})
	}
	form := pdfOf(page, false, stream("", `<xfa:datasets xmlns:xfa="http://www.xfa.org/schema/xfa-data/1.0/"><xfa:data><claim><holder>Mara Lindqvist</holder></claim></xfa:data></xfa:datasets>`))
	form = bytes.Replace(form, []byte("/Type /Catalog"), []byte("/AcroForm << /XFA [(datasets) 6 0 R] >> /Type /Catalog"), 1)
	if p := parseBytes(t, "claim.pdf", form); p.res.Status != StatusComplete || !strings.Contains(p.text(), "Mara Lindqvist") {
		t.Errorf("form data: status %q reasons %v text %q", p.res.Status, p.res.Reasons, p.text())
	}
}

func FuzzEnvelope(f *testing.F) {
	f.Add(signed(f, []byte("Mara"), true))
	f.Add(signed(f, []byte("Mara"), false))
	f.Add(enveloped(f, hexEnveloped, 40))
	f.Add([]byte(armor("PGP MESSAGE", pgpTo(40))))
	f.Add([]byte("a: ENC[AES256_GCM,data:x]\n$ANSIBLE_VAULT;1.1;AES256\n6162\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			return
		}
		parseBytes(t, "x.p7m", data)
	})
}
