package parse

import (
	"bytes"
	"encoding/base64"
	"strings"
)

// Content that needs a key is recognised by its form and reported as
// encrypted. Its letters are never passed on: they are noise to a classifier,
// and a reader who sees text would believe that the file was inspected.

// sealedHead recognises a file that is encrypted as a whole.
func sealedHead(h []byte) (media string, ok bool) {
	for _, s := range []struct{ start, media string }{
		{"Salted__", "application/x-openssl-encrypted"},
		{"age-encryption.org/v1\n", "application/x-age-encrypted"},
		{"LUKS\xba\xbe", "application/x-luks"},
		{"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5", "application/x-keepass"},
		{"\x03\xd9\xa2\x9a\x65\xfb\x4b\xb5", "application/x-keepass"},
	} {
		if bytes.HasPrefix(h, []byte(s.start)) {
			return s.media, true
		}
	}
	switch {
	case sealedPGP(h):
		return "application/pgp-encrypted", true
	case isPKCS12(h):
		return "application/x-pkcs12", true
	}
	return "", false
}

// sealedPGP reports an OpenPGP message that starts with a wrapped session key
// (RFC 9580): packet type 1 for a public key, type 3 for a password. Both hold
// a version number next, which no text has in that place.
func sealedPGP(h []byte) bool {
	if len(h) < 12 || h[0]&0x80 == 0 {
		return false
	}
	kind, body := int(h[0]&0x3f), h[2:]
	if h[0]&0x40 == 0 {
		// The older form of a packet: the type sits higher, the two low bits
		// tell how many bytes the length has.
		kind = int(h[0]>>2) & 0x0f
		body = h[1+min(1<<(h[0]&3), 4):]
	} else if h[1] >= 192 && h[1] < 224 {
		body = h[3:]
	} else if h[1] == 255 {
		body = h[6:]
	}
	if len(body) < 6 {
		return false
	}
	switch kind {
	case 1:
		return body[0] == 3 && len(body) > 9 && body[9] >= 1 && body[9] <= 35 || body[0] == 6
	case 3:
		return body[0] >= 4 && body[0] <= 6 && body[1] >= 1 && body[1] <= 40 && body[2] < 40
	}
	return false
}

// sealedBlocks are the forms in which ciphertext travels inside a text, by the
// line that begins and the line that ends it.
var sealedBlocks = [][2]string{
	{"-----BEGIN PGP MESSAGE-----", "-----END PGP MESSAGE-----"},
	{"-----BEGIN AGE ENCRYPTED FILE-----", "-----END AGE ENCRYPTED FILE-----"},
	{"-----BEGIN PKCS7-----", "-----END PKCS7-----"},
	{"-----BEGIN CMS-----", "-----END CMS-----"},
}

const (
	vaultMark   = "$ANSIBLE_VAULT;"
	sopsMark    = "ENC[AES256_GCM,"
	opensslMark = "U2FsdGVkX1" // "Salted__" in base64
)

// cutter takes sealed blocks out of a text that arrives in pieces.
type cutter struct {
	end   string // the line that ends the open block; empty outside
	found int
}

// cut returns the readable rest of a piece of text. A piece ends at a line end,
// except for the last one and for lines that are longer than a piece.
func (c *cutter) cut(text string) string {
	if c.end == "" && !strings.Contains(text, "-----BEGIN ") && !strings.Contains(text, vaultMark) && !strings.Contains(text, sopsMark) && !strings.Contains(text, opensslMark) {
		return text
	}
	var out strings.Builder
	for rest := text; rest != ""; {
		if c.end != "" {
			i := strings.Index(rest, c.end)
			if i < 0 {
				return out.String()
			}
			rest = rest[i+len(c.end):]
			c.end = ""
			continue
		}
		line, after, more := strings.Cut(rest, "\n")
		bare := strings.Trim(line, " \t\r>|")
		if end := blockEnd(bare); end != "" && holdsData(after) {
			c.end = end
			c.found++
			rest = after
			continue
		}
		if strings.HasPrefix(bare, vaultMark) {
			if left, ok := cutLines(after, isHex); ok {
				c.found++
				rest = left
				continue
			}
		}
		line, after = c.cutValues(line, after)
		out.WriteString(line)
		if more {
			out.WriteByte('\n')
		}
		rest = after
	}
	return out.String()
}

func blockEnd(line string) string {
	for _, b := range sealedBlocks {
		if line == b[0] {
			return b[1]
		}
	}
	return ""
}

// holdsData tells a message from a text that only shows how one begins: the
// header lines and an empty line may come first, then base64.
func holdsData(text string) bool {
	for range 8 {
		line, rest, _ := strings.Cut(text, "\n")
		line = strings.Trim(line, " \t\r>|")
		if len(line) >= 20 && isBase64(line) {
			return true
		}
		if line != "" && !strings.Contains(line, ": ") {
			return false
		}
		text = rest
	}
	return false
}

// cutLines drops the lines at the start of a text that hold only the given
// characters. ok is false when there is none.
func cutLines(text string, only func(string) bool) (rest string, ok bool) {
	for text != "" {
		line, after, _ := strings.Cut(text, "\n")
		line = strings.Trim(line, " \t\r>|")
		if len(line) < 16 && !ok || line == "" || !only(line) {
			break
		}
		text, ok = after, true
	}
	return text, ok
}

// cutValues takes single encrypted values out of a line.
func (c *cutter) cutValues(line, after string) (string, string) {
	for {
		i := strings.Index(line, sopsMark)
		if i < 0 {
			break
		}
		n := strings.IndexByte(line[i:], ']')
		if n < 0 {
			break
		}
		c.found++
		line = line[:i] + line[i+n+1:]
	}
	for at := 0; ; {
		i := strings.Index(line[at:], opensslMark)
		if i < 0 {
			return line, after
		}
		i += at
		n := i
		for n < len(line) && (base64Char(line[n]) || line[n] == '=') {
			n++
		}
		if n-i < 32 || i > 0 && base64Char(line[i-1]) {
			at = i + len(opensslMark)
			continue
		}
		c.found++
		if strings.TrimSpace(line[n:]) == "" && n-i >= 60 {
			// The value goes on in the next lines, as openssl and base64 write it.
			after, _ = cutLines(after, isBase64)
		}
		line = line[:i] + line[n:]
	}
}

func base64Char(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/'
}

func isBase64(s string) bool {
	s = strings.TrimRight(s, "=")
	for i := range len(s) {
		if !base64Char(s[i]) {
			return false
		}
	}
	return s != ""
}

func isHex(s string) bool {
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return s != ""
}

// envelopeText recognises an envelope that was written as text: with the lines
// of PEM around it, or as bare base64.
func envelopeText(text string) bool {
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, sealedBlocks[2][0]) || strings.HasPrefix(text, sealedBlocks[3][0]) {
		return true
	}
	if !strings.HasPrefix(text, "MI") {
		return false
	}
	line, _, _ := strings.Cut(text, "\n")
	line = strings.TrimSpace(line)
	if len(line) > 64 {
		line = line[:64]
	}
	b, err := base64.RawStdEncoding.DecodeString(line[:len(line)&^3])
	return err == nil && envelopeHead(b)
}

// unwrapText decodes what envelopeText recognised.
func unwrapText(text []byte) []byte {
	var b bytes.Buffer
	for line := range bytes.Lines(text) {
		if line = bytes.TrimSpace(line); !bytes.HasPrefix(line, []byte("-----")) {
			b.Write(line)
		}
	}
	raw := bytes.TrimRight(b.Bytes(), "=")
	out := make([]byte, base64.RawStdEncoding.DecodedLen(len(raw)))
	n, _ := base64.RawStdEncoding.Decode(out, raw) // the envelope itself tells whether it is whole
	return out[:n]
}
