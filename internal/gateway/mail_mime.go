package gateway

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"

	"golang.org/x/text/encoding/ianaindex"
	"golang.org/x/text/transform"
)

// A value can be cut in two by the structure of a message: half in one text
// part, half in the next. A reader of the message sees the two halves one
// after the other, so the gateway looks at the text of all parts joined too.
//
// Whether the message could be read is what the parser says (internal/parse):
// unknown encodings and character sets, sealed envelopes, unknown formats and
// damage. This walk adds only what the parser does not report, which is PGP,
// and the bound of the joined text itself.

const (
	maxMailDepth = 8
	maxMailParts = 2000
	maxFlatBytes = 16 << 20
)

type mailView struct {
	text    []byte // decoded text of all text parts, joined
	opaque  string // the message is encrypted
	partial string // the joined text does not hold all of the message's text
}

// viewMail walks a message.
func viewMail(data []byte) mailView {
	var v mailView
	n := 0
	partial := func() { v.partial = "the message has more text or parts than the gateway joins" }
	var walk func(h map[string][]string, body []byte, depth int)
	hdr := func(h map[string][]string, k string) string {
		for key, vs := range h {
			if strings.EqualFold(key, k) && len(vs) > 0 {
				return vs[0]
			}
		}
		return ""
	}
	walk = func(h map[string][]string, body []byte, depth int) {
		if n++; n > maxMailParts || depth > maxMailDepth {
			partial()
			return
		}
		mt, params, err := mime.ParseMediaType(hdr(h, "Content-Type"))
		if err != nil || mt == "" {
			mt = "text/plain"
		}
		switch {
		case mt == "multipart/encrypted", mt == "application/pgp-encrypted":
			v.opaque = "the message is encrypted"
			return
		case strings.HasPrefix(mt, "multipart/") && params["boundary"] != "":
			mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
			for {
				p, err := mr.NextRawPart()
				if err != nil {
					return
				}
				b, _ := io.ReadAll(p)
				walk(p.Header, b, depth+1)
			}
		case mt == "message/rfc822":
			if m, err := mail.ReadMessage(bytes.NewReader(body)); err == nil {
				inner, _ := io.ReadAll(m.Body)
				walk(m.Header, inner, depth+1)
			}
			return
		}
		raw := decodeTransfer(hdr(h, "Content-Transfer-Encoding"), body)
		if bytes.Contains(raw, []byte("-----BEGIN PGP MESSAGE-----")) {
			v.opaque = "the message is encrypted"
		}
		if !strings.HasPrefix(mt, "text/") {
			return
		}
		if text := decodeCharset(params["charset"], raw); len(v.text)+len(text) <= maxFlatBytes {
			v.text = append(v.text, text...)
		} else {
			partial()
		}
	}
	if m, err := mail.ReadMessage(bytes.NewReader(data)); err == nil {
		body, _ := io.ReadAll(m.Body) // the message is in memory already
		walk(m.Header, body, 0)
	}
	return v
}

// decodeTransfer undoes a transfer encoding where it can; where it cannot the
// bytes stay as they are.
func decodeTransfer(enc string, b []byte) []byte {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		clean := bytes.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, b)
		if dec, err := base64.StdEncoding.DecodeString(string(clean)); err == nil {
			return dec
		}
		if dec, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(string(clean), "=")); err == nil {
			return dec
		}
	case "quoted-printable":
		if dec, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(b))); err == nil {
			return dec
		}
	}
	return b
}

// decodeCharset turns text into UTF-8 when the character set is known.
func decodeCharset(label string, b []byte) []byte {
	label = strings.ToLower(strings.TrimSpace(label))
	if label == "" || label == "utf-8" || label == "us-ascii" {
		return b
	}
	enc, err := ianaindex.IANA.Encoding(label)
	if err != nil || enc == nil {
		return b
	}
	out, _, err := transform.Bytes(enc.NewDecoder(), b)
	if err != nil {
		return b
	}
	return out
}
