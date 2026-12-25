package parse

import (
	"bufio"
	"bytes"
	"errors"
	"strings"
)

// This file reads the envelope of the Cryptographic Message Syntax (RFC 5652):
// signed and encrypted mail, and documents that are signed in one file with the
// ending .p7m, such as invoices and contracts. A signature is no lock: the
// signed content is read. Signatures and certificates are not checked here.

var (
	oidPKCS7     = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07}
	oidSMIME     = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01}
	oidPlainData = append(bytes.Clone(oidPKCS7), 1)
	oidSigned    = append(bytes.Clone(oidPKCS7), 2)
	oidSealed    = [][]byte{append(bytes.Clone(oidPKCS7), 3), append(bytes.Clone(oidPKCS7), 4), append(bytes.Clone(oidPKCS7), 6), append(bytes.Clone(oidSMIME), 23)}
)

const (
	tagOID    = 0x06
	tagOctets = 0x04
	tagSeq    = 0x30
	tagWrap0  = 0xa0 // the explicit tag [0]
)

var errEnvelope = errors.New("parse: malformed envelope")

// element reads one ASN.1 element in the basic encoding: its tag, its content
// and what follows it. Elements of unknown length, which programs write that
// sign a stream, end at two zero bytes.
func element(b []byte, depth int) (tag byte, body, rest []byte, err error) {
	if depth > 24 || len(b) < 2 || b[0]&0x1f == 0x1f {
		return 0, nil, nil, errEnvelope
	}
	tag = b[0]
	n, head := int(b[1]), 2
	switch {
	case b[1] == 0x80:
		if tag&0x20 == 0 {
			return 0, nil, nil, errEnvelope
		}
		for rest = b[2:]; ; {
			if len(rest) >= 2 && rest[0] == 0 && rest[1] == 0 {
				return tag, b[2 : len(b)-len(rest)], rest[2:], nil
			}
			if _, _, rest, err = element(rest, depth+1); err != nil {
				return 0, nil, nil, err
			}
		}
	case b[1] > 0x80:
		k := int(b[1] & 0x7f)
		if k > 4 || len(b) < 2+k {
			return 0, nil, nil, errEnvelope
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		head += k
	}
	if n < 0 || n > len(b)-head {
		return 0, nil, nil, errEnvelope
	}
	return tag, b[head : head+n], b[head+n:], nil
}

// child reads the next element and requires its tag.
func child(b []byte, want byte) (body, rest []byte, err error) {
	tag, body, rest, err := element(b, 0)
	if err == nil && tag != want {
		err = errEnvelope
	}
	return body, rest, err
}

// octets returns a byte string, joined when it was written in pieces.
func octets(b []byte, depth int) ([]byte, error) {
	tag, body, _, err := element(b, 0)
	switch {
	case err != nil:
		return nil, err
	case tag == tagOctets:
		return body, nil
	case tag != tagOctets|0x20 || depth > 8:
		return nil, errEnvelope
	}
	var out []byte
	for len(body) > 0 {
		_, _, rest, err := element(body, 0)
		if err != nil {
			return nil, err
		}
		piece, err := octets(body[:len(body)-len(rest)], depth+1)
		if err != nil {
			return nil, err
		}
		out, body = append(out, piece...), rest
	}
	return out, nil
}

// envelopeHead recognises the start of an envelope.
func envelopeHead(h []byte) bool {
	if len(h) < 20 || h[0] != tagSeq {
		return false
	}
	at := 2
	if h[1] > 0x80 {
		at += int(h[1] & 0x7f)
	}
	return len(h) >= at+13 && h[at] == tagOID && (bytes.HasPrefix(h[at+2:], oidPKCS7) || bytes.HasPrefix(h[at+2:], oidSMIME))
}

// isPKCS12 recognises a key store: version 3, then an envelope.
func isPKCS12(h []byte) bool {
	if len(h) < 24 || h[0] != tagSeq {
		return false
	}
	at := 2
	if h[1] > 0x80 {
		at += int(h[1] & 0x7f)
	}
	return len(h) >= at+23 && bytes.HasPrefix(h[at:], []byte{2, 1, 3, tagSeq}) && envelopeHead(h[at+3:])
}

type envelope struct {
	sealed  bool   // encrypted for somebody
	other   bool   // signed content of a kind that is no document
	content []byte // nil when the signature travels apart from its document
}

func openEnvelope(b []byte) (envelope, error) {
	var e envelope
	outer, _, err := child(b, tagSeq)
	if err != nil {
		return e, err
	}
	kind, rest, err := child(outer, tagOID)
	if err != nil {
		return e, err
	}
	for _, s := range oidSealed {
		if bytes.Equal(kind, s) {
			e.sealed = true
			return e, nil
		}
	}
	if !bytes.Equal(kind, oidSigned) {
		e.other = true
		return e, nil
	}
	if rest, _, err = child(rest, tagWrap0); err != nil {
		return e, err
	}
	if rest, _, err = child(rest, tagSeq); err != nil {
		return e, err
	}
	// The version and the digest algorithms come before the content.
	for range 2 {
		if _, _, rest, err = element(rest, 0); err != nil {
			return e, err
		}
	}
	inner, _, err := child(rest, tagSeq)
	if err != nil {
		return e, err
	}
	if kind, rest, err = child(inner, tagOID); err != nil {
		return e, err
	}
	if len(rest) == 0 {
		return e, nil
	}
	if !bytes.Equal(kind, oidPlainData) {
		e.other = true
		return e, nil
	}
	if rest, _, err = child(rest, tagWrap0); err != nil {
		return e, err
	}
	e.content, err = octets(rest, 0)
	return e, err
}

// parseEnvelope reads a signed document or mail and reports an encrypted one.
func (r *run) parseEnvelope(br *bufio.Reader, name string, text bool) error {
	data := r.loadBytes(br, "")
	if text {
		data = unwrapText(data)
	}
	if err := r.ctxErr(); err != nil {
		return err
	}
	e, err := openEnvelope(data)
	switch {
	case err != nil:
		r.fail(StatusCorrupt, "malformed_envelope", "", "the signed or encrypted envelope is damaged or cut off")
		return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
	case e.sealed:
		r.fail(StatusEncrypted, "encrypted_content", "", "the content is encrypted for its recipients")
		return nil
	case e.other:
		r.fail(StatusUnsupported, "unsupported_envelope", "", "the envelope holds no document that this version reads")
		return nil
	case e.content == nil:
		r.prop("signature", "separate")
		return nil // the document that it signs is another file
	}
	r.prop("signature", "enclosing")
	return r.signed(name, e.content)
}

// signed reads the content of a signed envelope. Signed mail holds a message
// part with its headers, everything else is a file.
func (r *run) signed(name string, content []byte) error {
	if err := r.charge(int64(len(content))); err != nil {
		return err
	}
	if isMessagePart(content) {
		return r.mimeMessage(newBufReader(bytes.NewReader(content)), r.depth+1)
	}
	for _, end := range []string{".p7m", ".P7M", ".p7s", ".p7"} {
		name = strings.TrimSuffix(name, end)
	}
	return r.nested(orDefault(name, "signed content"), bytes.NewReader(content))
}

// isMessagePart recognises the headers with which signed mail begins.
func isMessagePart(b []byte) bool {
	line, _, _ := bytes.Cut(b[:min(len(b), 512)], []byte("\n"))
	key, _, ok := bytes.Cut(line, []byte(":"))
	if !ok {
		return false
	}
	switch strings.ToLower(string(key)) {
	case "content-type", "mime-version", "content-transfer-encoding", "content-disposition":
		return true
	}
	return false
}
