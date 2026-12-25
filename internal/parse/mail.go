package parse

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"

	"golang.org/x/text/transform"
)

const maxHeaderBlock = 1 << 20

// readHeaderBlock reads lines up to and including the blank line that ends a
// header, refusing headers larger than maxHeaderBlock.
func readHeaderBlock(br *bufio.Reader) ([]byte, error) {
	var buf bytes.Buffer
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			buf.Write(line)
			if buf.Len() > maxHeaderBlock {
				return nil, errors.New("headers too large")
			}
			continue
		}
		buf.Write(line)
		if buf.Len() > maxHeaderBlock {
			return nil, errors.New("headers too large")
		}
		trim := strings.TrimRight(string(line), "\r\n")
		if trim == "" && len(line) > 0 || err != nil {
			return buf.Bytes(), nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
		}
	}
}

var wordDecoder = &mime.WordDecoder{CharsetReader: func(label string, in io.Reader) (io.Reader, error) {
	enc := encodingFor(label)
	if enc == nil {
		return nil, fmt.Errorf("unknown charset")
	}
	return transform.NewReader(in, enc.NewDecoder()), nil
}}

func decodeHeader(s string) string {
	if d, err := wordDecoder.DecodeHeader(s); err == nil {
		return d
	}
	return s
}

func (r *run) parseEML(br *bufio.Reader, _ detected) error {
	return r.mimeMessage(br, 0)
}

func (r *run) mimeMessage(br *bufio.Reader, depth int) error {
	hb, err := readHeaderBlock(br)
	if err != nil {
		r.fail(StatusCorrupt, "malformed_message", "headers", "the message headers are too large")
		return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
	}
	msg, err := mail.ReadMessage(io.MultiReader(bytes.NewReader(hb), br))
	if err != nil {
		r.fail(StatusCorrupt, "malformed_message", "headers", "the message headers could not be read")
		return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
	}
	for _, h := range []string{"From", "To", "Cc", "Bcc", "Reply-To", "Sender", "Subject", "Date"} {
		for i, v := range msg.Header[textproto.CanonicalMIMEHeaderKey(h)] {
			if i >= 4 {
				break
			}
			if err := r.meta("headers", h, decodeHeader(v)); err != nil {
				return err
			}
		}
	}
	return r.mimePart(textproto.MIMEHeader(msg.Header), msg.Body, depth, "")
}

func (r *run) decodeBody(h textproto.MIMEHeader, body io.Reader) io.Reader {
	packing, _, _ := strings.Cut(h.Get("Content-Transfer-Encoding"), ";")
	switch strings.ToLower(strings.TrimSpace(packing)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, &stripReader{rd: body})
	case "quoted-printable":
		return quotedprintable.NewReader(body)
	case "", "7bit", "8bit", "binary":
	default:
		r.degrade("unknown_transfer_encoding", "body", "a part of the message is packed in a way that this version does not undo")
	}
	return body
}

// stripReader drops characters that are not base64 so that stray bytes in a
// damaged message do not abort decoding.
type stripReader struct{ rd io.Reader }

func (s *stripReader) Read(p []byte) (int, error) {
	n, err := s.rd.Read(p)
	w := 0
	for _, c := range p[:n] {
		if c == '=' || c == '+' || c == '/' || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
			p[w] = c
			w++
		}
	}
	if w == 0 && err == nil {
		return 0, nil
	}
	return w, err
}

// textFor decodes a text part with its declared charset when it is usable,
// otherwise by detection.
func (r *run) textFor(rd io.Reader, label string) (*textReader, string) {
	br := newBufReader(rd)
	head, _ := br.Peek(8192)
	ci := detectCharset(head)
	if label != "" {
		enc := encodingFor(label)
		switch {
		case enc == nil:
			r.degrade("unknown_charset", "body", "a part of the message names a character set that this version does not know")
		case ci.enc == nil && ci.name == "utf-8" && ci.evidence == "valid_utf8" && !stateful(label):
			// declared but the bytes are valid UTF-8: trust the bytes
		case !ci.binary:
			ci = charsetInfo{name: strings.ToLower(strings.TrimSpace(label)), enc: enc, evidence: "declared"}
		}
	}
	switch {
	case ci.binary:
		r.degrade("undecodable_bytes", "body", "a text part of the message is not text")
	case ci.unsure:
		r.degrade("uncertain_charset", "body", "the character set is not known, so letters outside ASCII may be wrong")
	}
	return newTextReader(br, ci), ci.name
}

// stateful character sets write other scripts with ASCII bytes, so that every
// text in them is valid UTF-8 as well.
func stateful(label string) bool {
	label = strings.ToLower(label)
	return strings.Contains(label, "2022") || strings.Contains(label, "hz-gb")
}

func (r *run) mimePart(h textproto.MIMEHeader, body io.Reader, depth int, fallbackName string) error {
	if err := r.ctxErr(); err != nil {
		return err
	}
	if depth > r.lim.MaxDepth {
		r.degrade("max_depth", "body", "nested message parts deeper than the limit were skipped")
		return nil
	}
	ctype, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || ctype == "" {
		ctype, params = "text/plain", map[string]string{}
	}
	disp, dparams, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	name := dparams["filename"]
	if name == "" {
		name = params["name"]
	}
	name = decodeHeader(name)
	if name == "" {
		name = fallbackName
	}
	data := r.guard(r.decodeBody(h, body), "body", nil)
	attachment := disp == "attachment" || (name != "" && !strings.HasPrefix(ctype, "text/") && !strings.HasPrefix(ctype, "multipart/"))
	switch {
	case strings.HasPrefix(ctype, "multipart/"):
		boundary := params["boundary"]
		if boundary == "" {
			r.degrade("malformed_message", "body", "multipart without boundary")
			return nil
		}
		mr := multipart.NewReader(data, boundary)
		for i := 0; ; i++ {
			p, err := mr.NextRawPart()
			if err != nil {
				if !errors.Is(err, io.EOF) && !errors.Is(err, errLimit) && !errors.Is(err, errHalt) && r.ctx.Err() == nil {
					r.degrade("malformed_message", "body", "the message ended unexpectedly")
				}
				return nil
			}
			if err := r.entry("part"); err != nil {
				return err
			}
			if err := r.mimePart(p.Header, p, depth+1, fmt.Sprintf("part %d", i+1)); err != nil {
				return err
			}
		}
	case ctype == "application/pkcs7-mime" || ctype == "application/x-pkcs7-mime":
		return r.sealedPart(data, orDefault(name, "smime.p7m"), depth)
	case ctype == "message/rfc822" && !attachment:
		return r.nested(orDefault(name, "attached message"), data)
	case attachment || (!strings.HasPrefix(ctype, "text/") && ctype != "message/rfc822"):
		return r.nested(orDefault(name, "attachment"), data)
	case ctype == "text/html":
		tr, cs := r.textFor(data, params["charset"])
		r.prop("charset", cs)
		return r.parseHTML(tr, "html body")
	default:
		tr, cs := r.textFor(data, params["charset"])
		r.prop("charset", cs)
		kind := KindText
		if ctype == "text/calendar" || ctype == "text/x-vcard" || ctype == "text/vcard" {
			kind = KindField
		}
		err := r.plainText(tr, kind)
		if tr.bad && err == nil {
			r.degrade("undecodable_bytes", "body", "some bytes could not be decoded")
		}
		return err
	}
}

// sealedPart reads mail that is signed or encrypted in one piece. The signed
// form holds the whole message part, with attachments, inside the envelope.
func (r *run) sealedPart(rd io.Reader, name string, depth int) error {
	br := newBufReader(rd)
	head, _ := br.Peek(64)
	if !envelopeHead(head) {
		return r.nested(name, br)
	}
	e, err := openEnvelope(r.loadBytes(br, name))
	if cerr := r.ctxErr(); cerr != nil {
		return cerr
	}
	switch {
	case err != nil:
		r.degrade("malformed_envelope", name, "the signed or encrypted envelope is damaged or cut off")
	case e.sealed:
		r.degrade("encrypted_entry", name, "the message is encrypted for its recipients")
	case e.other:
		r.degrade("unsupported_envelope", name, "the envelope holds no document that this version reads")
	case e.content != nil && isMessagePart(e.content):
		return r.mimeMessage(newBufReader(bytes.NewReader(e.content)), depth+1)
	case e.content != nil:
		return r.nested(name, bytes.NewReader(e.content))
	}
	return nil
}

func orDefault(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

// parseMBOX splits a mailbox on "From " lines and parses each message.
func (r *run) parseMBOX(br *bufio.Reader, _ detected) error {
	maxMsg := int(min(r.lim.MaxInputBytes, 128<<20))
	var cur []byte
	over := false
	n := 0
	flush := func() error {
		if len(cur) == 0 && !over {
			return nil
		}
		n++
		label := fmt.Sprintf("message %d", n)
		if err := r.entry(label); err != nil {
			return err
		}
		if over {
			r.degrade("message_too_large", label, "a message exceeded the size limit and was skipped")
			over = false
			cur = nil
			return nil
		}
		err := r.nested(label, bytes.NewReader(cur))
		cur = nil
		return err
	}
	first := true
	for {
		line, err := br.ReadSlice('\n')
		full := line
		for errors.Is(err, bufio.ErrBufferFull) { // very long line: keep reading
			var more []byte
			more, err = br.ReadSlice('\n')
			if len(full)+len(more) <= maxMsg {
				full = append(append([]byte(nil), full...), more...)
			}
		}
		if len(full) > 0 {
			if bytes.HasPrefix(full, []byte("From ")) && mboxStart.Match(full) && (first || len(cur) == 0 || endsBlank(cur)) {
				if ferr := flush(); ferr != nil {
					return ferr
				}
			} else if !over {
				l := full
				if i := 0; bytes.HasPrefix(l, []byte(">")) {
					for i < len(l) && l[i] == '>' {
						i++
					}
					if bytes.HasPrefix(l[i:], []byte("From ")) {
						l = l[1:]
					}
				}
				if len(cur)+len(l) > maxMsg {
					over = true
					cur = nil
				} else {
					cur = append(cur, l...)
				}
			}
			first = false
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				r.readFailure(err, "mailbox")
			}
			break
		}
	}
	return flush()
}

func endsBlank(b []byte) bool {
	return bytes.HasSuffix(b, []byte("\n\n")) || bytes.HasSuffix(b, []byte("\n\r\n"))
}
