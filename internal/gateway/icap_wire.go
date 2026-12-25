package gateway

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
)

// This file is the wire format of ICAP (RFC 3507): requests, the encapsulated
// HTTP message and chunked bodies with previews. It reads from untrusted peers
// and bounds everything it reads.

const (
	maxICAPLine    = 8 << 10
	maxICAPHeaders = 100
	maxHTTPHeader  = 64 << 10
)

var (
	errICAPSyntax  = errors.New("icap: malformed request")
	errICAPVersion = errors.New("icap: unsupported version")
	// errICAPBusy means that the bytes in flight of all connections have
	// reached their bound; the client is told to try again.
	errICAPBusy = errors.New("icap: too many bytes in flight")
)

// icapRequest is one ICAP request with the parts of the encapsulated message
// that this service reads.
type icapRequest struct {
	Method  string
	URI     string
	Service string // last path segment of the URI
	Header  textproto.MIMEHeader

	ReqHdr []byte // raw HTTP request header block, including the final blank line
	ResHdr []byte
	Body   []byte
	// HasBody is false for null-body messages.
	HasBody   bool
	Preview   int  // bytes announced, -1 when no preview was offered
	Previewed bool // the body was shorter than the preview (ieof)
	TooBig    bool // the body went over the limit; Body holds what was read
}

// admission is what the server says about a request after its headers and
// before its body: who may send, how much, and whether there is room now.
type admission struct {
	admit func(*icapRequest) (limit int64, err error)
	take  func(n int64) bool // reserves memory for n body bytes
}

func readLine(br *bufio.Reader, limit int) (string, error) {
	var b []byte
	for {
		chunk, err := br.ReadSlice('\n')
		b = append(b, chunk...)
		if len(b) > limit {
			return "", errICAPSyntax
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if len(b) == 0 {
			return "", err
		}
		return "", io.ErrUnexpectedEOF
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// encapsulated lists the sections announced by the Encapsulated header.
type section struct {
	name   string
	offset int
}

func parseEncapsulated(v string) ([]section, error) {
	var out []section
	for _, f := range strings.Split(v, ",") {
		name, off, ok := strings.Cut(strings.TrimSpace(f), "=")
		n, err := strconv.Atoi(strings.TrimSpace(off))
		if !ok || err != nil || n < 0 || n > 1<<30 {
			return nil, errICAPSyntax
		}
		switch name = strings.ToLower(strings.TrimSpace(name)); name {
		case "req-hdr", "res-hdr", "req-body", "res-body", "null-body", "opt-body":
		default:
			return nil, errICAPSyntax
		}
		if len(out) > 0 && n < out[len(out)-1].offset {
			return nil, errICAPSyntax
		}
		out = append(out, section{name, n})
	}
	if len(out) == 0 || len(out) > 4 || out[0].offset != 0 {
		return nil, errICAPSyntax
	}
	return out, nil
}

// readICAP reads one request. maxBody bounds the body; a larger body is read
// no further and flagged. cont is called when the client sent a preview that
// did not hold the whole body and the rest must be asked for.
func readICAP(br *bufio.Reader, adm admission, cont func() error) (*icapRequest, error) {
	line, err := readLine(br, maxICAPLine)
	for err == nil && line == "" { // tolerate stray blank lines between requests
		line, err = readLine(br, maxICAPLine)
	}
	if err != nil {
		return nil, err
	}
	f := strings.Fields(line)
	if len(f) != 3 {
		return nil, errICAPSyntax
	}
	if f[2] != "ICAP/1.0" {
		if strings.HasPrefix(f[2], "ICAP/") {
			return nil, errICAPVersion
		}
		return nil, errICAPSyntax
	}
	req := &icapRequest{Method: strings.ToUpper(f[0]), URI: f[1], Header: textproto.MIMEHeader{}, Preview: -1}
	if i := strings.IndexAny(f[1], "?#"); i >= 0 {
		req.Service = f[1][:i]
	} else {
		req.Service = f[1]
	}
	if i := strings.LastIndexByte(req.Service, '/'); i >= 0 {
		req.Service = req.Service[i+1:]
	}
	for n := 0; ; n++ {
		l, err := readLine(br, maxICAPLine)
		if err != nil {
			return nil, errors.Join(errICAPSyntax, err)
		}
		if l == "" {
			break
		}
		if n >= maxICAPHeaders {
			return nil, errICAPSyntax
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok || k == "" || strings.ContainsAny(k, " \t") {
			return nil, errICAPSyntax
		}
		req.Header.Add(k, strings.TrimSpace(v))
	}
	if v := req.Header.Get("Preview"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, errICAPSyntax
		}
		req.Preview = n
	}
	var maxBody int64
	if adm.admit != nil {
		if maxBody, err = adm.admit(req); err != nil {
			return req, err
		}
	}
	if req.Method == http.MethodOptions && req.Header.Get("Encapsulated") == "" {
		return req, nil
	}
	secs, err := parseEncapsulated(req.Header.Get("Encapsulated"))
	if err != nil {
		return nil, err
	}
	for i, sec := range secs {
		var next int
		switch sec.name {
		case "req-hdr", "res-hdr":
			if i+1 >= len(secs) {
				return nil, errICAPSyntax
			}
			next = secs[i+1].offset
			size := next - sec.offset
			if size < 2 || size > maxHTTPHeader {
				return nil, errICAPSyntax
			}
			buf := make([]byte, size)
			if _, err := io.ReadFull(br, buf); err != nil {
				return nil, errors.Join(errICAPSyntax, err)
			}
			if sec.name == "req-hdr" {
				req.ReqHdr = buf
			} else {
				req.ResHdr = buf
			}
		case "req-body", "res-body", "opt-body":
			if i != len(secs)-1 {
				return nil, errICAPSyntax
			}
			req.HasBody = true
			body, ieof, big, err := readChunked(br, maxBody, req.Preview, adm.take, cont)
			req.Body, req.Previewed, req.TooBig = body, ieof, big
			if err != nil {
				return req, err
			}
		case "null-body":
			if i != len(secs)-1 {
				return nil, errICAPSyntax
			}
		}
	}
	return req, nil
}

// readChunked reads a chunked body. With a preview, the first run of chunks
// ends at a zero chunk; "ieof" says that this was the whole body, otherwise
// cont asks the client to go on and the rest follows. A body over the limit
// stops the read, and the connection cannot be reused after that.
func readChunked(br *bufio.Reader, limit int64, preview int, take func(int64) bool, cont func() error) (body []byte, ieof, tooBig bool, err error) {
	var buf bytes.Buffer
	previewing := preview >= 0
	for {
		l, e := readLine(br, 256)
		if e != nil {
			return nil, false, false, errors.Join(errICAPSyntax, e)
		}
		sizeText, ext, _ := strings.Cut(l, ";")
		sizeText = strings.TrimSpace(sizeText)
		if sizeText == "" || len(sizeText) > 12 {
			return nil, false, false, errICAPSyntax
		}
		n, e := strconv.ParseInt(sizeText, 16, 64)
		if e != nil || n < 0 {
			return nil, false, false, errICAPSyntax
		}
		if n == 0 {
			// The zero chunk ends with a blank line; trailers are not used.
			if end, e := readLine(br, 256); e != nil || end != "" {
				return nil, false, false, errICAPSyntax
			}
			if previewing {
				previewing = false
				if strings.Contains(strings.ToLower(ext), "ieof") {
					return buf.Bytes(), true, false, nil
				}
				if cont != nil {
					if e := cont(); e != nil {
						return nil, false, false, e
					}
				}
				continue
			}
			return buf.Bytes(), false, false, nil
		}
		if take != nil && !take(min(n, max(limit-int64(buf.Len()), 0))) {
			return nil, false, false, errICAPBusy
		}
		if int64(buf.Len())+n > limit {
			// Keep what fits, flag the rest, and stop reading.
			room := limit - int64(buf.Len())
			if room > 0 {
				if _, e := io.CopyN(&buf, br, room); e != nil {
					return nil, false, false, errors.Join(errICAPSyntax, e)
				}
			}
			return buf.Bytes(), false, true, nil
		}
		if _, e := io.CopyN(&buf, br, n); e != nil {
			return nil, false, false, errors.Join(errICAPSyntax, e)
		}
		if end, e := readLine(br, 8); e != nil || end != "" {
			return nil, false, false, errICAPSyntax
		}
	}
}

// writeChunked writes a body as chunks.
func writeChunked(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n := min(len(b), 16<<10)
		if _, err := fmt.Fprintf(w, "%x\r\n", n); err != nil {
			return err
		}
		if _, err := w.Write(b[:n]); err != nil {
			return err
		}
		if _, err := io.WriteString(w, "\r\n"); err != nil {
			return err
		}
		b = b[n:]
	}
	_, err := io.WriteString(w, "0\r\n\r\n")
	return err
}
