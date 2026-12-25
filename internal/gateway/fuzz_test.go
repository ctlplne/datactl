package gateway

import (
	"bufio"
	"bytes"
	"testing"
)

// The parsers below read from strangers. Each must finish, bound what it
// reads and never panic, whatever the input is.

func FuzzReadICAP(f *testing.F) {
	f.Add([]byte("REQMOD icap://g/web ICAP/1.0\r\nPreview: 4\r\nEncapsulated: req-hdr=0, req-body=24\r\n\r\nPOST / HTTP/1.1\r\n\r\n\r\n4\r\nabcd\r\n0; ieof\r\n\r\n"))
	f.Add([]byte("OPTIONS icap://g/web ICAP/1.0\r\n\r\n"))
	f.Add([]byte("RESPMOD icap://g/web ICAP/1.0\r\nEncapsulated: res-hdr=0, null-body=10\r\n\r\nHTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		req, err := readICAP(bufio.NewReader(bytes.NewReader(b)), admission{admit: func(*icapRequest) (int64, error) { return 1 << 16, nil }}, func() error { return nil })
		if err == nil && req != nil && int64(len(req.Body)) > 1<<16 {
			t.Fatal("the body limit did not hold")
		}
	})
}

func FuzzExtractBody(f *testing.F) {
	f.Add([]byte("--b\r\nContent-Disposition: form-data; name=\"a\"; filename=\"x.txt\"\r\n\r\nhello\r\n--b--\r\n"), "multipart/form-data; boundary=b", "")
	f.Add([]byte("a=b&c=d"), "application/x-www-form-urlencoded", "gzip")
	f.Add([]byte("{\"a\":1}"), "application/json", "deflate")
	f.Fuzz(func(t *testing.T, b []byte, media, enc string) {
		out := extractBody(b, media, enc, nil, 1<<20)
		if out == nil {
			t.Fatal("no result")
		}
	})
}

func FuzzMailParsing(f *testing.F) {
	f.Add("FROM:<a@b.example> SIZE=10 BODY=8BITMIME")
	f.Add("TO:<\"a b\"@c.example>")
	f.Add("FROM:<>")
	f.Fuzz(func(t *testing.T, arg string) {
		if addr, _, ok := parsePath(arg, "FROM"); ok && addr != "" {
			_, _ = validAddress(addr)
		}
		_, _, _ = parsePath(arg, "TO")
	})
}

func FuzzViewMail(f *testing.F) {
	f.Add([]byte("From: a@b.example\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x--\r\n"))
	f.Add([]byte("Content-Type: message/rfc822\r\n\r\nContent-Type: message/rfc822\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = viewMail(b)
		_ = suppressNotice(b, "a@b.example")
	})
}
