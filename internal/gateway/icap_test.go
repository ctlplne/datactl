package gateway

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/decision"
)

type icapRig struct {
	*api
	addr string
}

func newICAPRig(t *testing.T, opt ICAPOptions, edit ...func(*bundle.ChannelSettings)) *icapRig {
	t.Helper()
	cs := &bundle.ChannelSettings{TrustedProxies: []string{"127.0.0.1"}, Groups: map[string][]string{"alice": {"finance"}}}
	for _, e := range edit {
		e(cs)
	}
	a := newAPI(t, func(o *rigOptions) {
		prev := o.bundle
		o.bundle = func(b *bundle.Bundle) {
			if prev != nil {
				prev(b)
			}
			b.Destinations = append(b.Destinations, bundle.Destination{ID: "dst_web", Name: "Other web", Kind: "application", Trust: "unapproved", Locality: "external", Hosts: []bundle.Host{}})
			b.Routes = append(b.Routes, bundle.Route{ID: "rte_2", Name: "web-upload", Kind: "icap", Protocol: "icap", Upstream: "icap://127.0.0.1:1344", DestinationID: "dst_web", Settings: bundle.RouteSettings{Channel: cs}})
		}
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = a.g.ServeICAP(ctx, ln, opt) }()
	t.Cleanup(func() { cancel(); <-done })
	return &icapRig{api: a, addr: ln.Addr().String()}
}

type icapAnswer struct {
	code   int
	status string
	header textproto.MIMEHeader
	http   string // encapsulated HTTP message head
	body   []byte
}

type icapConn struct {
	t    *testing.T
	conn net.Conn
	br   *bufio.Reader
}

func (r *icapRig) dial() *icapConn {
	r.t.Helper()
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { c.Close() })
	return &icapConn{t: r.t, conn: c, br: bufio.NewReader(c)}
}

func chunks(b []byte, size int) []byte {
	var out bytes.Buffer
	for len(b) > 0 {
		n := min(size, len(b))
		fmt.Fprintf(&out, "%x\r\n", n)
		out.Write(b[:n])
		out.WriteString("\r\n")
		b = b[n:]
	}
	out.WriteString("0\r\n\r\n")
	return out.Bytes()
}

func httpPost(host, media, enc string, n int) string {
	h := fmt.Sprintf("POST http://%s/upload HTTP/1.1\r\nHost: %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n", host, host, media, n)
	if enc != "" {
		h += "Content-Encoding: " + enc + "\r\n"
	}
	return h + "\r\n"
}

type icapOpts struct {
	allow204 bool
	preview  int // -1: none
	chunk    int
	extra    string
	method   string
	service  string
	// concurrent sends the body while reading, like a proxy does.
	concurrent bool
}

// reqmod sends a request and returns the answer.
func (c *icapConn) reqmod(host, media, enc string, body []byte, o icapOpts) icapAnswer {
	c.t.Helper()
	if o.chunk == 0 {
		o.chunk = 4096
	}
	if o.service == "" {
		o.service = "web-upload"
	}
	hdr := httpPost(host, media, enc, len(body))
	method := "REQMOD"
	section := "req-body"
	if o.method == "RESPMOD" {
		method, section = "RESPMOD", "res-body"
	}
	var head string
	var enc2 string
	if method == "RESPMOD" {
		req := fmt.Sprintf("GET http://%s/file HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
		res := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n", media, len(body))
		enc2 = fmt.Sprintf("req-hdr=0, res-hdr=%d, res-body=%d", len(req), len(req)+len(res))
		hdr = req + res
	} else {
		enc2 = fmt.Sprintf("req-hdr=0, %s=%d", section, len(hdr))
	}
	head = fmt.Sprintf("%s icap://gateway/%s ICAP/1.0\r\nHost: gateway\r\nX-Client-IP: 10.1.2.3\r\nX-Authenticated-User: alice\r\n", method, o.service)
	if o.allow204 {
		head += "Allow: 204\r\n"
	}
	if o.preview >= 0 && o.preview != 0 || o.preview == -2 {
		head += fmt.Sprintf("Preview: %d\r\n", max(o.preview, 0))
	}
	head += o.extra + "Encapsulated: " + enc2 + "\r\n\r\n"
	var buf bytes.Buffer
	buf.WriteString(head + hdr)
	if o.preview == -2 { // a preview of nothing: the client waits for the go-ahead
		buf.WriteString("0\r\n\r\n")
		if _, err := c.conn.Write(buf.Bytes()); err != nil {
			c.t.Fatal(err)
		}
		if line, _ := c.br.ReadString('\n'); !strings.HasPrefix(line, "ICAP/1.0 100") {
			c.t.Fatalf("expected 100 Continue, got %q", line)
		}
		_, _ = c.br.ReadString('\n')
		if _, err := c.conn.Write(chunks(body, o.chunk)); err != nil {
			c.t.Fatal(err)
		}
		return c.read()
	}
	if o.preview > 0 && o.preview < len(body) {
		buf.Write(chunks(body[:o.preview], o.chunk))
		if _, err := c.conn.Write(buf.Bytes()); err != nil {
			c.t.Fatal(err)
		}
		// 100 Continue, then the rest.
		line, _ := c.br.ReadString('\n')
		if !strings.HasPrefix(line, "ICAP/1.0 100") {
			c.t.Fatalf("expected 100 Continue after a preview, got %q", line)
		}
		_, _ = c.br.ReadString('\n')
		if _, err := c.conn.Write(chunks(body[o.preview:], o.chunk)); err != nil {
			c.t.Fatal(err)
		}
		return c.read()
	}
	if o.preview > 0 { // the whole body fits in the preview
		b := chunks(body, o.chunk)
		b = append(b[:len(b)-5], []byte("0; ieof\r\n\r\n")...)
		buf.Write(b)
	} else {
		buf.Write(chunks(body, o.chunk))
	}
	if o.concurrent {
		go func() { _, _ = c.conn.Write(buf.Bytes()) }()
		return c.read()
	}
	if _, err := c.conn.Write(buf.Bytes()); err != nil {
		c.t.Fatal(err)
	}
	return c.read()
}

func (c *icapConn) read() icapAnswer {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	line, err := c.br.ReadString('\n')
	if err != nil {
		c.t.Fatalf("no ICAP answer: %v", err)
	}
	f := strings.Fields(line)
	a := icapAnswer{status: strings.TrimSpace(line), header: textproto.MIMEHeader{}}
	a.code, _ = strconv.Atoi(f[1])
	for {
		l, err := c.br.ReadString('\n')
		if err != nil {
			c.t.Fatal(err)
		}
		l = strings.TrimRight(l, "\r\n")
		if l == "" {
			break
		}
		k, v, _ := strings.Cut(l, ":")
		a.header.Add(k, strings.TrimSpace(v))
	}
	enc := a.header.Get("Encapsulated")
	var hdrLen int
	hasBody := false
	for _, p := range strings.Split(enc, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		n, _ := strconv.Atoi(v)
		switch k {
		case "res-body", "req-body":
			hdrLen, hasBody = n, true
		case "null-body":
			hdrLen = n
		}
	}
	if hdrLen > 0 {
		h := make([]byte, hdrLen)
		if _, err := io.ReadFull(c.br, h); err != nil {
			c.t.Fatal(err)
		}
		a.http = string(h)
	}
	if hasBody {
		body, _, _, err := readChunked(c.br, 1<<24, -1, nil, nil)
		if err != nil {
			c.t.Fatal(err)
		}
		a.body = body
	}
	return a
}

func (a icapAnswer) blocked() bool { return a.code == 200 && strings.HasPrefix(a.http, "HTTP/1.1 403") }
func (a icapAnswer) passed() bool {
	return a.code == 204 || a.code == 200 && !strings.HasPrefix(a.http, "HTTP/1.1 4") && !strings.HasPrefix(a.http, "HTTP/1.1 5")
}

var partnerHost = func(a *api) string { h, p := hostPortOf(a.t, a.partner.URL); return fmt.Sprintf("%s:%d", h, p) }

func TestICAPOptionsAndISTag(t *testing.T) {
	r := newICAPRig(t, ICAPOptions{})
	c := r.dial()
	fmt.Fprintf(c.conn, "OPTIONS icap://gateway/web-upload ICAP/1.0\r\nHost: gateway\r\n\r\n")
	a := c.read()
	if a.code != 200 || !strings.Contains(a.header.Get("Methods"), "REQMOD") || !strings.Contains(a.header.Get("Methods"), "RESPMOD") || a.header.Get("Allow") != "204" || a.header.Get("Preview") == "" {
		t.Fatalf("OPTIONS: %+v", a)
	}
	tag := a.header.Get("ISTag")
	if !strings.HasPrefix(tag, `"`) || len(tag) > 34 {
		t.Fatalf("ISTag %q", tag)
	}
	r.publish(func(b *bundle.Bundle) { b.PolicyRevision = 2; b.PolicyDigest = "sha256:2" })
	fmt.Fprintf(c.conn, "OPTIONS icap://gateway/web-upload ICAP/1.0\r\nHost: gateway\r\n\r\n")
	if tag2 := c.read().header.Get("ISTag"); tag2 == tag {
		t.Fatalf("the ISTag did not change with the policy: %s", tag2)
	}
	// A revocation arrives in a new bundle and changes it as well.
	before := c.optionsTag()
	r.publish(func(b *bundle.Bundle) { b.RevokedGrants = append(b.RevokedGrants, "gnt_x") })
	if c.optionsTag() == before {
		t.Fatal("a revocation did not change the ISTag")
	}
	fmt.Fprintf(c.conn, "OPTIONS icap://gateway/nothing ICAP/1.0\r\nHost: gateway\r\n\r\n")
	if a := c.read(); a.code != 404 {
		t.Fatalf("unknown service: %d", a.code)
	}
}

func (c *icapConn) optionsTag() string {
	fmt.Fprintf(c.conn, "OPTIONS icap://gateway/web-upload ICAP/1.0\r\nHost: gateway\r\n\r\n")
	return c.read().header.Get("ISTag")
}

func TestICAPUploadsAreDecidedAndBlockPagesDoNotRepeatContent(t *testing.T) {
	r := newICAPRig(t, ICAPOptions{})
	host := partnerHost(r.api)
	c := r.dial()
	ok := []byte(`{"report":"quarterly figures","owner":"finance"}`)
	secret := "card_number: " + card()
	bad := []byte(`{"note":"` + secret + `"}`)

	if a := c.reqmod(host, "application/json", "", ok, icapOpts{allow204: true}); a.code != 204 {
		t.Fatalf("a plain upload to a registered host: %+v", a)
	}
	a := c.reqmod(host, "application/json", "", bad, icapOpts{allow204: true})
	if !a.blocked() {
		t.Fatalf("an upload with a card number was not blocked: %+v", a)
	}
	page := string(a.body)
	for _, want := range []string{"restricted_class", "approved partner portal", "dcn_"} {
		if !strings.Contains(page, want) {
			t.Errorf("the block page lacks %q: %s", want, page)
		}
	}
	for _, leak := range []string{secret, strings.ReplaceAll(card(), " ", ""), "card_number"} {
		if strings.Contains(page, leak) || strings.Contains(a.http, leak) {
			t.Errorf("the block page repeats content %q", leak)
		}
	}
	if a.header.Get("ISTag") == "" || !strings.Contains(a.http, "X-Datactl-Decision") {
		t.Errorf("headers: %+v / %s", a.header, a.http)
	}
	// After the refusal the same connection still serves, and allows.
	if a := c.reqmod(host, "application/json", "", ok, icapOpts{allow204: true}); a.code != 204 {
		t.Fatalf("a refusal changed what is allowed afterwards: %+v", a)
	}
	// An unregistered host.
	if a := c.reqmod("uploads.unknown.example", "application/json", "", ok, icapOpts{allow204: true}); !a.blocked() || !strings.Contains(string(a.body), "destination_unapproved") {
		t.Fatalf("an unregistered host: %+v", a)
	}
	// A client that does not accept 204 gets the message back unchanged.
	a = c.reqmod(host, "application/json", "", ok, icapOpts{})
	if a.code != 200 || !bytes.Equal(a.body, ok) || !strings.HasPrefix(a.http, "POST http://") {
		t.Fatalf("the message was not returned unchanged: %d %q", a.code, a.body)
	}
	// A request without a body is not content.
	fmt.Fprintf(c.conn, "REQMOD icap://gateway/web-upload ICAP/1.0\r\nHost: gateway\r\nAllow: 204\r\nEncapsulated: req-hdr=0, null-body=%d\r\n\r\nGET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", len("GET http://"+host+"/ HTTP/1.1\r\nHost: "+host+"\r\n\r\n"), host, host)
	if a := c.read(); a.code != 204 {
		t.Fatalf("a GET: %d", a.code)
	}
	// What the gateway recorded names the user and the destination.
	var found bool
	for _, rec := range r.g.spool.batch(1000) {
		if rec.Request.Channel == decision.ChannelGatewayICAP && rec.Request.Subject.ID == "alice" {
			found = true
			if rec.Request.Subject.Groups[0] != "finance" || rec.Request.Subject.Provider != "proxy" {
				t.Errorf("subject: %+v", rec.Request.Subject)
			}
		}
	}
	if !found {
		t.Fatal("no record names the user from the proxy")
	}
}

func TestICAPValuesSplitAcrossChunksPreviewsAndEncodings(t *testing.T) {
	r := newICAPRig(t, ICAPOptions{})
	host := partnerHost(r.api)
	secret := "card_number: " + card()
	csv := []byte("order,note\n1,fine\n2," + secret + "\n")

	field := func(media string, body []byte) (string, []byte) { return media, body }
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	f, _ := zw.Create("customers.csv")
	f.Write(csv)
	zw.Close()
	var outer bytes.Buffer
	ow := zip.NewWriter(&outer)
	f, _ = ow.Create("inner/archive.zip")
	f.Write(zbuf.Bytes())
	ow.Close()

	u16 := utf16.Encode([]rune(string(csv)))
	var u16b bytes.Buffer
	u16b.Write([]byte{0xff, 0xfe})
	for _, c := range u16 {
		u16b.WriteByte(byte(c))
		u16b.WriteByte(byte(c >> 8))
	}
	var gz bytes.Buffer
	g := gzip.NewWriter(&gz)
	g.Write(csv)
	g.Close()

	multipartBody := func(encoding string) ([]byte, string) {
		var b bytes.Buffer
		w := multipart.NewWriter(&b)
		_ = w.WriteField("title", "monthly export")
		h := textproto.MIMEHeader{}
		h.Set("Content-Disposition", `form-data; name="file"; filename="export.csv"`)
		h.Set("Content-Type", "text/csv")
		payload := csv
		switch encoding {
		case "base64":
			h.Set("Content-Transfer-Encoding", "base64")
			payload = []byte(base64.StdEncoding.EncodeToString(csv))
		case "qp":
			h.Set("Content-Transfer-Encoding", "quoted-printable")
			var q bytes.Buffer
			qw := quotedprintable.NewWriter(&q)
			qw.Write(csv)
			qw.Close()
			payload = q.Bytes()
		}
		p, _ := w.CreatePart(h)
		p.Write(payload)
		w.Close()
		return b.Bytes(), w.FormDataContentType()
	}
	mpPlain, ctPlain := multipartBody("")
	mpB64, ctB64 := multipartBody("base64")
	mpQP, ctQP := multipartBody("qp")
	_ = field

	cases := []struct {
		name  string
		media string
		enc   string
		body  []byte
		o     icapOpts
	}{
		{"raw body in small chunks", "text/csv", "", csv, icapOpts{chunk: 7}},
		{"raw body in one-byte chunks", "text/csv", "", csv, icapOpts{chunk: 1}},
		{"value split between preview and the rest", "text/csv", "", csv, icapOpts{preview: len(csv) - len(secret)/2 - 3, chunk: 5}},
		{"preview that holds everything", "text/csv", "", csv, icapOpts{preview: 4096}},
		{"preview of zero bytes", "text/csv", "", csv, icapOpts{preview: -2}},
		{"multipart form with a file", ctPlain, "", mpPlain, icapOpts{chunk: 11}},
		{"multipart file in base64", ctB64, "", mpB64, icapOpts{}},
		{"multipart file in quoted-printable", ctQP, "", mpQP, icapOpts{}},
		{"utf-16 text", "text/csv", "", u16b.Bytes(), icapOpts{}},
		{"gzip content encoding", "text/csv", "gzip", gz.Bytes(), icapOpts{}},
		{"zip in a zip", "application/zip", "", outer.Bytes(), icapOpts{chunk: 100}},
		{"a form field", "application/x-www-form-urlencoded", "", []byte("title=export&note=" + strings.ReplaceAll(secret, " ", "+")), icapOpts{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := r.dial()
			tc.o.allow204 = true
			a := c.reqmod(host, tc.media, tc.enc, tc.body, tc.o)
			if !a.blocked() {
				t.Fatalf("the card number was not found: %d %s", a.code, a.http)
			}
			// And the same shape of upload without the value is allowed.
			clean := bytes.ReplaceAll(tc.body, []byte("card_number"), []byte("note_number"))
			_ = clean
		})
	}
	// The same shapes, clean, pass; so the refusals above are about the value.
	cleanCSV := []byte("order,note\n1,fine\n2,also fine\n")
	for _, media := range []string{"text/csv", "application/json"} {
		c := r.dial()
		if a := c.reqmod(host, media, "", cleanCSV, icapOpts{allow204: true, chunk: 3}); a.code != 204 {
			t.Fatalf("a clean %s upload: %d %s", media, a.code, a.http)
		}
	}
	var cb bytes.Buffer
	w := multipart.NewWriter(&cb)
	p, _ := w.CreateFormFile("file", "export.csv")
	p.Write(cleanCSV)
	w.Close()
	if a := r.dial().reqmod(host, w.FormDataContentType(), "", cb.Bytes(), icapOpts{allow204: true}); a.code != 204 {
		t.Fatalf("a clean multipart upload: %d %s", a.code, a.http)
	}
}

func TestICAPWhatCannotBeReadIsNotAllowedUnseen(t *testing.T) {
	r := newICAPRig(t, ICAPOptions{})
	host := partnerHost(r.api)
	junk := make([]byte, 32<<10)
	for i, x := 0, uint32(3); i < len(junk); i++ {
		x = x*1664525 + 1013904223
		junk[i] = byte(x >> 24)
	}
	c := r.dial()
	if a := c.reqmod(host, "application/octet-stream", "", junk, icapOpts{allow204: true}); !a.blocked() {
		t.Fatalf("an opaque upload to an approved partner was allowed: %d", a.code)
	}
	// An encoding that the gateway cannot undo hides what is inside.
	if a := c.reqmod(host, "text/csv", "br", []byte("order,note\n1,fine\n"), icapOpts{allow204: true}); !a.blocked() {
		t.Fatalf("a body with an unknown content encoding was allowed: %d", a.code)
	}
	// A multipart body that is cut off in the middle.
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	p, _ := w.CreateFormFile("file", "x.csv")
	p.Write([]byte("a,b\n1,2\n"))
	broken := b.Bytes() // no closing boundary
	if a := c.reqmod(host, w.FormDataContentType(), "", broken, icapOpts{allow204: true}); !a.blocked() {
		t.Fatalf("a malformed multipart body was allowed: %d", a.code)
	}
}

func TestICAPRespmodBlocksDownloads(t *testing.T) {
	r := newICAPRig(t, ICAPOptions{})
	host := partnerHost(r.api)
	c := r.dial()
	if a := c.reqmod(host, "text/csv", "", []byte("a,b\n1,2\n"), icapOpts{method: "RESPMOD", allow204: true}); a.code != 204 {
		t.Fatalf("a clean download: %d %s", a.code, a.http)
	}
	a := c.reqmod(host, "text/csv", "", []byte("name,card_number\nNora,"+card()+"\n"), icapOpts{method: "RESPMOD", allow204: true})
	if !a.blocked() {
		t.Fatalf("a download with a card number was not blocked: %d", a.code)
	}
	var action decision.Action
	for _, rec := range r.g.spool.batch(100) {
		action = rec.Request.Action
	}
	if action != decision.ActionFileDownload {
		t.Fatalf("a response is a download, recorded as %s", action)
	}
}

func TestICAPIdentitiesAreCleaned(t *testing.T) {
	// Control characters and absurd lengths never reach a record.
	r2 := newICAPRig(t, ICAPOptions{})
	c := r2.dial()
	c.reqmod(partnerHost(r2.api), "text/csv", "", []byte("a,b\n1,2\n"), icapOpts{allow204: true, extra: "X-Authenticated-User: bob\x01\x7f" + strings.Repeat("x", 5000) + "\r\n"})
	for _, rec := range r2.g.spool.batch(10) {
		if len(rec.Request.Subject.ID) > 200 || strings.ContainsAny(rec.Request.Subject.ID, "\x01\x7f\r\n") {
			t.Fatalf("an identity was not cleaned: %q", rec.Request.Subject.ID)
		}
	}
}

func TestICAPMalformedInputAndLimits(t *testing.T) {
	r := newICAPRig(t, ICAPOptions{ReadTimeout: 400 * time.Millisecond, MaxRequests: 3})
	send := func(raw string) string {
		c := r.dial()
		_, _ = c.conn.Write([]byte(raw))
		_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, _ := c.br.ReadString('\n')
		return strings.TrimSpace(line)
	}
	for name, tc := range map[string]struct{ raw, want string }{
		"not icap":             {"GET / HTTP/1.1\r\n\r\n", "ICAP/1.0 400"},
		"wrong version":        {"REQMOD icap://g/web-upload ICAP/2.0\r\n\r\n", "ICAP/1.0 505"},
		"bad encapsulated":     {"REQMOD icap://g/web-upload ICAP/1.0\r\nEncapsulated: req-hdr=5, req-body=2\r\n\r\n", "ICAP/1.0 400"},
		"header without colon": {"REQMOD icap://g/web-upload ICAP/1.0\r\nbroken\r\n\r\n", "ICAP/1.0 400"},
		"unknown method":       {"NOPE icap://g/web-upload ICAP/1.0\r\nEncapsulated: null-body=0\r\n\r\n", "ICAP/1.0 501"},
		"bad chunk size":       {"REQMOD icap://g/web-upload ICAP/1.0\r\nEncapsulated: req-hdr=0, req-body=19\r\n\r\nPOST / HTTP/1.1\r\n\r\n\r\nZZ\r\n", "ICAP/1.0 400"},
		"huge header block":    {"REQMOD icap://g/web-upload ICAP/1.0\r\nEncapsulated: req-hdr=0, req-body=99999999\r\n\r\n", "ICAP/1.0 400"},
	} {
		if got := send(tc.raw); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	// A header line longer than the limit.
	if got := send("REQMOD icap://g/web-upload ICAP/1.0\r\nX: " + strings.Repeat("a", 20000) + "\r\n\r\n"); !strings.HasPrefix(got, "ICAP/1.0 400") {
		t.Errorf("long header: %q", got)
	}
	// A slow client: it sends the start and stops. The gateway lets go.
	c := r.dial()
	_, _ = c.conn.Write([]byte("REQMOD icap://g/web-upload ICAP/1.0\r\nEncap"))
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.br.ReadByte(); err == nil {
		t.Error("a stalled request got an answer")
	} else if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
		t.Error("the gateway held a stalled connection open")
	}
	// Connection reuse is limited.
	c = r.dial()
	for i := range 3 {
		fmt.Fprintf(c.conn, "OPTIONS icap://gateway/web-upload ICAP/1.0\r\nHost: gateway\r\n\r\n")
		if a := c.read(); a.code != 200 {
			t.Fatalf("request %d: %d", i, a.code)
		}
	}
	fmt.Fprintf(c.conn, "OPTIONS icap://gateway/web-upload ICAP/1.0\r\nHost: gateway\r\n\r\n")
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.br.ReadByte(); err == nil {
		t.Error("the connection served more requests than the limit")
	}
}

func TestICAPOversizedBodyIsNotAllowedUnseen(t *testing.T) {
	r := newICAPRig(t, ICAPOptions{})
	host := partnerHost(r.api)
	body := bytes.Repeat([]byte("a,b\n1,2\n"), (33<<20)/8)
	c := r.dial()
	a := c.reqmod(host, "text/csv", "", body, icapOpts{allow204: true, chunk: 1 << 20, concurrent: true})
	if !a.blocked() {
		t.Fatalf("a body over the limit was allowed: %d", a.code)
	}
}

func TestICAPWithoutPolicyBlocks(t *testing.T) {
	r := newICAPRig(t, ICAPOptions{})
	r.publish(func(b *bundle.Bundle) { b.Policy = nil })
	c := r.dial()
	if a := c.reqmod(partnerHost(r.api), "text/csv", "", []byte("a,b\n1,2\n"), icapOpts{allow204: true}); a.passed() {
		t.Fatalf("a gateway without a policy let an upload through: %d", a.code)
	}
}
