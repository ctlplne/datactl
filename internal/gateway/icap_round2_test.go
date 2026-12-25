package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/parse"
)

// settled waits for the number of goroutines to come back down.
func settled(limit int) int {
	deadline := time.Now().Add(10 * time.Second)
	for runtime.NumGoroutine() > limit && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	return runtime.NumGoroutine()
}

// Item 12, ICAP.
func TestShortICAPConnectionsLeaveNothingBehind(t *testing.T) {
	r := newICAPRig(t, ICAPOptions{})
	open := func() {
		c, err := net.Dial("tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "OPTIONS icap://g/web-upload ICAP/1.0\r\nHost: g\r\nConnection: close\r\n\r\n")
		_, _ = io.ReadAll(c)
		_ = c.Close()
	}
	open()
	before := settled(runtime.NumGoroutine())
	for range 2000 {
		open()
	}
	if after := settled(before + 10); after > before+10 {
		t.Fatalf("%d goroutines before, %d after 2000 connections", before, after)
	}
}

// Item 13.
func TestICAPServesOnlyTrustedProxies(t *testing.T) {
	for name, list := range map[string][]string{"another network": {"10.9.9.9"}, "none configured": nil} {
		t.Run(name, func(t *testing.T) {
			r := newICAPRig(t, ICAPOptions{}, func(cs *bundle.ChannelSettings) { cs.TrustedProxies = list })
			for _, req := range []string{
				"OPTIONS icap://g/web-upload ICAP/1.0\r\nHost: g\r\n\r\n",
				"REQMOD icap://g/web-upload ICAP/1.0\r\nHost: g\r\nAllow: 204\r\nEncapsulated: req-hdr=0, req-body=19\r\n\r\nPOST / HTTP/1.1\r\n\r\n4\r\nabcd\r\n0\r\n\r\n",
			} {
				c := r.dial()
				_, _ = io.WriteString(c.conn, req)
				if a := c.read(); a.code != 403 {
					t.Fatalf("%d for %.20q", a.code, req)
				}
			}
			if n := len(r.g.spool.batch(10)); n != 0 {
				t.Errorf("%d decisions were made and recorded for a stranger", n)
			}
			r.g.stats.mu.Lock()
			defer r.g.stats.mu.Unlock()
			if r.g.stats.outcomes["icap_untrusted_client"] != 2 {
				t.Errorf("counted %d", r.g.stats.outcomes["icap_untrusted_client"])
			}
		})
	}
}

// Item 14.
func TestICAPLooksAtTheURL(t *testing.T) {
	r := newICAPRig(t, ICAPOptions{})
	host := partnerHost(r.api)
	get := func(target string) icapAnswer {
		c := r.dial()
		hdr := "GET " + target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
		fmt.Fprintf(c.conn, "REQMOD icap://g/web-upload ICAP/1.0\r\nHost: g\r\nAllow: 204\r\nX-Authenticated-User: alice\r\nEncapsulated: req-hdr=0, null-body=%d\r\n\r\n%s", len(hdr), hdr)
		return c.read()
	}
	number := card()
	if a := get("http://" + host + "/search?q=quarterly+figures"); a.code != 204 {
		t.Fatalf("a plain request: %d", a.code)
	}
	for _, target := range []string{
		"http://" + host + "/p?card_number=" + strings.ReplaceAll(number, " ", "+"),
		"http://" + host + "/card_number:%20" + strings.ReplaceAll(number, " ", "%20"),
		"http://" + host + "/p?note=card%5Fnumber%3A%20" + strings.ReplaceAll(number, " ", "%20"),
	} {
		if a := get(target); !a.blocked() {
			t.Errorf("a card number in the address passed: %d", a.code)
		}
	}
	recs := r.g.spool.batch(100)
	if len(recs) != 4 {
		t.Fatalf("%d records for 4 requests", len(recs))
	}
	for _, rec := range recs {
		b, _ := jsonOf(rec)
		if strings.Contains(b, number) || strings.Contains(b, strings.ReplaceAll(number, " ", "")) || strings.Contains(b, "card_number") || strings.Contains(b, "quarterly") {
			t.Errorf("a record holds the address: %s", b)
		}
	}
}

// Item 15.
func TestICAPBoundsBytesInFlight(t *testing.T) {
	release := make(chan struct{})
	r := newICAPRig(t, ICAPOptions{MaxBytesInFlight: 64 << 10})
	host := partnerHost(r.api)
	body := []byte(strings.Repeat("ordinary words ", 3000)) // 45 KB
	// One upload holds most of the budget: its body has arrived, its end has not.
	held := r.dial()
	hdr := httpPost(host, "text/plain", "", len(body))
	fmt.Fprintf(held.conn, "REQMOD icap://g/web-upload ICAP/1.0\r\nHost: g\r\nAllow: 204\r\nEncapsulated: req-hdr=0, req-body=%d\r\n\r\n%s%x\r\n%s\r\n", len(hdr), hdr, len(body), body)
	deadline := time.Now().Add(5 * time.Second)
	for r.g.icapBytes.Load() < int64(len(body)) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if a := r.dial().reqmod(host, "text/plain", "", body, icapOpts{allow204: true}); a.code != 503 {
		t.Fatalf("over the budget: %d %s", a.code, a.status)
	}
	close(release)
	_, _ = io.WriteString(held.conn, "0\r\n\r\n")
	if a := held.read(); a.code != 204 {
		t.Fatalf("the first upload: %d", a.code)
	}
	if a := r.dial().reqmod(host, "text/plain", "", body, icapOpts{allow204: true}); a.code != 204 {
		t.Fatalf("after the budget was given back: %d", a.code)
	}
	for deadline = time.Now().Add(5 * time.Second); r.g.icapBytes.Load() != 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if n := r.g.icapBytes.Load(); n != 0 {
		t.Fatalf("%d bytes still counted", n)
	}
}

// Item 16.
func TestICAPUsesTheRoutesBodyLimit(t *testing.T) {
	r := newICAPRig(t, ICAPOptions{})
	r.publish(func(b *bundle.Bundle) { b.Routes[len(b.Routes)-1].Settings.MaxRequestBytes = 4 << 10 })
	host := partnerHost(r.api)
	c := r.dial()
	if a := c.reqmod(host, "text/plain", "", []byte(strings.Repeat("fine ", 100)), icapOpts{allow204: true}); a.code != 204 {
		t.Fatalf("under the limit: %d", a.code)
	}
	if a := c.reqmod(host, "text/plain", "", []byte(strings.Repeat("fine words ", 1000)), icapOpts{allow204: true, concurrent: true}); !a.blocked() {
		t.Fatalf("11 KB with a limit of 4 KB: %d", a.code)
	}
}

// Item 17.
func TestMediaNamesDoNotDependOnTheMachine(t *testing.T) {
	for media, want := range map[string]string{"text/csv": "body.csv", "application/zip": "body.zip", "application/pdf": "body.pdf", "application/vnd.ms-excel": "body.xls", "application/x-nothing": "body"} {
		out := extractBody([]byte("x"), media, "", nil, 1<<10)
		if len(out.parts) != 1 || out.parts[0].file.name != want {
			t.Errorf("%s: %q, want %q", media, out.parts[0].file.name, want)
		}
	}
}

// Item 18.
func TestICAPInspectionThatDoesNotEndIsNotClean(t *testing.T) {
	a := newICAPRig(t, ICAPOptions{InspectTimeout: 100 * time.Millisecond})
	a.g.cfg.Parse = func(ctx context.Context, name string, rd io.Reader, lim parse.Limits, sink parse.Sink) (parse.Result, error) {
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
		// A parser that comes back with what it has and calls it complete.
		return parse.Result{Status: parse.StatusComplete, MediaType: "text/plain"}, nil
	}
	start := time.Now()
	if ans := a.dial().reqmod(partnerHost(a.api), "text/csv", "", []byte("a,b\n1,2\n"), icapOpts{allow204: true}); !ans.blocked() {
		t.Fatalf("content that was not inspected in time passed: %d", ans.code)
	}
	if time.Since(start) > 4*time.Second {
		t.Fatal("no deadline")
	}
	var last string
	for _, rec := range a.g.spool.batch(10) {
		last = rec.Request.Content.Inspection
	}
	if last != "uninspectable" {
		t.Fatalf("inspection %q", last)
	}
}

// Item 19.
func TestICAPOverTLS(t *testing.T) {
	// The certificate of the test server of net/http, for 127.0.0.1.
	h := httptest.NewTLSServer(http.NotFoundHandler())
	defer h.Close()
	pool := x509.NewCertPool()
	pool.AddCert(h.Certificate())
	r := newICAPRig(t, ICAPOptions{TLS: &tls.Config{Certificates: h.TLS.Certificates, MinVersion: tls.VersionTLS12}})
	conn, err := tls.Dial("tcp", r.addr, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := &icapConn{t: t, conn: conn, br: bufio.NewReader(conn)}
	if a := c.reqmod(partnerHost(r.api), "text/csv", "", []byte("name,card_number\nNora,"+card()+"\n"), icapOpts{allow204: true}); !a.blocked() {
		t.Fatalf("over TLS: %d", a.code)
	}
	plain := r.dial()
	fmt.Fprintf(plain.conn, "OPTIONS icap://g/web-upload ICAP/1.0\r\nHost: g\r\n\r\n")
	_ = plain.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if line, _ := plain.br.ReadString('\n'); strings.HasPrefix(line, "ICAP/1.0 200") {
		t.Fatal("a TLS listener answered in the clear")
	}
}
