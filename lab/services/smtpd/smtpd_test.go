package smtpd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/smtp"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/lab/services/capture"
)

func start(t *testing.T, cfg Config) (string, *capture.Store, *x509.CertPool) {
	t.Helper()
	store, err := capture.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	pool := x509.NewCertPool()
	if cfg.StartTLS != nil {
		pool.AddCert(mustLeaf(t, cfg.StartTLS))
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	srv := New(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	go func() { defer close(done); _ = srv.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String(), store, pool
}

func mustLeaf(t *testing.T, c *tls.Config) *x509.Certificate {
	leaf, err := x509.ParseCertificate(c.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestStoresMessageWithEnvelopeAndParts(t *testing.T) {
	cert, _, err := SelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	addr, store, pool := start(t, Config{Name: "mx", StartTLS: &tls.Config{Certificates: []tls.Certificate{cert}}})
	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.StartTLS(&tls.Config{RootCAs: pool, ServerName: "localhost"}); err != nil {
		t.Fatalf("starttls: %v", err)
	}
	msg := "From: a@x.example\r\nTo: b@y.example\r\nSubject: hi\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n" +
		"--XX\r\nContent-Type: text/plain\r\n\r\nbody text\r\n.dot line\r\n--XX\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"a.bin\"\r\n\r\nATTACHED\r\n--XX--\r\n"
	if err := c.Mail("a@x.example"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("b@y.example"); err != nil {
		t.Fatal(err)
	}
	w, _ := c.Data()
	_, _ = io.WriteString(w, msg)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	_ = c.Quit()
	e := capture.WaitEntry(t, store, 1)[0]
	body, _ := os.ReadFile(filepath.Join(store.Dir(), e.BodyFile))
	if string(body) != msg || !e.Complete {
		t.Fatalf("stored %q complete=%v", body, e.Complete)
	}
	if e.Envelope == nil || e.Envelope.From != "a@x.example" || e.Envelope.To[0] != "b@y.example" || !e.Envelope.TLS {
		t.Fatalf("%+v", e.Envelope)
	}
	if e.Headers["Subject"][0] != "hi" || len(e.Parts) != 2 || e.Parts[1].Filename != "a.bin" {
		t.Fatalf("%+v %+v", e.Headers, e.Parts)
	}
}

func TestRejectAndPartial(t *testing.T) {
	addr, store, _ := start(t, Config{RejectAt: "rcpt", RejectCode: 554})
	c, _ := smtp.Dial(addr)
	_ = c.Mail("a@x.example")
	if err := c.Rcpt("b@y.example"); err == nil || !strings.Contains(err.Error(), "554") {
		t.Fatalf("expected 554, got %v", err)
	}
	c.Close()
	if len(store.Entries()) != 0 {
		t.Fatal("nothing should be stored for a rejected recipient")
	}

	addr, store, _ = start(t, Config{})
	conn, _ := net.Dial("tcp", addr)
	br := make([]byte, 512)
	_, _ = conn.Read(br)
	for _, l := range []string{"EHLO t\r\n", "MAIL FROM:<a@x>\r\n", "RCPT TO:<b@y>\r\n", "DATA\r\n"} {
		_, _ = conn.Write([]byte(l))
		_, _ = conn.Read(br)
	}
	_, _ = conn.Write([]byte("Subject: cut\r\n\r\nhalf a mess"))
	conn.Close()
	e := capture.WaitEntry(t, store, 1)[0]
	if e.Complete || e.Bytes == 0 || e.Note == "" {
		t.Fatalf("%+v", e)
	}
}

func TestDelay(t *testing.T) {
	addr, _, _ := start(t, Config{Delay: 40 * time.Millisecond})
	begin := time.Now()
	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if time.Since(begin) < 40*time.Millisecond {
		t.Fatal("greeting was not delayed")
	}
}
