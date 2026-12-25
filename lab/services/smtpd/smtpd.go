// Package smtpd is a minimal SMTP receiver for the evaluation lab. It stores
// each message with its envelope and can be told to reject or delay.
package smtpd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/textproto"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/lab/cli"
	"github.com/ctlplne/datactl/lab/services/capture"
	"github.com/ctlplne/datactl/lab/services/svc"
)

// Config tunes the server.
type Config struct {
	Name       string
	StartTLS   *tls.Config
	RejectAt   string // "", mail, rcpt or data
	RejectCode int
	Delay      time.Duration
	MaxSize    int64
}

// Server accepts SMTP connections.
type Server struct {
	cfg   Config
	store *capture.Store
	log   *slog.Logger
	wg    sync.WaitGroup
}

// New creates a server.
func New(cfg Config, store *capture.Store, log *slog.Logger) *Server {
	if cfg.RejectCode == 0 {
		cfg.RejectCode = 550
	}
	if cfg.MaxSize == 0 {
		cfg.MaxSize = 32 << 20
	}
	if cfg.Name == "" {
		cfg.Name = "main"
	}
	return &Server{cfg: cfg, store: store, log: log}
}

// Serve accepts connections until ctx ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() { <-ctx.Done(); _ = ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			s.wg.Wait()
			if ctx.Err() != nil {
				return nil //nolint:nilerr // a closed listener at shutdown is not an error
			}
			return err
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(ctx, c)
		}()
	}
}

type session struct {
	s        *Server
	c        net.Conn
	r        *bufio.Reader
	tls      bool
	helo     string
	from     string
	haveFrom bool
	rcpt     []string
}

func (s *session) reply(ctx context.Context, format string, a ...any) {
	svc.Wait(ctx, s.s.cfg.Delay)
	fmt.Fprintf(s.c, format+"\r\n", a...)
}

func (s *Server) handle(ctx context.Context, c net.Conn) {
	defer func() { _ = c.Close() }()
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-cctx.Done(); _ = c.Close() }()
	ss := &session{s: s, c: c, r: bufio.NewReader(c)}
	ss.reply(ctx, "220 datactl-lab ESMTP ready")
	for {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Minute))
		line, err := ss.r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "EHLO", "HELO":
			ss.helo = arg
			ss.reset()
			if strings.ToUpper(verb) == "HELO" {
				ss.reply(ctx, "250 datactl-lab")
				continue
			}
			ext := []string{"250-datactl-lab", fmt.Sprintf("250-SIZE %d", s.cfg.MaxSize), "250-8BITMIME", "250-SMTPUTF8"}
			if s.cfg.StartTLS != nil && !ss.tls {
				ext = append(ext, "250-STARTTLS")
			}
			ext = append(ext, "250 PIPELINING")
			for _, e := range ext {
				fmt.Fprintf(c, "%s\r\n", e)
			}
		case "STARTTLS":
			if s.cfg.StartTLS == nil || ss.tls {
				ss.reply(ctx, "454 TLS not available")
				continue
			}
			ss.reply(ctx, "220 Ready to start TLS")
			tc := tls.Server(c, s.cfg.StartTLS)
			if err := tc.HandshakeContext(ctx); err != nil {
				return
			}
			ss.c, ss.r, ss.tls = tc, bufio.NewReader(tc), true
			c = tc
			ss.helo = ""
			ss.reset()
		case "MAIL":
			if s.cfg.RejectAt == "mail" {
				ss.reply(ctx, "%d rejected by the lab server", s.cfg.RejectCode)
				continue
			}
			addr, ok := pathArg(arg, "FROM:")
			if !ok {
				ss.reply(ctx, "501 syntax: MAIL FROM:<address>")
				continue
			}
			ss.from, ss.haveFrom, ss.rcpt = addr, true, nil
			ss.reply(ctx, "250 ok")
		case "RCPT":
			if !ss.haveFrom {
				ss.reply(ctx, "503 need MAIL first")
				continue
			}
			if s.cfg.RejectAt == "rcpt" {
				ss.reply(ctx, "%d recipient rejected by the lab server", s.cfg.RejectCode)
				continue
			}
			addr, ok := pathArg(arg, "TO:")
			if !ok {
				ss.reply(ctx, "501 syntax: RCPT TO:<address>")
				continue
			}
			ss.rcpt = append(ss.rcpt, addr)
			ss.reply(ctx, "250 ok")
		case "DATA":
			if !ss.haveFrom || len(ss.rcpt) == 0 {
				ss.reply(ctx, "503 need MAIL and RCPT first")
				continue
			}
			if s.cfg.RejectAt == "data" {
				ss.reply(ctx, "%d message rejected by the lab server", s.cfg.RejectCode)
				continue
			}
			ss.reply(ctx, "354 end data with <CRLF>.<CRLF>")
			if !ss.data(ctx) {
				return
			}
			ss.reset()
		case "RSET":
			ss.reset()
			ss.reply(ctx, "250 ok")
		case "NOOP":
			ss.reply(ctx, "250 ok")
		case "QUIT":
			ss.reply(ctx, "221 bye")
			return
		default:
			ss.reply(ctx, "502 command not implemented")
		}
	}
}

func (s *session) reset() { s.from, s.haveFrom, s.rcpt = "", false, nil }

func pathArg(arg, prefix string) (string, bool) {
	if len(arg) < len(prefix) || !strings.EqualFold(arg[:len(prefix)], prefix) {
		return "", false
	}
	rest := strings.TrimSpace(arg[len(prefix):])
	if strings.HasPrefix(rest, "<") {
		end := strings.IndexByte(rest, '>')
		if end < 0 {
			return "", false
		}
		return rest[1:end], true
	}
	addr, _, _ := strings.Cut(rest, " ")
	return addr, addr != ""
}

// data reads the message until the lone dot. It stores what arrived even when
// the client drops the connection, flagged incomplete. It reports whether the
// session can continue.
func (s *session) data(ctx context.Context) bool {
	p, err := s.s.store.Begin(nil)
	if err != nil {
		s.reply(ctx, "451 storage unavailable")
		return true
	}
	var (
		head     bytes.Buffer
		headDone bool
		headEnd  int64
		total    int64
		complete bool
		tooBig   bool
		readErr  error
	)
	write := func(b []byte) {
		if !headDone {
			head.Write(b)
			if i := bytes.Index(head.Bytes(), []byte("\r\n\r\n")); i >= 0 {
				headDone, headEnd = true, int64(i+4)
			} else if head.Len() > 1<<20 {
				headDone, headEnd = true, -1
			}
		}
		total += int64(len(b))
		_, _ = p.Write(b)
	}
	for {
		_ = s.c.SetReadDeadline(time.Now().Add(2 * time.Minute))
		line, err := s.r.ReadBytes('\n')
		if len(line) > 0 {
			trim := bytes.TrimRight(line, "\r\n")
			if string(trim) == "." && err == nil {
				complete = true
				break
			}
			if len(trim) > 0 && trim[0] == '.' {
				line = line[1:] // dot-unstuffing
			}
			if total+int64(len(line)) > s.s.cfg.MaxSize {
				tooBig = true
			}
			if !tooBig {
				write(line)
			}
		}
		if err != nil {
			readErr = err
			break
		}
	}
	e := capture.Entry{Listener: s.s.cfg.Name, Protocol: "smtp",
		Envelope: &capture.Envelope{From: s.from, To: s.rcpt, Helo: s.helo, TLS: s.tls}}
	if host, _, err := net.SplitHostPort(s.c.RemoteAddr().String()); err == nil {
		e.Remote = host
	}
	opts := capture.FinishOptions{Entry: e, Complete: complete && !tooBig}
	switch {
	case tooBig:
		opts.Note = "message_too_big"
	case !complete:
		opts.Note = "client_disconnect"
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			opts.Note += ": read error"
		}
	}
	if headDone && headEnd > 0 {
		if h, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(head.Bytes()[:headEnd]))).ReadMIMEHeader(); err == nil || len(h) > 0 {
			opts.Entry.Headers = h
			opts.PartsType = h.Get("Content-Type")
			opts.PartsOffset = headEnd
		}
	}
	p.Finish(opts)
	if !complete && !tooBig {
		return false
	}
	if tooBig {
		s.reply(ctx, "552 message too large")
	} else {
		s.reply(ctx, "250 stored")
	}
	return true
}

// SelfSignedCert makes a certificate for localhost and 127.0.0.1.
func SelfSignedCert() (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "datactl-lab smtp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	return cert, certPEM, err
}

// Commands returns `service smtp`.
func Commands() []cli.Command {
	var (
		listens               *svc.Listens
		control, dir, certOut string
		starttls              bool
		rejectAt              string
		rejectCode            int
		delay                 time.Duration
		maxSize               int64
	)
	return []cli.Command{{
		Name:    "service smtp",
		Summary: "minimal SMTP receiver that stores messages (STARTTLS, reject and delay switches)",
		Flags: func(fs *flag.FlagSet) {
			fs.Usage = func() {
				fmt.Fprint(fs.Output(), `Usage: datactl-lab service smtp --capture DIR [--listen NAME=ADDR] [--control ADDR] [--starttls --cert-out FILE]

Stores each message exactly as sent (NNNNNNNN.body holds the dot-unstuffed message,
index.jsonl holds envelope, headers, size, digest and complete). A connection that
drops during DATA leaves a partial message flagged complete=false. MIME parts are
split out like multipart uploads.

  --reject-at mail|rcpt|data   answer that command with --reject-code (default 550)
  --delay D                    wait D before every reply

Flags:
`)
				fs.PrintDefaults()
			}
			listens = svc.ListenFlag(fs, "main=127.0.0.1:7105")
			fs.StringVar(&control, "control", "127.0.0.1:7106", "read-only query endpoint")
			fs.StringVar(&dir, "capture", "", "capture directory (required)")
			fs.BoolVar(&starttls, "starttls", false, "offer STARTTLS with a generated self-signed certificate")
			fs.StringVar(&certOut, "cert-out", "", "write the generated certificate (PEM) to this file")
			fs.StringVar(&rejectAt, "reject-at", "", "reject at mail, rcpt or data")
			fs.IntVar(&rejectCode, "reject-code", 550, "SMTP code used when rejecting")
			fs.DurationVar(&delay, "delay", 0, "delay every reply")
			fs.Int64Var(&maxSize, "max-size", 32<<20, "largest message in bytes")
		},
		Run: func(ctx context.Context, _ []string) error {
			if dir == "" {
				return fmt.Errorf("--capture is required")
			}
			if rejectAt != "" && rejectAt != "mail" && rejectAt != "rcpt" && rejectAt != "data" {
				return fmt.Errorf("--reject-at must be mail, rcpt or data")
			}
			log := svc.Logger("smtp")
			store, err := capture.Open(dir)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			cfg := Config{RejectAt: rejectAt, RejectCode: rejectCode, Delay: delay, MaxSize: maxSize}
			if starttls {
				cert, certPEM, err := SelfSignedCert()
				if err != nil {
					return err
				}
				cfg.StartTLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
				if certOut != "" {
					if err := os.WriteFile(certOut, certPEM, 0o600); err != nil {
						return err
					}
				}
			}
			var fns []func(context.Context) error
			for _, l := range *listens {
				c := cfg
				c.Name = l.Name
				srv := New(c, store, log)
				fns = append(fns, func(ctx context.Context) error {
					ln, err := net.Listen("tcp", l.Addr)
					if err != nil {
						return err
					}
					log.Info("listening", "listener", l.Name, "addr", ln.Addr().String())
					return srv.Serve(ctx, ln)
				})
			}
			fns = append(fns, func(ctx context.Context) error {
				return svc.ServeHTTP(ctx, log, "control", control, capture.ControlHandler(store))
			})
			return svc.Group(ctx, fns...)
		},
	}}
}
