package notify_test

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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/notify"
)

// world is a running API with a notification service and a way to run its jobs
// one at a time.
type world struct {
	*apitest.Env
	t            *testing.T
	svc          *notify.Service
	tenant       ids.UUID
	admin        *apitest.Client
	mu           sync.Mutex
	skew         time.Duration
	hosts        map[string]string // names that the stand-in resolver knows
	results      []notify.Delivery
	failOnResult error
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, hosts: map[string]string{}}
	w.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		w.svc = &notify.Service{DB: e.DB, Keys: e.Keys, Now: func() time.Time {
			w.mu.Lock()
			defer w.mu.Unlock()
			return time.Now().Add(w.skew)
		}, PublicURL: "https://console.halden.example",
			Backoff: []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second},
			Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
				w.mu.Lock()
				defer w.mu.Unlock()
				if ip, ok := w.hosts[host]; ok {
					return []netip.Addr{netip.MustParseAddr(ip)}, nil
				}
				return nil, fmt.Errorf("no such host %s", host)
			},
			OnResult: func(_ context.Context, _ db.Tx, _ ids.UUID, d notify.Delivery) error {
				w.mu.Lock()
				defer w.mu.Unlock()
				w.results = append(w.results, d)
				return w.failOnResult
			}}
		return []api.Extension{w.svc}
	})
	w.admin = w.Admin(t)
	if err := w.DB.Lookup(context.Background(), func(ctx context.Context, tx db.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM datactl.tenant_list() LIMIT 1").Scan(&id); err != nil {
			return err
		}
		var err error
		w.tenant, err = ids.ParseUUID(id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) advance(d time.Duration) {
	w.mu.Lock()
	w.skew += d
	w.mu.Unlock()
}

func (w *world) host(name, ip string) {
	w.mu.Lock()
	w.hosts[name] = ip
	w.mu.Unlock()
}

func (w *world) tx(fn func(ctx context.Context, tx db.Tx) error) {
	w.t.Helper()
	if err := w.DB.InTenant(context.Background(), w.tenant, fn); err != nil {
		w.t.Fatal(err)
	}
}

// userID finds a person by email.
func (w *world) userID(email string) ids.UUID {
	w.t.Helper()
	var id ids.UUID
	w.tx(func(ctx context.Context, tx db.Tx) error {
		var s string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM users WHERE email_norm = lower($1)", email).Scan(&s); err != nil {
			return err
		}
		var err error
		id, err = ids.ParseUUID(s)
		return err
	})
	return id
}

// enqueue stores a message the way another package would.
func (w *world) enqueue(m notify.Message) ids.UUID {
	w.t.Helper()
	var id ids.UUID
	w.tx(func(ctx context.Context, tx db.Tx) (err error) {
		id, err = w.svc.Enqueue(ctx, tx, w.tenant, m)
		return err
	})
	return id
}

func (w *world) delivery(id ids.UUID) notify.Delivery {
	w.t.Helper()
	var d notify.Delivery
	w.tx(func(ctx context.Context, tx db.Tx) (err error) {
		d, err = w.svc.Delivery(ctx, tx, id)
		return err
	})
	return d
}

type step struct {
	ran      bool
	err      error
	crashed  bool
	jobState string
}

// step runs the next waiting job in this process. With crash set, the worker
// "dies" after the message left: its lease is gone when it wants to record the
// result, exactly as if the process had been killed and another one took over.
func (w *world) step(crash bool) step {
	w.t.Helper()
	j := &jobs.Job{Tenant: w.tenant}
	var id string
	found := true
	w.tx(func(ctx context.Context, tx db.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE jobs SET state = 'leased', lease_owner = 'test', lease_until = now() + interval '1 minute', fence = fence + 1, attempts = attempts + 1
			WHERE id = (SELECT id FROM jobs WHERE state = 'queued' AND kind = $1 ORDER BY created_at, id LIMIT 1) RETURNING id::text, kind, payload, attempts, max_attempts, fence`, notify.JobDeliver).
			Scan(&id, &j.Kind, &j.Payload, &j.Attempt, &j.Max, &j.Fence)
		if db.IsNoRows(err) {
			found = false
			return nil
		}
		return err
	})
	if !found {
		return step{}
	}
	var err error
	if j.ID, err = ids.ParseUUID(id); err != nil {
		w.t.Fatal(err)
	}
	real := j.Fence
	if crash {
		j.Fence = real - 1
	}
	_, herr := w.svc.Handlers()[notify.JobDeliver](context.Background(), j)
	s := step{ran: true, err: herr, crashed: crash}
	state := "succeeded"
	if herr != nil {
		state = "queued"
	}
	s.jobState = state
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE jobs SET state = $1, lease_owner = NULL, lease_until = NULL WHERE id = $2 AND fence = $3", state, id, real)
		return err
	})
	return s
}

// work runs jobs until none is waiting. A retry is run at once, because the
// test clock does not wait.
func (w *world) work() int {
	w.t.Helper()
	n := 0
	for {
		s := w.step(false)
		if !s.ran {
			return n
		}
		if s.err != nil {
			w.t.Fatalf("job failed: %v", s.err)
		}
		if n++; n > 100 {
			w.t.Fatal("jobs never end")
		}
	}
}

func (w *world) lastResults() []notify.Delivery {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]notify.Delivery(nil), w.results...)
}

// createChannel creates a channel through the API.
func (w *world) createChannel(in notify.ChannelInput) (notify.Channel, string) {
	w.t.Helper()
	var out struct {
		Channel         notify.Channel `json:"channel"`
		GeneratedSecret string         `json:"generated_secret"`
	}
	w.admin.Must("POST", "/api/v1/notify/channels", in, &out)
	return out.Channel, out.Channel.ID
}

func chanUUID(t *testing.T, id string) ids.UUID {
	t.Helper()
	u, err := ids.Parse("ntc", id)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// --- stand-in receivers ------------------------------------------------------

type hit struct {
	Header http.Header
	Body   []byte
	Path   string
}

// recv is a small HTTP receiver that records every request.
type recv struct {
	*httptest.Server
	mu   sync.Mutex
	hits []hit
	fn   func(r *http.Request, h hit, w http.ResponseWriter, n int)
}

func newRecv(t *testing.T, fn func(r *http.Request, h hit, w http.ResponseWriter, n int)) *recv {
	t.Helper()
	r := &recv{fn: fn}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(req.Body, 1<<20))
		h := hit{Header: req.Header.Clone(), Body: b, Path: req.URL.Path}
		r.mu.Lock()
		r.hits = append(r.hits, h)
		n := len(r.hits)
		r.mu.Unlock()
		if r.fn != nil {
			r.fn(req, h, w, n)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *recv) got() []hit {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]hit(nil), r.hits...)
}

func (r *recv) hostPort() (string, int) {
	h, p, _ := net.SplitHostPort(strings.TrimPrefix(r.URL, "http://"))
	var port int
	fmt.Sscanf(p, "%d", &port)
	return h, port
}

// pki makes a certificate authority and a server certificate for the names.
type pki struct {
	caPEM string
	cert  tls.Certificate
}

func newPKI(t *testing.T, dns []string, ips ...string) pki {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "mail"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: dns}
	for _, ip := range ips {
		tpl.IPAddresses = append(tpl.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pki{caPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}
}

// sink is a small SMTP server that records what really arrived.
type sink struct {
	ln       net.Listener
	mu       sync.Mutex
	msgs     [][]byte
	rcpts    [][]string
	cmds     []string // everything clients sent before DATA, with passwords kept out
	tls      *tls.Config
	implicit bool
	starttls bool
	user     string
	pass     string
	rcptCode map[string]int // reply code per recipient address
	dataCode int
	dropData bool // take the message, then cut the connection without answering
	authSeen []string
}

func newSink(t *testing.T, s *sink) *sink {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if s.implicit {
		ln = tls.NewListener(ln, s.tls)
	}
	s.ln = ln
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *sink) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *sink) messages() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.msgs...)
}

func (s *sink) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	say := func(f string, a ...any) { fmt.Fprintf(c, f+"\r\n", a...) }
	say("220 sink ESMTP")
	var to []string
	secure := s.implicit
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb, arg, _ := strings.Cut(line, " ")
		s.mu.Lock()
		if strings.ToUpper(verb) == "AUTH" {
			s.authSeen = append(s.authSeen, fmt.Sprintf("tls=%v", secure))
		} else {
			s.cmds = append(s.cmds, line)
		}
		s.mu.Unlock()
		switch strings.ToUpper(verb) {
		case "EHLO":
			fmt.Fprintf(c, "250-sink\r\n")
			if s.starttls && !secure {
				fmt.Fprintf(c, "250-STARTTLS\r\n")
			}
			if s.user != "" {
				fmt.Fprintf(c, "250-AUTH PLAIN LOGIN\r\n")
			}
			say("250 8BITMIME")
		case "STARTTLS":
			say("220 go")
			tc := tls.Server(c, s.tls)
			if err := tc.Handshake(); err != nil {
				return
			}
			c, r, secure = tc, bufio.NewReader(tc), true
			say = func(f string, a ...any) { fmt.Fprintf(tc, f+"\r\n", a...) }
		case "AUTH":
			mech, rest, _ := strings.Cut(arg, " ")
			if strings.ToUpper(mech) == "PLAIN" {
				if rest == "" {
					say("334 ")
					rest, _ = r.ReadString('\n')
					rest = strings.TrimSpace(rest)
				}
				raw, _ := base64Decode(rest)
				parts := strings.Split(string(raw), "\x00")
				if len(parts) == 3 && parts[1] == s.user && parts[2] == s.pass {
					say("235 ok")
				} else {
					say("535 no")
				}
			} else {
				say("334 VXNlcm5hbWU6")
				u, _ := r.ReadString('\n')
				say("334 UGFzc3dvcmQ6")
				p, _ := r.ReadString('\n')
				ub, _ := base64Decode(strings.TrimSpace(u))
				pb, _ := base64Decode(strings.TrimSpace(p))
				if string(ub) == s.user && string(pb) == s.pass {
					say("235 ok")
				} else {
					say("535 no")
				}
			}
		case "MAIL":
			to = nil
			say("250 ok")
		case "RCPT":
			addr := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(arg[strings.Index(arg, ":")+1:]), "<"), ">")
			s.mu.Lock()
			code := s.rcptCode[addr]
			s.mu.Unlock()
			if code == 0 {
				code = 250
			}
			if code == 250 {
				to = append(to, addr)
				say("250 ok")
			} else {
				say("%d %d.1.1 no", code, code/100)
			}
		case "DATA":
			say("354 go")
			var b bytes.Buffer
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				l = strings.TrimPrefix(l, ".")
				b.WriteString(l)
			}
			s.mu.Lock()
			code, drop := s.dataCode, s.dropData
			if code == 0 || code/100 == 2 {
				s.msgs = append(s.msgs, b.Bytes())
				s.rcpts = append(s.rcpts, append([]string(nil), to...))
			}
			s.mu.Unlock()
			if drop {
				return
			}
			if code == 0 {
				code = 250
			}
			say("%d done", code)
		case "QUIT":
			say("221 bye")
			return
		case "RSET", "NOOP":
			say("250 ok")
		default:
			say("502 no")
		}
	}
}

func base64Decode(s string) ([]byte, error) {
	return decodeB64(s)
}

// token builds a secret-shaped value at run time so that scanners stay quiet.
func token(kind string) string { return crypto.NewToken(kind) }
