package gateway

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/smtp"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
)

// smtpSink is the next hop: a mail system that keeps every message and says
// what it saw.
type smtpSink struct {
	ln     net.Listener
	mu     sync.Mutex
	mails  []sinkMail
	reject map[string]int // reply code for RCPT TO of an address
	lose   int            // keep the next messages and close without the final answer
	delay  time.Duration  // before the final answer
	wg     sync.WaitGroup
	tls    *tls.Config // offer STARTTLS with this
}

type sinkMail struct {
	tls  bool
	from string
	to   []string
	data []byte
	utf8 bool
}

func newSMTPSink(t *testing.T) *smtpSink {
	s := &smtpSink{reject: map[string]int{}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() { defer s.wg.Done(); s.serve(c) }()
		}
	}()
	t.Cleanup(s.close)
	return s
}

func (s *smtpSink) close()    { _ = s.ln.Close(); s.wg.Wait() }
func (s *smtpSink) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *smtpSink) got() []sinkMail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]sinkMail(nil), s.mails...)
}

func (s *smtpSink) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	r := bufio.NewReader(c)
	secure := false
	say := func(f string, a ...any) { fmt.Fprintf(c, f+"\r\n", a...) }
	say("220 sink ESMTP")
	var cur sinkMail
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "STARTTLS":
			say("220 go")
			tc := tls.Server(c, s.tls)
			if tc.Handshake() != nil {
				return
			}
			c, r, secure = tc, bufio.NewReader(tc), true
		case "EHLO":
			say("250-sink")
			s.mu.Lock()
			offer := s.tls != nil && !secure
			s.mu.Unlock()
			if offer {
				say("250-STARTTLS")
			}
			say("250-8BITMIME")
			say("250 SMTPUTF8")
		case "MAIL":
			cur = sinkMail{tls: secure, utf8: strings.Contains(strings.ToUpper(arg), "SMTPUTF8")}
			cur.from = strings.Trim(strings.TrimSpace(strings.SplitN(strings.TrimPrefix(strings.ToUpper(arg[:5])+arg[5:], "FROM:"), " ", 2)[0]), "<>")
			say("250 ok")
		case "RCPT":
			a := strings.Trim(strings.TrimPrefix(arg, "TO:"), "<>")
			s.mu.Lock()
			code := s.reject[a]
			s.mu.Unlock()
			if code != 0 {
				say("%d no", code)
				continue
			}
			cur.to = append(cur.to, a)
			say("250 ok")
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
			cur.data = b.Bytes()
			s.mu.Lock()
			s.mails = append(s.mails, cur)
			lose := s.lose > 0
			if lose {
				s.lose--
			}
			delay := s.delay
			s.mu.Unlock()
			time.Sleep(delay)
			if lose {
				return
			}
			say("250 queued")
		case "RSET":
			cur = sinkMail{}
			say("250 ok")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

// relay is a gateway whose mail route leads to the sink.
type relay struct {
	*api
	sink *smtpSink
	addr string
	opt  MailOptions
	stop func()
}

type mailSettings func(*bundle.ChannelSettings)

func newRelay(t *testing.T, opt MailOptions, edit ...mailSettings) *relay {
	t.Helper()
	return newRelayWith(t, opt, nil, edit...)
}

func newRelayWith(t *testing.T, opt MailOptions, cfg func(*Config), edit ...mailSettings) *relay {
	t.Helper()
	sink := newSMTPSink(t)
	cs := &bundle.ChannelSettings{Networks: []string{"127.0.0.1"}, Groups: map[string][]string{"@corp.example": {"staff"}}, OwnDomains: []string{"corp.example"}, HoldHours: 1}
	for _, e := range edit {
		e(cs)
	}
	a := newAPI(t, func(o *rigOptions) {
		o.cfg = cfg
		prev := o.bundle
		o.bundle = func(b *bundle.Bundle) {
			if prev != nil {
				prev(b)
			}
			b.Destinations = append(b.Destinations,
				bundle.Destination{ID: "dst_corp", Name: "Company", Kind: "person", Trust: "approved", Locality: "local", Hosts: []bundle.Host{{Host: "corp.example", Port: 25}}},
				bundle.Destination{ID: "dst_pmail", Name: "Partner mail", Kind: "partner", Trust: "approved_external", Locality: "external", Hosts: []bundle.Host{{Host: "partner.example", Port: 25}}},
				bundle.Destination{ID: "dst_hop", Name: "Mail system", Kind: "application", Trust: "approved", Locality: "local", Hosts: []bundle.Host{{Host: "127.0.0.1", Port: sink.port()}}})
			b.Routes = append(b.Routes, bundle.Route{ID: "rte_3", Name: "outbound-mail", Kind: "mail", Protocol: "smtp", Upstream: "smtp://127.0.0.1:" + strconv.Itoa(sink.port()), DestinationID: "dst_hop", Settings: bundle.RouteSettings{Channel: cs}})
		}
	})
	if opt.ServerTLS == nil && opt.ClientTLS == nil {
		opt.PlainNextHop, opt.AllowPlainInbound = true, true
	}
	if opt.RetryBase == 0 {
		opt.RetryBase = 50 * time.Millisecond
	}
	r := &relay{api: a, sink: sink, opt: opt}
	r.start()
	return r
}

func (r *relay) start() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		r.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = r.g.ServeMail(ctx, ln, r.opt) }()
	r.addr = ln.Addr().String()
	r.stop = func() { cancel(); <-done }
	r.t.Cleanup(func() { r.stop() })
	// The relay is ready when it greets: its queue exists from then on.
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		r.t.Fatal(err)
	}
	_, _ = bufio.NewReader(c).ReadString('\n')
	_ = c.Close()
}

// restart is a process that stops and starts again over the same state.
func (r *relay) restart() {
	r.stop()
	r.cancel()
	r.wg.Wait()
	_ = r.g.spool.close()
	g2, err := New(r.g.cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	r.g = g2
	r.install()
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.wg.Add(1)
	go func() { defer r.wg.Done(); g2.jobs.run(ctx) }()
	r.start()
}

type smtpClient struct {
	t  *testing.T
	c  net.Conn
	br *bufio.Reader
}

func (r *relay) dial() *smtpClient {
	r.t.Helper()
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { c.Close() })
	cl := &smtpClient{t: r.t, c: c, br: bufio.NewReader(c)}
	if code, _ := cl.reply(); code != 220 {
		r.t.Fatalf("greeting %d", code)
	}
	return cl
}

func (c *smtpClient) reply() (int, string) {
	c.t.Helper()
	_ = c.c.SetReadDeadline(time.Now().Add(20 * time.Second))
	var text string
	for {
		line, err := c.br.ReadString('\n')
		if err != nil {
			return 0, "closed: " + err.Error()
		}
		line = strings.TrimRight(line, "\r\n")
		text += line + "\n"
		if len(line) < 4 || line[3] != '-' {
			code, _ := strconv.Atoi(line[:3])
			return code, text
		}
	}
}

func (c *smtpClient) cmd(format string, a ...any) (int, string) {
	c.t.Helper()
	fmt.Fprintf(c.c, format+"\r\n", a...)
	return c.reply()
}

// send does a whole transaction and returns the answer to DATA, or the first
// refusal before it.
func (c *smtpClient) send(from string, rcpts []string, data string, params ...string) (int, string) {
	c.t.Helper()
	if code, t := c.cmd("EHLO client.corp.example"); code != 250 {
		return code, t
	}
	if code, t := c.cmd("MAIL FROM:<%s>%s", from, strings.Join(append([]string{""}, params...), " ")); code != 250 {
		return code, t
	}
	for _, r := range rcpts {
		if code, t := c.cmd("RCPT TO:<%s>", r); code != 250 {
			return code, t
		}
	}
	if code, t := c.cmd("DATA"); code != 354 {
		return code, t
	}
	var b strings.Builder
	for _, l := range strings.SplitAfter(data, "\r\n") {
		if strings.HasPrefix(l, ".") {
			b.WriteString(".")
		}
		b.WriteString(l)
	}
	fmt.Fprintf(c.c, "%s\r\n.\r\n", strings.TrimSuffix(b.String(), "\r\n"))
	return c.reply()
}

func msg(subject, body string, extra ...string) string {
	return "From: nora@corp.example\r\nTo: x@y.example\r\nSubject: " + subject + "\r\nMessage-ID: <" + strconv.FormatInt(time.Now().UnixNano(), 36) + "@corp.example>\r\nDate: Mon, 02 Mar 2026 10:00:00 +0000\r\n" + strings.Join(extra, "") + "\r\n" + body
}

func (r *relay) waitMails(n int) []sinkMail {
	r.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if m := r.sink.got(); len(m) >= n {
			return m
		}
		r.clock.add(250 * time.Millisecond) // retries are timed by the gateway's clock
		if time.Now().After(deadline) {
			r.t.Fatalf("the next hop got %d messages, want %d", len(r.sink.got()), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// settle waits for the queue to have nothing left to do.
func (r *relay) settle() {
	r.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		r.g.mail.q.mu.Lock()
		busy := false
		for _, m := range r.g.mail.q.msgs {
			for _, rc := range m.Recipients {
				if rc.State == rQueued || rc.State == rSending {
					busy = true
				}
			}
		}
		r.g.mail.q.mu.Unlock()
		if !busy {
			return
		}
		if time.Now().After(deadline) {
			r.t.Fatal("the queue did not settle")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMailPassesTheUntouchedMessageToTheNextHop(t *testing.T) {
	r := newRelay(t, MailOptions{})
	// 8-bit text, a non-ASCII address, a line that starts with a dot and a
	// message without a final newline.
	text := msg("Grüße", "Hallo Jörg,\r\n.dotted line\r\n..two dots\r\nschöne Grüße — Nora")
	c := r.dial()
	code, answer := c.send("nora@corp.example", []string{"jörg@corp.example", "kim@corp.example"}, text, "BODY=8BITMIME", "SMTPUTF8")
	if code != 250 {
		t.Fatalf("a plain internal message: %d %s", code, answer)
	}
	got := r.waitMails(1)[0]
	if string(got.data) != text+"\r\n" && string(got.data) != text {
		t.Fatalf("the next hop got other bytes than were sent:\n%q\n%q", got.data, text)
	}
	if got.from != "nora@corp.example" || len(got.to) != 2 || !got.utf8 {
		t.Fatalf("envelope: %+v", got)
	}
	// The same message again is the same message: one delivery.
	c2 := r.dial()
	if code, _ := c2.send("nora@corp.example", []string{"jörg@corp.example", "kim@corp.example"}, text, "BODY=8BITMIME", "SMTPUTF8"); code != 250 {
		t.Fatalf("repeat: %d", code)
	}
	r.settle()
	time.Sleep(300 * time.Millisecond)
	if n := len(r.sink.got()); n != 1 {
		t.Fatalf("a message sent twice by the sender arrived %d times", n)
	}
	// Records: accepted, then forwarded, as separate stages.
	var stages []string
	for _, rec := range r.g.spool.batch(100) {
		if rec.Request.Channel == decision.ChannelEmail {
			stages = append(stages, rec.Release.Status)
		}
	}
	if strings.Join(stages, ",") != "queued,queued,forwarded,forwarded" {
		t.Fatalf("stages: %v", stages)
	}
}

func TestMailRefusalsNeverReachTheNextHop(t *testing.T) {
	r := newRelay(t, MailOptions{})
	secret := "card_number: " + card()
	good := msg("Figures", "The quarterly figures are attached in the next message.")
	bad := msg("Customer", "Please charge "+secret+" for the order.")

	c := r.dial()
	if code, a := c.send("nora@corp.example", []string{"kim@partner.example"}, good); code != 250 {
		t.Fatalf("a plain message to the partner: %d %s", code, a)
	}
	r.waitMails(1)
	code, answer := c.send("nora@corp.example", []string{"kim@partner.example"}, bad)
	if code != 550 || !strings.Contains(answer, "5.7.1") || !strings.Contains(answer, "restricted_class") || !strings.Contains(answer, "Decision dcn_") || !strings.Contains(answer, "approved partner portal") {
		t.Fatalf("refusal: %d %s", code, answer)
	}
	for _, leak := range []string{card(), "card_number", "charge"} {
		if strings.Contains(answer, leak) {
			t.Errorf("the refusal text repeats content: %q", leak)
		}
	}
	// Nothing arrived for the refused message, not even a part of it; and the
	// session still works afterwards.
	if code, a := c.send("nora@corp.example", []string{"kim@partner.example"}, good+" Again."); code != 250 {
		t.Fatalf("after a refusal: %d %s", code, a)
	}
	r.waitMails(2)
	r.settle()
	for _, m := range r.sink.got() {
		if bytes.Contains(m.data, []byte("card_number")) || bytes.Contains(m.data, []byte(card())) {
			t.Fatal("a refused message reached the next hop")
		}
	}
	// An unregistered domain is refused as well.
	if code, a := c.send("nora@corp.example", []string{"x@unknown.example"}, good+" Third."); code != 550 || !strings.Contains(a, decision.CodeDestinationUnapproved) {
		t.Fatalf("an unregistered domain: %d %s", code, a)
	}
	if n := len(r.sink.got()); n != 2 {
		t.Fatalf("the next hop has %d messages", n)
	}
}

func TestMailThreeRecipientsOneRefused(t *testing.T) {
	r := newRelay(t, MailOptions{NoticeFrom: "postmaster@gw.corp.example", Hostname: "gw.corp.example"})
	secret := "card_number: " + card()
	data := msg("Customer order", "Please look at "+secret+" for the order.")
	c := r.dial()
	// Two internal recipients and one partner. The partner may not get a card
	// number; the colleagues may.
	code, answer := c.send("nora@corp.example", []string{"kim@corp.example", "partner@partner.example", "lee@corp.example"}, data)
	if code != 250 {
		t.Fatalf("a mixed message is accepted for the recipients that may have it: %d %s", code, answer)
	}
	mails := r.waitMails(2)
	r.settle()
	var delivered, notice *sinkMail
	for i := range mails {
		if mails[i].from == "" {
			notice = &mails[i]
		} else {
			delivered = &mails[i]
		}
	}
	if delivered == nil || notice == nil {
		t.Fatalf("expected the message and a notice, got %d mails", len(mails))
	}
	if strings.Join(delivered.to, ",") != "kim@corp.example,lee@corp.example" {
		t.Fatalf("recipients at the next hop: %v", delivered.to)
	}
	if string(delivered.data) != data+"\r\n" && string(delivered.data) != data {
		t.Fatal("the delivered message is not the original")
	}
	// The notice goes to the sender, from nobody, names the refused recipient
	// and the reason, and repeats nothing of the content.
	if len(notice.to) != 1 || notice.to[0] != "nora@corp.example" {
		t.Fatalf("the notice goes to %v", notice.to)
	}
	n := string(notice.data)
	for _, want := range []string{"partner@partner.example", "restricted_class", "Auto-Submitted: auto-generated", "X-Datactl-Notice: 1", "msg_"} {
		if !strings.Contains(n, want) {
			t.Errorf("the notice lacks %q:\n%s", want, n)
		}
	}
	for _, leak := range []string{card(), "card_number", "Customer order", "kim@corp.example", "lee@corp.example"} {
		if strings.Contains(n, leak) {
			t.Errorf("the notice repeats %q", leak)
		}
	}
	if _, err := mail.ReadMessage(bytes.NewReader(notice.data)); err != nil {
		t.Fatalf("the notice is not a message: %v", err)
	}
	// Three decisions, one per recipient, each with its own outcome.
	outs := map[string]decision.Outcome{}
	for _, rec := range r.g.spool.batch(100) {
		if rec.Request.Channel == decision.ChannelEmail && rec.Release.Status != "forwarded" {
			outs[rec.Request.Destination.ID] = rec.Decision.Outcome
		}
	}
	if outs["dst_corp"] != decision.Allow && outs["dst_corp"] != decision.AllowWithObligations || outs["dst_pmail"] != decision.Deny {
		t.Fatalf("decisions by destination: %v", outs)
	}
}

func TestMailNoticesNeverLoop(t *testing.T) {
	r := newRelay(t, MailOptions{})
	secret := "card_number: " + card()
	for name, tc := range map[string]struct{ from, extra string }{
		"a bounce (null sender)": {"", ""},
		"automatic mail":         {"robot@corp.example", "Auto-Submitted: auto-replied\r\n"},
		"bulk mail":              {"news@corp.example", "Precedence: bulk\r\n"},
		"a mailing list":         {"list@corp.example", "List-Id: <team.corp.example>\r\n"},
		"one of our own notices": {"robot@corp.example", "X-Datactl-Notice: 1\r\n"},
	} {
		before := len(r.sink.got())
		// One recipient allowed and one refused: a notice would be due.
		code, a := r.dial().send(tc.from, []string{"kim@corp.example", "p@partner.example"}, msg("x", "see "+secret, tc.extra))
		if code != 250 {
			t.Fatalf("%s: %d %s", name, code, a)
		}
		r.waitMails(before + 1)
		r.settle()
		time.Sleep(200 * time.Millisecond)
		if n := len(r.sink.got()) - before; n != 1 {
			t.Errorf("%s: %d messages arrived, a notice was sent", name, n)
		}
	}
	// And when everything is refused, a message from a null sender is refused
	// at the door like any other: no notice, no loop.
	if code, _ := r.dial().send("", []string{"p@partner.example"}, msg("x", "see "+secret)); code != 550 {
		t.Fatalf("got %d", code)
	}
}

func TestMailHoldReleaseRefuseExpire(t *testing.T) {
	r := newRelay(t, MailOptions{})
	address := "Please post it to Nora Lindqvist, Lindenstrasse 14, 10969 Berlin, Germany."
	send := func(subject string) string {
		data := msg(subject, address)
		code, a := r.dial().send("nora@corp.example", []string{"kim@partner.example", "lee@corp.example"}, data)
		if code != 250 {
			t.Fatalf("%s: %d %s", subject, code, a)
		}
		return queuedID(a)
	}
	id1 := send("one")
	// The internal recipient gets it now, the partner waits.
	first := r.waitMails(2) // the message for lee, and the notice that the rest is held
	var held *mailMessage
	deadline := time.Now().Add(10 * time.Second)
	for held == nil && time.Now().Before(deadline) {
		r.g.mail.q.mu.Lock()
		held = r.g.mail.q.msgs[id1]
		r.g.mail.q.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	if held == nil || held.Hold == nil {
		t.Fatal("the message is not held")
	}
	var toLee, notice int
	for _, m := range first {
		switch {
		case m.from == "" && strings.Contains(string(m.data), "kim@partner.example") && strings.Contains(string(m.data), "held"):
			notice++
		case len(m.to) == 1 && m.to[0] == "lee@corp.example":
			toLee++
		}
	}
	if toLee != 1 || notice != 1 {
		t.Fatalf("lee got %d, the sender got %d notices: %+v", toLee, notice, first)
	}
	for _, m := range first {
		if len(m.to) > 0 && m.to[0] == "kim@partner.example" {
			t.Fatal("held mail was delivered")
		}
	}
	// The control plane is away and says nothing: the mail stays held, even
	// when time passes, until its own end.
	r.clock.add(30 * time.Minute)
	time.Sleep(400 * time.Millisecond)
	if n := len(r.sink.got()); n != 2 {
		t.Fatalf("held mail moved without a decision: %d messages", n)
	}
	rep := r.holdReport()
	if len(rep) != 1 || rep[0].MessageID != id1 || !rep[0].NeedsOther || rep[0].Code != decision.CodeApprovalRequired || rep[0].Sender != "nora@corp.example" || len(rep[0].Recipients) != 1 {
		t.Fatalf("hold metadata: %+v", rep)
	}
	enc, _ := jsonOf(rep)
	for _, leak := range []string{"Lindenstrasse", "Berlin", "Please post"} {
		if strings.Contains(enc, leak) {
			t.Fatalf("the hold metadata holds content: %q", leak)
		}
	}
	// A reviewer releases it.
	r.g.mail.q.apply(gatewayctl.MailCommand{Round: 1, MessageID: id1, Action: "release", By: "usr_reviewer", At: r.clock.Now()})
	got := r.waitMails(3)
	last := got[len(got)-1]
	if len(last.to) != 1 || last.to[0] != "kim@partner.example" || !bytes.Contains(last.data, []byte("Lindenstrasse")) {
		t.Fatalf("the released message: %+v", last)
	}
	stages := recordStatuses(r.g, id1)
	if !contains(stages, "held") || !contains(stages, "released") || !contains(stages, "forwarded") {
		t.Fatalf("stages of a released message: %v", stages)
	}

	// Refused by the reviewer: the sender is told, nothing is delivered.
	base := len(r.sink.got())
	id2 := send("two")
	r.waitHold(id2)
	r.waitMails(base + 2) // lee's copy and the notice that the rest is held
	r.g.mail.q.apply(gatewayctl.MailCommand{Round: 1, MessageID: id2, Action: "refuse", By: "usr_reviewer", At: r.clock.Now()})
	got = r.waitMails(base + 3)
	if !anyMail(got[base:], func(m sinkMail) bool { return m.from == "" && strings.Contains(string(m.data), "refused your message") }) {
		t.Fatalf("after a refusal the sender gets a notice: %+v", got[base:])
	}
	time.Sleep(200 * time.Millisecond)
	if anyMail(r.sink.got()[base:], func(m sinkMail) bool { return len(m.to) > 0 && m.to[0] == "kim@partner.example" }) {
		t.Fatal("refused mail was delivered")
	}

	// Expiry: nobody decides, the hold ends, the mail is not delivered, and the
	// sender is told.
	base = len(r.sink.got())
	id3 := send("three")
	r.waitHold(id3)
	r.waitMails(base + 2)
	r.clock.add(2 * time.Hour)
	got = r.waitMails(base + 3)
	if !anyMail(got[base:], func(m sinkMail) bool { return m.from == "" && strings.Contains(string(m.data), "not delivered") }) {
		t.Fatalf("after expiry the sender gets a notice: %+v", got[base:])
	}
	time.Sleep(200 * time.Millisecond)
	if !contains(recordStatuses(r.g, id3), "withheld") {
		t.Fatalf("expiry is not recorded: %v", recordStatuses(r.g, id3))
	}
}

func anyMail(l []sinkMail, f func(sinkMail) bool) bool {
	for _, m := range l {
		if f(m) {
			return true
		}
	}
	return false
}

func jsonOf(v any) (string, error) {
	var b bytes.Buffer
	err := jsonEncode(&b, v)
	return b.String(), err
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func recordStatuses(g *Gateway, operation string) []string {
	var out []string
	for _, rec := range g.spool.batch(1000) {
		if rec.Request.Operation == operation || len(rec.Request.Resources) > 0 && rec.Request.Resources[0].Ref == operation {
			out = append(out, rec.Release.Status)
		}
	}
	return out
}

// holdReport is what the gateway would tell the control plane.
func (r *relay) holdReport() []gatewayctl.MailHoldReport {
	q := r.g.mail.q
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []gatewayctl.MailHoldReport
	for _, m := range q.msgs {
		if m.Hold == nil {
			continue
		}
		var rs []gatewayctl.MailRecipient
		var first *mailRecipient
		for i := range m.Recipients {
			if x := &m.Recipients[i]; x.State == rHeld || x.State == rUnknown {
				rs = append(rs, gatewayctl.MailRecipient{Address: x.Address, State: x.State, Code: x.Code})
				first = x
			}
		}
		if first != nil {
			out = append(out, gatewayctl.MailHoldReport{MessageID: m.ID, Sender: m.Sender, Recipients: rs, Classes: m.Classes, Code: first.Code, NeedsOther: first.NeedsOther})
		}
	}
	return out
}

func (r *relay) waitHold(id string) {
	r.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		r.g.mail.q.mu.Lock()
		m := r.g.mail.q.msgs[id]
		ok := m != nil && m.Hold != nil
		r.g.mail.q.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.t.Fatalf("message %s is not held", id)
}

func TestMailValuesHiddenInStructure(t *testing.T) {
	secret := "card_number: " + card()
	b64 := func(s string) string {
		e := base64.StdEncoding.EncodeToString([]byte(s))
		var out []string
		for len(e) > 76 {
			out, e = append(out, e[:76]), e[76:]
		}
		return strings.Join(append(out, e), "\r\n")
	}
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	f, _ := zw.Create("customers.csv")
	f.Write([]byte("name,card_number\nNora," + card() + "\n"))
	zw.Close()
	var outer bytes.Buffer
	ow := zip.NewWriter(&outer)
	f, _ = ow.Create("deep/inner.zip")
	f.Write(zb.Bytes())
	ow.Close()
	mixed := func(parts ...string) string {
		var b strings.Builder
		b.WriteString("MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n")
		for _, p := range parts {
			b.WriteString("--XX\r\n" + p + "\r\n")
		}
		b.WriteString("--XX--\r\n")
		return b.String()
	}
	half := len(secret) / 2
	cases := map[string]string{
		"a base64 text part":              mixed("Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64("see "+secret)),
		"quoted-printable":                mixed("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nsee card=5Fnumber: " + card()),
		"a base64 attachment":             mixed("Content-Type: text/plain\r\n\r\nsee attached", "Content-Type: text/csv; name=c.csv\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=c.csv\r\n\r\n"+b64("name,card_number\nNora,"+card()+"\n")),
		"a zip in a zip":                  mixed("Content-Type: text/plain\r\n\r\nsee attached", "Content-Type: application/zip; name=a.zip\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=a.zip\r\n\r\n"+b64(outer.String())),
		"a value split between two parts": mixed("Content-Type: text/plain\r\n\r\n"+secret[:half], "Content-Type: text/plain\r\n\r\n"+secret[half:]),
		"a forwarded message":             mixed("Content-Type: message/rfc822\r\n\r\n" + msg("fwd", "see "+secret)),
	}
	r := newRelay(t, MailOptions{})
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			data := "From: nora@corp.example\r\nTo: p@partner.example\r\nSubject: x\r\n" + body
			before := len(r.sink.got())
			code, a := r.dial().send("nora@corp.example", []string{"p@partner.example"}, data)
			if code != 550 && code != 250 { // refused, or accepted and held for a person
				t.Fatalf("the card number was not found: %d %s", code, a)
			}
			time.Sleep(400 * time.Millisecond)
			for _, m := range r.sink.got()[before:] {
				if m.from != "" {
					t.Fatal("the message reached the next hop")
				}
			}
		})
	}
	clean := "From: nora@corp.example\r\nTo: p@partner.example\r\nSubject: x\r\n" + mixed("Content-Type: text/plain\r\n\r\nhello", "Content-Type: text/csv; name=c.csv\r\nContent-Transfer-Encoding: base64\r\n\r\n"+b64("a,b\n1,2\n"))
	if code, a := r.dial().send("nora@corp.example", []string{"p@partner.example"}, clean); code != 250 {
		t.Fatalf("the same structure without the value: %d %s", code, a)
	}
}

func TestMailWhatCannotBeReadWaits(t *testing.T) {
	r := newRelay(t, MailOptions{})
	junk := make([]byte, 20<<10)
	for i, x := 0, uint32(5); i < len(junk); i++ {
		x = x*1664525 + 1013904223
		junk[i] = byte(x >> 24)
	}
	e := base64.StdEncoding.EncodeToString(junk)
	for name, body := range map[string]string{
		"an encrypted attachment": "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n--XX\r\nContent-Type: application/octet-stream; name=a.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n" + e + "\r\n--XX--\r\n",
		"pgp":                     "MIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=XX\r\n\r\n--XX\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--XX\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\nabc\r\n-----END PGP MESSAGE-----\r\n--XX--\r\n",
		"s/mime":                  "MIME-Version: 1.0\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data\r\nContent-Transfer-Encoding: base64\r\n\r\nMIAGCSqGSIb3DQEHA6CAMIACAQAx\r\n",
		"broken multipart":        "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\nhello",
	} {
		before := len(r.sink.got())
		code, a := r.dial().send("nora@corp.example", []string{"p@partner.example", "kim@corp.example"}, "From: nora@corp.example\r\nSubject: x\r\n"+body)
		// The company colleague may have it; the partner may not, until a
		// person has looked: the partner's copy waits.
		if code != 250 {
			t.Fatalf("%s: %d %s", name, code, a)
		}
		r.waitMails(before + 2) // the message for kim and the notice
		r.settle()
		for _, m := range r.sink.got()[before:] {
			for _, to := range m.to {
				if strings.HasSuffix(to, "@partner.example") {
					t.Fatalf("%s: the partner got a message that nobody could read", name)
				}
			}
		}
	}
}

func TestMailDoorIsNotOpen(t *testing.T) {
	r := newRelay(t, MailOptions{}, func(cs *bundle.ChannelSettings) {
		cs.Networks = []string{"10.99.0.0/16"}
		cs.MaxRecipients = 3
		cs.MaxMessageBytes = 10 << 10
	})
	c := r.dial()
	c.cmd("EHLO x")
	if code, a := c.cmd("MAIL FROM:<a@corp.example>"); code != 554 || !strings.Contains(a, "5.7.1") {
		t.Fatalf("an unknown network may hand over mail: %d %s", code, a)
	}
	if n := len(r.sink.got()); n != 0 {
		t.Fatal("an open relay")
	}
}

func TestMailInputIsChecked(t *testing.T) {
	r := newRelay(t, MailOptions{}, func(cs *bundle.ChannelSettings) {
		cs.MaxRecipients = 3
		cs.MaxMessageBytes = 10 << 10
		cs.RatePerMinute = 1000
	})
	c := r.dial()
	c.cmd("EHLO x")
	expect := func(want int, format string, a ...any) {
		t.Helper()
		if code, text := c.cmd(format, a...); code != want {
			t.Fatalf("%s: %d %s, want %d", fmt.Sprintf(format, a...), code, text, want)
		}
	}
	expect(503, "RCPT TO:<a@corp.example>")
	expect(501, "MAIL FROM:<not an address>")
	expect(501, "MAIL FROM:a@corp.example")
	expect(552, "MAIL FROM:<a@corp.example> SIZE=999999999")
	expect(555, "MAIL FROM:<a@corp.example> BOGUS=1")
	expect(250, "MAIL FROM:<a@corp.example> SIZE=100")
	expect(501, "RCPT TO:<a@corp.example\x00>")
	expect(555, "RCPT TO:<a@b.example> X")
	expect(501, "RCPT TO:<a b@corp.example>")
	expect(250, "RCPT TO:<one@corp.example>")
	expect(250, "RCPT TO:<two@corp.example>")
	expect(250, "RCPT TO:<three@corp.example>")
	expect(452, "RCPT TO:<four@corp.example>")
	expect(502, "BOGUS")
	expect(250, "RSET")
	// Header injection through an address: the line ends at the line break, so
	// what follows is another command, which does not exist.
	fmt.Fprintf(c.c, "MAIL FROM:<a@corp.example>\r\nRCPT TO:<kim@corp.example>\r\nX-Injected: yes\r\n")
	c.reply()
	c.reply()
	if code, _ := c.reply(); code != 502 {
		t.Fatalf("an injected line was taken as a command: %d", code)
	}
	// A message larger than allowed.
	c2 := r.dial()
	if code, a := c2.send("a@corp.example", []string{"kim@corp.example"}, msg("big", strings.Repeat("0123456789abcdef\r\n", 2000))); code != 552 {
		t.Fatalf("an oversized message: %d %s", code, a)
	}
	// Bare line feeds and bare carriage returns: refused, not repaired, so that
	// no other system can read them as the end of the message.
	for name, body := range map[string]string{"bare LF": "a\nb\n.\nMAIL FROM:<evil@x.example>\n", "bare CR": "a\rb\r"} {
		c3 := r.dial()
		code, a := c3.send("a@corp.example", []string{"kim@corp.example"}, msg("x", body))
		if code != 550 || !strings.Contains(a, "5.6.0") {
			t.Fatalf("%s: %d %s", name, code, a)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(r.sink.got()); n != 0 {
		t.Fatalf("%d messages arrived from refused input", n)
	}
}

func TestMailRateLimit(t *testing.T) {
	r := newRelay(t, MailOptions{}, func(cs *bundle.ChannelSettings) { cs.RatePerMinute = 3 })
	var limited bool
	for i := range 6 {
		c := r.dial()
		c.cmd("EHLO x")
		if code, _ := c.cmd("MAIL FROM:<a%d@corp.example>", i); code == 421 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("no limit on the number of messages")
	}
}

func TestMailSlowClientIsDropped(t *testing.T) {
	r := newRelay(t, MailOptions{ReadTimeout: 300 * time.Millisecond})
	c := r.dial()
	c.cmd("EHLO x")
	c.cmd("MAIL FROM:<a@corp.example>")
	c.cmd("RCPT TO:<kim@corp.example>")
	c.cmd("DATA")
	fmt.Fprintf(c.c, "Subject: slow\r\n\r\nstart")
	_ = c.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1)
	if _, err := c.c.Read(buf); err == nil {
		t.Fatal("a stalled client got an answer")
	} else if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("the relay held a stalled client")
	}
	time.Sleep(300 * time.Millisecond)
	if len(r.sink.got()) != 0 || r.queued() != 0 {
		t.Fatal("half a message was kept")
	}
}

func (r *relay) queued() int {
	r.g.mail.q.mu.Lock()
	defer r.g.mail.q.mu.Unlock()
	return len(r.g.mail.q.msgs)
}

func TestMailAcceptedMessageSurvivesAKillBeforeDelivery(t *testing.T) {
	r := newRelay(t, MailOptions{})
	// The next hop is down: the relay accepts, stores and keeps trying.
	r.sink.ln.Close()
	data := msg("Survives", "A message that has to arrive exactly once.")
	if code, a := r.dial().send("nora@corp.example", []string{"kim@corp.example"}, data); code != 250 {
		t.Fatalf("%d %s", code, a)
	}
	time.Sleep(300 * time.Millisecond)
	// The process dies. The next one starts over the same directory, with the
	// next hop up again on the same address.
	ln, err := net.Listen("tcp", r.sink.ln.Addr().String())
	if err != nil {
		t.Skipf("the port was taken meanwhile: %v", err)
	}
	r.sink.ln = ln
	r.sink.wg.Add(1)
	go func() {
		defer r.sink.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.sink.wg.Add(1)
			go func() { defer r.sink.wg.Done(); r.sink.serve(c) }()
		}
	}()
	r.restart()
	got := r.waitMails(1)
	time.Sleep(500 * time.Millisecond)
	if n := len(r.sink.got()); n != 1 || string(got[0].data) != data+"\r\n" && string(got[0].data) != data {
		t.Fatalf("after the restart the next hop has %d copies", n)
	}
	// A third start finds nothing left to send.
	r.restart()
	time.Sleep(500 * time.Millisecond)
	if n := len(r.sink.got()); n != 1 {
		t.Fatalf("a later restart delivered again: %d", n)
	}
	files, _ := filepath.Glob(filepath.Join(r.g.cfg.StateDir, "mail", "msg_*"))
	if len(files) != 0 {
		t.Fatalf("delivered mail is still on disk: %v", files)
	}
}

func TestMailLostAnswerIsNotSentAgainBlindly(t *testing.T) {
	r := newRelay(t, MailOptions{})
	r.sink.mu.Lock()
	r.sink.lose = 1
	r.sink.mu.Unlock()
	data := msg("Unsure", "The next hop keeps it but never says so.")
	if code, a := r.dial().send("nora@corp.example", []string{"kim@corp.example"}, data); code != 250 {
		t.Fatalf("%d %s", code, a)
	}
	r.waitMails(1)
	deadline := time.Now().Add(10 * time.Second)
	var id string
	for id == "" && time.Now().Before(deadline) {
		r.g.mail.q.mu.Lock()
		for k, m := range r.g.mail.q.msgs {
			if m.Recipients[0].State == rUnknown {
				id = k
			}
		}
		r.g.mail.q.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	if id == "" {
		t.Fatal("the uncertain delivery was not marked")
	}
	time.Sleep(500 * time.Millisecond)
	if n := len(r.sink.got()); n != 1 {
		t.Fatalf("an uncertain delivery was repeated by itself: %d copies", n)
	}
	rep := r.holdReport()
	if len(rep) != 1 || rep[0].Code != "delivery_unknown" || rep[0].NeedsOther {
		t.Fatalf("an uncertain delivery is not shown to a reviewer: %+v", rep)
	}
	if !contains(recordStatuses(r.g, id), "unknown") {
		t.Fatalf("records: %v", recordStatuses(r.g, id))
	}
	// A reviewer decides to send it again.
	r.g.mail.q.apply(gatewayctl.MailCommand{Round: 1, MessageID: id, Action: "release", By: "usr_reviewer"})
	got := r.waitMails(2)
	if string(got[0].data) != string(got[1].data) {
		t.Fatal("the second copy differs")
	}
}

func TestMailNextHopRefusalsAndRetries(t *testing.T) {
	r := newRelay(t, MailOptions{})
	r.sink.mu.Lock()
	r.sink.reject["gone@corp.example"] = 550
	r.sink.reject["busy@corp.example"] = 451
	r.sink.mu.Unlock()
	data := msg("Mixed", "Three recipients, three answers.")
	if code, a := r.dial().send("nora@corp.example", []string{"kim@corp.example", "gone@corp.example", "busy@corp.example"}, data); code != 250 {
		t.Fatalf("%d %s", code, a)
	}
	got := r.waitMails(2) // kim, and the notice about the permanent failure
	var notice string
	for _, m := range got {
		if m.from == "" {
			notice = string(m.data)
		}
	}
	if !strings.Contains(notice, "gone@corp.example") || strings.Contains(notice, "busy@corp.example") {
		t.Fatalf("the notice names the wrong recipients:\n%s", notice)
	}
	// busy@ is tried again; once the next hop accepts it, it arrives.
	r.sink.mu.Lock()
	delete(r.sink.reject, "busy@corp.example")
	r.sink.mu.Unlock()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, m := range r.sink.got() {
			if len(m.to) == 1 && m.to[0] == "busy@corp.example" {
				return
			}
		}
		r.clock.add(250 * time.Millisecond) // retries are timed by the gateway's clock
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("a temporary refusal was not retried")
}

func TestMailSlowNextHopStillDelivers(t *testing.T) {
	r := newRelay(t, MailOptions{})
	r.sink.mu.Lock()
	r.sink.delay = 700 * time.Millisecond
	r.sink.mu.Unlock()
	for i := range 3 {
		if code, a := r.dial().send("nora@corp.example", []string{"kim@corp.example"}, msg("slow "+strconv.Itoa(i), "body "+strconv.Itoa(i))); code != 250 {
			t.Fatalf("%d %s", code, a)
		}
	}
	r.waitMails(3)
}

func TestMailQueueFullAndDiskFull(t *testing.T) {
	r := newRelay(t, MailOptions{QueueBytes: 100 << 10})
	r.sink.ln.Close() // nothing can leave, so the queue fills
	body := strings.Repeat("filler line of text for the queue\r\n", 1200)
	var full bool
	for i := range 20 {
		code, a := r.dial().send("nora@corp.example", []string{"kim@corp.example"}, msg("n"+strconv.Itoa(i), body+strconv.Itoa(i)))
		if code == 452 && strings.Contains(a, "4.3.1") {
			full = true
			break
		}
		if code != 250 {
			t.Fatalf("%d %s", code, a)
		}
	}
	if !full {
		t.Fatal("a full queue still accepted mail")
	}
	// What was accepted is on disk; what was refused is not.
	ents, _ := os.ReadDir(filepath.Join(r.g.cfg.StateDir, "mail"))
	var total int64
	for _, e := range ents {
		if st, err := e.Info(); err == nil {
			total += st.Size()
		}
	}
	if total > 140<<10 {
		t.Fatalf("the queue uses %d bytes with a limit of 100 KiB", total)
	}
}

func TestMailNothingInLogsRecordsOrReplies(t *testing.T) {
	r := newRelay(t, MailOptions{})
	secret := "card_number: " + card()
	subject := "Quarterly secret subject 4711"
	data := msg(subject, "see "+secret+" and nora.lind@customer.example")
	_, answer := r.dial().send("nora@corp.example", []string{"p@partner.example"}, data)
	r.dial().send("nora@corp.example", []string{"kim@corp.example", "p@partner.example"}, data)
	r.waitMails(2)
	r.settle()
	var all strings.Builder
	all.WriteString(answer)
	for _, rec := range r.g.spool.batch(1000) {
		b, _ := jsonOf(rec)
		all.WriteString(b)
	}
	rep, _ := jsonOf(r.holdReport())
	all.WriteString(rep)
	for _, m := range r.sink.got() {
		if m.from == "" {
			all.Write(m.data)
		}
	}
	text := all.String()
	for _, s := range []string{card(), "card_number", subject, "customer.example", "nora.lind"} {
		if strings.Contains(text, s) {
			t.Errorf("records, replies or notices hold %q", s)
		}
	}
	// Addresses stay out of the decision records.
	for _, rec := range r.g.spool.batch(1000) {
		b, _ := jsonOf(rec)
		if regexp.MustCompile(`@(corp|partner)\.example`).MatchString(b) {
			t.Errorf("a decision record holds a mail address: %s", b[:min(len(b), 200)])
			break
		}
	}
}

func queuedID(reply string) string { return regexp.MustCompile(`msg_[0-9a-f]+`).FindString(reply) }

// testTLS borrows the certificate of net/http's test server. It names
// 127.0.0.1 and example.com and may be used by a server and by a client.
func testTLS(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	h := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(h.Close)
	pool := x509.NewCertPool()
	pool.AddCert(h.Certificate())
	return h.TLS.Certificates[0], pool
}

func sendOverTLS(addr string, cfg *tls.Config, startTLS bool) error {
	c, err := smtp.Dial(addr)
	if err != nil {
		return err
	}
	defer c.Close()
	if startTLS {
		if err := c.StartTLS(cfg); err != nil {
			return err
		}
	}
	if err := c.Mail("nora@corp.example"); err != nil {
		return err
	}
	if err := c.Rcpt("kim@corp.example"); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	_, _ = w.Write([]byte(msg("tls", "hello "+strconv.FormatInt(time.Now().UnixNano(), 10))))
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func TestMailTLSOnBothSides(t *testing.T) {
	cert, pool := testTLS(t)
	server := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven}
	r := newRelay(t, MailOptions{ServerTLS: server, ClientTLS: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}})
	r.sink.mu.Lock()
	r.sink.tls = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	r.sink.mu.Unlock()
	client := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	if err := sendOverTLS(r.addr, client, false); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("mail without STARTTLS: %v", err)
	}
	if err := sendOverTLS(r.addr, client, true); err != nil {
		t.Fatal(err)
	}
	if got := r.waitMails(1); !got[0].tls {
		t.Fatal("the relay handed the message on in the clear")
	}
}

func TestMailNeverGoesToANextHopItCannotVerify(t *testing.T) {
	cert, pool := testTLS(t)
	server := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	for name, hop := range map[string]*tls.Config{"unknown authority": {Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, "no STARTTLS": nil} {
		t.Run(name, func(t *testing.T) {
			// The relay trusts the system's authorities only, so the test
			// certificate of the next hop is a stranger to it.
			r := newRelay(t, MailOptions{ServerTLS: server, ClientTLS: &tls.Config{MinVersion: tls.VersionTLS12}})
			r.sink.mu.Lock()
			r.sink.tls = hop
			r.sink.mu.Unlock()
			if err := sendOverTLS(r.addr, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}, true); err != nil {
				t.Fatal(err)
			}
			for range 20 {
				r.clock.add(time.Second)
				time.Sleep(50 * time.Millisecond)
			}
			if n := len(r.sink.got()); n != 0 {
				t.Fatalf("%d messages were handed to an unverified next hop", n)
			}
			if r.queued() == 0 {
				t.Fatal("the message was dropped instead of kept for later")
			}
		})
	}
}

// issueClient makes an authority and a client certificate that it signed.
func issueClient(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, parsed, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func TestMailClientCertificateAdmits(t *testing.T) {
	cert, pool := testTLS(t)
	client, clientCAs := issueClient(t, "mail.corp.example")
	other, _ := issueClient(t, "mail.corp.example") // the same name from a stranger
	server := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, ClientCAs: clientCAs, ClientAuth: tls.VerifyClientCertIfGiven}
	r := newRelay(t, MailOptions{ServerTLS: server, ClientTLS: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
		func(cs *bundle.ChannelSettings) {
			cs.Networks = []string{"10.99.0.0/16"}
			cs.ClientNames = []string{"mail.corp.example"}
		})
	r.sink.mu.Lock()
	r.sink.tls = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	r.sink.mu.Unlock()
	base := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	if err := sendOverTLS(r.addr, base, true); err == nil || !strings.Contains(err.Error(), "Relay access denied") {
		t.Fatalf("without a certificate: %v", err)
	}
	// A client only offers a certificate that the server's list of authorities
	// covers, unless it is made to.
	stranger := base.Clone()
	stranger.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &other, nil }
	if err := sendOverTLS(r.addr, stranger, true); err == nil {
		t.Fatal("a certificate of another authority was accepted")
	}
	with := base.Clone()
	with.Certificates = []tls.Certificate{client}
	if err := sendOverTLS(r.addr, with, true); err != nil {
		t.Fatalf("with the certificate: %v", err)
	}
	r.waitMails(1)
}

// listenAgain brings the next hop back on its old address.
func (r *relay) listenAgain() {
	r.t.Helper()
	ln, err := net.Listen("tcp", r.sink.ln.Addr().String())
	if err != nil {
		r.t.Fatal(err)
	}
	r.sink.ln = ln
	r.sink.wg.Add(1)
	go func() {
		defer r.sink.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.sink.wg.Add(1)
			go func() { defer r.sink.wg.Done(); r.sink.serve(c) }()
		}
	}()
}
