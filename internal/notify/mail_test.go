package notify_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/notify"
)

type mailWorld struct {
	*world
	p    pki
	sink *sink
}

func (w *world) mailWorld(t *testing.T, s *sink, names ...string) *mailWorld {
	t.Helper()
	if len(names) == 0 {
		names = []string{"mail.example"}
	}
	p := newPKI(t, names, "127.0.0.1")
	s.tls = &tls.Config{Certificates: []tls.Certificate{p.cert}}
	newSink(t, s)
	w.host("mail.example", "127.0.0.1")
	return &mailWorld{world: w, p: p, sink: s}
}

func (m *mailWorld) channel(name, scope, security string, extra ...func(*notify.ChannelInput)) ids.UUID {
	m.t.Helper()
	in := notify.ChannelInput{Kind: "smtp", Name: name, Scope: scope, Settings: notify.Settings{Host: "mail.example", Port: m.sink.port(), Security: security,
		From: "datactl@halden.example", FromName: "datactl alerts", CAPEM: m.p.caPEM, AllowPrivate: true}}
	if scope == "shared" {
		in.Settings.To = []string{"secops@halden.example"}
	}
	for _, f := range extra {
		f(&in)
	}
	c, _ := m.createChannel(in)
	return chanUUID(m.t, c.ID)
}

type parsed struct {
	msg     *mail.Message
	subject string
	text    string
	html    string
	raw     []byte
}

func parseMail(t *testing.T, raw []byte) parsed {
	t.Helper()
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("the receiver got something that is not a message: %v\n%s", err, raw)
	}
	subj, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if err != nil {
		t.Fatal(err)
	}
	mt, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/alternative" {
		t.Fatalf("content type %q: %v", msg.Header.Get("Content-Type"), err)
	}
	p := parsed{msg: msg, subject: subj, raw: raw}
	mr := multipart.NewReader(msg.Body, params["boundary"])
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(quotedprintable.NewReader(part))
		switch ct, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type")); ct {
		case "text/plain":
			p.text = string(b)
		case "text/html":
			p.html = string(b)
		}
	}
	return p
}

func TestMailOverStartTLSAndImplicitTLSIsAcceptedNotDelivered(t *testing.T) {
	for _, mode := range []string{"starttls", "tls"} {
		t.Run(mode, func(t *testing.T) {
			w := newWorld(t)
			m := w.mailWorld(t, &sink{starttls: mode == "starttls", implicit: mode == "tls"})
			ch := m.channel("Security mail", "shared", mode)
			id := w.enqueue(notify.Message{Channel: ch, Key: "k1", Subject: "Zahlungsübersicht für Müller 日本語", Text: "Zeile eins\n\nZeile zwei: größer als €5 <b>", Link: "/cases/cas_01",
				Ref: notify.Ref{Type: "case", ID: "cas_01"}, Severity: "critical"})
			w.work()
			d := w.delivery(id)
			if d.State != notify.Accepted || d.DeliveredAt != nil || d.ToPerson() {
				t.Fatalf("a mail server taking the message is accepted, never delivered: %+v", d)
			}
			msgs := m.sink.messages()
			if len(msgs) != 1 {
				t.Fatalf("%d messages arrived", len(msgs))
			}
			p := parseMail(t, msgs[0])
			if p.subject != "[CRITICAL] Zahlungsübersicht für Müller 日本語" {
				t.Fatalf("subject %q", p.subject)
			}
			if p.msg.Header.Get("Message-Id") != "<"+d.ID+"@halden.example>" || p.msg.Header.Get("Auto-Submitted") != "auto-generated" ||
				p.msg.Header.Get("To") != "secops@halden.example" || p.msg.Header.Get("From") != `"datactl alerts" <datactl@halden.example>` {
				t.Fatalf("headers: %v", p.msg.Header)
			}
			if !strings.Contains(p.text, "Zeile zwei: größer als €5 <b>") || !strings.Contains(p.text, "https://console.halden.example/cases/cas_01") {
				t.Fatalf("text part:\n%s", p.text)
			}
			if strings.Contains(p.html, "<b>") || !strings.Contains(p.html, "&lt;b&gt;") || !strings.Contains(p.html, `href="https://console.halden.example/cases/cas_01"`) {
				t.Fatalf("html part must hold the text escaped:\n%s", p.html)
			}
			if len(m.sink.cmds) == 0 || m.sink.rcpts[0][0] != "secops@halden.example" {
				t.Fatalf("envelope: %v", m.sink.rcpts)
			}
		})
	}
}

func TestMailAuthNeverWithoutTLSAndNeverShowsThePassword(t *testing.T) {
	w := newWorld(t)
	pass := token("pw")
	m := w.mailWorld(t, &sink{starttls: true, user: "datactl", pass: pass})
	ch := m.channel("Auth mail", "shared", "starttls", func(in *notify.ChannelInput) {
		in.Settings.Username = "datactl"
		in.Secrets = map[string]string{"password": pass}
	})
	id := w.enqueue(caseMsg(ch, "k1"))
	w.work()
	if d := w.delivery(id); d.State != notify.Accepted {
		t.Fatalf("%+v", d)
	}
	if len(m.sink.authSeen) != 1 || m.sink.authSeen[0] != "tls=true" {
		t.Fatalf("authentication happened %v", m.sink.authSeen)
	}

	// A server that does not offer STARTTLS must not get a password in clear.
	w2 := newWorld(t)
	m2 := w2.mailWorld(t, &sink{user: "datactl", pass: pass})
	ch2 := m2.channel("No TLS", "shared", "starttls", func(in *notify.ChannelInput) {
		in.Settings.Username = "datactl"
		in.Secrets = map[string]string{"password": pass}
	})
	id2 := w2.enqueue(caseMsg(ch2, "k1"))
	w2.work()
	d := w2.delivery(id2)
	if d.State != notify.Failed || d.ErrorCode != "starttls_unavailable" || len(m2.sink.authSeen) != 0 {
		t.Fatalf("%+v auth %v", d, m2.sink.authSeen)
	}
	for _, c := range m2.sink.cmds {
		if strings.Contains(c, pass) {
			t.Fatal("the password was sent")
		}
	}
	if len(m2.sink.messages()) != 0 {
		t.Fatal("a message went out without encryption")
	}
}

func TestClearTextMailRules(t *testing.T) {
	w := newWorld(t)
	base := notify.ChannelInput{Kind: "smtp", Name: "x", Scope: "shared", Settings: notify.Settings{Host: "mail.example", Security: "none", From: "a@halden.example", To: []string{"b@halden.example"}}}
	post := func(mut func(*notify.ChannelInput)) (int, string) {
		in := base
		mut(&in)
		return w.admin.Do("POST", "/api/v1/notify/channels", in, nil)
	}
	if st, code := post(func(in *notify.ChannelInput) {}); st != 400 || code != "invalid_request" {
		t.Fatalf("clear text without the explicit switch: %d %s", st, code)
	}
	if st, _ := post(func(in *notify.ChannelInput) {
		in.Settings.AllowCleartext = true
		in.Settings.Username = "u"
		in.Secrets = map[string]string{"password": "hunter2-hunter2"}
	}); st != 400 {
		t.Fatalf("clear text with a password: %d", st)
	}
	if st, _ := post(func(in *notify.ChannelInput) {
		in.Settings.AllowCleartext = true
		in.Secrets = map[string]string{"password": "hunter2-hunter2"}
	}); st != 400 {
		t.Fatalf("clear text with a password and no username: %d", st)
	}
	// Allowed explicitly and without a password, it works.
	m := w.mailWorld(t, &sink{})
	ch := m.channel("Lab relay", "shared", "none", func(in *notify.ChannelInput) { in.Settings.AllowCleartext = true })
	id := w.enqueue(caseMsg(ch, "k1"))
	w.work()
	if d := w.delivery(id); d.State != notify.Accepted || len(m.sink.messages()) != 1 {
		t.Fatalf("%+v", d)
	}
}

func TestMailRefusesWrongCertificateAndWrongName(t *testing.T) {
	w := newWorld(t)
	// A server whose certificate does not chain to the channel's CA.
	s := &sink{starttls: true}
	m := w.mailWorld(t, s)
	other := newPKI(t, []string{"mail.example"}, "127.0.0.1")
	ch := m.channel("Wrong CA", "shared", "starttls", func(in *notify.ChannelInput) { in.Settings.CAPEM = other.caPEM })
	id := w.enqueue(caseMsg(ch, "k1"))
	w.work()
	if d := w.delivery(id); d.State != notify.Failed || d.ErrorCode != "tls_verification_failed" {
		t.Fatalf("%+v", d)
	}
	// The right CA, but the certificate belongs to another name.
	s2 := &sink{starttls: true}
	w2 := newWorld(t)
	m2 := w2.mailWorld(t, s2, "another.example")
	ch2 := m2.channel("Wrong name", "shared", "starttls", func(in *notify.ChannelInput) { in.Settings.AllowPrivate = true })
	id2 := w2.enqueue(caseMsg(ch2, "k1"))
	w2.work()
	if d := w2.delivery(id2); d.State != notify.Failed || d.ErrorCode != "tls_verification_failed" {
		t.Fatalf("%+v", d)
	}
	for _, x := range []*sink{s, s2} {
		for _, c := range x.cmds {
			if strings.HasPrefix(strings.ToUpper(c), "MAIL") || strings.HasPrefix(strings.ToUpper(c), "RCPT") {
				t.Fatalf("a message envelope was sent to an unverified server: %s", c)
			}
		}
		if len(x.messages()) != 0 {
			t.Fatal("a message reached an unverified server")
		}
	}
}

func TestMailPermanentAndTemporaryAnswersPerRecipient(t *testing.T) {
	w := newWorld(t)
	s := &sink{starttls: true, rcptCode: map[string]int{"gone@halden.example": 550, "later@halden.example": 450}}
	m := w.mailWorld(t, s)
	ch := m.channel("Team mail", "shared", "starttls", func(in *notify.ChannelInput) {
		in.Settings.To = []string{"ok@halden.example", "gone@halden.example", "later@halden.example"}
	})
	id := w.enqueue(caseMsg(ch, "k1"))
	w.step(false)
	d := w.delivery(id)
	if d.State != notify.Queued || d.TakenBy != 1 || d.RefusedBy != 1 || d.ErrorCode != "smtp_recipient_deferred" {
		t.Fatalf("one took it, one refused for good, one asked to wait: %+v", d)
	}
	s.mu.Lock()
	s.rcptCode["later@halden.example"] = 0
	s.mu.Unlock()
	w.work()
	d = w.delivery(id)
	if d.State != notify.Accepted || d.TakenBy != 2 || d.RefusedBy != 1 || d.ErrorCode != "smtp_some_refused" || !strings.Contains(d.Error, "1 of the recipients refused") {
		t.Fatalf("%+v", d)
	}
	if len(s.rcpts) != 2 || strings.Join(s.rcpts[0], ",") != "ok@halden.example" || strings.Join(s.rcpts[1], ",") != "later@halden.example" {
		t.Fatalf("each recipient must get the message once: %v", s.rcpts)
	}

	// Every recipient refused for good is a failure at once, with no retry.
	s.mu.Lock()
	s.rcptCode = map[string]int{"ok@halden.example": 550, "gone@halden.example": 553, "later@halden.example": 551}
	s.mu.Unlock()
	id2 := w.enqueue(caseMsg(ch, "k2"))
	w.work()
	if d := w.delivery(id2); d.State != notify.Failed || d.ErrorCode != "smtp_recipient_refused" || d.Attempts != 1 {
		t.Fatalf("%+v", d)
	}
	// Nobody got it: the channel does not look healthy, and says why, but it is not counted as failing.
	var after struct{ Channels []notify.ChannelHealth }
	w.admin.Must("GET", "/api/v1/notify/overview", nil, &after)
	if h := after.Channels[0]; h.Status != "degraded" || !strings.Contains(h.LastError, "refused every recipient") {
		t.Fatalf("a channel whose recipients were all refused looked like %+v", h)
	}
	// Only temporary answers are retried, then bounded.
	s.mu.Lock()
	s.rcptCode = map[string]int{"ok@halden.example": 451, "gone@halden.example": 450, "later@halden.example": 452}
	s.mu.Unlock()
	id3 := w.enqueue(caseMsg(ch, "k3"))
	w.work()
	if d := w.delivery(id3); d.State != notify.Failed || d.Attempts != 6 || !strings.Contains(d.Error, "gave up") {
		t.Fatalf("%+v", d)
	}
	// A refused recipient does not make the channel look broken.
	var ov struct{ Channels []notify.ChannelHealth }
	w.admin.Must("GET", "/api/v1/notify/overview", nil, &ov)
	if ov.Channels[0].Status != "failing" {
		t.Fatalf("temporary failures should show: %+v", ov.Channels[0])
	}
}

func TestMailDataAnswersAndLostAnswerRepeatWithTheSameMessageID(t *testing.T) {
	w := newWorld(t)
	s := &sink{starttls: true, dataCode: 554}
	m := w.mailWorld(t, s)
	ch := m.channel("Team mail", "shared", "starttls")
	id := w.enqueue(caseMsg(ch, "perm"))
	w.work()
	if d := w.delivery(id); d.State != notify.Failed || d.ErrorCode != "smtp_data_refused" || d.Attempts != 1 {
		t.Fatalf("%+v", d)
	}
	s.mu.Lock()
	s.dataCode = 451
	s.mu.Unlock()
	id2 := w.enqueue(caseMsg(ch, "temp"))
	w.step(false)
	if d := w.delivery(id2); d.State != notify.Queued || d.ErrorCode != "smtp_data_deferred" {
		t.Fatalf("%+v", d)
	}
	// The server keeps the message and then the connection dies before the answer.
	s.mu.Lock()
	s.dataCode = 0
	s.mu.Unlock()
	w.work()
	s.mu.Lock()
	s.dropData = true
	s.mu.Unlock()
	id3 := w.enqueue(caseMsg(ch, "lost"))
	w.step(false)
	d := w.delivery(id3)
	if d.State != notify.Queued || d.ErrorCode != "smtp_answer_lost" {
		t.Fatalf("a lost answer is not a success: %+v", d)
	}
	s.mu.Lock()
	s.dropData = false
	s.mu.Unlock()
	w.work()
	if d := w.delivery(id3); d.State != notify.Accepted {
		t.Fatalf("%+v", d)
	}
	var ours [][]byte
	for _, raw := range s.messages() {
		if bytes.Contains(raw, []byte(d.ID)) {
			ours = append(ours, raw)
		}
	}
	if len(ours) != 2 || !bytes.Equal(ours[0], ours[1]) {
		t.Fatalf("a message that was sent again must be byte for byte the same, with one Message-ID; got %d copies", len(ours))
	}
}

func TestMailInjectionWithHostileNames(t *testing.T) {
	w := newWorld(t)
	m := w.mailWorld(t, &sink{starttls: true})
	// Names with line breaks are refused when the channel is made.
	for _, bad := range []string{"Ops\r\nBcc: spy@evil.example", "Ops\u202e", "Ops\x00"} {
		in := notify.ChannelInput{Kind: "smtp", Name: "n" + bad[:3], Scope: "shared", Settings: notify.Settings{Host: "mail.example", Security: "starttls", From: "a@halden.example", FromName: bad, To: []string{"b@halden.example"}}}
		if st, _ := w.admin.Do("POST", "/api/v1/notify/channels", in, nil); st != 400 {
			t.Fatalf("a sender name with control characters was accepted: %q", bad)
		}
	}
	for _, bad := range []string{"a@halden.example\r\nRCPT TO:<x@evil.example>", "a@halden.example,b@evil.example", "<a@halden.example>", "a b@halden.example", "a@halden.example>\r\nBcc: x", "ä@halden.example"} {
		in := notify.ChannelInput{Kind: "smtp", Name: "n2", Scope: "shared", Settings: notify.Settings{Host: "mail.example", Security: "starttls", From: "a@halden.example", To: []string{bad}}}
		if st, _ := w.admin.Do("POST", "/api/v1/notify/channels", in, nil); st != 400 {
			t.Fatalf("a hostile address was accepted: %q", bad)
		}
	}
	ch := m.channel("Team mail", "shared", "starttls")
	hostile := notify.Message{Channel: ch, Key: "inj", Severity: "low",
		Subject: "Hello\r\nBcc: spy@evil.example\r\nX-Evil: 1\u202e\u0000\u0085 end",
		Text:    "line\r\n.\r\nMAIL FROM:<spy@evil.example>\r\nRCPT TO:<spy@evil.example>\r\nDATA\r\nQUIT\n.\n<script>alert(1)</script>"}
	id := w.enqueue(hostile)
	w.work()
	if d := w.delivery(id); d.State != notify.Accepted {
		t.Fatalf("%+v", d)
	}
	msgs := m.sink.messages()
	if len(msgs) != 1 {
		t.Fatalf("%d messages", len(msgs))
	}
	p := parseMail(t, msgs[0])
	if p.msg.Header.Get("Bcc") != "" || p.msg.Header.Get("X-Evil") != "" {
		t.Fatalf("a header was injected: %v", p.msg.Header)
	}
	if strings.ContainsAny(p.subject, "\r\n\u202e\x00\u0085") {
		t.Fatalf("subject %q", p.subject)
	}
	for _, c := range m.sink.cmds {
		if strings.Contains(c, "evil.example") {
			t.Fatalf("an envelope command was smuggled in: %s", c)
		}
	}
	if len(m.sink.rcpts) != 1 || len(m.sink.rcpts[0]) != 1 {
		t.Fatalf("recipients %v", m.sink.rcpts)
	}
	if strings.Contains(p.html, "<script>") || !strings.Contains(p.html, "&lt;script&gt;") {
		t.Fatalf("html:\n%s", p.html)
	}
	// The whole text came through as text, in one message.
	if !strings.Contains(p.text, "MAIL FROM:<spy@evil.example>") {
		t.Fatalf("the text was cut:\n%s", p.text)
	}
}

var codeRe = regexp.MustCompile(`code is (\d{6})`)

func TestContactPointsVerifyWithACodeAndKeepNothingInTheClear(t *testing.T) {
	w := newWorld(t)
	m := w.mailWorld(t, &sink{starttls: true})
	ch := m.channel("Personal mail", "personal", "starttls")
	ana := w.admin.Join("ana@halden.example", apitest.Role("viewer"))
	anaID := w.userID("ana@halden.example")

	var pc []notify.PersonalChannel
	ana.Must("GET", "/api/v1/notify/personal-channels", nil, &pc)
	if len(pc) != 1 {
		t.Fatalf("%v", pc)
	}
	// Ana asks for the first code.
	var c notify.Contact
	ana.Must("POST", "/api/v1/notify/contacts", map[string]any{"channel_id": ids.Format("ntc", ch), "address": "ana.work@halden.example"}, &c)
	if c.Verified || c.CodeExpires == nil || c.TriesLeft != 5 {
		t.Fatalf("%+v", c)
	}
	w.work()
	msgs := m.sink.messages()
	if len(msgs) != 1 {
		t.Fatalf("the code did not arrive: %d", len(msgs))
	}
	code := codeRe.FindStringSubmatch(parseMail(t, msgs[0]).text)[1]

	// Before it is verified an address gets nothing but the code.
	id := w.enqueue(notify.Message{Channel: ch, Recipient: anaID, Key: "k1", Subject: "Needs you", Text: "Please look", Severity: "high", Ref: notify.Ref{Type: "case", ID: "cas_9"}})
	if d := w.delivery(id); d.State != notify.Failed || d.ErrorCode != "no_verified_contact" || d.ToPerson() {
		t.Fatalf("%+v", d)
	}
	w.work()
	if len(m.sink.messages()) != 1 {
		t.Fatal("an unverified address received something besides the code")
	}
	// The code is not in any row, and its sealed copy is gone once it was sent.
	m.assertNoTrace(t, code)

	for range 5 {
		if st, c := ana.Do("POST", "/api/v1/notify/contacts/"+c.ID+"/verify", map[string]any{"code": "000000"}, nil); st != 400 || c != "code_invalid" {
			t.Fatalf("%d %s", st, c)
		}
	}
	if st, _ := ana.Do("POST", "/api/v1/notify/contacts/"+c.ID+"/verify", map[string]any{"code": code}, nil); st != 400 {
		t.Fatal("a code that was tried too often still works")
	}
	// A new code, but not too soon and not too often.
	if st, code := ana.Do("POST", "/api/v1/notify/contacts/"+c.ID+"/code", nil, nil); st != 429 || code != "rate_limited" {
		t.Fatalf("%d %s", st, code)
	}
	w.advance(31 * time.Second)
	ana.Must("POST", "/api/v1/notify/contacts/"+c.ID+"/code", nil, &c)
	w.work()
	msgs = m.sink.messages()
	if len(msgs) != 2 {
		t.Fatalf("%d", len(msgs))
	}
	code2 := codeRe.FindStringSubmatch(parseMail(t, msgs[1]).text)[1]
	// Somebody else cannot confirm Ana's address.
	omar := w.admin.Join("omar@halden.example", apitest.Role("viewer"))
	if st, _ := omar.Do("POST", "/api/v1/notify/contacts/"+c.ID+"/verify", map[string]any{"code": code2}, nil); st != 404 {
		t.Fatalf("another person confirmed it: %d", st)
	}
	ana.Must("POST", "/api/v1/notify/contacts/"+c.ID+"/verify", map[string]any{"code": code2}, &c)
	if !c.Verified {
		t.Fatalf("%+v", c)
	}
	m.assertNoTrace(t, code2)

	// Now messages reach the address, and it counts as having told her.
	id2 := w.enqueue(notify.Message{Channel: ch, Recipient: anaID, Key: "k2", Subject: "Needs you", Text: "Please look", Severity: "high"})
	w.work()
	d := w.delivery(id2)
	if d.State != notify.Accepted || !d.ToPerson() || d.Audience != "person" {
		t.Fatalf("%+v", d)
	}
	msgs = m.sink.messages()
	if len(msgs) != 3 || m.sink.rcpts[2][0] != "ana.work@halden.example" {
		t.Fatalf("%v", m.sink.rcpts)
	}
	// The administrator sees who only the inbox can reach.
	var ov struct{ Uncovered []notify.Uncovered }
	w.admin.Must("GET", "/api/v1/notify/overview", nil, &ov)
	var names []string
	for _, u := range ov.Uncovered {
		names = append(names, u.Email)
	}
	joined := strings.Join(names, ",")
	if strings.Contains(joined, "ana@") || !strings.Contains(joined, "omar@") {
		t.Fatalf("uncovered: %v", names)
	}
	// Removing the address ends the coverage.
	ana.Must("DELETE", "/api/v1/notify/contacts/"+c.ID, nil, nil)
	id3 := w.enqueue(notify.Message{Channel: ch, Recipient: anaID, Key: "k3", Subject: "Again", Text: "x", Severity: "low"})
	if d := w.delivery(id3); d.State != notify.Failed {
		t.Fatalf("%+v", d)
	}
}

func TestCodesAreLimitedPerHour(t *testing.T) {
	w := newWorld(t)
	m := w.mailWorld(t, &sink{starttls: true})
	ch := m.channel("Personal mail", "personal", "starttls")
	ana := w.admin.Join("ana@halden.example", apitest.Role("viewer"))
	var c notify.Contact
	ana.Must("POST", "/api/v1/notify/contacts", map[string]any{"channel_id": ids.Format("ntc", ch), "address": "ana.work@halden.example"}, &c)
	sent := 1
	for {
		w.advance(31 * time.Second)
		st, code := ana.Do("POST", "/api/v1/notify/contacts/"+c.ID+"/code", nil, nil)
		if st == 429 {
			if code != "rate_limited" {
				t.Fatal(code)
			}
			break
		}
		sent++
		if sent > 10 {
			t.Fatal("no limit")
		}
	}
	if sent != 5 {
		t.Fatalf("%d codes in an hour", sent)
	}
	w.advance(time.Hour)
	ana.Must("POST", "/api/v1/notify/contacts/"+c.ID+"/code", nil, nil)
}

// assertNoTrace checks that a code is nowhere in the stored rows, the audit
// log or the server log, and that the sealed copy is gone.
func (m *mailWorld) assertNoTrace(t *testing.T, code string) {
	t.Helper()
	m.tx(func(ctx context.Context, tx db.Tx) error {
		for _, table := range []string{"notify_contacts", "notify_deliveries", "notify_channels", "audit_events", "jobs"} {
			var dump string
			if err := tx.QueryRow(ctx, "SELECT COALESCE(string_agg(t::text, E'\\n'), '') FROM "+table+" t").Scan(&dump); err != nil {
				return err
			}
			if strings.Contains(dump, code) {
				t.Fatalf("the code is in %s", table)
			}
		}
		var sealed int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM notify_contacts WHERE code_sealed IS NOT NULL").Scan(&sealed); err != nil {
			return err
		}
		if sealed != 0 && !strings.Contains(t.Name(), "never") {
			// a code that has not been sent yet may still wait; here every code was sent
			t.Fatalf("%d sealed codes are still stored", sealed)
		}
		return nil
	})
	if strings.Contains(m.Log.String(), code) {
		t.Fatal("the code is in the server log")
	}
}

// TestNobodyWritesToSomebodyWhoLeft: messages tell about cases and data. One
// that waits when a person is suspended is not sent any more, and the private
// address goes when they leave.
func TestNobodyWritesToSomebodyWhoLeft(t *testing.T) {
	w := newWorld(t)
	w.Authn.OnAccessEnded(w.svc.PersonGone)
	m := w.mailWorld(t, &sink{starttls: true})
	ch := m.channel("Personal mail", "personal", "starttls")
	ana := w.admin.Join("ana@halden.example", apitest.Role("viewer"))
	anaID := w.userID("ana@halden.example")
	var c notify.Contact
	ana.Must("POST", "/api/v1/notify/contacts", map[string]any{"channel_id": ids.Format("ntc", ch), "address": "ana.private@elsewhere.example"}, &c)
	w.work()
	code := codeRe.FindStringSubmatch(parseMail(t, m.sink.messages()[0]).text)[1]
	ana.Must("POST", "/api/v1/notify/contacts/"+c.ID+"/verify", map[string]any{"code": code}, &c)
	status := func(to string) {
		t.Helper()
		w.admin.Must("POST", "/api/v1/users/"+ids.Format("usr", anaID)+"/status", map[string]any{"status": to, "reason": "test"}, nil)
	}

	waiting := w.enqueue(notify.Message{Channel: ch, Recipient: anaID, Key: "k1", Subject: "Payroll is readable by everybody", Text: "Please look", Severity: "high"})
	status("suspended")
	w.work()
	if d := w.delivery(waiting); d.State != notify.Expired || d.ErrorCode != "recipient_inactive" || len(m.sink.messages()) != 1 {
		t.Fatalf("a message that waited: %+v, %d mails arrived", d, len(m.sink.messages()))
	}
	later := w.enqueue(notify.Message{Channel: ch, Recipient: anaID, Key: "k2", Subject: "Again", Text: "x", Severity: "high"})
	w.work()
	if d := w.delivery(later); d.State != notify.Failed || d.ErrorCode != "recipient_inactive" || len(m.sink.messages()) != 1 {
		t.Fatalf("a message after the suspension: %+v, %d mails arrived", d, len(m.sink.messages()))
	}
	// Back again: the address is still known.
	status("active")
	back := w.enqueue(notify.Message{Channel: ch, Recipient: anaID, Key: "k3", Subject: "Welcome back", Text: "x", Severity: "low"})
	w.work()
	if d := w.delivery(back); d.State != notify.Accepted || len(m.sink.messages()) != 2 {
		t.Fatalf("after the return: %+v", d)
	}
	status("departed")
	var left int
	if err := w.DB.InTenant(context.Background(), w.tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM notify_contacts WHERE user_id = $1", anaID.String()).Scan(&left)
	}); err != nil || left != 0 {
		t.Errorf("%d private addresses of somebody who left are kept: %v", left, err)
	}
}
