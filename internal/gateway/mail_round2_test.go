package gateway

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
)

// controlPlane stands in for the control plane's mail exchange and keeps what
// it is told.
type controlPlane struct {
	*httptest.Server
	mu      sync.Mutex
	calls   int
	holds   map[string]gatewayctl.MailHoldReport
	applied []gatewayctl.MailApplied
	copies  map[string]bool
}

func (r *relay) withControlPlane() *controlPlane {
	cp := &controlPlane{holds: map[string]gatewayctl.MailHoldReport{}, copies: map[string]bool{}}
	cp.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var in gatewayctl.MailSync
		_ = json.NewDecoder(q.Body).Decode(&in)
		cp.mu.Lock()
		cp.calls++
		cp.copies[in.Copy] = true
		for _, h := range in.Holds {
			cp.holds[h.MessageID] = h
		}
		cp.applied = append(cp.applied, in.Applied...)
		cp.mu.Unlock()
		_, _ = io.WriteString(w, `{"commands":[]}`)
	}))
	r.t.Cleanup(cp.Close)
	r.stop()
	r.g.cfg.ServerURL = cp.URL
	r.install()
	r.start()
	return cp
}

func (cp *controlPlane) seen() (calls, holds int) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.calls, len(cp.holds)
}

func (cp *controlPlane) hold(id string) gatewayctl.MailHoldReport {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.holds[id]
}

func own(cs *bundle.ChannelSettings) { cs.OwnDomains = []string{"corp.example"} }

// Item 12, mail.
func TestShortMailConnectionsLeaveNothingBehind(t *testing.T) {
	r := newRelay(t, MailOptions{})
	open := func() {
		c, err := net.Dial("tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, "QUIT\r\n")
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

// Item 15, mail.
func TestMailBoundsBytesInFlight(t *testing.T) {
	r := newRelay(t, MailOptions{MaxBytesInFlight: 64 << 10})
	body := strings.Repeat("an ordinary line of text for the mail\r\n", 1200) // 47 KB
	held := r.dial()
	held.cmd("EHLO x")
	held.cmd("MAIL FROM:<a@corp.example>")
	held.cmd("RCPT TO:<kim@corp.example>")
	held.cmd("DATA")
	_, _ = io.WriteString(held.c, "Subject: held\r\n\r\n"+body)
	deadline := time.Now().Add(5 * time.Second)
	for r.g.mailBytes.Load() < 30<<10 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if code, a := r.dial().send("b@corp.example", []string{"kim@corp.example"}, msg("two", body)); code != 452 || !strings.Contains(a, "4.3.1") {
		t.Fatalf("over the budget: %d %s", code, a)
	}
	_, _ = io.WriteString(held.c, ".\r\n")
	if code, a := held.reply(); code != 250 {
		t.Fatalf("the first: %d %s", code, a)
	}
	if code, a := r.dial().send("b@corp.example", []string{"kim@corp.example"}, msg("two", body)); code != 250 {
		t.Fatalf("after the budget was given back: %d %s", code, a)
	}
	for deadline = time.Now().Add(5 * time.Second); r.g.mailBytes.Load() != 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if n := r.g.mailBytes.Load(); n != 0 {
		t.Fatalf("%d bytes still counted", n)
	}
}

// Item 20.
func TestEveryHeldMessageIsReported(t *testing.T) {
	r := newRelay(t, MailOptions{})
	cp := r.withControlPlane()
	q := r.g.mail.q
	q.mu.Lock()
	for i := range 600 {
		id := fmt.Sprintf("msg_%024d", i)
		q.msgs[id] = &mailMessage{ID: id, Sender: "a@corp.example", Route: "outbound-mail", Received: r.clock.Now(),
			Hold:       &mailHold{At: r.clock.Now(), Expires: r.clock.Now().Add(time.Hour), Round: 1},
			Recipients: []mailRecipient{{Address: "p@partner.example", State: rHeld, Code: "approval_required"}}}
	}
	q.mu.Unlock()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, n := cp.seen(); n == 600 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	_, n := cp.seen()
	t.Fatalf("%d of 600 held messages reached the control plane", n)
}

// heldThenReleasedThenLost holds a message, has it released and lets the next
// hop drop the connection after the message.
func heldThenReleasedThenLost(r *relay, cp *controlPlane) string {
	t := r.t
	t.Helper()
	code, a := r.dial().send("nora@corp.example", []string{"kim@partner.example"}, msg("held", "Post it to Nora Lindqvist, Lindenstrasse 14, 10969 Berlin, Germany."))
	if code != 250 {
		t.Fatalf("%d %s", code, a)
	}
	id := queuedID(a)
	r.waitHold(id)
	r.sink.mu.Lock()
	r.sink.lose = 0
	r.sink.mu.Unlock()
	r.waitMails(1) // the notice that it is held
	r.sink.mu.Lock()
	r.sink.lose = 1
	r.sink.mu.Unlock()
	r.g.mail.q.apply(gatewayctl.MailCommand{MessageID: id, Round: 1, Action: "release", By: "usr_1"})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if h := cp.hold(id); h.Round == 2 && h.Code == "delivery_unknown" {
			return id
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("the reviewer was not shown the message again: %+v", cp.hold(id))
	return ""
}

// Item 21, the gateway's side.
func TestAReleasedMessageWithAnUnknownOutcomeIsAskedAgain(t *testing.T) {
	r := newRelay(t, MailOptions{}, own)
	cp := r.withControlPlane()
	id := heldThenReleasedThenLost(r, cp)
	n := len(r.sink.got())
	// The old decision does not send it again.
	r.g.mail.q.apply(gatewayctl.MailCommand{MessageID: id, Round: 1, Action: "release", By: "usr_1"})
	time.Sleep(500 * time.Millisecond)
	if len(r.sink.got()) != n {
		t.Fatal("a decision about an earlier round sent the message again")
	}
	r.g.mail.q.apply(gatewayctl.MailCommand{MessageID: id, Round: 2, Action: "release", By: "usr_2"})
	r.waitMails(n + 1)
}

// Item 22.
func TestAnUnknownDeliveryThatExpiresStaysUnknown(t *testing.T) {
	r := newRelay(t, MailOptions{}, own)
	cp := r.withControlPlane()
	id := heldThenReleasedThenLost(r, cp)
	n := len(r.sink.got())
	r.clock.add(100 * time.Hour)
	got := r.waitMails(n + 1)
	notice := string(got[len(got)-1].data)
	if got[len(got)-1].from != "" || strings.Contains(notice, "was not delivered") || strings.Contains(notice, "not delivered to") || !strings.Contains(notice, "cannot tell whether") {
		t.Fatalf("the notice claims what nobody knows:\n%s", notice)
	}
	st := recordStatuses(r.g, id)
	if st[len(st)-1] != "unknown" {
		t.Fatalf("records: %v", st)
	}
}

// Item 23.
func TestNothingSaysQueuedWhenStoringFailed(t *testing.T) {
	r := newRelay(t, MailOptions{QueueBytes: 100}, own)
	code, a := r.dial().send("nora@corp.example", []string{"kim@corp.example", "lee@corp.example", "p@partner.example"}, msg("x", "card_number: "+card()))
	if code != 452 {
		t.Fatalf("%d %s", code, a)
	}
	var statuses []string
	for _, rec := range r.g.spool.batch(100) {
		statuses = append(statuses, rec.Release.Status)
	}
	if strings.Join(statuses, ",") != "failed,failed,withheld" {
		t.Fatalf("records of mail that was not stored: %v", statuses)
	}
}

// Item 24.
func TestThePolicyAtTheLastByteDecides(t *testing.T) {
	r := newRelay(t, MailOptions{}, own)
	c := r.dial()
	c.cmd("EHLO x")
	c.cmd("MAIL FROM:<nora@corp.example>")
	c.cmd("RCPT TO:<p@partner.example>")
	c.cmd("DATA")
	_, _ = io.WriteString(c.c, "Subject: slow\r\n\r\nfirst line\r\n")
	// While the message is still arriving the partner loses its approval.
	r.publish(func(b *bundle.Bundle) {
		for i := range b.Destinations {
			if b.Destinations[i].ID == "dst_pmail" {
				b.Destinations[i].Trust = "unapproved"
			}
		}
	})
	_, _ = io.WriteString(c.c, "last line\r\n.\r\n")
	if code, a := c.reply(); code != 550 || !strings.Contains(a, decision.CodeDestinationUnapproved) {
		t.Fatalf("decided under the old policy: %d %s", code, a)
	}
}

// Item 25.
func TestOrphanedMessageBytesAreRemovedAndTheQueueIsSynced(t *testing.T) {
	r := newRelay(t, MailOptions{}, own)
	dir := filepath.Join(r.g.cfg.StateDir, "mail")
	orphan := filepath.Join(dir, "msg_000000000000000000000000.msg")
	if err := os.WriteFile(orphan, []byte("content that no state knows"), 0o600); err != nil {
		t.Fatal(err)
	}
	var syncs atomic.Int64
	prev := syncDir
	syncDir = func(d string) error { syncs.Add(1); return prev(d) }
	defer func() { syncDir = prev }()
	r.restart()
	if _, err := os.Stat(orphan); err == nil {
		t.Fatal("content without a state is still on disk")
	}
	before := syncs.Load()
	m := &mailMessage{ID: "msg_111111111111111111111111"}
	if err := r.g.mail.q.save(m); err != nil {
		t.Fatal(err)
	}
	if syncs.Load() == before {
		t.Fatal("a state change was not made durable: the directory was not synced")
	}
}

// Item 26.
func TestNoticesGoOnlyToOurOwnAddresses(t *testing.T) {
	r := newRelay(t, MailOptions{}, own)
	secret := "card_number: " + card()
	if code, a := r.dial().send("eve@outside.example", []string{"kim@corp.example", "p@partner.example"}, msg("x", secret)); code != 250 {
		t.Fatalf("%d %s", code, a)
	}
	r.waitMails(1)
	r.settle()
	time.Sleep(300 * time.Millisecond)
	for _, m := range r.sink.got() {
		if m.from == "" {
			t.Fatalf("a notice went to an address that is not ours: %v", m.to)
		}
	}
	if code, _ := r.dial().send("nora@CORP.example", []string{"kim@corp.example", "p@partner.example"}, msg("y", secret)); code != 250 {
		t.Fatal(code)
	}
	r.waitMails(3)
}

// Item 27, the interval.
func TestMailSyncIsQuietWhenNothingIsHeld(t *testing.T) {
	r := newRelay(t, MailOptions{}, own)
	cp := r.withControlPlane()
	time.Sleep(3500 * time.Millisecond)
	if calls, _ := cp.seen(); calls > 1 {
		t.Fatalf("%d calls in 3.5 s with nothing held", calls)
	}
	code, a := r.dial().send("nora@corp.example", []string{"kim@partner.example"}, msg("held", "Post it to Nora Lindqvist, Lindenstrasse 14, 10969 Berlin, Germany."))
	if code != 250 {
		t.Fatalf("%d %s", code, a)
	}
	time.Sleep(5 * time.Second)
	calls, holds := cp.seen()
	if holds != 1 || calls < 2 {
		t.Fatalf("%d calls, %d holds while something is held", calls, holds)
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if !cp.copies[r.g.spool.identity()] {
		t.Fatalf("the exchange does not name the copy: %v", cp.copies)
	}
}

// Item 28.
func TestMailThatCannotBeDecodedIsNotRecordedAsRead(t *testing.T) {
	r := newRelay(t, MailOptions{}, own)
	long := strings.Repeat("0123456789abcdef0123456789abcdef\r\n", (maxFlatBytes/34)+100)
	cases := map[string]string{
		"unknown charset":            "Content-Type: text/plain; charset=utf-7\r\n\r\n+AGEAYg-\r\n",
		"made-up charset":            "Content-Type: text/plain; charset=x-nothing\r\n\r\nhello\r\n",
		"unknown transfer encoding":  "Content-Type: text/plain\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\nhello\r\n",
		"unknown encoding of a part": "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: x-rot13\r\n\r\nabc\r\n--b--\r\n",
		"broken base64":              "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!not base64!!!\r\n",
		"inline PGP":                 "Content-Type: text/plain\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nhQEMA1234\r\n-----END PGP MESSAGE-----\r\n",
	}
	record := func(body string) string {
		t.Helper()
		code, a := r.dial().send("nora@corp.example", []string{"kim@corp.example"}, "From: nora@corp.example\r\nMessage-ID: <"+strconv.FormatInt(time.Now().UnixNano(), 36)+"@x>\r\n"+body)
		if code != 250 {
			t.Fatalf("%d %s", code, a)
		}
		recs := r.g.spool.batch(1000)
		for i := len(recs) - 1; i >= 0; i-- {
			if recs[i].Release.Status == "queued" {
				return recs[i].Request.Content.Inspection
			}
		}
		return ""
	}
	for name, m := range cases {
		if got := record(m); got != "partial" && got != "uninspectable" {
			t.Errorf("%s was recorded as %q", name, got)
		}
	}
	for name, m := range map[string]string{
		"plain":  "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nhello\r\n",
		"latin1": "Content-Type: text/plain; charset=iso-8859-1\r\n\r\nhello\r\n",
	} {
		if got := record(m); got != "complete" {
			t.Errorf("%s was recorded as %q", name, got)
		}
	}
	if v := viewMail([]byte("From: a@corp.example\r\nContent-Type: text/plain\r\n\r\n" + long)); v.partial == "" {
		t.Error("text beyond what is joined is not said to be missing")
	}
}
