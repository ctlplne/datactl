package gateway

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/secretref"
)

const proofHeader = "X-Datactl-Relay"

// The values are made here so that no secret scanner meets them in the tree.
var (
	firstSecret  = "first-" + strings.Repeat("k3v9", 8)
	secondSecret = "second-" + strings.Repeat("q7m2", 8)
)

type logs struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type proofRelay struct {
	*relay
	dir string
	log *logs
}

func newProofRelay(t *testing.T, edit ...mailSettings) *proofRelay {
	t.Helper()
	p := &proofRelay{dir: t.TempDir(), log: &logs{}}
	first := p.secretFile(t, "first", firstSecret)
	r := newRelayWith(t, MailOptions{}, func(c *Config) {
		c.Secrets = secretref.Place{Dirs: []string{p.dir}}
		c.Log = slog.New(slog.NewTextHandler(p.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}, append([]mailSettings{own, func(cs *bundle.ChannelSettings) {
		cs.SenderHeader, cs.SenderSecrets = proofHeader, []string{first}
	}}, edit...)...)
	p.relay = r
	return p
}

func (p *proofRelay) secretFile(t *testing.T, name, value string) string {
	t.Helper()
	path := filepath.Join(p.dir, name)
	if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return "file:" + path
}

const mailRefusal = "550 5.7.1 This relay does not accept mail from this sender"

// deliver sends and returns what the next hop received for it.
func (p *proofRelay) deliver(data string, rcpt ...string) []byte {
	p.t.Helper()
	if len(rcpt) == 0 {
		rcpt = []string{"kim@corp.example"}
	}
	before := len(p.sink.got())
	code, a := p.dial().send("nora@corp.example", rcpt, data)
	if code != 250 {
		p.t.Fatalf("%d %s", code, a)
	}
	got := p.waitMails(before + 1)
	return got[len(got)-1].data
}

func (p *proofRelay) refused(data string) {
	p.t.Helper()
	before := len(p.sink.got())
	code, a := p.dial().send("nora@corp.example", []string{"kim@corp.example"}, data)
	if code != 550 || strings.TrimSpace(a) != mailRefusal {
		p.t.Fatalf("want the plain refusal, got %d %q", code, a)
	}
	time.Sleep(300 * time.Millisecond)
	if len(p.sink.got()) != before {
		p.t.Fatal("something reached the next hop")
	}
}

func header(name, value string) string { return name + ": " + value + "\r\n" }

func TestOnlyWhoKnowsTheSecretHandsMailOver(t *testing.T) {
	p := newProofRelay(t)
	plain := msg("Proof", "An ordinary letter.\r\n")
	with := func(headers ...string) string {
		return strings.Replace(plain, "\r\n\r\n", "\r\n"+strings.Join(headers, "")+"\r\n", 1)
	}
	got := p.deliver(with(header(proofHeader, firstSecret)))
	if string(got) != plain {
		t.Fatalf("the next hop must get the original without the header, byte for byte:\n%q\n%q", got, plain)
	}
	// Another organisation that sends through the same cloud address, with
	// your domain as sender, has no secret; a guess is no better.
	p.refused(plain)
	p.refused(with(header(proofHeader, "forged-"+strings.Repeat("a", 30))))
	p.refused(with(header(proofHeader, "")))
	p.refused(with(header(proofHeader+"-Other", firstSecret)))

	for name, lines := range map[string]string{
		"another case":        header("x-datactl-RELAY", firstSecret),
		"folded":              proofHeader + ":\r\n\t" + firstSecret + "\r\n",
		"folded in the value": proofHeader + ": " + firstSecret[:10] + "\r\n " + firstSecret[10:] + "\r\n",
		"space before colon":  proofHeader + " : " + firstSecret + "\r\n",
		"twice":               header(proofHeader, "forged-"+strings.Repeat("a", 30)) + header(proofHeader, firstSecret),
	} {
		data := with(lines)
		data = strings.Replace(data, "Subject: Proof", "Subject: Proof "+name, 1)
		if got := p.deliver(data); string(got) != strings.Replace(data, lines, "", 1) && string(got) != strings.Replace(plain, "Subject: Proof", "Subject: Proof "+name, 1) {
			t.Errorf("%s: %q", name, got)
		} else if strings.Contains(strings.ToLower(string(got)), "x-datactl-relay") {
			t.Errorf("%s: the header left", name)
		}
	}

	// Inside an attached message the header is content of that message: it
	// stays, and it proves nothing.
	attached := func(top string) string {
		return "From: nora@corp.example\r\nSubject: fwd\r\n" + top + "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: message/rfc822\r\n\r\n" +
			header(proofHeader, "an-old-value-"+strings.Repeat("z", 20)) + "Subject: inner\r\n\r\ntext\r\n\r\n--b--\r\n"
	}
	p.refused(attached(""))
	got = p.deliver(attached(header(proofHeader, firstSecret)))
	if string(got) != attached("") {
		t.Fatalf("the attached message changed:\n%q", got)
	}

	// A held message is kept without the header as well.
	address := msg("Held", "Post it to Nora Lindqvist, Lindenstrasse 14, 10969 Berlin, Germany.\r\n")
	code, a := p.dial().send("nora@corp.example", []string{"kim@partner.example"}, strings.Replace(address, "\r\n\r\n", "\r\n"+header(proofHeader, firstSecret)+"\r\n", 1))
	if code != 250 {
		t.Fatalf("%d %s", code, a)
	}
	id := queuedID(a)
	p.waitHold(id)
	stored, err := p.g.mail.q.readData(id)
	if err != nil || string(stored) != address {
		t.Fatalf("what waits for a reviewer: %v %q", err, stored)
	}

	// The secret shows nowhere.
	var all strings.Builder
	all.WriteString(p.log.String())
	for _, rec := range p.g.spool.batch(1000) {
		s, _ := jsonOf(rec)
		all.WriteString(s)
	}
	for _, m := range p.sink.got() {
		all.Write(m.data)
	}
	rep, _ := jsonOf(p.g.Report())
	all.WriteString(rep)
	if strings.Contains(all.String(), firstSecret) {
		t.Fatal("the secret is in a log, a record, a report or delivered mail")
	}
}

func TestTheSecretCanBeChangedWithoutAGap(t *testing.T) {
	p := newProofRelay(t)
	second := p.secretFile(t, "second", secondSecret)
	change := func(refs ...string) {
		p.publish(func(b *bundle.Bundle) {
			for i := range b.Routes {
				if b.Routes[i].Kind == "mail" {
					cs := *b.Routes[i].Settings.Channel
					cs.SenderSecrets = refs
					b.Routes[i].Settings.Channel = &cs
				}
			}
		})
	}
	first := "file:" + filepath.Join(p.dir, "first")
	mk := func(n, secret string) string { return msg(n, "text "+n+"\r\n", header(proofHeader, secret)) }
	p.refused(mk("1", secondSecret))
	change(first, second)
	p.deliver(mk("2", firstSecret))
	p.deliver(mk("3", secondSecret))
	change(second)
	p.refused(mk("4", firstSecret))
	p.deliver(mk("5", secondSecret))
	// A new value in the same file counts from the next message on.
	p.secretFile(t, "second", firstSecret)
	p.deliver(mk("6", firstSecret))
}

func TestAMailRouteWhoseSecretCannotBeReadIsClosed(t *testing.T) {
	p := newProofRelay(t)
	if err := p.g.Ready(); err != nil {
		t.Fatalf("ready: %v", err)
	}
	for name, content := range map[string]string{"missing": "", "too short": "short"} {
		if content == "" {
			_ = os.Remove(filepath.Join(p.dir, "first"))
		} else {
			p.secretFile(t, "first", content)
		}
		c, err := net.Dial("tcp", p.addr)
		if err != nil {
			t.Fatal(err)
		}
		greeting, _ := io.ReadAll(c)
		_ = c.Close()
		if !strings.HasPrefix(string(greeting), "421 ") {
			t.Fatalf("%s: a relay that cannot check who speaks answered %q", name, greeting)
		}
		if err := p.g.Ready(); err == nil || !strings.Contains(err.Error(), "outbound-mail") {
			t.Errorf("%s: ready says %v", name, err)
		}
		var said bool
		for _, r := range p.g.Report().Routes {
			if r.Name == "outbound-mail" {
				said = r.Problem != "" && !r.Listening
			}
		}
		if !said {
			t.Errorf("%s: the report does not say that the route is closed", name)
		}
	}
}

func TestOnlyOwnSendersOnRoutesThatOutsidersReach(t *testing.T) {
	public := func(cs *bundle.ChannelSettings) { cs.Networks = []string{"127.0.0.1", "203.0.113.0/24"} }
	p := newProofRelay(t, public)
	mk := func(n string) string { return msg(n, "text "+n+"\r\n", header(proofHeader, firstSecret)) }
	try := func(from, to, n string) (int, string) { return p.dial().send(from, []string{to}, mk(n)) }
	if code, a := try("nora@CORP.example", "x@partner.example", "a"); code != 250 {
		t.Fatalf("own sender: %d %s", code, a)
	}
	if code, a := try("eve@other.example", "kim@corp.example", "b"); code != 550 || strings.TrimSpace(a) != mailRefusal {
		t.Fatalf("a stranger's sender: %d %q", code, a)
	}
	// A bounce has no sender: it may go to your own people, nowhere else.
	if code, a := try("", "kim@corp.example", "c"); code != 250 {
		t.Fatalf("a bounce to own domain: %d %s", code, a)
	}
	if code, a := try("", "x@partner.example", "d"); code != 550 || strings.TrimSpace(a) != mailRefusal {
		t.Fatalf("a bounce to the outside: %d %q", code, a)
	}
	// Switched off, or on a private network only, any sender is taken.
	no := false
	off := newProofRelay(t, public, func(cs *bundle.ChannelSettings) { cs.OnlyOwnSenders = &no })
	if code, a := off.dial().send("eve@other.example", []string{"kim@corp.example"}, mk("e")); code != 250 {
		t.Fatalf("switched off: %d %s", code, a)
	}
	private := newProofRelay(t)
	if code, a := private.dial().send("eve@other.example", []string{"kim@corp.example"}, mk("f")); code != 250 {
		t.Fatalf("private networks: %d %s", code, a)
	}
}

func TestARouteOpenToOutsidersWithoutProofIsClosed(t *testing.T) {
	r := newRelay(t, MailOptions{}, own, func(cs *bundle.ChannelSettings) { cs.Networks = []string{"127.0.0.1", "203.0.113.0/24"} })
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	greeting, _ := io.ReadAll(c)
	_ = c.Close()
	if !strings.HasPrefix(string(greeting), "421 ") {
		t.Fatalf("an open route answered %q", greeting)
	}
	if err := r.g.Ready(); err == nil || !strings.Contains(err.Error(), "203.0.113.0/24") {
		t.Errorf("ready says %v", err)
	}
}

// A client certificate proves the sender; a public network beside it does not
// admit anybody without one.
func TestAPublicNetworkAloneDoesNotAdmitBesideClientCertificates(t *testing.T) {
	cs := &bundle.ChannelSettings{Networks: []string{"203.0.113.0/24", "10.0.0.0/8"}, ClientNames: []string{"mail.corp.example"}}
	for addr, want := range map[string]bool{"203.0.113.9": false, "10.1.2.3": true, "198.51.100.1": false} {
		if got := admittedByNetwork(cs, &net.TCPAddr{IP: net.ParseIP(addr)}); got != want {
			t.Errorf("%s admitted=%v", addr, got)
		}
	}
	cs.SenderHeader, cs.SenderSecrets = proofHeader, []string{"env:DATACTL_SECRET_X"}
	if !admittedByNetwork(cs, &net.TCPAddr{IP: net.ParseIP("203.0.113.9")}) {
		t.Error("with a secret header the network admits and the header proves")
	}
}
