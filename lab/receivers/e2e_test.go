package receivers_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/notify"
	"github.com/ctlplne/datactl/lab/receivers"
)

// These tests send through the real notification service to receivers that
// share no code with it, and assert on what the receivers got.

type rig struct {
	*apitest.Env
	t      *testing.T
	svc    *notify.Service
	tenant ids.UUID
	admin  *apitest.Client
	hosts  map[string]string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, hosts: map[string]string{"mail.lab.example": "127.0.0.1"}}
	r.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		r.svc = &notify.Service{DB: e.DB, Keys: e.Keys, PublicURL: "https://console.lab.example",
			Backoff: []time.Duration{time.Second, 2 * time.Second, 4 * time.Second},
			Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
				if ip, ok := r.hosts[host]; ok {
					return []netip.Addr{netip.MustParseAddr(ip)}, nil
				}
				return nil, fmt.Errorf("no such host")
			}}
		return []api.Extension{r.svc}
	})
	r.admin = r.Admin(t)
	if err := r.DB.Lookup(context.Background(), func(ctx context.Context, tx db.Tx) error {
		var s string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM datactl.tenant_list() LIMIT 1").Scan(&s); err != nil {
			return err
		}
		var err error
		r.tenant, err = ids.ParseUUID(s)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) tx(fn func(ctx context.Context, tx db.Tx) error) {
	r.t.Helper()
	if err := r.DB.InTenant(context.Background(), r.tenant, fn); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) enqueue(ch ids.UUID, key, event string, ref notify.Ref) ids.UUID {
	r.t.Helper()
	var id ids.UUID
	r.tx(func(ctx context.Context, tx db.Tx) (err error) {
		id, err = r.svc.Enqueue(ctx, tx, r.tenant, notify.Message{Channel: ch, Key: key, Event: event, Subject: "Payroll export is open", Text: "Two people can read it.", Link: "/cases/cas_5", Ref: ref, Severity: "high"})
		return err
	})
	return id
}

func (r *rig) state(id ids.UUID) notify.Delivery {
	r.t.Helper()
	var d notify.Delivery
	r.tx(func(ctx context.Context, tx db.Tx) (err error) {
		d, err = r.svc.Delivery(ctx, tx, id)
		return err
	})
	return d
}

// step runs the next job. crash makes the worker lose its lease before it can
// record, as if it had been killed after sending.
func (r *rig) step(crash bool) bool {
	r.t.Helper()
	j := &jobs.Job{Tenant: r.tenant}
	var id string
	found := true
	r.tx(func(ctx context.Context, tx db.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE jobs SET state = 'leased', lease_owner = 'lab', lease_until = now() + interval '1 minute', fence = fence + 1, attempts = attempts + 1
			WHERE id = (SELECT id FROM jobs WHERE state = 'queued' AND kind = $1 ORDER BY created_at, id LIMIT 1) RETURNING id::text, kind, payload, attempts, max_attempts, fence`, notify.JobDeliver).
			Scan(&id, &j.Kind, &j.Payload, &j.Attempt, &j.Max, &j.Fence)
		if db.IsNoRows(err) {
			found = false
			return nil
		}
		return err
	})
	if !found {
		return false
	}
	j.ID, _ = ids.ParseUUID(id)
	real := j.Fence
	if crash {
		j.Fence--
	}
	_, err := r.svc.Handlers()[notify.JobDeliver](context.Background(), j)
	state := "succeeded"
	if err != nil {
		state = "queued"
	}
	r.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE jobs SET state = $1, lease_owner = NULL, lease_until = NULL WHERE id = $2 AND fence = $3", state, id, real)
		return err
	})
	return true
}

func (r *rig) work() {
	r.t.Helper()
	for n := 0; r.step(false); n++ {
		if n > 100 {
			r.t.Fatal("jobs never end")
		}
	}
}

func (r *rig) webhook(h *receivers.HTTP, secret string) ids.UUID {
	r.t.Helper()
	var out struct{ Channel notify.Channel }
	r.admin.Must("POST", "/api/v1/notify/channels", notify.ChannelInput{Kind: "webhook", Name: "Hook " + ids.New().String(), Scope: "shared",
		Settings: notify.Settings{URL: h.URL() + "/hook", AllowCleartext: true, AllowPrivate: true}, Secrets: map[string]string{"signing": secret}}, &out)
	u, _ := ids.Parse("ntc", out.Channel.ID)
	return u
}

func TestWebhookLostAnswersAndRestartsAtEveryPoint(t *testing.T) {
	secret := "lab-secret-" + ids.New().String()
	cases := []struct {
		name     string
		setup    func(h *receivers.HTTP)
		steps    func(r *rig)
		wantHits int
		state    string
	}{
		{"connection dropped before the receiver read it", func(h *receivers.HTTP) { h.Set(func(s *receivers.HTTPSwitches) { s.DropBefore = 1 }) }, nil, 1, notify.Accepted},
		{"answer lost after the receiver kept the message", func(h *receivers.HTTP) { h.Set(func(s *receivers.HTTPSwitches) { s.DropAfter = 2 }) }, nil, 3, notify.Accepted},
		{"worker killed after sending, before recording", nil, func(r *rig) { r.step(true) }, 2, notify.Accepted},
		{"worker killed after sending twice", nil, func(r *rig) { r.step(true); r.step(true) }, 3, notify.Accepted},
		{"receiver slow, then fine", func(h *receivers.HTTP) { h.Set(func(s *receivers.HTTPSwitches) { s.Delay = 50 * time.Millisecond }) }, nil, 1, notify.Accepted},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			h := receivers.NewHTTP(receivers.HTTPOptions{Kind: receivers.Webhook, Secrets: []string{secret}})
			t.Cleanup(h.Close)
			if c.setup != nil {
				c.setup(h)
			}
			ch := r.webhook(h, secret)
			id := r.enqueue(ch, "k", "", notify.Ref{Type: "case", ID: "cas_5"})
			if c.steps != nil {
				c.steps(r)
			}
			r.work()
			d := r.state(id)
			if d.State != c.state {
				t.Fatalf("%+v", d)
			}
			kept := 0
			for _, q := range h.Requests() {
				if len(q.Problems) > 0 || !q.SignedOK {
					t.Fatalf("the receiver found problems: %v signed=%v", q.Problems, q.SignedOK)
				}
				if q.MessageID != "" {
					kept++
					if q.MessageID != d.ID {
						t.Fatalf("message id %s, delivery %s", q.MessageID, d.ID)
					}
				}
			}
			if kept < 1 {
				t.Fatal("the message never reached the receiver")
			}
			if len(h.Requests()) != c.wantHits {
				t.Fatalf("receiver saw %d requests, want %d", len(h.Requests()), c.wantHits)
			}
			if len(h.Requests()) > 1 && kept > 1 && h.Duplicates()[d.ID] != kept {
				t.Fatalf("duplicates are not detectable: %v", h.Duplicates())
			}
		})
	}
}

func TestWebhookReceiptModes(t *testing.T) {
	secret := "lab-secret-" + ids.New().String()
	for mode, want := range map[string]string{"response": notify.Delivered, "wrong": notify.Accepted, "": notify.Accepted} {
		t.Run("receipt "+mode, func(t *testing.T) {
			r := newRig(t)
			h := receivers.NewHTTP(receivers.HTTPOptions{Kind: receivers.Webhook, Secrets: []string{secret}})
			t.Cleanup(h.Close)
			h.Set(func(s *receivers.HTTPSwitches) { s.Receipt = mode })
			id := r.enqueue(r.webhook(h, secret), "k", "", notify.Ref{Type: "case", ID: "cas_5"})
			r.work()
			if d := r.state(id); d.State != want {
				t.Fatalf("%+v", d)
			}
		})
	}
}

func TestSlackTeamsAndPagerDutyFormats(t *testing.T) {
	r := newRig(t)
	for _, k := range []receivers.Kind{receivers.Slack, receivers.Teams} {
		h := receivers.NewHTTP(receivers.HTTPOptions{Kind: k})
		t.Cleanup(h.Close)
		var out struct{ Channel notify.Channel }
		r.admin.Must("POST", "/api/v1/notify/channels", notify.ChannelInput{Kind: string(k), Name: string(k), Scope: "shared", Settings: notify.Settings{AllowCleartext: true, AllowPrivate: true},
			Secrets: map[string]string{"url": h.URL() + "/hooks/" + ids.New().String()}}, &out)
		ch, _ := ids.Parse("ntc", out.Channel.ID)
		id := r.enqueue(ch, "k", "", notify.Ref{Type: "case", ID: "cas_5"})
		r.work()
		if d := r.state(id); d.State != notify.Accepted || d.ToPerson() {
			t.Fatalf("%s: %+v", k, d)
		}
		reqs := h.Requests()
		if len(reqs) != 1 || len(reqs[0].Problems) > 0 {
			t.Fatalf("%s: %+v", k, reqs)
		}
	}
	pd := receivers.NewHTTP(receivers.HTTPOptions{Kind: receivers.PagerDuty})
	t.Cleanup(pd.Close)
	var out struct{ Channel notify.Channel }
	r.admin.Must("POST", "/api/v1/notify/channels", notify.ChannelInput{Kind: "pagerduty", Name: "pd", Scope: "shared", Settings: notify.Settings{URL: pd.URL() + "/v2/enqueue", AllowCleartext: true, AllowPrivate: true},
		Secrets: map[string]string{"routing_key": "lab-routing-" + ids.New().String()}}, &out)
	ch, _ := ids.Parse("ntc", out.Channel.ID)
	ref := notify.Ref{Type: "case", ID: "cas_5"}
	r.enqueue(ch, "t", "notify", ref)
	r.work()
	if got := pd.Incidents()["datactl-case-cas_5"]; got != "triggered" {
		t.Fatalf("%v", pd.Incidents())
	}
	r.enqueue(ch, "a", "acknowledge", ref)
	r.work()
	if got := pd.Incidents()["datactl-case-cas_5"]; got != "acknowledged" {
		t.Fatalf("%v", pd.Incidents())
	}
	r.enqueue(ch, "r", "resolve", ref)
	r.work()
	if got := pd.Incidents()["datactl-case-cas_5"]; got != "resolved" {
		t.Fatalf("%v", pd.Incidents())
	}
	for _, q := range pd.Requests() {
		if len(q.Problems) > 0 {
			t.Fatalf("%v", q.Problems)
		}
	}
}

func mailRig(t *testing.T, mode string, user, pass string) (*rig, *receivers.SMTP, *receivers.Authority) {
	t.Helper()
	r := newRig(t)
	ca, err := receivers.NewAuthority()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.Issue("mail.lab.example")
	if err != nil {
		t.Fatal(err)
	}
	s, err := receivers.NewSMTP(receivers.SMTPOptions{Mode: mode, TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, User: user, Pass: pass})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return r, s, ca
}

func (r *rig) mailChannel(s *receivers.SMTP, ca *receivers.Authority, security string, to []string, extra func(*notify.ChannelInput)) ids.UUID {
	r.t.Helper()
	in := notify.ChannelInput{Kind: "smtp", Name: "Mail " + ids.New().String(), Scope: "shared", Settings: notify.Settings{Host: "mail.lab.example", Port: s.Port(), Security: security,
		From: "datactl@lab.example", CAPEM: ca.PEM, AllowPrivate: true, To: to}}
	if extra != nil {
		extra(&in)
	}
	var out struct{ Channel notify.Channel }
	r.admin.Must("POST", "/api/v1/notify/channels", in, &out)
	u, _ := ids.Parse("ntc", out.Channel.ID)
	return u
}

func TestMailLoginIsEncryptedAndABadPasswordIsReported(t *testing.T) {
	for _, mode := range []string{"starttls", "tls"} {
		t.Run(mode, func(t *testing.T) {
			pass := "lab-password-" + ids.New().String()
			r, s, ca := mailRig(t, mode, "datactl", pass)
			login := func(secret string) ids.UUID {
				return r.mailChannel(s, ca, mode, []string{"secops@lab.example"}, func(in *notify.ChannelInput) {
					in.Settings.Username = "datactl"
					in.Secrets = map[string]string{"password": secret}
				})
			}
			id := r.enqueue(login(pass), "k", "", notify.Ref{Type: "case", ID: "cas_5"})
			r.work()
			mails := s.Mails()
			if d := r.state(id); d.State != notify.Accepted || len(mails) != 1 || mails[0].AuthUser != "datactl" || !mails[0].TLS {
				t.Fatalf("%+v", d)
			}
			// A wrong password is a reported failure, and nothing is sent.
			id2 := r.enqueue(login("wrong-"+pass), "k2", "", notify.Ref{Type: "case", ID: "cas_5"})
			r.work()
			if d := r.state(id2); d.State != notify.Failed || d.ErrorCode != "smtp_auth_refused" || len(s.Mails()) != 1 {
				t.Fatalf("%+v", d)
			}
			for _, encrypted := range s.Logins() {
				if !encrypted {
					t.Fatal("a login happened without encryption")
				}
			}
			for _, c := range s.Commands() {
				if strings.Contains(c, pass) {
					t.Fatal("the password is in the command log")
				}
			}
		})
	}
}

func TestMailLostAnswerRepeatsWithTheSameMessageID(t *testing.T) {
	r, s, ca := mailRig(t, "starttls", "", "")
	ch := r.mailChannel(s, ca, "starttls", []string{"secops@lab.example"}, nil)
	s.Set(func(x *receivers.SMTPSwitches) { x.LoseAnswer = 2 })
	id := r.enqueue(ch, "k", "", notify.Ref{Type: "case", ID: "cas_5"})
	r.work()
	d := r.state(id)
	if d.State != notify.Accepted || d.Attempts != 3 {
		t.Fatalf("%+v", d)
	}
	mails := s.Mails()
	if len(mails) != 3 {
		t.Fatalf("%d copies", len(mails))
	}
	if dup := s.Duplicates(); dup[d.ID+"@lab.example"] != 3 || len(dup) != 1 {
		t.Fatalf("duplicates %v", dup)
	}
	for _, m := range mails {
		if !m.TLS || string(m.Raw) != string(mails[0].Raw) {
			t.Fatal("copies differ or were not encrypted")
		}
	}
}

func TestMailServerMisbehaviour(t *testing.T) {
	r, s, ca := mailRig(t, "starttls", "", "")
	ch := r.mailChannel(s, ca, "starttls", []string{"secops@lab.example"}, nil)
	for _, c := range []struct {
		name  string
		set   func(*receivers.SMTPSwitches)
		state string
		code  string
	}{
		{"mailbox full (452)", func(x *receivers.SMTPSwitches) { x.RcptCode = map[string]int{"secops@lab.example": 452} }, notify.Failed, "smtp_recipient_deferred"},
		{"no such user (550)", func(x *receivers.SMTPSwitches) { x.RcptCode = map[string]int{"secops@lab.example": 550} }, notify.Failed, "smtp_recipient_refused"},
		{"spam filter after DATA (554)", func(x *receivers.SMTPSwitches) { x.DataCode = 554 }, notify.Failed, "smtp_data_refused"},
		{"service unavailable at greeting (421)", func(x *receivers.SMTPSwitches) { x.GreetCode = 421 }, notify.Failed, "smtp_deferred"},
		{"connection dropped at DATA", func(x *receivers.SMTPSwitches) { x.DropAt = "data" }, notify.Failed, "connection_failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s.Set(func(x *receivers.SMTPSwitches) { *x = receivers.SMTPSwitches{} })
			s.Set(c.set)
			id := r.enqueue(ch, c.name, "", notify.Ref{Type: "case", ID: "cas_5"})
			before := len(s.Mails())
			r.work()
			d := r.state(id)
			if d.ErrorCode != c.code {
				t.Fatalf("%+v", d)
			}
			wantAttempts := 1
			if c.code != "smtp_recipient_refused" && c.code != "smtp_data_refused" {
				wantAttempts = 6 // transient answers are retried until the bound
			}
			if d.State != c.state || d.Attempts != wantAttempts || len(s.Mails()) != before {
				t.Fatalf("%+v mails %d->%d", d, before, len(s.Mails()))
			}
		})
	}
}

func TestMailWrongCertificateAndWrongNameAreRefused(t *testing.T) {
	r, s, _ := mailRig(t, "starttls", "", "")
	other, err := receivers.NewAuthority()
	if err != nil {
		t.Fatal(err)
	}
	ch := r.mailChannel(s, other, "starttls", []string{"secops@lab.example"}, nil)
	id := r.enqueue(ch, "k", "", notify.Ref{})
	r.work()
	if d := r.state(id); d.State != notify.Failed || d.ErrorCode != "tls_verification_failed" {
		t.Fatalf("%+v", d)
	}
	r2, s2, ca2 := mailRig(t, "tls", "", "")
	r2.hosts["mail.other.example"] = "127.0.0.1"
	ch2 := r2.mailChannel(s2, ca2, "tls", []string{"secops@lab.example"}, func(in *notify.ChannelInput) { in.Settings.Host = "mail.other.example" })
	id2 := r2.enqueue(ch2, "k", "", notify.Ref{})
	r2.work()
	if d := r2.state(id2); d.State != notify.Failed || d.ErrorCode != "tls_verification_failed" {
		t.Fatalf("%+v", d)
	}
	for _, x := range []*receivers.SMTP{s, s2} {
		for _, c := range x.Commands() {
			if strings.HasPrefix(c, "MAIL") || strings.HasPrefix(c, "RCPT") {
				t.Fatalf("the sender went on to send after a failed check: %s", c)
			}
		}
	}
}
