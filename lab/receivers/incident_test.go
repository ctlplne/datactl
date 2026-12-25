package receivers_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/messenger"
	"github.com/ctlplne/datactl/internal/notify"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
	"github.com/ctlplne/datactl/internal/stewards"
	"github.com/ctlplne/datactl/lab/receivers"
)

var estate = connectortest.NewEstate("incident-estate")

func init() { connector.Register(estate) }

// incident is the product without its processes: every job and every tick of
// the clock is driven by the test, and every message goes to a receiver that
// shares no code with the product.
type incident struct {
	*apitest.Env
	t        *testing.T
	skew     time.Duration
	tenant   ids.UUID
	source   string
	admin    *apitest.Client
	cases    *cases.Service
	handlers map[string]jobs.Handler
}

func newIncident(t *testing.T, lines ...string) *incident {
	t.Helper()
	estate.Reset(lines...)
	x := &incident{t: t, handlers: map[string]jobs.Handler{}}
	now := func() time.Time { return time.Now().Add(x.skew) }
	x.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		look := func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
			return cases.Enqueue(ctx, tx, tenant, source, false)
		}
		exec := &scan.Executor{DB: e.DB, Keys: e.Keys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Worker: "lab", Now: now, AfterAccess: look, AfterScan: look}
		mail := &notify.Service{DB: e.DB, Keys: e.Keys, PublicURL: "https://console.lab.example", Now: now,
			Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
				if host == "mail.lab.example" {
					return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
				}
				return nil, fmt.Errorf("no such host")
			}}
		post := messenger.New(mail)
		owners := &stewards.Service{DB: e.DB, Now: now, Changed: look, Notify: post.Owner}
		x.cases = &cases.Service{DB: e.DB, Exec: exec, Stewards: owners, Messenger: post, Now: now}
		mail.OnResult = post.Result(x.cases)
		x.handlers = mail.Handlers()
		x.handlers[scan.JobKind], x.handlers[cases.JobEvaluate] = exec.Handle, x.cases.Handle
		return []api.Extension{&sources.Service{DB: e.DB, Keys: e.Keys, Exec: exec}, &access.Service{DB: e.DB}, owners, x.cases, mail}
	})
	x.admin = x.Admin(t)
	if err := x.DB.Lookup(context.Background(), func(ctx context.Context, tx db.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM datactl.tenant_list() LIMIT 1").Scan(&id); err != nil {
			return err
		}
		var err error
		x.tenant, err = ids.ParseUUID(id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var src sources.Source
	x.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "incident-estate", "name": "Payroll share", "description": "", "site_id": "", "environment": "production", "settings": map[string]string{}, "secrets": map[string]string{},
		"scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	x.source = src.ID
	x.admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, nil)
	x.admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
	x.scan()
	return x
}

func (x *incident) tx(fn func(ctx context.Context, tx db.Tx) error) {
	x.t.Helper()
	if err := x.DB.InTenant(context.Background(), x.tenant, fn); err != nil {
		x.t.Fatal(err)
	}
}

// work runs every job that is due by the test's clock.
func (x *incident) work() {
	x.t.Helper()
	for n := 0; ; n++ {
		if n > 300 {
			x.t.Fatal("the jobs never end")
		}
		j := &jobs.Job{Tenant: x.tenant}
		var id string
		none := false
		x.tx(func(ctx context.Context, tx db.Tx) error {
			err := tx.QueryRow(ctx, `UPDATE jobs SET state = 'leased', lease_owner = 'lab', lease_until = now() + interval '1 minute', fence = fence + 1, attempts = attempts + 1
				WHERE id = (SELECT id FROM jobs WHERE state = 'queued' AND run_at <= $1 ORDER BY run_at, id LIMIT 1) RETURNING id::text, kind, payload, attempts, max_attempts, fence`, time.Now().Add(x.skew+time.Second)).
				Scan(&id, &j.Kind, &j.Payload, &j.Attempt, &j.Max, &j.Fence)
			if none = db.IsNoRows(err); none {
				return nil
			}
			return err
		})
		if none {
			return
		}
		j.ID, _ = ids.ParseUUID(id)
		state := "succeeded"
		if _, err := x.handlers[j.Kind](context.Background(), j); err != nil {
			x.t.Fatalf("%s: %v", j.Kind, err)
		}
		x.tx(func(ctx context.Context, tx db.Tx) error {
			_, err := tx.Exec(ctx, "UPDATE jobs SET state = $1, lease_owner = NULL, lease_until = NULL WHERE id = $2", state, id)
			return err
		})
	}
}

func (x *incident) tick() {
	x.t.Helper()
	x.skew += time.Second
	if _, err := x.cases.Tick(context.Background(), x.tenant); err != nil {
		x.t.Fatal(err)
	}
	x.work()
}

func (x *incident) scan() {
	x.t.Helper()
	x.skew += time.Minute
	x.admin.Must("POST", "/api/v1/sources/"+x.source+"/scans", map[string]any{"kind": "full"}, nil)
	x.work()
	x.tx(func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE objects SET max_tier = CASE WHEN name LIKE 'payroll%' THEN 'restricted' ELSE 'internal' END WHERE kind = 'file'"); err != nil {
			return err
		}
		src, err := ids.Parse("src", x.source)
		if err != nil {
			return err
		}
		return cases.Enqueue(ctx, tx, x.tenant, src, false)
	})
	x.work()
}

func (x *incident) channel(in notify.ChannelInput) string {
	x.t.Helper()
	var out struct{ Channel notify.Channel }
	x.admin.Must("POST", "/api/v1/notify/channels", in, &out)
	return out.Channel.ID
}

func (x *incident) id(table, prefix, column, value string) string {
	x.t.Helper()
	var id string
	x.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text FROM "+table+" WHERE "+column+" = $1", value).Scan(&id)
	})
	u, err := ids.ParseUUID(id)
	if err != nil {
		x.t.Fatal(err)
	}
	return ids.Format(prefix, u)
}

// TestIncidentReachesTheDeputyOnAnotherChannel follows one incident through
// real transports: the owner's mail server refuses the message for good, the
// deputy's pager rings at once, the paging service sees the incident open,
// taken and solved, and nothing that leaves the product names data or people.
func TestIncidentReachesTheDeputyOnAnotherChannel(t *testing.T) {
	x := newIncident(t, "hana in payroll-readers", "support in payroll-readers", "agent in support", "payroll-readers on payroll.csv")
	ca, err := receivers.NewAuthority()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.Issue("mail.lab.example")
	if err != nil {
		t.Fatal(err)
	}
	mail, err := receivers.NewSMTP(receivers.SMTPOptions{Mode: "tls", TLS: &tls.Config{Certificates: []tls.Certificate{cert}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mail.Close)
	secret := "lab-secret-" + ids.New().String()
	pager := receivers.NewHTTP(receivers.HTTPOptions{Kind: receivers.Webhook, Secrets: []string{secret}})
	t.Cleanup(pager.Close)
	pager.Set(func(s *receivers.HTTPSwitches) { s.Receipt = "response" })
	paging := receivers.NewHTTP(receivers.HTTPOptions{Kind: receivers.PagerDuty})
	t.Cleanup(paging.Close)

	mailID := x.channel(notify.ChannelInput{Kind: "smtp", Name: "Mail", Scope: "personal", Settings: notify.Settings{Host: "mail.lab.example", Port: mail.Port(), Security: "tls", From: "datactl@lab.example", CAPEM: ca.PEM, AllowPrivate: true}})
	pagerID := x.channel(notify.ChannelInput{Kind: "webhook", Name: "Pager", Scope: "personal", Settings: notify.Settings{URL: pager.URL() + "/page", AllowCleartext: true, AllowPrivate: true}, Secrets: map[string]string{"signing": secret}})
	roomID := x.channel(notify.ChannelInput{Kind: "pagerduty", Name: "On call", Scope: "shared", Settings: notify.Settings{URL: paging.URL() + "/v2/enqueue", AllowCleartext: true, AllowPrivate: true}, Secrets: map[string]string{"routing_key": strings.Repeat("a1", 16)}})
	x.admin.Must("PUT", "/api/v1/case-rooms/"+roomID, map[string]any{"min_severity": "high"}, nil)

	code := regexp.MustCompile(`\b[0-9]{6}\b`)
	confirm := func(c *apitest.Client, channel, address string, sent func() string) {
		t.Helper()
		var k notify.Contact
		c.Must("POST", "/api/v1/notify/contacts", map[string]any{"channel_id": channel, "address": address}, &k)
		x.work()
		c.Must("POST", "/api/v1/notify/contacts/"+k.ID+"/verify", map[string]any{"code": code.FindString(sent())}, nil)
	}
	lastMail := func() string { m := mail.Mails(); return string(m[len(m)-1].Raw) }
	lastPage := func() string {
		r := pager.Requests()
		var p notify.WebhookPayload
		if err := json.Unmarshal(r[len(r)-1].Body, &p); err != nil {
			t.Fatal(err)
		}
		return p.Text
	}
	role := authn.RoleGrant{Role: "data_owner", ScopeType: "source", ScopeID: x.source}
	dana, lea := x.admin.Join("dana@lab.example", role), x.admin.Join("lea@lab.example", role)
	confirm(dana, mailID, "dana@lab.example", lastMail)
	confirm(lea, mailID, "lea@lab.example", lastMail)
	confirm(lea, pagerID, "+49 171 555 0100", lastPage)
	for _, p := range []struct {
		c           *apitest.Client
		mail, title string
	}{{dana, "dana@lab.example", "owner"}, {lea, "lea@lab.example", "deputy"}} {
		var s stewards.Stewardship
		x.admin.Must("POST", "/api/v1/stewardships", map[string]any{"target_type": "source", "target_id": x.source, "role": p.title, "user_id": x.id("users", "usr", "email", p.mail), "evidence": "", "answer_in_days": 0}, &s)
		p.c.Must("POST", "/api/v1/stewardships/"+s.ID+"/answer", map[string]any{"accept": true, "note": ""}, nil)
	}
	x.work()
	mailsBefore, pagesBefore := len(mail.Mails()), len(pager.Requests())

	// From now on the mail server does not know Dana any more.
	mail.Set(func(s *receivers.SMTPSwitches) { s.RcptCode = map[string]int{"dana@lab.example": 550} })
	x.admin.Must("PUT", "/api/v1/principals/"+x.id("principals", "prn", "name", "agent")+"/identity", map[string]any{"identity_id": "", "kind": "agent", "name": "Support assistant", "email": "", "service_id": ""}, nil)
	x.scan()
	var page api.Page[cases.Case]
	x.admin.Must("GET", "/api/v1/cases?kind=exposure", nil, &page)
	if len(page.Items) != 1 {
		t.Fatalf("%d cases", len(page.Items))
	}
	id := page.Items[0].ID
	get := func() (c cases.Case) { x.admin.Must("GET", "/api/v1/cases/"+id, nil, &c); return c }
	names := func(c cases.Case) (out []string) {
		for _, e := range c.Events {
			out = append(out, e.Event)
		}
		return out
	}
	x.tick()
	c := get()
	if want := []string{"opened", "asked", "not_delivered", "no_answer", "asked"}; !slices.Equal(names(c), want) || c.Role != "deputy" {
		t.Fatalf("the history is %v, want %v (%s)", names(c), want, c.Role)
	}
	if got := len(mail.Mails()); got != mailsBefore {
		t.Errorf("%d mails were taken, although the deputy should be told elsewhere", got-mailsBefore)
	}
	pages := pager.Requests()
	if len(pages) != pagesBefore+1 {
		t.Fatalf("the pager rang %d times", len(pages)-pagesBefore)
	}
	last := pages[len(pages)-1]
	var p notify.WebhookPayload
	if err := json.Unmarshal(last.Body, &p); err != nil || !last.SignedOK || len(last.Problems) > 0 || !slices.Equal(p.To, []string{"+49 171 555 0100"}) || p.Ref.ID != id || !strings.Contains(p.Subject, "[High] C-") {
		t.Errorf("the page: signed %t problems %v %+v %v", last.SignedOK, last.Problems, p, err)
	}
	state := func(name, channel string) string {
		t.Helper()
		got := ""
		for _, d := range get().Deliveries {
			if d.Name == name && d.Channel == channel {
				got = d.State
			}
		}
		return got
	}
	if a, b, d := state("Person dana@lab.example", "Mail"), state("Person lea@lab.example", "Pager"), state("Person dana@lab.example", "inbox"); a != "failed" || b != "delivered" || d != "delivered" {
		t.Errorf("the case shows mail %q, pager %q, inbox %q", a, b, d)
	}
	incidents := func() []string {
		var out []string
		for _, s := range paging.Incidents() {
			out = append(out, s)
		}
		return out
	}
	if got := incidents(); !slices.Equal(got, []string{"triggered"}) {
		t.Errorf("the paging service shows %v", got)
	}
	lea.Must("POST", "/api/v1/cases/"+id+"/take", map[string]any{"take_over": false}, nil)
	x.work()
	if got := incidents(); !slices.Equal(got, []string{"acknowledged"}) {
		t.Errorf("after Lea took it: %v", got)
	}
	if c = get(); !c.Present || c.ClosedAt != nil {
		t.Errorf("the alert disappeared because somebody took it: %+v", c)
	}
	estate.Edit("no support in payroll-readers")
	x.scan()
	if c = get(); c.State != "verified" {
		t.Fatalf("after the repair: %s %v", c.State, names(c))
	}
	x.work()
	if got := incidents(); !slices.Equal(got, []string{"resolved"}) {
		t.Errorf("after the repair: %v", got)
	}
	for _, m := range mail.Mails() {
		clean(t, "a mail", string(m.Raw))
	}
	for _, r := range append(pager.Requests(), paging.Requests()...) {
		clean(t, "a request", string(r.Body))
		if len(r.Problems) > 0 {
			t.Errorf("a receiver complains: %v", r.Problems)
		}
	}
	if len(pager.Duplicates())+len(paging.Duplicates()) > 0 {
		t.Error("a message was sent twice")
	}
}

func clean(t *testing.T, what, body string) {
	t.Helper()
	for _, secret := range []string{"payroll.csv", "payroll-readers", "Support assistant", "hana"} {
		if strings.Contains(body, secret) {
			t.Errorf("%s names %q", what, secret)
		}
	}
}
