package privacy_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/privacy"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
)

// Three independent systems with invented people. Two of them share a name.
var (
	crm     = connectortest.New("privacy-crm")
	billing = connectortest.New("privacy-billing")
	support = connectortest.New("privacy-support")
)

func init() {
	connector.Register(crm)
	connector.Register(billing)
	connector.Register(support)
}

const (
	name  = "Tamsin Okereke"
	email = "tamsin.okereke@example.org"
	phone = "+49 30 5550 0141"
	cust  = "CU-77001"
	born  = "1981-04-17"

	otherEmail = "t.okereke@example.net"
	otherPhone = "+49 30 5550 0188"
	otherCust  = "CU-88002"
	otherBorn  = "1975-11-20"

	thirdName  = "Petra Lindqvist"
	thirdEmail = "omar.haddad@example.com"
)

// The test store puts the first bytes of a file into its revision, so a file
// does not begin with a name.
const ticketHead = "Ticket log\n"

var (
	customerColumns = []string{"name", "email", "phone", "customer_no", "birth_date"}
	invoiceColumns  = []string{"customer_no", "name", "amount", "account_manager"}

	rowA     = []string{name, email, phone, cust, born}
	rowB     = []string{name, otherEmail, otherPhone, otherCust, otherBorn}
	rowBare  = []string{name, "", "", "", ""}
	exportA  = name + "," + email
	exportB  = name + "," + otherEmail
	ticketA  = name + " <" + email + "> asked about an invoice and copied " + thirdEmail + "."
	ticketB  = name + " <" + otherEmail + "> asked about a delivery."
	invoiceA = []string{cust, name, "40.00", thirdName}
	invoiceB = []string{otherCust, name, "99.00", thirdName}
)

func fill() {
	crm.Set(func(m *connectortest.Memory) {
		m.Clear()
		m.Columns = map[string][]string{"customers": customerColumns}
		m.Tables["customers"] = [][]string{rowA, rowB, rowBare}
		m.Files["export/newsletter.csv"] = "name,email\n" + exportA + "\n" + exportB + "\n"
	})
	billing.Set(func(m *connectortest.Memory) {
		m.Clear()
		m.Columns = map[string][]string{"invoices": invoiceColumns}
		m.Tables["invoices"] = [][]string{invoiceA, invoiceB}
	})
	support.Set(func(m *connectortest.Memory) {
		m.Clear()
		m.Files["tickets.txt"] = ticketHead + ticketA + "\n" + ticketB + "\n"
	})
}

type world struct {
	*apitest.Env
	t        *testing.T
	privacy  *privacy.Service
	exec     *scan.Executor
	handlers map[string]jobs.Handler
	tenant   ids.UUID
	skew     time.Duration
	public   *httptest.Server

	admin, officer, reviewer, approver, fulfiller, auditor, analyst *apitest.Client

	sources map[string]string // name to src_…
}

func newWorld(t *testing.T) *world {
	t.Helper()
	fill()
	w := &world{t: t, sources: map[string]string{}}
	now := func() time.Time { return time.Now().Add(w.skew) }
	w.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		log := slog.New(slog.NewTextHandler(e.Log, nil))
		w.exec = &scan.Executor{DB: e.DB, Keys: e.Keys, Log: log, Worker: "test", Now: now, Parse: parse.Parse, Limits: parse.DefaultLimits()}
		w.privacy = &privacy.Service{DB: e.DB, Keys: e.Keys, Exec: w.exec, Log: log, Now: now, PublicURL: "https://datactl.halden.example"}
		w.exec.AfterScan = w.privacy.Scanned
		w.handlers = w.privacy.Handlers()
		w.handlers[scan.JobKind] = w.exec.Handle
		return []api.Extension{&sources.Service{DB: e.DB, Keys: e.Keys, Exec: w.exec}, w.privacy}
	})
	w.public = httptest.NewServer(api.WithRemote(nil, api.Middleware(slog.New(slog.NewTextHandler(w.Log, nil)), false, w.privacy.Public())))
	t.Cleanup(w.public.Close)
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
	join := func(who, role string) *apitest.Client {
		return w.admin.Join(who+"@halden.example", authn.RoleGrant{Role: role, ScopeType: "tenant"})
	}
	w.officer, w.reviewer, w.approver = join("olga", "privacy_officer"), join("rhea", "privacy_reviewer"), join("lou", "legal_approver")
	w.fulfiller, w.auditor, w.analyst = join("finn", "privacy_fulfiller"), join("aud", "auditor"), join("sec", "security_analyst")
	for _, s := range []struct{ name, kind string }{{"CRM", "privacy-crm"}, {"Billing", "privacy-billing"}, {"Support desk", "privacy-support"}} {
		var src sources.Source
		w.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": s.kind, "name": s.name, "description": "", "site_id": "", "environment": "production",
			"settings": map[string]string{"label": "x"}, "secrets": map[string]string{}, "scope": map[string]any{}, "budget": map[string]any{},
			"read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
		w.sources[s.name] = src.ID
		w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, nil)
		w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
		w.scan(s.name)
	}
	return w
}

func (w *world) scan(source string) {
	w.t.Helper()
	w.admin.Must("POST", "/api/v1/sources/"+w.sources[source]+"/scans", map[string]any{"kind": "discovery"}, nil)
	w.work()
}

func (w *world) tx(fn func(ctx context.Context, tx db.Tx) error) {
	w.t.Helper()
	if err := w.DB.InTenant(context.Background(), w.tenant, fn); err != nil {
		w.t.Fatal(err)
	}
}

// work runs every queued job until none is left.
func (w *world) work() {
	w.t.Helper()
	for n := 0; ; n++ {
		if n > 300 {
			w.t.Fatal("the jobs never end")
		}
		j := &jobs.Job{Tenant: w.tenant}
		var id string
		found := true
		w.tx(func(ctx context.Context, tx db.Tx) error {
			err := tx.QueryRow(ctx, `UPDATE jobs SET state = 'leased', lease_owner = 'test', lease_until = now() + interval '1 minute', fence = fence + 1, attempts = attempts + 1
				WHERE id = (SELECT id FROM jobs WHERE state = 'queued' ORDER BY created_at, id LIMIT 1) RETURNING id::text, kind, payload, attempts, max_attempts, fence`).Scan(&id, &j.Kind, &j.Payload, &j.Attempt, &j.Max, &j.Fence)
			if db.IsNoRows(err) {
				found = false
				return nil
			}
			return err
		})
		if !found {
			return
		}
		var err error
		if j.ID, err = ids.ParseUUID(id); err != nil {
			w.t.Fatal(err)
		}
		state := "succeeded"
		if h := w.handlers[j.Kind]; h != nil {
			if _, err := h(context.Background(), j); err != nil {
				w.t.Fatalf("job %s: %v", j.Kind, err)
			}
		}
		w.tx(func(ctx context.Context, tx db.Tx) error {
			_, err := tx.Exec(ctx, "UPDATE jobs SET state = $1, finished_at = now() WHERE id = $2", state, id)
			return err
		})
	}
}

// later moves the clock and lets everything happen that is due by then.
func (w *world) later(d time.Duration) {
	w.t.Helper()
	w.skew += d
	if err := w.privacy.Tick(context.Background(), w.tenant); err != nil {
		w.t.Fatal(err)
	}
	w.work()
}

// refuse expects an error with a code.
func (w *world) refuse(c *apitest.Client, method, path string, body any, status int, code string) {
	w.t.Helper()
	got, gotCode := c.Do(method, path, body, nil)
	if got != status || gotCode != code {
		w.t.Errorf("%s %s: %d %s, want %d %s", method, path, got, gotCode, status, code)
	}
}

const base = "/api/v1/privacy"

type req struct {
	w  *world
	id string
}

func (r req) path(suffix string) string { return base + "/requests/" + r.id + suffix }

func (r req) get() privacy.Request {
	r.w.t.Helper()
	var out privacy.Request
	r.w.reviewer.Must("GET", r.path(""), nil, &out)
	return out
}

func (r req) records() []privacy.Record {
	r.w.t.Helper()
	var out struct{ Items []privacy.Record }
	r.w.reviewer.Must("GET", r.path("/records"), nil, &out)
	return out.Items
}

func (r req) view(c *apitest.Client, record string) privacy.RecordView {
	r.w.t.Helper()
	var out privacy.RecordView
	c.Must("GET", r.path("/records/"+record), nil, &out)
	return out
}

func (r req) decide(record, decision string) {
	r.w.t.Helper()
	r.w.reviewer.Must("POST", r.path("/records/"+record+"/decide"), map[string]any{"decision": decision, "reason": "compared the details"}, nil)
}

func (r req) review() privacy.Review {
	r.w.t.Helper()
	var out privacy.Review
	r.w.approver.Must("GET", r.path("/review"), nil, &out)
	return out
}

func (r req) tasks() map[string]privacy.Task {
	r.w.t.Helper()
	var out struct{ Items []privacy.Task }
	r.w.fulfiller.Must("GET", base+"/tasks?request_id="+r.id, nil, &out)
	m := map[string]privacy.Task{}
	for _, t := range out.Items {
		m[t.SourceName+" "+t.Kind] = t
	}
	return m
}

func (w *world) create(kind string, identifiers ...string) req {
	w.t.Helper()
	var in []map[string]string
	for i := 0; i+1 < len(identifiers); i += 2 {
		in = append(in, map[string]string{"kind": identifiers[i], "value": identifiers[i+1]})
	}
	var out privacy.Request
	w.reviewer.Must("POST", base+"/requests", map[string]any{"kind": kind, "identifiers": in}, &out)
	return req{w, out.ID}
}

// identify runs a code check against the address of a record that certainly is
// the person's.
func (r req) identify(record string) {
	r.w.t.Helper()
	var out privacy.Checked
	r.w.reviewer.Must("POST", r.path("/checks"), map[string]any{"method": "contact_code", "delivery": "by_hand", "record_id": record}, &out)
	if out.Address != email || len(out.Code) != 8 {
		r.w.t.Fatalf("the code goes to %q", out.Address)
	}
	r.w.reviewer.Must("POST", r.path("/checks/"+out.Check.ID+"/confirm"), map[string]any{"code": out.Code}, nil)
}

// find returns the record of a source whose view holds a text.
func (r req) find(source, containing string) privacy.Record {
	r.w.t.Helper()
	for _, x := range r.records() {
		if x.SourceName != source {
			continue
		}
		v := r.view(r.w.reviewer, x.ID)
		var all []string
		for _, f := range v.Fields {
			all = append(all, f.Value)
		}
		if strings.Contains(strings.Join(all, "|"), containing) {
			return x
		}
	}
	r.w.t.Fatalf("no record of %s holds %q", source, containing)
	return privacy.Record{}
}

// browse sends a form to a public page.
func (w *world) browse(method, path string, form url.Values) (*answer, string) {
	w.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r, err := http.NewRequestWithContext(context.Background(), method, w.public.URL+path, body)
	if err != nil {
		w.t.Fatal(err)
	}
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		w.t.Fatal(err)
	}
	return &answer{resp.StatusCode, resp.Header}, string(b)
}

// answer is what a browser sees of a public page besides its text.
type answer struct {
	StatusCode int
	Header     http.Header
}

var errRefused = errors.New("dial tcp: connection refused")
