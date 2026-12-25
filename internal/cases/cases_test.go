package cases_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/explorer"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
	"github.com/ctlplne/datactl/internal/stewards"
)

var estate = connectortest.NewEstate("estate")

func init() { connector.Register(estate) }

var company = []string{
	"hana in payroll-readers", "finance in payroll-readers", "fred in finance", "support in finance", "agent in support",
	"payroll-readers on payroll.csv", "support on orders.csv",
}

// post is what a person was sent.
type post struct {
	user    string
	channel string // empty for the inbox
	cases.Note
}

// office stands for the notification service. Every person has the channels a
// test gives them.
type office struct {
	w     *world
	ways  map[string][]string // email to channel names
	chans map[string]ids.UUID
	sent  []post
	keys  map[string]bool
}

func (o *office) Ways(_ context.Context, _ db.Tx, _, user ids.UUID) ([]cases.Way, error) {
	var out []cases.Way
	for _, n := range o.ways[o.w.email(user)] {
		if _, ok := o.chans[n]; !ok {
			o.chans[n] = ids.New()
		}
		out = append(out, cases.Way{Channel: o.chans[n], Name: n})
	}
	return out, nil
}

func (o *office) Room(_ context.Context, _ db.Tx, channel ids.UUID) (string, error) {
	for n, id := range o.chans {
		if id == channel {
			return n, nil
		}
	}
	return "", cases.ErrNotFound
}

func (o *office) Told(context.Context, db.Tx, ids.UUID) ([]cases.Told, error) { return nil, nil }

func (o *office) Send(_ context.Context, _ db.Tx, _, user, channel ids.UUID, n cases.Note) error {
	p := post{user: o.w.email(user), Note: n}
	for name, id := range o.chans {
		if id == channel {
			p.channel = name
		}
	}
	if k := p.user + "/" + p.channel + "/" + n.Key; !o.keys[k] {
		o.keys[k] = true
		o.sent = append(o.sent, p)
	}
	return nil
}

type world struct {
	*apitest.Env
	t        *testing.T
	cases    *cases.Service
	owners   *stewards.Service
	changes  *changes.Service
	access   *access.Service
	exec     *scan.Executor
	handlers map[string]jobs.Handler
	office   *office
	tenant   ids.UUID
	source   string
	skew     time.Duration
	people   map[ids.UUID]string
	clients  map[string]*apitest.Client
	admin    *apitest.Client
}

func newWorld(t *testing.T, lines ...string) *world {
	t.Helper()
	w := &world{t: t, people: map[ids.UUID]string{}, clients: map[string]*apitest.Client{}}
	w.office = &office{w: w, ways: map[string][]string{}, chans: map[string]ids.UUID{}, keys: map[string]bool{}}
	estate.Reset(lines...)
	now := func() time.Time { return time.Now().Add(w.skew) }
	w.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		look := func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
			return cases.Enqueue(ctx, tx, tenant, source, false)
		}
		w.exec = &scan.Executor{DB: e.DB, Keys: e.Keys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Worker: "test", Now: now, AfterAccess: look, AfterScan: look}
		w.owners = &stewards.Service{DB: e.DB, Changed: look, Now: now}
		w.changes = &changes.Service{DB: e.DB, Exec: w.exec, Ended: look, Now: now}
		w.cases = &cases.Service{DB: e.DB, Exec: w.exec, Stewards: w.owners, Messenger: w.office, Now: now}
		w.handlers = w.changes.Handlers()
		w.handlers[scan.JobKind] = w.exec.Handle
		w.handlers[cases.JobEvaluate] = w.cases.Handle
		w.access = &access.Service{DB: e.DB, Changed: look, Now: now}
		return []api.Extension{&sources.Service{DB: e.DB, Keys: e.Keys, Exec: w.exec}, w.access, w.owners, w.changes, w.cases,
			&explorer.Service{DB: e.DB, Attention: []explorer.AttentionSource{w.cases.Attention}}}
	})
	w.admin = w.Admin(t)
	w.clients["mira@halden.example"] = w.admin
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
	w.know("mira@halden.example")
	var src sources.Source
	w.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "estate", "name": "Payroll share", "description": "", "site_id": "", "environment": "production",
		"settings": map[string]string{"label": "x", "change_user": "fixer"}, "secrets": map[string]string{"change_password": "correct horse"}, "scope": map[string]any{}, "budget": map[string]any{},
		"read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	w.source = src.ID
	w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, nil)
	w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
	w.scan()
	return w
}

func (w *world) tx(fn func(ctx context.Context, tx db.Tx) error) {
	w.t.Helper()
	if err := w.DB.InTenant(context.Background(), w.tenant, fn); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) know(email string) {
	w.t.Helper()
	w.tx(func(ctx context.Context, tx db.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM users WHERE email = $1", email).Scan(&id); err != nil {
			return err
		}
		u, err := ids.ParseUUID(id)
		w.people[u] = email
		return err
	})
}

func (w *world) email(u ids.UUID) string { return w.people[u] }

func (w *world) user(email string) string {
	w.t.Helper()
	for u, e := range w.people {
		if e == email {
			return ids.Format("usr", u)
		}
	}
	w.t.Fatalf("nobody is called %s", email)
	return ""
}

// join adds a person with roles and channels.
func (w *world) join(name string, ways []string, roles ...string) *apitest.Client {
	w.t.Helper()
	email := name + "@halden.example"
	c := w.admin.Join(email, grants(roles)...)
	w.know(email)
	w.office.ways[email] = ways
	w.clients[email] = c
	return c
}

// scan reads everything, marks files by name, and works off what follows.
func (w *world) scan() {
	w.t.Helper()
	w.admin.Must("POST", "/api/v1/sources/"+w.source+"/scans", map[string]any{"kind": "full"}, nil)
	w.step()
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE objects SET max_tier = CASE WHEN name LIKE 'payroll%' THEN 'restricted' ELSE 'internal' END WHERE kind = 'file'")
		return err
	})
	w.work()
}

func (w *world) step() bool {
	w.t.Helper()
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
		return false
	}
	var err error
	if j.ID, err = ids.ParseUUID(id); err != nil {
		w.t.Fatal(err)
	}
	state := "succeeded"
	if _, err = w.handlers[j.Kind](context.Background(), j); err != nil {
		if state = "queued"; jobs.IsPermanent(err) || j.Last() {
			state = "failed"
		}
		var c *jobs.Coded
		if !errors.As(err, &c) {
			w.t.Fatalf("job %s: %v", j.Kind, err)
		}
	}
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE jobs SET state = $1, lease_owner = NULL, lease_until = NULL WHERE id = $2", state, id)
		return err
	})
	return true
}

func (w *world) work() {
	w.t.Helper()
	for n := 0; w.step(); n++ {
		if n > 300 {
			w.t.Fatal("the jobs never end")
		}
	}
}

// later moves the clock and lets everything happen that is due by then.
func (w *world) later(d time.Duration) {
	w.t.Helper()
	w.skew += d
	if _, err := w.cases.Tick(context.Background(), w.tenant); err != nil {
		w.t.Fatal(err)
	}
	w.work()
}

func (w *world) own(role, name string) {
	w.t.Helper()
	var s stewards.Stewardship
	w.admin.Must("POST", "/api/v1/stewardships", map[string]any{"target_type": "source", "target_id": w.source, "role": role, "user_id": w.user(name + "@halden.example"), "evidence": "", "answer_in_days": 0}, &s)
	w.clients[name+"@halden.example"].Must("POST", "/api/v1/stewardships/"+s.ID+"/answer", map[string]any{"accept": true, "note": ""}, nil)
	w.work()
}

// agent says that an account belongs to an AI agent.
func (w *world) agent(account string) {
	w.t.Helper()
	w.admin.Must("PUT", "/api/v1/principals/"+w.id("principals", "prn", account)+"/identity", map[string]any{"identity_id": "", "kind": "agent", "name": "Support assistant", "email": "", "service_id": ""}, nil)
	w.scan()
}

func (w *world) id(table, prefix, name string) string {
	w.t.Helper()
	var id string
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text FROM "+table+" WHERE name = $1", name).Scan(&id)
	})
	u, err := ids.ParseUUID(id)
	if err != nil {
		w.t.Fatal(err)
	}
	return ids.Format(prefix, u)
}

// find returns the only case of a rule or kind.
func (w *world) find(kind string) cases.Case {
	w.t.Helper()
	var page api.Page[cases.Case]
	w.admin.Must("GET", "/api/v1/cases?kind="+kind, nil, &page)
	if len(page.Items) != 1 {
		w.t.Fatalf("%d cases of kind %s: %+v", len(page.Items), kind, page.Items)
	}
	return w.get(page.Items[0].ID)
}

func (w *world) get(id string) cases.Case {
	w.t.Helper()
	var c cases.Case
	w.admin.Must("GET", "/api/v1/cases/"+id, nil, &c)
	return c
}

func grants(roles []string) []authn.RoleGrant {
	var out []authn.RoleGrant
	for _, r := range roles {
		out = append(out, apitest.Role(r))
	}
	return out
}

func events(c cases.Case) []string {
	var out []string
	for _, e := range c.Events {
		out = append(out, e.Event)
	}
	return out
}

// posts returns who was told about a case since the last call, as
// "name@channel".
func (w *world) posts() []string {
	var out []string
	for _, p := range w.office.sent {
		ch := p.channel
		if ch == "" {
			ch = "inbox"
		}
		out = append(out, strings.TrimSuffix(p.user, "@halden.example")+"@"+ch)
	}
	w.office.sent = nil
	slices.Sort(out)
	return out
}

// TestOwnerMissesDeadline is the walkthrough of an incident: the owner does
// not answer, the deputy hears about it on another channel and takes it, says
// it is fixed when it is not, and only a fresh look after the real repair
// closes the case.
func TestOwnerMissesDeadline(t *testing.T) {
	w := newWorld(t, company...)
	dana := w.join("dana", []string{"mail"}, "data_owner")
	lea := w.join("lea", []string{"mail", "pager"}, "data_owner")
	stranger := w.join("sam", nil, "data_steward")
	analyst := w.join("ana", nil, "security_analyst")
	operator := w.join("kim", nil, "change_operator")
	w.own("owner", "dana")
	w.own("deputy", "lea")
	w.posts()
	w.agent("agent")
	c := w.find("exposure")
	if c.Severity != "high" || c.State != "open" || !c.Checkable || c.AssigneeTo != "Person dana@halden.example" || c.Role != "owner" || c.Facts.Restricted != 1 || !strings.Contains(c.Title, "Support assistant can read 1 restricted object") {
		t.Fatalf("the case: %+v", c)
	}
	if got := w.posts(); !slices.Equal(got, []string{"dana@inbox", "dana@mail"}) {
		t.Errorf("told at first: %v", got)
	}
	// The product restarts. Deadlines are rows, not timers.
	restarted := *w.cases
	w.cases = &restarted
	w.handlers[cases.JobEvaluate] = restarted.Handle
	// Four hours without an answer.
	w.later(3 * time.Hour)
	if got := w.posts(); len(got) != 0 {
		t.Errorf("told too early: %v", got)
	}
	w.later(61 * time.Minute)
	if got := w.posts(); !slices.Equal(got, []string{"lea@inbox", "lea@pager"}) {
		t.Errorf("the deputy was told on the channel that had failed the owner: %v", got)
	}
	c = w.get(c.ID)
	if c.AssigneeTo != "Person lea@halden.example" || c.Role != "deputy" || !slices.Equal(events(c), []string{"opened", "asked", "no_answer", "asked"}) {
		t.Errorf("after the deadline: %s %v", c.AssigneeTo, events(c))
	}
	// Somebody whose role has nothing to do with it cannot take it.
	if status, code := stranger.Do("POST", "/api/v1/cases/"+c.ID+"/take", map[string]any{"take_over": false}, nil); status != http.StatusForbidden || code != "forbidden" {
		t.Errorf("a stranger takes the case: %d %s", status, code)
	}
	lea.Must("POST", "/api/v1/cases/"+c.ID+"/take", map[string]any{"take_over": false}, &c)
	if c.State != "taken" || !c.Present || c.ClosedAt != nil {
		t.Errorf("taking a case must not hide the problem: %+v", c)
	}
	// The owner is late and learns who has it.
	var p api.Problem
	if status, code := dana.Do("POST", "/api/v1/cases/"+c.ID+"/take", map[string]any{"take_over": false}, &p); status != http.StatusConflict || code != "already_taken" || !strings.Contains(p.Detail, "lea") {
		t.Errorf("two people at once: %d %s %s", status, code, p.Detail)
	}
	if status, code := lea.Do("POST", "/api/v1/cases/"+c.ID+"/close", map[string]any{"note": "It is fine."}, nil); status != http.StatusConflict || code != "still_there" {
		t.Errorf("closing a problem that is still there: %d %s", status, code)
	}
	w.later(5 * time.Hour)
	if got := w.posts(); len(got) != 0 {
		t.Errorf("a case somebody has is escalated: %v", got)
	}
	// Lea believes it is fixed. It is not.
	lea.Must("POST", "/api/v1/cases/"+c.ID+"/fixed", map[string]any{"note": "Asked IT to remove it."}, &c)
	if c.State != "fixed" || c.ClosedAt != nil {
		t.Errorf("a claim closes nothing: %+v", c)
	}
	w.skew += time.Minute
	w.work()
	c = w.get(c.ID)
	if c.State != "taken" || events(c)[len(c.Events)-1] != "still_there" {
		t.Fatalf("after a false claim: %s %v", c.State, events(c))
	}
	if got := w.posts(); !slices.Equal(got, []string{"lea@inbox", "lea@mail", "lea@pager"}) {
		t.Errorf("told about the false claim: %v", got)
	}
	// The repair is a reviewed change, and it closes the case by itself.
	var x access.Explanation
	analyst.Must("GET", "/api/v1/objects/"+w.id("objects", "obj", "payroll.csv")+"/access/"+w.id("principals", "prn", "agent"), nil, &x)
	i := slices.IndexFunc(x.Fixes, func(f access.Fix) bool { return strings.Contains(f.Steps[0].Text, "support from finance") })
	var chg changes.Change
	analyst.Must("POST", "/api/v1/changes", map[string]any{"title": "Take support out of finance", "reason": "Support has no business with payroll data.", "memberships": []string{x.Fixes[i].Steps[0].ID}, "grants": []string{}, "canary": 0}, &chg)
	analyst.Must("POST", "/api/v1/cases/"+c.ID+"/links", map[string]any{"type": "change", "ref": chg.ID, "note": "This ends it."}, nil)
	w.work()
	lea.Enroll()
	lea.Must("GET", "/api/v1/changes/"+chg.ID, nil, &chg)
	lea.Must("POST", "/api/v1/changes/"+chg.ID+"/decision", map[string]any{"approve": true, "digest": chg.Digest, "note": ""}, nil)
	w.skew += time.Minute
	operator.Must("POST", "/api/v1/changes/"+chg.ID+"/execute", map[string]any{}, nil)
	w.work()
	c = w.get(c.ID)
	if c.State != "verified" || c.Present || c.ClosedAt == nil || len(c.Links) != 1 {
		t.Fatalf("after the repair: %s %v", c.State, events(c))
	}
	// The same mistake again brings the same case back, from the beginning.
	w.posts()
	estate.Edit("support in finance")
	w.skew += time.Hour
	w.scan()
	c = w.get(c.ID)
	if c.State != "open" || c.Reopened != 1 || c.AssigneeTo != "Person dana@halden.example" || !slices.Contains(events(c), "back") {
		t.Errorf("when the problem returns: %+v", c)
	}
	if got := w.posts(); !slices.Contains(got, "dana@mail") {
		t.Errorf("told about the return: %v", got)
	}
	for _, n := range w.office.sent {
		if strings.Contains(n.Subject+n.Text, "payroll.csv") {
			t.Errorf("a message leaves datactl with the name of an object: %s %s", n.Subject, n.Text)
		}
	}
}

// TestSomebodyIsAlwaysAsked covers owners who are missing, away or gone, a
// message that cannot be delivered, and nobody at all.
func TestSomebodyIsAlwaysAsked(t *testing.T) {
	w := newWorld(t, company...)
	dana := w.join("dana", []string{"mail"}, "data_owner")
	w.join("lea", []string{"pager"}, "data_owner")
	w.agent("agent")
	c := w.find("exposure")
	if c.Role != "manager" || c.AssigneeTo != "Mira Voss" || !strings.Contains(c.Events[1].Note, "there is no owner") {
		t.Fatalf("without an owner the managers are asked: %+v %+v", c, c.Events)
	}
	// An owner who is away is passed over.
	w.own("owner", "dana")
	w.own("deputy", "lea")
	dana.Must("PUT", "/api/v1/me/away", map[string]any{"until": time.Now().Add(w.skew + 90*24*time.Hour)}, nil)
	var open cases.Case
	w.join("ana", nil, "security_analyst").Must("POST", "/api/v1/cases", map[string]any{"kind": "incident", "severity": "critical", "title": "Somebody saw our data outside", "summary": "", "source_id": w.source, "assignee_id": ""}, &open)
	if open.Role != "deputy" || !strings.Contains(open.Events[1].Note, "the owner is away") {
		t.Errorf("while the owner is away: %s %+v", open.Role, open.Events)
	}
	// The pager is dead. There is no point in waiting for an answer.
	w.posts()
	lea, err := ids.Parse("usr", w.user("lea@halden.example"))
	if err != nil {
		t.Fatal(err)
	}
	id, err := ids.Parse("cas", open.ID)
	if err != nil {
		t.Fatal(err)
	}
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return w.cases.Undelivered(ctx, tx, w.tenant, id, lea, "pager", "the number is not in service")
	})
	w.later(time.Second)
	open = w.get(open.ID)
	if open.Role != "manager" || !slices.Contains(events(open), "not_delivered") {
		t.Errorf("after a message that cannot arrive: %s %v", open.Role, events(open))
	}
	// The last step repeats instead of falling silent.
	w.posts()
	w.later(61 * time.Minute)
	if got := w.posts(); !slices.Contains(got, "mira@inbox") {
		t.Errorf("an hour later nobody hears about it: %v", got)
	}
	// Whoever has the case leaves the company.
	w.join("rob", nil, "responder").Must("POST", "/api/v1/cases/"+open.ID+"/take", map[string]any{"take_over": false}, &open)
	if open.TakenBy != "Person rob@halden.example" {
		t.Fatalf("taken by %s", open.TakenBy)
	}
	w.admin.Must("POST", "/api/v1/users/"+w.user("rob@halden.example")+"/status", map[string]any{"status": "departed", "reason": "left"}, nil)
	w.later(time.Second)
	open = w.get(open.ID)
	if open.State != "open" || open.Role != "deputy" || !slices.Contains(events(open), "left") {
		t.Errorf("after the holder left: %s %s %v", open.State, open.Role, events(open))
	}
	// Nobody at all: the case says so, and so does the overview.
	w.tx(func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE stewardships SET status = 'ended'"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE users SET away_until = now() + interval '1000 days'")
		return err
	})
	w.later(24 * time.Hour)
	open = w.get(open.ID)
	if open.Assignee != "" || !slices.Contains(events(open), "nobody") {
		t.Errorf("with nobody left: %q %v", open.AssigneeTo, events(open))
	}
	var o explorer.Overview
	w.admin.Must("GET", "/api/v1/overview", nil, &o)
	if !slices.ContainsFunc(o.Attention, func(a explorer.Attention) bool { return a.Kind == "case" && strings.Contains(a.Title, "nobody") }) {
		t.Errorf("the overview does not show it: %+v", o.Attention)
	}
}

// TestLivingWithAProblem asks for an exception, which needs a second person
// and an end.
func TestLivingWithAProblem(t *testing.T) {
	w := newWorld(t, company...)
	dana := w.join("dana", nil, "data_owner")
	approver := w.join("omar", nil, "approver")
	w.own("owner", "dana")
	w.agent("agent")
	c := w.find("exposure")
	dana.Must("POST", "/api/v1/cases/"+c.ID+"/take", map[string]any{"take_over": false}, nil)
	until := time.Now().Add(w.skew + 30*24*time.Hour)
	dana.Must("POST", "/api/v1/cases/"+c.ID+"/exception", map[string]any{"until": until, "reason": "The assistant needs it until the new interface is ready."}, &c)
	if c.State != "taken" || c.Exception == nil || c.Exception.ApprovedBy != "" {
		t.Errorf("an exception nobody approved: %+v", c)
	}
	dana.Enroll()
	if status, code := dana.Do("POST", "/api/v1/cases/"+c.ID+"/exception/decision", map[string]any{"approve": true, "note": ""}, nil); status != http.StatusForbidden || code != "own_work" {
		t.Errorf("approving one's own exception: %d %s", status, code)
	}
	approver.Must("POST", "/api/v1/cases/"+c.ID+"/exception/decision", map[string]any{"approve": true, "note": "Until then, not longer."}, &c)
	if c.State != "accepted" || !c.Present {
		t.Errorf("accepted: %+v", c)
	}
	w.posts()
	w.later(29 * 24 * time.Hour)
	w.scan()
	if c = w.get(c.ID); c.State != "accepted" {
		t.Errorf("before the end: %s", c.State)
	}
	w.later(2 * 24 * time.Hour)
	c = w.get(c.ID)
	if c.State != "open" || c.Exception != nil || !slices.Contains(events(c), "exception_ended") {
		t.Errorf("after the end: %s %v", c.State, events(c))
	}
}

// TestIntendedAccess separates what an agent needs from what it has by
// mistake. The case is about the rest, and comes back when the intention ends.
func TestIntendedAccess(t *testing.T) {
	w := newWorld(t, append(company, "agent on payroll-forms.csv")...)
	dana := w.join("dana", nil, "data_owner")
	analyst := w.join("ana", nil, "security_analyst")
	w.own("owner", "dana")
	w.agent("agent")
	c := w.find("exposure")
	if c.Facts.Restricted != 2 {
		t.Fatalf("the agent reads %d restricted files", c.Facts.Restricted)
	}
	ask := map[string]any{"principal_id": w.id("principals", "prn", "agent"), "object_id": w.id("objects", "obj", "payroll-forms.csv"), "action": "read", "reason": "It fills in these forms for people who ask.", "until": time.Now().Add(w.skew + 60*24*time.Hour)}
	var a access.Approval
	analyst.Must("POST", "/api/v1/access-approvals", ask, &a)
	if status, code := analyst.Do("POST", "/api/v1/access-approvals", ask, nil); status != http.StatusConflict || code != "wrong_state" {
		t.Errorf("asking twice: %d %s", status, code)
	}
	w.work()
	if c = w.get(c.ID); c.Facts.Restricted != 2 {
		t.Errorf("a wish nobody approved counts: %+v", c.Facts)
	}
	if status, _ := analyst.Do("POST", "/api/v1/access-approvals/"+a.ID+"/decision", map[string]any{"approve": true, "note": ""}, nil); status != http.StatusForbidden {
		t.Errorf("an analyst approves: %d", status)
	}
	dana.Enroll()
	dana.Must("POST", "/api/v1/access-approvals/"+a.ID+"/decision", map[string]any{"approve": true, "note": "Needed for the forms."}, &a)
	w.work()
	if c = w.get(c.ID); c.Facts.Restricted != 1 || !strings.Contains(c.Title, "1 restricted object") || !slices.Contains(events(c), "changed") || c.State != "open" {
		t.Errorf("after the approval: %s %+v %v", c.Title, c.Facts, events(c))
	}
	var r access.ObjectAccess
	analyst.Must("GET", "/api/v1/objects/"+w.id("objects", "obj", "payroll-forms.csv")+"/access", nil, &r)
	if len(r.Items) != 1 || r.Items[0].Approval == nil || r.Items[0].Approval.By != "Person dana@halden.example" {
		t.Errorf("the reader is not shown as approved: %+v", r.Items)
	}
	estate.Edit("no support in finance")
	w.skew += time.Hour
	w.scan()
	if c = w.get(c.ID); c.State != "verified" || !strings.Contains(c.Events[len(c.Events)-1].Note, "1 access that remains was approved") {
		t.Errorf("after the repair: %s %+v", c.State, c.Events[len(c.Events)-1])
	}
	// The intention ends, and the access is excess again.
	w.skew += 61 * 24 * time.Hour
	if n, err := w.access.Expire(context.Background(), w.tenant); err != nil || n != 1 {
		t.Fatalf("%d approvals expired: %v", n, err)
	}
	w.work()
	if c = w.get(c.ID); c.State != "open" || c.Reopened != 1 || c.Facts.Restricted != 1 {
		t.Errorf("after the approval ended: %s, reopened %d, %+v", c.State, c.Reopened, c.Facts)
	}
}

func TestRulesFindAndLetGo(t *testing.T) {
	w := newWorld(t, append(company, "everyone on payroll.csv")...)
	titles := func() []string {
		t.Helper()
		var page api.Page[cases.Case]
		w.admin.Must("GET", "/api/v1/cases?state=unfinished", nil, &page)
		var out []string
		for _, c := range page.Items {
			out = append(out, c.Rule+" "+c.Severity)
		}
		slices.Sort(out)
		return out
	}
	evaluate := func() {
		t.Helper()
		src, err := ids.Parse("src", w.source)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.cases.Evaluate(context.Background(), w.tenant, src); err != nil {
			t.Fatal(err)
		}
	}
	evaluate()
	if got := titles(); !slices.Equal(got, []string{"exposure.everyone high", "ownership.missing medium"}) {
		t.Fatalf("cases: %v", got)
	}
	// The same look again opens nothing new.
	evaluate()
	if got := titles(); len(got) != 2 {
		t.Errorf("looking twice: %v", got)
	}
	// While everybody can read it, one more reader is no news.
	estate.Edit("nils in payroll-readers")
	w.skew += time.Hour
	w.scan()
	if got := titles(); len(got) != 2 {
		t.Errorf("a new member who could read it before: %v", got)
	}
	estate.Edit("no everyone on payroll.csv")
	w.skew += time.Hour
	w.scan()
	if got := titles(); !slices.Equal(got, []string{"ownership.missing medium"}) {
		t.Errorf("after everybody lost it: %v", got)
	}
	// Somebody gets into the readers of payroll.
	estate.Edit("nina in payroll-readers")
	w.skew += time.Hour
	w.scan()
	if got := titles(); !slices.Contains(got, "access.new medium") {
		t.Errorf("new access went unnoticed: %v", got)
	}
	c := w.find("access_change")
	if !strings.Contains(c.Title, "nina can now read 1 restricted object") || c.Checkable {
		t.Errorf("new access: %+v", c)
	}
	// A second one joins the open case instead of opening another.
	estate.Edit("nora in payroll-readers")
	w.skew += time.Hour
	w.scan()
	if c = w.find("access_change"); !slices.Contains(events(c), "more") {
		t.Errorf("a second newcomer: %v", events(c))
	}
	w.admin.Must("POST", "/api/v1/cases/"+c.ID+"/take", map[string]any{"take_over": false}, nil)
	w.join("ana", nil, "security_analyst").Must("POST", "/api/v1/cases/"+c.ID+"/close", map[string]any{"note": "Both joined the payroll team."}, &c)
	if c.State != "closed" {
		t.Errorf("a person's judgement: %s", c.State)
	}
	// Everybody can read it again, and then the source stops answering.
	estate.Edit("everyone on payroll.csv")
	w.skew += time.Hour
	w.scan()
	if got := titles(); !slices.Contains(got, "exposure.everyone high") {
		t.Errorf("back again: %v", got)
	}
	estate.SetHook(func(string, string, string) error { return fmt.Errorf("%w: account disabled", connector.ErrDenied) })
	w.skew += time.Hour
	w.scan()
	if got := titles(); !slices.Contains(got, "coverage.lost high") || !slices.Contains(got, "exposure.everyone high") {
		t.Errorf("a source that cannot be read must not look better: %v", got)
	}
	estate.SetHook(nil)
	w.skew += time.Hour
	w.scan()
	if got := titles(); slices.Contains(got, "coverage.lost high") {
		t.Errorf("the source answers again: %v", got)
	}
	w.join("dana", nil, "data_owner")
	w.own("owner", "dana")
	if got := titles(); slices.Contains(got, "ownership.missing medium") {
		t.Errorf("somebody accepted: %v", got)
	}
	// Switching a rule off keeps what is open and opens nothing more.
	w.admin.Must("PUT", "/api/v1/case-rules/access.new", map[string]any{"enabled": false, "severity": ""}, nil)
	estate.Edit("no everyone on payroll.csv")
	w.skew += time.Hour
	w.scan()
	before := titles()
	estate.Edit("noor in payroll-readers")
	w.skew += time.Hour
	w.scan()
	if got := titles(); !slices.Equal(got, before) {
		t.Errorf("a rule that is off opened a case: %v", got)
	}
}

// TestOnlyOneCanTakeIt has everybody press the button at the same moment.
func TestOnlyOneCanTakeIt(t *testing.T) {
	w := newWorld(t, company...)
	var people []*apitest.Client
	for _, n := range []string{"ana", "ben", "cleo", "dan"} {
		people = append(people, w.join(n, nil, "responder"))
	}
	w.agent("agent")
	c := w.find("exposure")
	got := make(chan string, len(people))
	for _, p := range people {
		go func() {
			_, code := p.Do("POST", "/api/v1/cases/"+c.ID+"/take", map[string]any{"take_over": false}, nil)
			got <- code
		}()
	}
	won := 0
	for range people {
		switch code := <-got; code {
		case "":
			won++
		case "already_taken":
		default:
			t.Errorf("an unexpected answer: %s", code)
		}
	}
	c = w.get(c.ID)
	n := 0
	for _, e := range events(c) {
		if e == "taken" {
			n++
		}
	}
	if won != 1 || n != 1 {
		t.Errorf("%d people took it, and the history shows %d", won, n)
	}
}

// TestAgentKeepsTrying has the gateway refuse the same agent again and again.
func TestAgentKeepsTrying(t *testing.T) {
	w := newWorld(t, company...)
	agent, other := ids.New(), ids.New()
	refuse := func(who ids.UUID, code string, times int) {
		w.tx(func(ctx context.Context, tx db.Tx) error {
			if _, err := tx.Exec(ctx, "INSERT INTO service_identities (tenant_id, id, kind, name) VALUES ($1,$2,'agent',$3) ON CONFLICT DO NOTHING", w.tenant.String(), who.String(), "Agent "+who.String()[:8]); err != nil {
				return err
			}
			for range times {
				if _, err := tx.Exec(ctx, "INSERT INTO decisions (tenant_id, id, at, channel, action, outcome, mode, subject_id, code, record) VALUES ($1,$2,$3,'model','model.request','deny','enforce',$4,$5,'{}')",
					w.tenant.String(), ids.New().String(), time.Now().Add(w.skew-time.Minute), ids.Format("svc", who), code); err != nil {
					return err
				}
			}
			return nil
		})
	}
	refuse(agent, "destination_not_approved", 9)
	refuse(other, "restricted_class", 3)
	refuse(other, "destination_not_approved", 8)
	w.later(time.Second)
	var page api.Page[cases.Case]
	w.admin.Must("GET", "/api/v1/cases?kind=blocked", nil, &page)
	if len(page.Items) != 0 {
		t.Fatalf("a few refusals are not a case: %+v", page.Items)
	}
	refuse(agent, "destination_not_approved", 1)
	w.later(time.Second)
	w.later(time.Second)
	c := w.find("blocked")
	if c.Checkable || !strings.Contains(c.Title, "was blocked 10 times") || !strings.Contains(c.Summary, "destination not approved") {
		t.Errorf("the case: %+v", c)
	}
	var out cases.Case
	w.admin.Must("POST", "/api/v1/cases/"+c.ID+"/take", map[string]any{"take_over": false}, nil)
	w.admin.Must("POST", "/api/v1/cases/"+c.ID+"/close", map[string]any{"note": "A wrong address in the test setup."}, &out)
	w.later(time.Second)
	if c = w.get(c.ID); c.State != "closed" {
		t.Errorf("the same refusals opened it again: %s", c.State)
	}
}

func TestPlansGiveNoticeBeforeTheyGetTighter(t *testing.T) {
	w := newWorld(t, company...)
	w.join("dana", nil, "data_owner")
	w.own("owner", "dana")
	w.posts()
	var page api.Page[cases.PlanVersion]
	plan := map[string]any{"fix_hours": 24, "steps": []map[string]any{{"who": []string{"owner"}, "minutes": 60, "channels": "all"}, {"who": []string{"managers"}, "minutes": 60, "channels": "all"}}}
	w.admin.Must("PUT", "/api/v1/case-plans/high", map[string]any{"plan": plan}, &page)
	var high []cases.PlanVersion
	for _, v := range page.Items {
		if v.Severity == "high" {
			high = append(high, v)
		}
	}
	if len(high) != 2 || !high[0].Active || high[0].Version != 0 || high[1].Active || high[1].EffectiveAt.Sub(time.Now().Add(w.skew)) < 23*time.Hour {
		t.Fatalf("a tighter plan starts at once: %+v", high)
	}
	if got := w.posts(); !slices.Equal(got, []string{"dana@inbox"}) {
		t.Errorf("who was told: %v", got)
	}
	w.agent("agent")
	c := w.find("exposure")
	if got := c.AnswerBy.Sub(c.OpenedAt).Round(time.Minute); got != 4*time.Hour {
		t.Errorf("a case before the date gives %s", got)
	}
	w.skew += 25 * time.Hour
	var next cases.Case
	w.join("ana", nil, "security_analyst").Must("POST", "/api/v1/cases", map[string]any{"kind": "incident", "severity": "high", "title": "Something odd", "summary": "", "source_id": w.source, "assignee_id": ""}, &next)
	if got := next.AnswerBy.Sub(next.OpenedAt).Round(time.Minute); got != time.Hour {
		t.Errorf("a case after the date gives %s", got)
	}
	if c = w.get(c.ID); c.Plan.Hours != 72 {
		t.Errorf("an open case lost time: %+v", c.Plan)
	}
	bad := map[string]any{"fix_hours": 24, "steps": []map[string]any{{"who": []string{"somebody"}, "minutes": 60, "channels": "all"}}}
	if status, code := w.admin.Do("PUT", "/api/v1/case-plans/high", map[string]any{"plan": bad}, nil); status != http.StatusBadRequest || code != "invalid_request" {
		t.Errorf("a plan that asks nobody: %d %s", status, code)
	}
}

// TestCasesAreFoundByWhatTheyAreLinkedTo is what a change page needs to show its cases: a filter on the link, and
// nothing else matches.
func TestCasesAreFoundByWhatTheyAreLinkedTo(t *testing.T) {
	w := newWorld(t, company...)
	w.agent("agent")
	c := w.find("exposure")
	if !strings.HasPrefix(c.Facts.Principal, "prn_") {
		t.Errorf("a case that a rule opened does not name the account: %q", c.Facts.Principal)
	}
	change := ids.Format("chg", ids.New())
	other := ids.Format("chg", ids.New())
	w.admin.Must("POST", "/api/v1/cases/"+c.ID+"/links", map[string]any{"type": "change", "ref": change, "note": "repairs it"}, nil)

	var page api.Page[cases.Case]
	w.admin.Must("GET", "/api/v1/cases?link="+change, nil, &page)
	if len(page.Items) != 1 || page.Items[0].ID != c.ID {
		t.Errorf("the case linked to %s was not the only answer: %+v", change, page.Items)
	}
	w.admin.Must("GET", "/api/v1/cases?link="+other, nil, &page)
	if len(page.Items) != 0 {
		t.Errorf("a change that nothing is linked to listed %d cases", len(page.Items))
	}
}

// TestSomebodyOutsideIsACaseOfItsOwn: a role of a partner has a permission of
// its own on the payroll. Another partner has none that matters and reads it
// only while everybody can.
func TestSomebodyOutsideIsACaseOfItsOwn(t *testing.T) {
	w := newWorld(t, append(company, "reports@partner on payroll.csv", "stock@partner on orders.csv", "everyone on payroll.csv")...)
	src, err := ids.Parse("src", w.source)
	if err != nil {
		t.Fatal(err)
	}
	look := func() (out []cases.Case) {
		t.Helper()
		w.skew += time.Hour
		w.scan()
		if _, err := w.cases.Evaluate(context.Background(), w.tenant, src); err != nil {
			t.Fatal(err)
		}
		var page api.Page[cases.Case]
		w.admin.Must("GET", "/api/v1/cases?state=unfinished&kind=exposure", nil, &page)
		return page.Items
	}
	named := func(list []cases.Case, rule string) (out []cases.Case) {
		for _, c := range list {
			if c.Rule == rule {
				out = append(out, c)
			}
		}
		return out
	}
	found := look()
	if got := named(found, "exposure.outside"); len(got) != 1 || got[0].Severity != "high" || !strings.Contains(got[0].Summary, "reports@partner") || !strings.Contains(got[0].Summary, "does not say who uses it") {
		t.Fatalf("the partner with a permission: %+v", got)
	}
	if got := named(found, "exposure.everyone"); len(got) != 1 {
		t.Errorf("everybody: %d cases", len(got))
	}
	var r access.ObjectAccess
	w.admin.Must("GET", "/api/v1/objects/"+w.id("objects", "obj", "payroll.csv")+"/access", nil, &r)
	i := slices.IndexFunc(r.Items, func(x access.Reader) bool { return x.Principal.Name == "reports@partner" })
	if i < 0 || r.Items[i].Principal.Members != "unknown" || !r.Items[i].Principal.Outside {
		t.Errorf("the partner among the readers: %+v", r.Items)
	}
	estate.Edit("no reports@partner on payroll.csv")
	if got := named(look(), "exposure.outside"); len(got) != 0 {
		t.Errorf("after the permission ended, while everybody can still read it: %+v", got)
	}
	// The account page must not show a role that nobody can look into as one without members.
	var list api.Page[access.PrincipalSummary]
	w.admin.Must("GET", "/api/v1/principals?q=reports", nil, &list)
	if len(list.Items) != 1 || list.Items[0].Members != "unknown" || !list.Items[0].Outside {
		t.Fatalf("the partner in the list of accounts: %+v", list.Items)
	}
	var detail access.PrincipalDetail
	w.admin.Must("GET", "/api/v1/principals/"+list.Items[0].ID, nil, &detail)
	if !detail.MembersUnknown {
		t.Errorf("the account page does not say that the members are unknown: %+v", detail)
	}
}
