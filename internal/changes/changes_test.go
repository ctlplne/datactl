package changes_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
)

var estate = connectortest.NewEstate("estate")

func init() { connector.Register(estate) }

// The usual mistake: support was put into finance, and the agent is in support.
var company = []string{
	"hana in payroll-readers", "finance in payroll-readers", "fred in finance", "support in finance", "sam in support", "agent in support",
	"payroll-readers on payroll.csv", "finance on ledger.csv", "support on orders.csv",
}

type world struct {
	*apitest.Env
	t        *testing.T
	svc      *changes.Service
	exec     *scan.Executor
	handlers map[string]jobs.Handler
	tenant   ids.UUID
	source   ids.UUID
	now      func() time.Time

	admin, analyst, approver, operator *apitest.Client
}

func newWorld(t *testing.T, lines ...string) *world {
	t.Helper()
	return newWorldOf(t, "estate", lines...)
}

// newWorldOf is newWorld with a source of another registered kind.
func newWorldOf(t *testing.T, kind string, lines ...string) *world {
	t.Helper()
	w := &world{t: t}
	estate.Reset(lines...)
	w.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		w.exec = &scan.Executor{DB: e.DB, Keys: e.Keys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Worker: "test"}
		w.svc = &changes.Service{DB: e.DB, Exec: w.exec, Now: func() time.Time {
			if w.now != nil {
				return w.now()
			}
			return time.Now()
		}}
		w.handlers = w.svc.Handlers()
		w.handlers[scan.JobKind] = w.exec.Handle
		return []api.Extension{&sources.Service{DB: e.DB, Keys: e.Keys, Exec: w.exec}, &access.Service{DB: e.DB}, w.svc}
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
	var src sources.Source
	w.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": kind, "name": "Estate", "description": "", "site_id": "", "environment": "production",
		"settings": map[string]string{"label": "x", "change_user": "fixer"}, "secrets": map[string]string{"change_password": "correct horse"}, "scope": map[string]any{}, "budget": map[string]any{},
		"read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, nil)
	w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
	w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/scans", map[string]any{"kind": "full"}, nil)
	if n := w.work(); n != 1 {
		t.Fatalf("%d jobs instead of one scan", n)
	}
	var err error
	if w.source, err = ids.Parse("src", src.ID); err != nil {
		t.Fatal(err)
	}
	w.analyst = w.admin.Join("ana@halden.example", apitest.Role("security_analyst"))
	w.approver = w.admin.Join("omar@halden.example", apitest.Role("approver"))
	w.operator = w.admin.Join("kim@halden.example", apitest.Role("change_operator"))
	return w
}

// fresh starts over with another estate and keeps the people.
func (w *world) fresh(lines ...string) {
	w.t.Helper()
	estate.Reset(lines...)
	w.collect()
}

func (w *world) tx(fn func(ctx context.Context, tx db.Tx) error) {
	w.t.Helper()
	if err := w.DB.InTenant(context.Background(), w.tenant, fn); err != nil {
		w.t.Fatal(err)
	}
}

type outcome struct {
	kind    string
	err     error
	crashed bool
	state   string
}

// step runs the next waiting job in this process. A handler that ends its
// goroutine stands for a worker that died: its job stays leased.
func (w *world) step() *outcome {
	w.t.Helper()
	j := &jobs.Job{Tenant: w.tenant}
	var id string
	found := true
	w.tx(func(ctx context.Context, tx db.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE jobs SET state = 'leased', lease_owner = 'test', lease_until = now() + interval '1 minute', fence = fence + 1, attempts = attempts + 1
			WHERE id = (SELECT id FROM jobs WHERE state = 'queued' ORDER BY created_at, id LIMIT 1) RETURNING id::text, kind, payload, attempts, max_attempts, fence`).
			Scan(&id, &j.Kind, &j.Payload, &j.Attempt, &j.Max, &j.Fence)
		if db.IsNoRows(err) {
			found = false
			return nil
		}
		return err
	})
	if !found {
		return nil
	}
	var err error
	if j.ID, err = ids.ParseUUID(id); err != nil {
		w.t.Fatal(err)
	}
	o := &outcome{kind: j.Kind, crashed: true}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, o.err = w.handlers[j.Kind](context.Background(), j)
		o.crashed = false
	}()
	<-done
	if o.crashed {
		return o
	}
	o.state = "succeeded"
	if o.err != nil {
		if o.state = "queued"; jobs.IsPermanent(o.err) {
			o.state = "failed"
		} else if j.Last() {
			o.state = "dead"
		}
	}
	detail := ""
	if o.err != nil {
		detail = o.err.Error()
	}
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE jobs SET state = $1, error_detail = $2, lease_owner = NULL, lease_until = NULL WHERE id = $3 AND fence = $4", o.state, detail, id, j.Fence)
		return err
	})
	return o
}

// work runs jobs until none is left.
func (w *world) work() int {
	w.t.Helper()
	n := 0
	for w.step() != nil {
		if n++; n > 200 {
			w.t.Fatal("the jobs never end")
		}
	}
	return n
}

// takeover gives the jobs of dead workers to somebody else.
func (w *world) takeover() {
	w.t.Helper()
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE jobs SET state = 'queued', lease_owner = NULL, lease_until = NULL WHERE state = 'leased'")
		return err
	})
}

// collect reads the permissions again, as the next scan would.
func (w *world) collect() {
	w.t.Helper()
	if _, err := w.exec.CollectAccess(context.Background(), w.tenant, w.source); err != nil {
		w.t.Fatal(err)
	}
}

// fact returns the current ID of a permission such as "support in finance".
func (w *world) fact(line string) string {
	w.t.Helper()
	table, prefix := "memberships", "mem"
	if strings.Contains(line, " on ") {
		table, prefix = "grants", "agr"
	}
	var id string
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text FROM "+table+" WHERE change_ref = $1 AND ended_at IS NULL", line).Scan(&id)
	})
	u, err := ids.ParseUUID(id)
	if err != nil {
		w.t.Fatal(err)
	}
	return ids.Format(prefix, u)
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

func (w *world) proposal(canary int, lines ...string) map[string]any {
	m, g := []string{}, []string{}
	for _, l := range lines {
		if strings.Contains(l, " on ") {
			g = append(g, w.fact(l))
		} else {
			m = append(m, w.fact(l))
		}
	}
	return map[string]any{"title": "Take support out of finance", "reason": "Support has no business with payroll data.", "memberships": m, "grants": g, "canary": canary}
}

func (w *world) get(id string) changes.Change {
	w.t.Helper()
	var c changes.Change
	w.analyst.Must("GET", "/api/v1/changes/"+id, nil, &c)
	return c
}

func (w *world) expect(id, state string) changes.Change {
	w.t.Helper()
	c := w.get(id)
	if c.State != state {
		w.t.Fatalf("the change is %s instead of %s: %s\nitems %+v\nobserved %+v\neffects %v", c.State, state, c.Outcome, c.Items, c.Observed, estate.Effects())
	}
	return c
}

// approved brings a proposal to the point where it can start.
func (w *world) approved(body map[string]any) string {
	w.t.Helper()
	var c changes.Change
	w.analyst.Must("POST", "/api/v1/changes", body, &c)
	w.work()
	c = w.expect(c.ID, "proposed")
	w.approver.Must("POST", "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": c.Digest, "note": "Agreed."}, nil)
	return c.ID
}

func (w *world) start(id string) {
	w.t.Helper()
	w.operator.Must("POST", "/api/v1/changes/"+id+"/execute", map[string]any{}, nil)
}

func names(list []access.Loss) []string {
	var out []string
	for _, l := range list {
		out = append(out, l.Principal.Name+" "+l.Path)
	}
	slices.Sort(out)
	return out
}

func without(lines []string, gone ...string) []string {
	out := slices.DeleteFunc(slices.Clone(lines), func(l string) bool { return slices.Contains(gone, l) })
	slices.Sort(out)
	return out
}

func (w *world) estateIs(want []string) {
	w.t.Helper()
	if got := estate.Lines(); !slices.Equal(got, want) {
		w.t.Fatalf("the estate is\n%s\ninstead of\n%s\neffects: %v", strings.Join(got, "\n"), strings.Join(want, "\n"), estate.Effects())
	}
}

func TestLifeOfAChange(t *testing.T) {
	w := newWorld(t, company...)
	both := w.admin.Join("lea@halden.example", apitest.Role("security_analyst"), apitest.Role("approver"))
	body := w.proposal(0, "support in finance")
	body["goal"] = map[string]any{"principal_id": w.id("principals", "prn", "agent"), "object_id": w.id("objects", "obj", "payroll.csv"), "action": "read"}
	var c changes.Change
	both.Must("POST", "/api/v1/changes", body, &c)
	if c.State != "planning" || c.Digest != "" {
		t.Fatalf("a change without a plan: %+v", c)
	}
	if status, code := w.approver.Do("POST", "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": "sha256:0000", "note": ""}, nil); status != http.StatusConflict || code != "wrong_state" {
		t.Errorf("approving something that has no plan yet: %d %s", status, code)
	}
	if status, code := w.analyst.Do("POST", "/api/v1/changes", w.proposal(0, "support in finance"), nil); status != http.StatusConflict || code != "wrong_state" {
		t.Errorf("a second change to the same permission: %d %s", status, code)
	}
	w.work()
	c = w.expect(c.ID, "proposed")
	if got, want := names(c.Plan.Impact.Losses), []string{"agent ledger.csv", "agent payroll.csv", "sam ledger.csv", "sam payroll.csv"}; !slices.Equal(got, want) {
		t.Errorf("the plan says that %v end, want %v", got, want)
	}
	var keeps []string
	for _, k := range c.Plan.Keeps {
		keeps = append(keeps, k.Principal.Name+" "+k.Path)
	}
	slices.Sort(keeps)
	if want := []string{"fred ledger.csv", "fred payroll.csv", "hana payroll.csv"}; !slices.Equal(keeps, want) {
		t.Errorf("the plan checks %v, want %v", keeps, want)
	}
	if c.Plan.Identity != "fixer" || len(c.Items) != 1 || c.Items[0].Statement != "remove support in finance" || c.Items[0].Undo != "add support in finance" || c.Plan.CollectedAt == nil {
		t.Errorf("plan: %+v", c.Plan)
	}
	// Nothing has happened at the provider so far.
	w.estateIs(without(company))
	if status, code := both.Do("POST", "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": c.Digest, "note": ""}, nil); status != http.StatusForbidden || code != "own_work" {
		t.Errorf("approving one's own change: %d %s", status, code)
	}
	if status, _ := w.operator.Do("POST", "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": c.Digest, "note": ""}, nil); status != http.StatusForbidden {
		t.Errorf("a change operator could approve: %d", status)
	}
	if status, code := w.approver.Do("POST", "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": "sha256:somethingelse", "note": ""}, nil); status != http.StatusConflict || code != "plan_changed" {
		t.Errorf("approving a plan with another digest: %d %s", status, code)
	}
	if status, code := w.operator.Do("POST", "/api/v1/changes/"+c.ID+"/execute", map[string]any{}, nil); status != http.StatusConflict || code != "wrong_state" {
		t.Errorf("running it without an approval: %d %s", status, code)
	}
	w.approver.Must("POST", "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": c.Digest, "note": "Agreed."}, nil)
	if status, _ := w.approver.Do("POST", "/api/v1/changes/"+c.ID+"/execute", map[string]any{}, nil); status != http.StatusForbidden {
		t.Errorf("an approver could run the change: %d", status)
	}
	w.start(c.ID)
	w.work()
	c = w.expect(c.ID, "verified")
	w.estateIs(without(company, "support in finance"))
	if c.Observed == nil || c.Observed.Ended != 4 || c.Observed.Kept != 3 || c.Observed.GoalState != "none" || len(c.Observed.Lost)+len(c.Observed.StillThere) != 0 || c.ClosedAt == nil || c.StepsDone != 1 {
		t.Errorf("observation: %+v", c.Observed)
	}
	if c.ProposedBy == c.DecidedBy || c.DecidedBy == "" || c.ExecutedBy == "" || c.Items[0].Observed != "confirmed" || len(c.Events) != 6 {
		t.Errorf("history: %+v", c.Events)
	}
	// Taking it back is a change of its own.
	var back changes.Change
	w.analyst.Must("POST", "/api/v1/changes/"+c.ID+"/reverse", map[string]any{"reason": "Support needs the ledger until the audit is over."}, &back)
	if status, code := w.analyst.Do("POST", "/api/v1/changes/"+c.ID+"/reverse", map[string]any{"reason": "again"}, nil); status != http.StatusConflict || code != "wrong_state" {
		t.Errorf("taking it back twice: %d %s", status, code)
	}
	w.work()
	back = w.expect(back.ID, "proposed")
	if back.Kind != changes.RestoreAccess || back.Reverses != c.ID || back.Items[0].Statement != "add support in finance" || back.Plan.Impact.Total != 4 {
		t.Errorf("the reversal does not show what it brings back: %+v", back)
	}
	w.approver.Must("POST", "/api/v1/changes/"+back.ID+"/decision", map[string]any{"approve": true, "digest": back.Digest, "note": ""}, nil)
	w.start(back.ID)
	w.work()
	w.expect(back.ID, "verified")
	w.estateIs(without(company))
	if c = w.get(c.ID); c.State != "reversed" || c.ReversedBy != back.ID {
		t.Errorf("the original is %s", c.State)
	}
	var open api.Page[changes.Change]
	w.analyst.Must("GET", "/api/v1/changes?state=open", nil, &open)
	if len(open.Items) != 0 {
		t.Errorf("still open: %+v", open.Items)
	}
}

// TestEveryInterruptionEndsRight lets the worker die at every single call to
// the provider, and in a second round twice. Whoever takes over must end with
// one removal, no more and no less.
func TestEveryInterruptionEndsRight(t *testing.T) {
	w := newWorld(t, company...)
	want := without(company, "support in finance", "finance on ledger.csv")
	calls := 0
	run := func(die ...int) {
		t.Helper()
		w.fresh(company...)
		id := w.approved(w.proposal(0, "support in finance", "finance on ledger.csv"))
		calls = 0
		estate.SetHook(func(string, string, string) error {
			if calls++; slices.Contains(die, calls) {
				runtime.Goexit()
			}
			return nil
		})
		w.start(id)
		crashes := 0
		for o := w.step(); o != nil; o = w.step() {
			if o.crashed {
				crashes++
				w.takeover()
			} else if o.err != nil {
				t.Fatalf("died at %v: %v", die, o.err)
			}
		}
		due := 0
		for _, d := range die {
			if d <= calls {
				due++ // a takeover can need fewer calls than the second one
			}
		}
		if crashes != due || due == 0 && len(die) > 0 {
			t.Fatalf("%d interruptions instead of %v in %d calls", crashes, die, calls)
		}
		estate.SetHook(nil)
		w.expect(id, "verified")
		w.estateIs(want)
		if got := estate.Effects(); len(got) != 2 {
			t.Fatalf("died at %v: the provider was changed %d times: %v", die, len(got), got)
		}
	}
	run()
	total := calls
	if total < 8 {
		t.Fatalf("only %d calls to interrupt", total)
	}
	for k := 1; k <= total; k++ {
		run(k)
	}
	rng := rand.New(rand.NewPCG(7, 7)) //nolint:gosec // reproducible
	for range 12 {
		a := 1 + rng.IntN(total)
		run(a, a+1+rng.IntN(4))
	}
	t.Logf("%d calls, each interrupted once, and 12 double interruptions", total)
}

func TestLostAnswers(t *testing.T) {
	lost := func(times int, phase string) func(op, ref, at string) error {
		return func(op, _, at string) error {
			if op == "apply" && at == phase && times > 0 {
				times--
				return connector.ErrUncertain
			}
			return nil
		}
	}
	w := newWorld(t, company...)
	for _, x := range []struct {
		name    string
		hook    func(op, ref, phase string) error
		state   string
		effects int
	}{
		{"after the effect", lost(1, "after"), "verified", 1},
		{"before the effect", lost(1, "before"), "verified", 1},
		{"twice before the effect", lost(2, "before"), "verified", 1},
	} {
		t.Run(x.name, func(t *testing.T) {
			w.fresh(company...)
			id := w.approved(w.proposal(0, "support in finance"))
			estate.SetHook(x.hook)
			w.start(id)
			w.work()
			w.expect(id, x.state)
			if got := estate.Effects(); len(got) != x.effects {
				t.Errorf("effects: %v", got)
			}
		})
	}
	t.Run("and the source cannot be asked", func(t *testing.T) {
		w.fresh(company...)
		id := w.approved(w.proposal(0, "support in finance", "finance on ledger.csv"))
		sent := false
		estate.SetHook(func(op, _, phase string) error {
			if op == "apply" && phase == "after" {
				sent = true
				return connector.ErrUncertain
			}
			if sent && op == "inspect" {
				return errors.New("the server is gone")
			}
			return nil
		})
		w.start(id)
		o := w.step()
		if o.state != "queued" {
			t.Fatalf("the job is %s: %v", o.state, o.err)
		}
		c := w.expect(id, "executing")
		if c.Items[0].State != "sent" || c.Progress == nil || c.Progress.NextAt == nil || !strings.Contains(c.Progress.Problem, "the server is gone") {
			t.Errorf("a step without an answer must not look finished: %+v %+v", c.Items[0], c.Progress)
		}
		for o != nil && o.state == "queued" {
			o = w.step()
		}
		c = w.expect(id, "paused")
		if c.Items[0].State != "sent" || c.Items[1].State != "waiting" {
			t.Fatalf("items: %+v", c.Items)
		}
		// The server is back. Giving up now leaves the truth to a fresh look.
		estate.SetHook(nil)
		w.analyst.Must("POST", "/api/v1/changes/"+id+"/cancel", map[string]any{"reason": "We do it by hand."}, nil)
		c = w.expect(id, "partial")
		if c.Items[0].State != "uncertain" || c.Items[1].State != "cancelled" {
			t.Fatalf("items: %+v", c.Items)
		}
		w.work()
		c = w.expect(id, "partial")
		if c.Items[0].State != "done" || c.Observed == nil || c.Observed.Ended == 0 || c.ClosedAt != nil {
			t.Errorf("after looking: %+v %+v", c.Items[0], c.Observed)
		}
		if got := estate.Effects(); len(got) != 1 {
			t.Errorf("effects: %v", got)
		}
	})
}

// TestColleaguesWin lets somebody else work on the same permissions at the
// worst moments.
func TestColleaguesWin(t *testing.T) {
	w := newWorld(t, company...)
	t.Run("an edit after the approval", func(t *testing.T) {
		w.fresh(company...)
		id := w.approved(w.proposal(0, "support in finance"))
		estate.Edit("support in finance") // same names, new options
		w.start(id)
		w.work()
		c := w.expect(id, "failed")
		if c.Items[0].State != "conflict" || c.ClosedAt != nil {
			t.Errorf("%+v", c)
		}
		w.estateIs(without(company))
		w.approver.Must("POST", "/api/v1/changes/"+id+"/close", map[string]any{"reason": "The team changed it on purpose."}, &c)
		if c.ClosedAt == nil || c.State != "failed" {
			t.Errorf("closed: %+v", c)
		}
	})
	t.Run("somebody removed it already", func(t *testing.T) {
		w.fresh(company...)
		id := w.approved(w.proposal(0, "support in finance"))
		estate.Edit("no support in finance")
		w.start(id)
		w.work()
		c := w.expect(id, "verified")
		if c.Items[0].State != "already" {
			t.Errorf("%+v", c.Items)
		}
		// It was not datactl's work, so datactl does not put it back.
		if status, code := w.analyst.Do("POST", "/api/v1/changes/"+id+"/reverse", map[string]any{"reason": "undo"}, nil); status != http.StatusConflict || code != "wrong_state" {
			t.Errorf("reversing somebody else's work: %d %s", status, code)
		}
	})
	t.Run("an edit while the answer was lost", func(t *testing.T) {
		w.fresh(company...)
		id := w.approved(w.proposal(0, "support in finance"))
		estate.SetHook(func(op, _, phase string) error {
			if op == "apply" && phase == "after" {
				estate.SetHook(nil)
				estate.Edit("support in finance") // added again, on purpose
				return connector.ErrUncertain
			}
			return nil
		})
		w.start(id)
		w.work()
		c := w.expect(id, "failed")
		if c.Items[0].State != "conflict" || !slices.Contains(estate.Lines(), "support in finance") {
			t.Errorf("the colleague's work was undone: %+v %v", c.Items, estate.Effects())
		}
	})
	t.Run("added again before the restoration", func(t *testing.T) {
		w.fresh(company...)
		id := w.approved(w.proposal(0, "support in finance"))
		w.start(id)
		w.work()
		w.expect(id, "verified")
		var back changes.Change
		w.analyst.Must("POST", "/api/v1/changes/"+id+"/reverse", map[string]any{"reason": "Support needs it."}, &back)
		w.work()
		back = w.expect(back.ID, "proposed")
		w.approver.Must("POST", "/api/v1/changes/"+back.ID+"/decision", map[string]any{"approve": true, "digest": back.Digest, "note": ""}, nil)
		estate.Edit("support in finance")
		w.start(back.ID)
		w.work()
		if c := w.expect(back.ID, "failed"); c.Items[0].State != "conflict" {
			t.Errorf("%+v", c.Items)
		}
		if c := w.get(id); c.State != "verified" {
			t.Errorf("the original is %s", c.State)
		}
	})
	t.Run("a later removal is the newer decision", func(t *testing.T) {
		w.fresh(company...)
		first := w.approved(w.proposal(0, "support in finance"))
		w.start(first)
		w.work()
		estate.Edit("support in finance")
		w.collect()
		second := w.approved(w.proposal(0, "support in finance"))
		w.start(second)
		w.work()
		w.expect(second, "verified")
		if status, code := w.analyst.Do("POST", "/api/v1/changes/"+first+"/reverse", map[string]any{"reason": "undo"}, nil); status != http.StatusConflict || code != "wrong_state" {
			t.Errorf("an old change overruled a newer one: %d %s", status, code)
		}
	})
}

func TestCanaryPauseAndTheRest(t *testing.T) {
	lines := []string{"leads on plan.csv"}
	var members []string
	for i := range 6 {
		m := fmt.Sprintf("p%d in leads", i)
		lines, members = append(lines, m), append(members, m)
	}
	w := newWorld(t, append(lines, "boss in leads")...)
	id := w.approved(w.proposal(2, members...))
	w.start(id)
	w.work()
	c := w.expect(id, "paused")
	if c.StepsDone != 2 || c.Observed == nil || c.Observed.Ended != 2 || c.Observed.Kept != 5 || len(estate.Effects()) != 2 {
		t.Fatalf("after the canary: %+v %v", c, estate.Effects())
	}
	// The third step meets somebody else's edit. The rest does not run past it
	// by itself.
	estate.Edit("p2 in leads")
	w.start(id)
	w.work()
	c = w.expect(id, "paused")
	if c.Items[2].State != "conflict" || c.Items[3].State != "waiting" || len(estate.Effects()) != 3 {
		t.Fatalf("after a problem: %+v %v", c.Items, estate.Effects())
	}
	// A person looks at it and lets one more step happen before stopping.
	n := 0
	estate.SetHook(func(op, _, phase string) error {
		if op == "apply" && phase == "after" {
			if n++; n == 1 {
				w.operator.Must("POST", "/api/v1/changes/"+id+"/pause", map[string]any{"reason": "Lunch."}, nil)
			}
		}
		return nil
	})
	w.start(id)
	w.work()
	c = w.expect(id, "paused")
	if c.StepsDone != 3 || c.Items[4].State != "waiting" || !strings.Contains(c.Outcome, "Lunch") {
		t.Fatalf("a pause did not stop the next step: %+v", c.Items)
	}
	w.analyst.Must("POST", "/api/v1/changes/"+id+"/cancel", map[string]any{"reason": "The others stay."}, nil)
	w.work()
	c = w.expect(id, "partial")
	if c.Items[5].State != "cancelled" || c.Observed.Ended != 3 || c.Observed.Kept != 4 || c.ClosedAt != nil {
		t.Errorf("after the rest was cancelled: %+v %+v", c.Items, c.Observed)
	}
	w.estateIs(without(append(lines, "boss in leads"), "p0 in leads", "p1 in leads", "p3 in leads"))
	// Taking back a partial change restores what it did and nothing else.
	var back changes.Change
	w.analyst.Must("POST", "/api/v1/changes/"+id+"/reverse", map[string]any{"reason": "All of them stay."}, &back)
	w.work()
	back = w.expect(back.ID, "proposed")
	if back.Steps != 3 {
		t.Errorf("%d steps to take back three", back.Steps)
	}
	w.approver.Must("POST", "/api/v1/changes/"+back.ID+"/decision", map[string]any{"approve": true, "digest": back.Digest, "note": ""}, nil)
	w.start(back.ID)
	w.work()
	w.expect(back.ID, "verified")
	w.estateIs(without(append(lines, "boss in leads")))
}

// TestApprovalIsCheckedWhenItIsUsed changes what an approval rested on.
func TestApprovalIsCheckedWhenItIsUsed(t *testing.T) {
	w := newWorld(t, company...)
	refused := func(id, code, text string) {
		t.Helper()
		var p api.Problem
		status, got := w.operator.Do("POST", "/api/v1/changes/"+id+"/execute", map[string]any{}, &p)
		if status != http.StatusConflict || got != code || !strings.Contains(p.Detail, text) {
			t.Errorf("%d %s %q, want %s with %q", status, got, p.Detail, code, text)
		}
		w.analyst.Must("POST", "/api/v1/changes/"+id+"/cancel", map[string]any{"reason": "next case"}, nil)
	}
	id := w.approved(w.proposal(0, "support in finance"))
	estate.Edit("nina in support")
	w.collect()
	refused(id, "plan_changed", "nina would lose")

	id = w.approved(w.proposal(0, "support in finance"))
	estate.Edit("no nina in support")
	w.collect()
	w.now = func() time.Time { return time.Now().Add(73 * time.Hour) }
	refused(id, "wrong_state", "expired")
	w.now = nil

	id = w.approved(w.proposal(0, "support in finance"))
	var src sources.Source
	w.admin.Must("GET", "/api/v1/sources/"+ids.Format("src", w.source), nil, &src)
	update := map[string]any{"kind": "estate", "name": "Estate", "description": "", "site_id": "", "environment": "production", "settings": map[string]string{"label": "another server", "change_user": "fixer"},
		"secrets": map[string]string{}, "scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": src.Version}
	w.admin.Must("PUT", "/api/v1/sources/"+src.ID, update, nil)
	refused(id, "plan_changed", "settings of the source")

	id = w.approved(w.proposal(0, "support in finance"))
	var people api.Page[struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	}]
	w.admin.Must("GET", "/api/v1/users", nil, &people)
	for _, p := range people.Items {
		if p.Email == "omar@halden.example" {
			w.admin.Must("POST", "/api/v1/users/"+p.ID+"/status", map[string]any{"status": "suspended", "reason": "left the company"}, nil)
		}
	}
	refused(id, "wrong_state", "no longer has an active account")
	if len(estate.Effects()) != 2 {
		t.Errorf("effects: %v", estate.Effects())
	}
}

// TestGoalDecides asks for a removal that would not end the access, and has a
// new way appear while a good one runs.
// Whoever approves an effect that could not be confirmed has to say so, in the
// API as well as in the console, also when the source closed itself only after
// the plan was made. A refusal needs nothing.
func TestAnUnconfirmedEffectIsAcceptedInWords(t *testing.T) {
	w := newWorld(t, company...)
	var c changes.Change
	w.analyst.Must("POST", "/api/v1/changes", w.proposal(0, "support in finance"), &c)
	w.work()
	c = w.expect(c.ID, "proposed")
	if c.Plan.Impact == nil || c.Plan.Impact.Unconfirmed || len(c.Plan.Impact.Losses) == 0 {
		t.Fatalf("the plan says %+v", c.Plan.Impact)
	}
	object, err := ids.Parse("obj", c.Plan.Impact.Losses[0].Object)
	if err != nil {
		t.Fatal(err)
	}
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO access_gaps (tenant_id, id, source_id, target_type, target_id, reason, first_seen_at, last_seen_at)
			SELECT tenant_id, gen_random_uuid(), source_id, 'object', id, 'the source refused', now(), now() FROM objects WHERE id = $1`, object.String())
		return err
	})
	decide := func(body map[string]any) (int, string) {
		body["digest"], body["note"] = c.Digest, ""
		return w.approver.Do("POST", "/api/v1/changes/"+c.ID+"/decision", body, nil)
	}
	if status, code := decide(map[string]any{"approve": true}); status != http.StatusConflict || code != "unconfirmed_impact" {
		t.Fatalf("approved without a word about what is not known: %d %s", status, code)
	}
	w.expect(c.ID, "proposed")
	if status, code := decide(map[string]any{"approve": true, "accept_unconfirmed": true}); status != http.StatusOK {
		t.Fatalf("%d %s", status, code)
	}
	w.expect(c.ID, "approved")
	var said string
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT detail->>'accept_unconfirmed' FROM audit_events WHERE action = 'change.approve' ORDER BY seq DESC LIMIT 1").Scan(&said)
	})
	if said != "true" {
		t.Errorf("the audit trail does not say what was accepted: %q", said)
	}
}

func TestGoalDecides(t *testing.T) {
	w := newWorld(t, append(company, "agent on payroll.csv")...)
	goal := map[string]any{"principal_id": w.id("principals", "prn", "agent"), "object_id": w.id("objects", "obj", "payroll.csv"), "action": "read"}
	body := w.proposal(0, "support in finance")
	body["goal"] = goal
	var p api.Problem
	if status, code := w.analyst.Do("POST", "/api/v1/changes", body, &p); status != http.StatusBadRequest || code != "invalid_request" || !strings.Contains(p.Detail, "another way") {
		t.Fatalf("a change that cannot reach its goal: %d %s %s", status, code, p.Detail)
	}
	body = w.proposal(0, "support in finance", "agent on payroll.csv")
	body["goal"] = goal
	id := w.approved(body)
	w.start(id)
	if o := w.step(); o.kind != changes.JobExecute || o.err != nil {
		t.Fatalf("%+v", o)
	}
	estate.Edit("agent in payroll-readers")
	w.work()
	c := w.expect(id, "unverified")
	if c.Observed.GoalState != "allowed" || len(c.Observed.StillThere) == 0 || c.ClosedAt != nil || !strings.Contains(c.Outcome, "still there") {
		t.Errorf("a goal that was missed: %+v %s", c.Observed, c.Outcome)
	}
}

// TestOutages takes the provider away for longer than anybody waits.
func TestOutages(t *testing.T) {
	w := newWorld(t, company...)
	down := func(string, string, string) error { return errors.New("no route to host") }
	estate.SetHook(down)
	var c changes.Change
	w.analyst.Must("POST", "/api/v1/changes", w.proposal(0, "support in finance"), &c)
	w.work()
	if c = w.expect(c.ID, "failed"); !strings.Contains(c.Outcome, "no route to host") {
		t.Errorf("why the plan failed: %q", c.Outcome)
	}
	estate.SetHook(nil)
	id := w.approved(w.proposal(0, "support in finance"))
	estate.SetHook(down)
	w.start(id)
	w.work()
	if c = w.expect(id, "paused"); c.Items[0].State != "waiting" || !strings.Contains(c.Outcome, "no route to host") {
		t.Errorf("an outage: %+v %q", c.Items, c.Outcome)
	}
	estate.SetHook(func(op, _, _ string) error {
		if op == "connect" {
			return fmt.Errorf("%w: wrong password", connector.ErrDenied)
		}
		return nil
	})
	w.start(id)
	if o := w.step(); o.err != nil {
		t.Errorf("a refused account is not tried ten times: %v", o.err)
	}
	if c = w.expect(id, "paused"); !strings.Contains(c.Outcome, "wrong password") {
		t.Errorf("a refused account: %q", c.Outcome)
	}
	// The change works, and then nobody can look at the result.
	estate.SetHook(func(op, _, _ string) error {
		if op == "access" || op == "open" {
			return errors.New("no route to host")
		}
		return nil
	})
	w.start(id)
	w.work()
	if c = w.expect(id, "unverified"); c.ClosedAt != nil || !strings.Contains(c.Outcome, "could not be observed") || c.Observed != nil {
		t.Errorf("an unobserved change must not look good: %+v", c)
	}
	// A worker that is gone for good leaves a change behind. Housekeeping ends
	// the wait.
	w.fresh(company...)
	id = w.approved(w.proposal(0, "support in finance"))
	w.start(id)
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE jobs SET state = 'dead', error_detail = 'the worker disappeared' WHERE state = 'queued'")
		return err
	})
	if n, err := w.svc.Tidy(context.Background(), w.tenant); err != nil || n != 1 {
		t.Fatalf("tidied %d: %v", n, err)
	}
	if c = w.expect(id, "paused"); !strings.Contains(c.Outcome, "the worker disappeared") {
		t.Errorf("%q", c.Outcome)
	}
	w.now = func() time.Time { return time.Now().Add(80 * time.Hour) }
	if n, err := w.svc.Tidy(context.Background(), w.tenant); err != nil || n != 1 {
		t.Fatalf("tidied %d: %v", n, err)
	}
	if c = w.expect(id, "expired"); c.ClosedAt == nil {
		t.Errorf("%+v", c)
	}
}

func TestOthersSeeNothing(t *testing.T) {
	w := newWorld(t, company...)
	id := w.approved(w.proposal(0, "support in finance"))
	var second sources.Source
	w.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "estate", "name": "Other", "description": "", "site_id": "", "environment": "test", "settings": map[string]string{}, "secrets": map[string]string{},
		"scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &second)
	owner := w.admin.Join("dana@halden.example", apitest.RoleOn("data_owner", second.ID))
	if status, _ := owner.Do("GET", "/api/v1/changes/"+id, nil, nil); status != http.StatusNotFound {
		t.Errorf("a data owner of another source sees the change: %d", status)
	}
	var list api.Page[changes.Change]
	owner.Must("GET", "/api/v1/changes", nil, &list)
	if len(list.Items) != 0 {
		t.Errorf("a data owner of another source lists %d changes", len(list.Items))
	}
	var r changes.Readiness
	w.analyst.Must("GET", "/api/v1/sources/"+ids.Format("src", w.source)+"/change-account", nil, &r)
	if !r.Possible || r.Identity != "fixer" || len(r.Kinds) != 1 {
		t.Errorf("readiness: %+v", r)
	}
	w.analyst.Must("GET", "/api/v1/sources/"+second.ID+"/change-account", nil, &r)
	if r.Possible || r.Problem == "" {
		t.Errorf("a source without an account for changes: %+v", r)
	}
	other := w.NewTenant(t, "other")
	if err := w.DB.ReadTenant(context.Background(), other, func(ctx context.Context, tx db.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT (SELECT count(*) FROM changes) + (SELECT count(*) FROM change_items) + (SELECT count(*) FROM change_events)").Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Errorf("another tenant sees %d rows", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
