package changes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/scan"
)

// Kinds of the jobs behind a change.
const (
	JobPlan    = "change.plan"
	JobExecute = "change.execute"
	JobObserve = "change.observe"
)

// freshEnough is how old the known permissions may be when a plan is made.
const freshEnough = 15 * time.Minute

// Handlers returns the background work of this package by job kind.
func (s *Service) Handlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{JobPlan: s.plan, JobExecute: s.execute, JobObserve: s.observe}
}

type payload struct {
	Change string `json:"change"`
}

type item struct {
	id       ids.UUID
	seq      int
	kind     string
	target   ids.UUID
	ref      string
	before   connector.Target
	state    string
	observed string
	attempts int
	sentAt   *time.Time
	finished *time.Time
	note     string
}

func loadItems(ctx context.Context, tx db.Tx, change ids.UUID) ([]item, error) {
	rows, err := tx.Query(ctx, "SELECT id::text, seq, target_type, target_id::text, ref, before, state, observed, attempts, sent_at, finished_at, note FROM change_items WHERE change_id = $1 ORDER BY seq", change.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []item
	for rows.Next() {
		var it item
		var id, f string
		var before []byte
		if err := rows.Scan(&id, &it.seq, &it.kind, &f, &it.ref, &before, &it.state, &it.observed, &it.attempts, &it.sentAt, &it.finished, &it.note); err != nil {
			return nil, err
		}
		if it.id, err = ids.ParseUUID(id); err != nil {
			return nil, err
		}
		if it.target, err = ids.ParseUUID(f); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(before, &it.before); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// work is a change in the hands of a background worker.
type work struct {
	*row
	j     *jobs.Job
	src   scan.Source
	items []item
	// checked means that the run stopped after the canary once. A person has
	// looked at it, and the rest runs through.
	checked bool
}

func (s *Service) load(ctx context.Context, j *jobs.Job) (*work, error) {
	var p payload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return nil, jobs.Permanent(err)
	}
	id, err := ids.Parse("chg", p.Change)
	if err != nil {
		return nil, jobs.Permanent(err)
	}
	w := &work{j: j}
	err = s.DB.InTenant(ctx, j.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		if w.row, err = s.lockRow(ctx, tx, id); err != nil {
			return err
		}
		if w.items, err = loadItems(ctx, tx, id); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM change_events WHERE change_id = $1 AND event = 'canary')", id.String()).Scan(&w.checked); err != nil {
			return err
		}
		w.src = scan.Source{ID: w.source}
		return scan.LoadSource(ctx, tx, &w.src)
	})
	return w, err
}

// locked runs fn while this worker holds the job and the change, and only when
// the change is still in one of the states.
func (s *Service) locked(ctx context.Context, w *work, states []string, fn func(ctx context.Context, tx db.Tx) error) error {
	return s.DB.InTenant(context.WithoutCancel(ctx), w.j.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := w.j.Hold(ctx, tx); err != nil {
			return err
		}
		r, err := s.lockRow(ctx, tx, w.id)
		if err != nil {
			return err
		}
		if w.row = r; !slices.Contains(states, r.state) {
			return errMoved
		}
		return fn(ctx, tx)
	})
}

// errMoved means that a person paused or withdrew the change meanwhile.
var errMoved = errors.New("changes: the change is no longer in this state")

// hopeless tells whether trying again cannot help, and explains the problem.
func hopeless(err error) (bool, string) {
	switch {
	case errors.Is(err, scan.ErrNoChanger):
		return true, "the source has no account for changes"
	case errors.Is(err, connector.ErrDenied):
		return true, "the provider refused the account for changes: " + plain(err)
	case errors.Is(err, connector.ErrImpossible):
		return true, plain(err)
	case jobs.IsPermanent(err), errors.Is(err, ErrGone), errors.Is(err, ErrState), errors.Is(err, ErrStale), errors.Is(err, ErrInvalid):
		return true, plain(err)
	}
	return false, plain(err)
}

// plain returns the text of an error without the name of its kind.
func plain(err error) string {
	text := err.Error()
	for _, e := range []error{connector.ErrConflict, connector.ErrDenied, connector.ErrImpossible, ErrGone, ErrState, ErrStale, ErrInvalid} {
		if !errors.Is(err, e) {
			continue
		}
		if rest, ok := strings.CutPrefix(text, e.Error()+": "); ok {
			return clip(rest, 400)
		}
		_, short, _ := strings.Cut(e.Error(), ": ")
		if text == e.Error() {
			return short
		}
	}
	return clip(text, 400)
}

func retry(text string) error {
	return &jobs.Coded{Code: "provider_unavailable", Text: clip(text, 300)}
}

// plan reads the live state of every permission and works out the effect. The
// result is what another person decides about.
func (s *Service) plan(ctx context.Context, j *jobs.Job) (any, error) {
	w, err := s.load(ctx, j)
	if err != nil {
		return nil, err
	}
	if w.state != "planning" {
		return nil, nil
	}
	plan, err := s.draft(ctx, w)
	if err == nil {
		err = s.locked(ctx, w, []string{"planning"}, func(ctx context.Context, tx db.Tx) error {
			if err := s.simulate(ctx, tx, w, plan); err != nil {
				return err
			}
			digest, err := digestOf(plan)
			if err != nil {
				return err
			}
			doc, err := json.Marshal(plan)
			if err != nil {
				return err
			}
			for i, it := range w.items {
				before, err := json.Marshal(plan.Items[i].Before)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, "UPDATE change_items SET before = $1 WHERE id = $2", before, it.id.String()); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, "UPDATE changes SET state = 'proposed', plan = $1, plan_digest = $2 WHERE id = $3", doc, digest, w.id.String()); err != nil {
				return err
			}
			return event(ctx, tx, j.Tenant, w.id, ids.Nil, "planned", "")
		})
	}
	if err == nil || errors.Is(err, errMoved) || errors.Is(err, jobs.ErrLeaseLost) {
		return nil, err2nil(err)
	}
	final, text := hopeless(err)
	if !final && !j.Last() {
		return nil, retry(text)
	}
	return nil, err2nil(s.locked(ctx, w, []string{"planning"}, func(ctx context.Context, tx db.Tx) error {
		return s.stop(ctx, tx, j.Tenant, w.row, "failed", "The plan could not be made: "+text+".", ids.Nil)
	}))
}

// err2nil drops the news that a person was faster.
func err2nil(err error) error {
	if errors.Is(err, errMoved) {
		return nil
	}
	return err
}

// draft asks the provider.
func (s *Service) draft(ctx context.Context, w *work) (*Plan, error) {
	plan := w.plan
	var err error
	if plan.Settings, err = digestOf(w.src.Settings); err != nil {
		return nil, err
	}
	// The effect is worked out from known permissions. Old ones would show the
	// approver a world that is gone.
	var age *float64
	if err := s.DB.ReadTenant(ctx, w.j.Tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT extract(epoch FROM clock_timestamp() - access_at)::float8 FROM sources WHERE id = $1", w.source.String()).Scan(&age)
	}); err != nil {
		return nil, err
	}
	if age == nil || *age > freshEnough.Seconds() {
		if _, err := s.Exec.CollectAccess(ctx, w.j.Tenant, w.source); err != nil {
			return nil, fmt.Errorf("the permissions of the source cannot be read: %w", err)
		}
	}
	c, err := s.Exec.ConnectChanger(ctx, w.j.Tenant, w.src)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	if plan.Identity, err = c.Identity(ctx); err != nil {
		return nil, err
	}
	plan.Items = nil
	for _, it := range w.items {
		now, err := c.Inspect(ctx, it.ref)
		if err != nil {
			return nil, err
		}
		x := PlanItem{Type: it.kind, ID: fact{kind: it.kind, id: it.target}.publicID(), Text: now.Text, Statement: now.Statement, Undo: now.Undo, Before: now}
		if w.kind == RestoreAccess {
			if !now.Applied {
				return nil, fmt.Errorf("%w: the %s exists again", ErrState, now.Text)
			}
			x.Statement, x.Undo, x.Before = it.before.Undo, it.before.Statement, it.before
		} else if now.Applied {
			return nil, fmt.Errorf("%w: the %s does not exist any more", ErrGone, now.Text)
		}
		// A connector that cannot take a step back says so, and the plan
		// does not promise it.
		if why := x.Before.Detail[connector.NoWayBack]; why != "" && !strings.Contains(plan.Recovery, why) {
			plan.Recovery = "Not every step of this plan can be taken back. " + why
		}
		plan.Items = append(plan.Items, x)
	}
	return &plan, nil
}

// simulate fills in what the change ends and who must keep access.
func (s *Service) simulate(ctx context.Context, tx db.Tx, w *work, plan *Plan) error {
	var err error
	if plan.SimulatedAt, err = s.Exec.Clock(ctx, tx); err != nil {
		return err
	}
	if w.kind == RestoreAccess {
		return nil // it brings back what the original plan lists
	}
	facts := make([]fact, len(w.items))
	for i, it := range w.items {
		facts[i] = fact{kind: it.kind, id: it.target}
		var ended bool
		if err := tx.QueryRow(ctx, "SELECT ended_at IS NOT NULL FROM "+factTable(it.kind)+" WHERE id = $1", it.target.String()).Scan(&ended); err != nil {
			return err
		}
		if ended {
			return fmt.Errorf("%w: the %s was changed since it was last read. Look at it again", ErrGone, plan.Items[i].Text)
		}
	}
	g, err := access.LoadGraph(ctx, tx, w.source, time.Time{})
	if err != nil {
		return err
	}
	if g.Complete {
		at := g.CollectedAt
		plan.CollectedAt = &at
	}
	if plan.Impact, err = access.ImpactOf(ctx, tx, g, plan.action(), removal(facts)); err != nil {
		return err
	}
	losing := map[string]bool{}
	var objects []ids.UUID
	for _, l := range plan.Impact.Losses {
		losing[l.Principal.ID+l.Object] = true
		o, err := ids.Parse("obj", l.Object)
		if err != nil {
			return err
		}
		if !slices.Contains(objects, o) && len(objects) < keepObjects {
			objects = append(objects, o)
		}
	}
	evs, err := access.Evaluators(ctx, tx, g, objects, plan.action(), time.Time{})
	if err != nil {
		return err
	}
	plan.Keeps = []Keeper{}
	for _, o := range objects {
		ev := evs[o]
		if ev == nil {
			continue
		}
		object, n := ids.Format("obj", o), 0
		for _, a := range ev.All() {
			b := access.Describe(a.Principal)
			if losing[b.ID+object] || a.State != access.Allowed && a.State != access.Limited || n == keepReaders {
				continue
			}
			n++
			plan.Keeps = append(plan.Keeps, Keeper{Principal: b, Object: object, Path: ev.Path(), State: a.State})
		}
	}
	if plan.Goal != nil {
		return checkGoal(ctx, tx, *plan.Goal, removal(facts))
	}
	return nil
}

// execute carries out an approved change. It can be interrupted at any point:
// before a permission is touched, that is written down, and whoever continues
// looks at the provider first.
func (s *Service) execute(ctx context.Context, j *jobs.Job) (any, error) {
	w, err := s.load(ctx, j)
	if err != nil {
		return nil, err
	}
	if w.state != "executing" {
		return nil, nil // paused, or finished by an earlier attempt
	}
	err = s.run(ctx, w)
	if err == nil {
		return s.finish(ctx, w)
	}
	if errors.Is(err, errMoved) || errors.Is(err, jobs.ErrLeaseLost) {
		return nil, err2nil(err)
	}
	final, text := hopeless(err)
	if !final && !j.Last() {
		return nil, retry(text)
	}
	// The approval is still good. Whoever repairs the problem continues.
	return nil, err2nil(s.pause(ctx, w, "paused", "Paused, because "+text+"."))
}

func (s *Service) pause(ctx context.Context, w *work, name, text string) error {
	return s.locked(ctx, w, []string{"executing"}, func(ctx context.Context, tx db.Tx) error {
		return s.halt(ctx, tx, w.j.Tenant, w.row, name, text)
	})
}

// halt pauses a change. The approval stays, so a person can continue it.
func (s *Service) halt(ctx context.Context, tx db.Tx, tenant ids.UUID, r *row, name, text string) error {
	if _, err := tx.Exec(ctx, "UPDATE changes SET state = 'paused', outcome = $1 WHERE id = $2", text, r.id.String()); err != nil {
		return err
	}
	if err := event(ctx, tx, tenant, r.id, ids.Nil, name, text); err != nil {
		return err
	}
	if name == "canary" {
		if err := s.observeLater(ctx, tx, tenant, r); err != nil {
			return err
		}
	}
	return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "change.pause", Outcome: audit.Success, Reason: name, Target: target(r.id)})
}

// run works through the open steps until one of them fails, the canary is done
// or nothing is left.
func (s *Service) run(ctx context.Context, w *work) error {
	if err := s.locked(ctx, w, []string{"executing"}, func(ctx context.Context, tx db.Tx) error { return s.stillApproved(ctx, tx, w.row) }); err != nil {
		return err
	}
	c, err := s.Exec.ConnectChanger(ctx, w.j.Tenant, w.src)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	me, err := c.Identity(ctx)
	if err != nil {
		return err
	}
	if me != w.plan.Identity {
		return fmt.Errorf("%w: it names the account %s, and the change would be made by %s", ErrStale, w.plan.Identity, me)
	}
	settled := 0
	for _, it := range w.items {
		if it.state != "waiting" && it.state != "sent" {
			settled++
		}
	}
	for i := range w.items {
		it := &w.items[i]
		if it.state != "waiting" && it.state != "sent" {
			continue
		}
		if w.plan.Canary > 0 && settled == w.plan.Canary && it.state == "waiting" && !w.checked {
			return nil
		}
		if err := s.carryOut(ctx, w, c, it); err != nil {
			return err // its outcome is open; it keeps its state
		}
		settled++
		if it.state != "done" && it.state != "already" {
			return nil // later steps may rest on this one
		}
	}
	return nil
}

// carryOut brings one step to an end. An error means that its outcome is still
// open.
func (s *Service) carryOut(ctx context.Context, w *work, c connector.Changer, it *item) error {
	restore := w.kind == RestoreAccess
	for try := 0; ; try++ {
		if it.state == "sent" {
			// This was sent before and nobody heard back. Look first.
			now, err := c.Inspect(ctx, it.ref)
			switch {
			case errors.Is(err, connector.ErrConflict):
				return s.settle(ctx, w, it, "conflict", "The answer of the provider was lost, and the object has changed since. Nothing more was sent.")
			case err != nil:
				return fmt.Errorf("the provider cannot be asked whether the last step happened: %w", err)
			case now.Applied != restore:
				return s.settle(ctx, w, it, "done", "The answer of the provider was lost. A look at the source shows that the change happened.")
			case restore || now.Version == it.before.Version:
				// It did not happen, and nobody touched it. Sending it again is safe.
			default:
				return s.settle(ctx, w, it, "conflict", "The answer of the provider was lost, and the permission has changed since. Nothing more was sent.")
			}
		}
		if try == 3 {
			return errors.New("the provider did not answer three times")
		}
		if err := s.mark(ctx, w, it); err != nil {
			return err
		}
		var err error
		if restore {
			err = c.Revert(ctx, it.ref, it.before)
		} else {
			err = c.Apply(ctx, it.ref, it.before)
		}
		switch {
		case err == nil:
			return s.settle(ctx, w, it, "done", "")
		case errors.Is(err, connector.ErrUncertain):
			continue // look at the source and decide
		case errors.Is(err, connector.ErrConflict):
			if now, ierr := c.Inspect(ctx, it.ref); ierr == nil && !restore && now.Applied {
				return s.settle(ctx, w, it, "already", "Somebody else removed this permission before the change ran.")
			}
			return s.settle(ctx, w, it, "conflict", "Nothing was changed, because "+plain(err)+".")
		case errors.Is(err, connector.ErrDenied):
			return s.settle(ctx, w, it, "refused", "The provider refused: "+plain(err)+".")
		case errors.Is(err, connector.ErrImpossible):
			return s.settle(ctx, w, it, "failed", "The provider cannot do this: "+plain(err)+".")
		}
		// An outage. The step stays open, and the next attempt looks first.
		return err
	}
}

// mark writes down that a step is about to be sent.
func (s *Service) mark(ctx context.Context, w *work, it *item) error {
	err := s.locked(ctx, w, []string{"executing"}, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE change_items SET state = 'sent', attempts = attempts + 1, sent_at = COALESCE(sent_at, $1) WHERE id = $2", s.now(), it.id.String())
		return err
	})
	if err == nil {
		it.state = "sent"
	}
	return err
}

func (s *Service) settle(ctx context.Context, w *work, it *item, state, note string) error {
	at := s.now()
	err := s.DB.InTenant(context.WithoutCancel(ctx), w.j.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := w.j.Hold(ctx, tx); err != nil {
			return err // whoever took over looks at the provider and decides
		}
		_, err := tx.Exec(ctx, "UPDATE change_items SET state = $1, note = $2, finished_at = $3 WHERE id = $4", state, note, at, it.id.String())
		return err
	})
	if err == nil {
		it.state, it.note, it.finished = state, note, &at
	}
	return err
}

// finish decides what the change is now that this run has ended.
func (s *Service) finish(ctx context.Context, w *work) (any, error) {
	n := map[string]int{}
	note := ""
	for _, it := range w.items {
		n[it.state]++
		if note == "" && !slices.Contains([]string{"done", "already", "waiting"}, it.state) {
			note = capital(w.plan.Items[it.seq-1].Text) + ": " + it.note
		}
	}
	good, total := n["done"]+n["already"], len(w.items)
	result := map[string]any{"steps": n}
	if n["waiting"] > 0 {
		if note != "" {
			return result, err2nil(s.pause(ctx, w, "paused", fmt.Sprintf("Paused, because a step was not possible. %s %d steps have not started.", note, n["waiting"])))
		}
		text := fmt.Sprintf("Paused after the first %d of %d steps as planned. Look at their effect, then continue or cancel the rest.", good, total)
		return result, err2nil(s.pause(ctx, w, "canary", text))
	}
	state, text := "applied", "The provider confirmed every step. The effect is being checked."
	switch {
	case good == total:
	case good > 0:
		state, text = "partial", fmt.Sprintf("%d of %d steps were done. %s", good, total, note)
	default:
		state, text = "failed", "Nothing was changed. "+note
	}
	return result, err2nil(s.locked(ctx, w, []string{"executing", "paused"}, func(ctx context.Context, tx db.Tx) error {
		return s.close(ctx, tx, w.j.Tenant, w.row, state, text, ids.Nil)
	}))
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// observe looks at the source again with the identity that scans and compares
// what it finds with what the change should have done.
func (s *Service) observe(ctx context.Context, j *jobs.Job) (any, error) {
	w, err := s.load(ctx, j)
	if err != nil {
		return nil, err
	}
	states := []string{"applied", "partial", "paused"}
	if !slices.Contains(states, w.state) {
		return nil, nil
	}
	at, err := s.Exec.CollectAccess(ctx, j.Tenant, w.source)
	if err != nil {
		if _, text := hopeless(err); !j.Last() {
			return nil, retry(text)
		}
		return nil, err2nil(s.locked(ctx, w, []string{"applied"}, func(ctx context.Context, tx db.Tx) error {
			return s.observed(ctx, tx, j.Tenant, w.row, "unverified", "The change was made. Its effect could not be observed, because the source could not be read: "+clip(plain(err), 200)+".", nil)
		}))
	}
	return nil, err2nil(s.locked(ctx, w, states, func(ctx context.Context, tx db.Tx) error {
		if w.items, err = loadItems(ctx, tx, w.id); err != nil {
			return err
		}
		o, text, ok, err := s.compare(ctx, tx, w, at)
		if err != nil {
			return err
		}
		state := w.state
		if state == "applied" {
			if state = "verified"; !ok {
				state = "unverified"
			}
		}
		return s.observed(ctx, tx, j.Tenant, w.row, state, text, o)
	}))
}

// observed stores what a look at the source showed.
func (s *Service) observed(ctx context.Context, tx db.Tx, tenant ids.UUID, r *row, state, text string, o *Observation) error {
	var doc []byte
	if o != nil {
		var err error
		if doc, err = json.Marshal(o); err != nil {
			return err
		}
	}
	at := s.now()
	var closed *time.Time
	if state == "verified" {
		closed = &at
	}
	if _, err := tx.Exec(ctx, "UPDATE changes SET state = $1, outcome = $2, observed = $3, verified_at = $4, closed_at = COALESCE(closed_at, $5) WHERE id = $6", state, text, doc, at, closed, r.id.String()); err != nil {
		return err
	}
	name := state
	if state == r.state {
		name = "observed" // a change that is not finished stays what it is
	}
	if err := event(ctx, tx, tenant, r.id, ids.Nil, name, text); err != nil {
		return err
	}
	if state == "verified" && !r.reverses.IsNil() {
		if _, err := tx.Exec(ctx, "UPDATE changes SET state = 'reversed', closed_at = $1, outcome = 'It was taken back.' WHERE id = $2", at, r.reverses.String()); err != nil {
			return err
		}
		if err := event(ctx, tx, tenant, r.reverses, ids.Nil, "reversed", "Taken back by "+ids.Format("chg", r.id)+"."); err != nil {
			return err
		}
	}
	if err := s.ended(ctx, tx, tenant, r.source); err != nil {
		return err
	}
	outcome := audit.Success
	if state != "verified" && name != "observed" {
		outcome = audit.Failed
	}
	return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "change." + name, Outcome: outcome, Reason: state, Target: target(r.id)})
}

// compare puts three things side by side: what the permissions at planning
// time say without the steps that were done, what the approver was shown, and
// what the source shows now.
func (s *Service) compare(ctx context.Context, tx db.Tx, w *work, at time.Time) (*Observation, string, bool, error) {
	o := &Observation{At: at, StillThere: []string{}, Lost: []string{}}
	done, err := s.checkItems(ctx, tx, w, o)
	if err != nil {
		return nil, "", false, err
	}
	complete := true
	for _, it := range w.items {
		complete = complete && (it.state == "done" || it.state == "already")
	}
	action := w.plan.action()
	graph, err := access.LoadGraph(ctx, tx, w.source, time.Time{})
	if err != nil {
		return nil, "", false, err
	}
	goalMet := true
	if g := w.plan.Goal; g != nil {
		object, err := ids.Parse("obj", g.Object)
		if err != nil {
			return nil, "", false, err
		}
		who, err := ids.Parse("prn", g.Principal)
		if err != nil {
			return nil, "", false, err
		}
		evs, err := access.Evaluators(ctx, tx, graph, []ids.UUID{object}, action, time.Time{})
		if err != nil {
			return nil, "", false, err
		}
		o.GoalState = string(access.None)
		if ev := evs[object]; ev != nil {
			o.GoalState = string(ev.StateOf(who))
			if _, unread := ev.Unconfirmed(); unread {
				o.GoalState = ""
				o.Unconfirmed = append(o.Unconfirmed, "The access that this change was meant to end")
			} else if w.kind == RemoveAccess && complete && reachable(ev.StateOf(who)) {
				goalMet = false
				o.StillThere = append(o.StillThere, "The access that this change was meant to end: it "+ev.Way(who))
			}
		}
	}
	if w.kind == RestoreAccess {
		switch {
		case len(o.Lost) > 0:
			return o, "The change was made, and a permission that should be back is not there.", false, nil
		case !complete:
			return o, "Only some of the permissions were put back.", false, nil
		case len(o.Unconfirmed) > 0:
			return o, unconfirmedOutcome(o), false, nil
		}
		return o, "A fresh look at the source confirms that the permissions are back.", true, nil
	}
	if err := s.comparePeople(ctx, tx, w, graph, done, o); err != nil {
		return nil, "", false, err
	}
	switch {
	case !goalMet:
		return o, "The steps were done, and the access they were meant to end is still there. Another way to the data exists.", false, nil
	case len(o.StillThere) > 0:
		return o, fmt.Sprintf("The steps were done, and %d accesses that should have ended are still there.", len(o.StillThere)), false, nil
	case len(o.Lost) > 0:
		return o, fmt.Sprintf("The steps were done. %d accesses that should have remained are gone, by this change or by another one at the same time.", len(o.Lost)), false, nil
	case !complete:
		return o, "Only some of the steps were done. What was done has the expected effect.", false, nil
	case len(o.Unconfirmed) > 0:
		return o, unconfirmedOutcome(o), false, nil
	}
	return o, fmt.Sprintf("A fresh look at the source confirms the effect: %d accesses ended, and %d others were checked and remain.", o.Ended, o.Kept), true, nil
}

func unconfirmedOutcome(o *Observation) string {
	return fmt.Sprintf("The steps were done. Their effect could not be confirmed: the source did not let datactl read %d of the places concerned again.", len(o.Unconfirmed))
}

// checkItems looks for each permission itself and settles steps whose outcome
// was not known. It returns what this change really removed.
func (s *Service) checkItems(ctx context.Context, tx db.Tx, w *work, o *Observation) (access.Removal, error) {
	var done access.Removal
	for i := range w.items {
		it := &w.items[i]
		if it.state != "done" && it.state != "already" && it.state != "uncertain" {
			continue
		}
		var exists, seen bool
		if err := tx.QueryRow(ctx, "SELECT count(*) > 0, COALESCE(bool_or(last_seen_at >= $3), false) FROM "+factTable(it.kind)+" WHERE source_id = $1 AND change_ref = $2 AND ended_at IS NULL", w.source.String(), it.ref, o.At).Scan(&exists, &seen); err != nil {
			return done, err
		}
		// A permission that is still on record and that the look did not see is
		// kept because it could not be read. It says nothing about the step.
		if exists && !seen {
			it.observed = ""
			if it.state == "uncertain" {
				it.note = "Whether it happened could not be looked at."
			}
			if _, err := tx.Exec(ctx, "UPDATE change_items SET note = $1, observed = '' WHERE id = $2", it.note, it.id.String()); err != nil {
				return done, err
			}
			o.Unconfirmed = append(o.Unconfirmed, capital(w.plan.Items[it.seq-1].Text))
			continue
		}
		as := exists == (w.kind == RestoreAccess)
		it.observed = "contradicted"
		if as {
			it.observed = "confirmed"
		}
		if it.state == "uncertain" {
			it.state, it.note = "failed", "A later look at the source shows that it did not happen."
			if as {
				it.state, it.note = "done", "A later look at the source shows that it happened."
			}
			it.observed = "confirmed"
		}
		if _, err := tx.Exec(ctx, "UPDATE change_items SET state = $1, note = $2, observed = $3 WHERE id = $4", it.state, it.note, it.observed, it.id.String()); err != nil {
			return done, err
		}
		if it.state == "failed" {
			continue
		}
		switch text := capital(w.plan.Items[it.seq-1].Text); {
		case it.observed == "contradicted" && w.kind == RemoveAccess:
			o.StillThere = append(o.StillThere, text+" exists again")
		case it.observed == "contradicted":
			o.Lost = append(o.Lost, text+" is not there")
		}
		if it.kind == "membership" {
			done.Memberships = append(done.Memberships, it.target)
		} else {
			done.Grants = append(done.Grants, it.target)
		}
	}
	return done, nil
}

// comparePeople evaluates the accesses that the plan names, once as they
// should be and once as they are.
func (s *Service) comparePeople(ctx context.Context, tx db.Tx, w *work, now *access.Graph, done access.Removal, o *Observation) error {
	type pair struct {
		who        ids.UUID
		object     ids.UUID
		name, path string
	}
	var pairs []pair
	var objects []ids.UUID
	add := func(who access.PrincipalBrief, object, path string) error {
		p, err := ids.Parse("prn", who.ID)
		if err != nil {
			return err
		}
		x, err := ids.Parse("obj", object)
		if err != nil {
			return err
		}
		pairs = append(pairs, pair{p, x, who.Name, path})
		if !slices.Contains(objects, x) {
			objects = append(objects, x)
		}
		return nil
	}
	if w.plan.Impact != nil {
		for _, l := range w.plan.Impact.Losses {
			if err := add(l.Principal, l.Object, l.Path); err != nil {
				return err
			}
		}
	}
	for _, k := range w.plan.Keeps {
		if err := add(k.Principal, k.Object, k.Path); err != nil {
			return err
		}
	}
	then, err := access.LoadGraph(ctx, tx, w.source, w.plan.SimulatedAt)
	if err != nil {
		return err
	}
	action := w.plan.action()
	was, err := access.Evaluators(ctx, tx, then, objects, action, w.plan.SimulatedAt)
	if err != nil {
		return err
	}
	is, err := access.Evaluators(ctx, tx, now, objects, action, time.Time{})
	if err != nil {
		return err
	}
	without := then.Without(done.Memberships...)
	for id, ev := range was {
		was[id] = ev.WithoutGrants(done.Grants...).WithGraph(without)
	}
	for _, p := range pairs {
		if was[p.object] == nil || is[p.object] == nil {
			continue // the object itself is gone, which says nothing about this change
		}
		if _, unread := is[p.object].Unconfirmed(); unread {
			o.Unconfirmed = append(o.Unconfirmed, p.name+" on "+p.path)
			continue
		}
		want, got := reachable(was[p.object].StateOf(p.who)), reachable(is[p.object].StateOf(p.who))
		switch {
		case want && got:
			o.Kept++
		case !want && !got:
			o.Ended++
		case got:
			o.StillThere = append(o.StillThere, p.name+" on "+p.path+": it "+is[p.object].Way(p.who))
		default:
			o.Lost = append(o.Lost, p.name+" on "+p.path)
		}
	}
	const most = 100
	slices.Sort(o.Lost)
	if len(o.Lost) > most {
		o.Lost = append(o.Lost[:most], fmt.Sprintf("and %d more", len(o.Lost)-most))
	}
	if len(o.StillThere) > most {
		o.StillThere = append(o.StillThere[:most], fmt.Sprintf("and %d more", len(o.StillThere)-most))
	}
	return nil
}
