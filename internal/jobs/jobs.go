// Package jobs runs background work from the PostgreSQL queue. A job is leased
// for a limited time with a fencing token. The holder renews the lease while it
// works; results from a holder whose lease was taken over are discarded.
package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Job is one leased unit of work.
type Job struct {
	Tenant  ids.UUID
	ID      ids.UUID
	Kind    string
	Payload json.RawMessage
	Attempt int
	Max     int
	Fence   int64
	Site    ids.UUID
}

// Last reports whether a failure of this attempt is final.
func (j *Job) Last() bool { return j.Attempt >= j.Max }

// ErrLeaseLost means that another worker has taken the job over.
var ErrLeaseLost = errors.New("jobs: another worker has taken this job over")

// Hold proves inside the caller's transaction that this worker still owns the
// job and keeps it so until the transaction ends. A handler whose steps must
// not be written twice calls it before it writes one down.
func (j *Job) Hold(ctx context.Context, tx db.Tx) error {
	var one int
	err := tx.QueryRow(ctx, "SELECT 1 FROM jobs WHERE id = $1 AND fence = $2 AND state = 'leased' FOR NO KEY UPDATE", j.ID.String(), j.Fence).Scan(&one)
	if db.IsNoRows(err) {
		return ErrLeaseLost
	}
	return err
}

// Spec describes work to enqueue.
type Spec struct {
	Kind        string
	Queue       string
	Site        ids.UUID
	Payload     any
	DedupeKey   string // at most one queued or running job per kind and key
	RunAt       time.Time
	Priority    int // lower runs first; 100 when zero
	MaxAttempts int
}

// Enqueue adds a job inside the caller's transaction. It returns false when a
// job with the same dedupe key is already waiting or running.
func Enqueue(ctx context.Context, tx db.Tx, tenant ids.UUID, s Spec) (ids.UUID, bool, error) {
	payload, err := json.Marshal(s.Payload)
	if err != nil {
		return ids.Nil, false, err
	}
	if s.Payload == nil {
		payload = []byte("{}")
	}
	if s.Queue == "" {
		s.Queue = "default"
	}
	if s.Priority == 0 {
		s.Priority = 100
	}
	if s.MaxAttempts == 0 {
		s.MaxAttempts = 5
	}
	var site, dedupe *string
	if !s.Site.IsNil() {
		t := s.Site.String()
		site = &t
	}
	if s.DedupeKey != "" {
		dedupe = &s.DedupeKey
	}
	var runAt *time.Time
	if !s.RunAt.IsZero() {
		runAt = &s.RunAt
	}
	id := ids.New()
	tag, err := tx.Exec(ctx, `INSERT INTO jobs (tenant_id, id, kind, queue, site_id, priority, payload, dedupe_key, run_at, max_attempts)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,COALESCE($9, now()),$10)
		ON CONFLICT (tenant_id, kind, dedupe_key) WHERE dedupe_key IS NOT NULL AND state IN ('queued','leased') DO NOTHING`,
		tenant.String(), id.String(), s.Kind, s.Queue, site, s.Priority, payload, dedupe, runAt, s.MaxAttempts)
	if err != nil {
		return ids.Nil, false, fmt.Errorf("enqueue %s: %w", s.Kind, err)
	}
	return id, tag.RowsAffected() == 1, nil
}

// Handler does the work. It must be safe to run again after a crash at any
// point. Return Permanent(err) when a retry cannot help.
type Handler func(ctx context.Context, j *Job) (result any, err error)

type permanent struct{ err error }

func (p permanent) Error() string { return p.err.Error() }
func (p permanent) Unwrap() error { return p.err }

// Permanent marks an error that a retry cannot fix.
func Permanent(err error) error { return permanent{err} }

// IsPermanent reports whether an error was marked as one a retry cannot fix.
func IsPermanent(err error) bool {
	var p permanent
	return errors.As(err, &p)
}

// Coded is an error with a stable code for the job record. Its text must be
// safe to store.
type Coded struct {
	Code string
	Text string
}

func (c *Coded) Error() string { return c.Text }

// Runner executes jobs.
type Runner struct {
	db       *db.DB
	log      *slog.Logger
	owner    string
	queues   []string
	site     ids.UUID
	lease    time.Duration
	poll     time.Duration
	slots    int
	handlers map[string]Handler
	running  sync.WaitGroup
	onDead   func(ctx context.Context, tx db.Tx, j *Job, code, detail string) error
	only     func() []string
}

// Options configure a runner.
type Options struct {
	Owner       string // identifies this process in the queue
	Queues      []string
	Site        ids.UUID
	Concurrency int
	Lease       time.Duration
	Poll        time.Duration
	// OnDead runs in the transaction that gives up on a job, for example to
	// open a case.
	OnDead func(ctx context.Context, tx db.Tx, j *Job, code, detail string) error
	// Only limits the queues for a time. It is asked before every claim; nil
	// means all of them.
	Only func() []string
}

// NewRunner builds a runner.
func NewRunner(d *db.DB, log *slog.Logger, opt Options) *Runner {
	if len(opt.Queues) == 0 {
		opt.Queues = []string{"default"}
	}
	if opt.Concurrency <= 0 {
		opt.Concurrency = 4
	}
	if opt.Lease <= 0 {
		opt.Lease = time.Minute
	}
	if opt.Poll <= 0 {
		opt.Poll = time.Second
	}
	return &Runner{db: d, log: log, owner: opt.Owner, queues: opt.Queues, site: opt.Site, lease: opt.Lease, poll: opt.Poll,
		slots: opt.Concurrency, handlers: map[string]Handler{}, onDead: opt.OnDead, only: opt.Only}
}

// Handle registers the handler for a kind before Run.
func (r *Runner) Handle(kind string, h Handler) { r.handlers[kind] = h }

// Run claims and executes jobs until ctx ends, then waits for running jobs to
// stop. Jobs that do not stop keep their lease and are retried elsewhere.
func (r *Runner) Run(ctx context.Context) {
	free := make(chan struct{}, r.slots)
	for range r.slots {
		free <- struct{}{}
	}
	tick := time.NewTicker(r.poll)
	defer tick.Stop()
	defer r.running.Wait()
	for {
		n := 0
	acquire:
		for n < r.slots {
			select {
			case <-free:
				n++
			default:
				break acquire
			}
		}
		if n > 0 {
			jobs, err := r.claim(ctx, n)
			if err != nil && ctx.Err() == nil {
				r.log.WarnContext(ctx, "job claim failed", "error", err)
			}
			for _, j := range jobs {
				r.running.Add(1)
				go func() {
					defer r.running.Done()
					defer func() { free <- struct{}{} }()
					r.execute(ctx, j)
				}()
			}
			for range n - len(jobs) {
				free <- struct{}{}
			}
			if len(jobs) == n && n > 0 {
				continue // more may be waiting
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (r *Runner) claim(ctx context.Context, n int) ([]*Job, error) {
	type ref struct {
		tenant, id ids.UUID
		fence      int64
	}
	var refs []ref
	var site *string
	if !r.site.IsNil() {
		s := r.site.String()
		site = &s
	}
	queues := r.queues
	if r.only != nil {
		if q := r.only(); q != nil {
			queues = q
		}
	}
	err := r.db.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		refs = nil
		rows, err := tx.Query(ctx, "SELECT tenant_id::text, job_id::text, fence FROM datactl.jobs_claim($1, $2, $3, $4, $5)", r.owner, queues, site, n, r.lease)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t, i string
			var x ref
			if err := rows.Scan(&t, &i, &x.fence); err != nil {
				return err
			}
			if x.tenant, err = ids.ParseUUID(t); err != nil {
				return err
			}
			if x.id, err = ids.ParseUUID(i); err != nil {
				return err
			}
			refs = append(refs, x)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	var out []*Job
	for _, x := range refs {
		j := &Job{Tenant: x.tenant, ID: x.id, Fence: x.fence}
		err := r.db.ReadTenant(ctx, x.tenant, func(ctx context.Context, tx db.Tx) error {
			var site *string
			if err := tx.QueryRow(ctx, "SELECT kind, payload, attempts, max_attempts, site_id::text FROM jobs WHERE id = $1", x.id.String()).
				Scan(&j.Kind, &j.Payload, &j.Attempt, &j.Max, &site); err != nil {
				return err
			}
			if site != nil {
				s, err := ids.ParseUUID(*site)
				j.Site = s
				return err
			}
			return nil
		})
		if err != nil {
			r.log.ErrorContext(ctx, "leased job could not be read; its lease will expire", "job", ids.Format("job", x.id), "error", err)
			continue
		}
		out = append(out, j)
	}
	return out, nil
}

func (r *Runner) execute(ctx context.Context, j *Job) {
	log := r.log.With("job", ids.Format("job", j.ID), "kind", j.Kind, "attempt", j.Attempt)
	h, ok := r.handlers[j.Kind]
	if !ok {
		r.finish(ctx, j, nil, Permanent(&Coded{Code: "unknown_kind", Text: "this version does not know the job kind " + j.Kind}), log)
		return
	}
	work, cancel := context.WithCancelCause(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(r.lease / 3)
		defer t.Stop()
		misses := 0
		for {
			select {
			case <-work.Done():
				return
			case <-t.C:
				ok, err := r.renew(work, j)
				switch {
				case err == nil && !ok:
					cancel(ErrLeaseLost)
					return
				case err != nil:
					// Stop before the lease can expire under another worker.
					if misses++; misses >= 2 {
						cancel(ErrLeaseLost)
						return
					}
				default:
					misses = 0
				}
			}
		}
	}()
	result, err := safely(work, h, j)
	lost := errors.Is(context.Cause(work), ErrLeaseLost)
	cancel(nil)
	<-done
	if lost {
		log.WarnContext(ctx, "lease lost; the result is discarded")
		return
	}
	if ctx.Err() != nil && err != nil {
		// Shutting down: hand the job back without counting the attempt.
		r.release(context.WithoutCancel(ctx), j, log)
		return
	}
	r.finish(context.WithoutCancel(ctx), j, result, err, log)
}

func safely(ctx context.Context, h Handler, j *Job) (result any, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = Permanent(&Coded{Code: "panic", Text: fmt.Sprintf("the job handler panicked (%T)", v)})
		}
	}()
	return h(ctx, j)
}

func (r *Runner) renew(ctx context.Context, j *Job) (bool, error) {
	var ok bool
	err := r.db.InTenant(ctx, j.Tenant, func(ctx context.Context, tx db.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE jobs SET lease_until = now() + $1::interval WHERE id = $2 AND fence = $3 AND state = 'leased'", r.lease, j.ID.String(), j.Fence)
		ok = tag.RowsAffected() == 1
		return err
	})
	return ok, err
}

func (r *Runner) release(ctx context.Context, j *Job, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := r.db.InTenant(ctx, j.Tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE jobs SET state = 'queued', attempts = attempts - 1, lease_owner = NULL, lease_until = NULL WHERE id = $1 AND fence = $2 AND state = 'leased'", j.ID.String(), j.Fence)
		return err
	})
	if err != nil {
		log.WarnContext(ctx, "job not released; its lease will expire", "error", err)
	}
}

func (r *Runner) finish(ctx context.Context, j *Job, result any, runErr error, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	state, code, detail := "succeeded", "", ""
	var raw []byte
	delay := time.Duration(0)
	if runErr != nil {
		code, detail = describe(runErr)
		var p permanent
		switch {
		case errors.As(runErr, &p):
			state = "failed"
		case j.Last():
			state = "dead"
		default:
			state = "queued"
			delay = min(10*time.Minute, time.Second*time.Duration(1<<min(j.Attempt, 10)))
		}
		log.WarnContext(ctx, "job attempt failed", "state", state, "code", code)
	} else if result != nil {
		b, err := json.Marshal(result)
		if err != nil {
			state, code, detail = "failed", "result_encoding", "the job result could not be encoded"
		}
		raw = b
	}
	err := r.db.InTenant(ctx, j.Tenant, func(ctx context.Context, tx db.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE jobs SET state = $1, result = $2, error_code = $3, error_detail = $4, lease_owner = NULL, lease_until = NULL,
			run_at = CASE WHEN $1 = 'queued' THEN now() + $5::interval ELSE run_at END,
			finished_at = CASE WHEN $1 = 'queued' THEN NULL ELSE now() END
			WHERE id = $6 AND fence = $7 AND state = 'leased'`, state, raw, nullText(code), nullText(detail), delay, j.ID.String(), j.Fence)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrLeaseLost
		}
		if (state == "dead" || state == "failed") && r.onDead != nil {
			return r.onDead(ctx, tx, j, code, detail)
		}
		return nil
	})
	if errors.Is(err, ErrLeaseLost) {
		log.WarnContext(ctx, "the job finished after its lease moved; the result is discarded")
		return
	}
	if err != nil {
		log.ErrorContext(ctx, "job result not stored; the job will run again", "error", err)
	}
}

func describe(err error) (code, detail string) {
	var c *Coded
	if errors.As(err, &c) {
		return c.Code, c.Text
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout", "the operation took too long"
	}
	// Unknown errors may contain addresses or statements from drivers. Keep the
	// type and a bounded, single-line text.
	t := err.Error()
	if len(t) > 300 {
		t = t[:300]
	}
	return "error", t
}

func nullText(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Resume returns the jobs that this node held when it stopped without warning.
// Call it before Run, and only while holding the node's exclusive lock.
func Resume(ctx context.Context, d *db.DB, node string) (int, error) {
	var n int
	err := d.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT datactl.jobs_resume($1)", node).Scan(&n)
	})
	return n, err
}

// Sweep returns expired leases to the queue. One process at a time is enough;
// running it in several is harmless.
func Sweep(ctx context.Context, d *db.DB) (int, error) {
	var n int
	err := d.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT datactl.jobs_expire()").Scan(&n)
	})
	return n, err
}
