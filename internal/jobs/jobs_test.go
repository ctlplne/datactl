package jobs_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func enqueue(t *testing.T, e dbtest.Env, tenant ids.UUID, s jobs.Spec) (ids.UUID, bool) {
	t.Helper()
	var id ids.UUID
	var created bool
	err := e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) (err error) {
		id, created, err = jobs.Enqueue(ctx, tx, tenant, s)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return id, created
}

func state(t *testing.T, e dbtest.Env, tenant, id ids.UUID) (st, code string, attempts int) {
	t.Helper()
	err := e.DB.ReadTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT state, COALESCE(error_code,''), attempts FROM jobs WHERE id = $1", id.String()).Scan(&st, &code, &attempts)
	})
	if err != nil {
		t.Fatal(err)
	}
	return st, code, attempts
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRetriesPermanentFailuresAndDeadJobs(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "jobs")
	var dead atomic.Int32
	r := jobs.NewRunner(e.DB, quiet(), jobs.Options{Owner: "t", Poll: 20 * time.Millisecond, OnDead: func(_ context.Context, _ db.Tx, _ *jobs.Job, _, _ string) error {
		dead.Add(1)
		return nil
	}})
	var calls atomic.Int32
	r.Handle("flaky", func(context.Context, *jobs.Job) (any, error) {
		if calls.Add(1) < 2 {
			return nil, errors.New("temporary")
		}
		return map[string]int{"n": 1}, nil
	})
	r.Handle("broken", func(context.Context, *jobs.Job) (any, error) {
		return nil, jobs.Permanent(&jobs.Coded{Code: "bad_input", Text: "cannot work"})
	})
	r.Handle("panics", func(context.Context, *jobs.Job) (any, error) { panic("boom") })
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); r.Run(ctx) }()
	defer wg.Wait()
	defer cancel()

	flaky, _ := enqueue(t, e, tenant, jobs.Spec{Kind: "flaky"})
	broken, _ := enqueue(t, e, tenant, jobs.Spec{Kind: "broken"})
	panics, _ := enqueue(t, e, tenant, jobs.Spec{Kind: "panics"})
	unknown, _ := enqueue(t, e, tenant, jobs.Spec{Kind: "unheard_of"})
	eventually(t, "all jobs finish", func() bool {
		for _, id := range []ids.UUID{flaky, broken, panics, unknown} {
			if st, _, _ := state(t, e, tenant, id); st == "queued" || st == "leased" {
				return false
			}
		}
		return true
	})
	if st, _, n := state(t, e, tenant, flaky); st != "succeeded" || n != 2 {
		t.Errorf("flaky: %s after %d attempts", st, n)
	}
	for id, want := range map[ids.UUID]string{broken: "bad_input", panics: "panic", unknown: "unknown_kind"} {
		if st, code, _ := state(t, e, tenant, id); st != "failed" || code != want {
			t.Errorf("want failed/%s, got %s/%s", want, st, code)
		}
	}
	if dead.Load() != 3 {
		t.Errorf("OnDead ran %d times", dead.Load())
	}
}

func TestDedupeKey(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "dedupe")
	_, first := enqueue(t, e, tenant, jobs.Spec{Kind: "scan", DedupeKey: "src1"})
	_, second := enqueue(t, e, tenant, jobs.Spec{Kind: "scan", DedupeKey: "src1"})
	_, other := enqueue(t, e, tenant, jobs.Spec{Kind: "scan", DedupeKey: "src2"})
	if !first || second || !other {
		t.Fatalf("dedupe: %v %v %v", first, second, other)
	}
}

// TestLostLeaseDiscardsResult simulates a worker that stalls long enough for
// another worker to take over. The stalled result must not be stored.
func TestLostLeaseDiscardsResult(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "fence")
	id, _ := enqueue(t, e, tenant, jobs.Spec{Kind: "slow"})
	started, release := make(chan struct{}), make(chan struct{})
	slow := jobs.NewRunner(e.DB, quiet(), jobs.Options{Owner: "slow", Poll: 20 * time.Millisecond, Lease: 24 * time.Hour})
	slow.Handle("slow", func(_ context.Context, _ *jobs.Job) (any, error) {
		close(started)
		<-release
		return map[string]string{"by": "slow"}, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); slow.Run(ctx) }()
	<-started
	// The lease moves to another worker with a new fence.
	err := e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE jobs SET fence = fence + 1, lease_owner = 'fast'")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	time.Sleep(200 * time.Millisecond) // let the stalled worker try to finish
	cancel()
	wg.Wait()
	st, _, _ := state(t, e, tenant, id)
	if st != "leased" {
		t.Fatalf("a stale worker stored its result; state is %s", st)
	}
}

func TestShutdownReturnsWorkWithoutCountingAttempt(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "shutdown")
	id, _ := enqueue(t, e, tenant, jobs.Spec{Kind: "long"})
	r := jobs.NewRunner(e.DB, quiet(), jobs.Options{Owner: "t", Poll: 20 * time.Millisecond})
	started := make(chan struct{})
	r.Handle("long", func(ctx context.Context, _ *jobs.Job) (any, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	<-started
	cancel()
	<-done
	if st, _, n := state(t, e, tenant, id); st != "queued" || n != 0 {
		t.Fatalf("after shutdown: %s with %d attempts", st, n)
	}
}

// TestResumeTakesBackOnlyOwnWork restarts one of two nodes. Its job continues
// at once, the other node keeps its own, and the killed process can no longer
// write a result.
func TestResumeTakesBackOnlyOwnWork(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "resume")
	mine, _ := enqueue(t, e, tenant, jobs.Spec{Kind: "slow", Queue: "a"})
	theirs, _ := enqueue(t, e, tenant, jobs.Spec{Kind: "slow", Queue: "b"})
	const nodeA, nodeB = "0190a0aa-0000-7000-8000-00000000000a", "0190a0aa-0000-7000-8000-00000000000b"
	gate := make(chan struct{})
	var results sync.Map
	node := func(id, process, queue string) (stop func()) {
		// One slot each: the first process hangs with its slot taken. With a free
		// one it would still poll, and could take back the job that it lost.
		r := jobs.NewRunner(e.DB, quiet(), jobs.Options{Owner: id + "/" + process, Queues: []string{queue}, Concurrency: 1, Poll: 20 * time.Millisecond, Lease: 10 * time.Minute})
		r.Handle("slow", func(context.Context, *jobs.Job) (any, error) {
			results.Store(process+" started", true)
			if process != "second" {
				<-gate
			}
			return process, nil
		})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); r.Run(ctx) }()
		return func() { cancel(); <-done }
	}
	stopFirst, stopOther := node(nodeA, "first", "a"), node(nodeB, "other", "b")
	eventually(t, "both nodes work", func() bool {
		_, a := results.Load("first started")
		_, b := results.Load("other started")
		return a && b
	})
	if n, err := jobs.Resume(context.Background(), e.DB, nodeA); err != nil || n != 1 {
		t.Fatalf("resumed %d jobs: %v", n, err)
	}
	if n, err := jobs.Resume(context.Background(), e.DB, "0190"); err != nil || n != 0 {
		t.Fatalf("a short prefix took back %d jobs: %v", n, err)
	}
	stopSecond := node(nodeA, "second", "a")
	eventually(t, "the restarted node finishes the job long before the lease ends", func() bool {
		st, _, _ := state(t, e, tenant, mine)
		return st == "succeeded"
	})
	close(gate) // the first process was only thought dead and now reports
	stopFirst()
	stopSecond()
	stopOther()
	var result string
	if err := e.DB.ReadTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT result #>> '{}' FROM jobs WHERE id = $1", mine.String()).Scan(&result)
	}); err != nil || result != "second" {
		t.Errorf("the job's result is %q: %v", result, err)
	}
	if st, _, attempts := state(t, e, tenant, theirs); st != "succeeded" || attempts != 1 {
		t.Errorf("the other node's job is %s after %d attempts", st, attempts)
	}
}
