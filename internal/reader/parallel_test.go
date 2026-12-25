package reader

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

func numbers(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

func TestInParallelRunsAtMostItsWidthAndHandsOnEverything(t *testing.T) {
	for _, width := range []int{1, 4} {
		var running, most atomic.Int64
		var wg sync.WaitGroup
		wg.Add(width)
		var once atomic.Int64
		var got []int
		err := InParallel(context.Background(), width, numbers(50), func(_ context.Context, i int) (int, error) {
			n := running.Add(1)
			defer running.Add(-1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			// The first ones wait for each other, so that they overlap.
			if once.Add(1) <= int64(width) {
				wg.Done()
				wg.Wait()
			}
			return i, nil
		}, func(i int) error {
			got = append(got, i) // no lock: emit runs on one goroutine
			return nil
		})
		slices.Sort(got)
		if err != nil || !slices.Equal(got, numbers(50)) || most.Load() != int64(width) {
			t.Errorf("width %d: %v, %d results, %d at once", width, err, len(got), most.Load())
		}
	}
}

func TestInParallelStopsAtAnError(t *testing.T) {
	boom := errors.New("boom")
	var started, emitted atomic.Int64
	err := InParallel(context.Background(), 4, numbers(1000), func(ctx context.Context, i int) (int, error) {
		started.Add(1)
		if i == 10 {
			return 0, boom
		}
		return i, nil
	}, func(int) error { emitted.Add(1); return nil })
	if !errors.Is(err, boom) || started.Load() > 20 || emitted.Load() != started.Load()-1 {
		t.Errorf("%v: %d started, %d handed on", err, started.Load(), emitted.Load())
	}
	started.Store(0)
	calls := 0
	err = InParallel(context.Background(), 4, numbers(1000), func(ctx context.Context, i int) (int, error) {
		started.Add(1)
		return i, nil
	}, func(int) error {
		calls++
		return boom
	})
	if !errors.Is(err, boom) || calls != 1 || started.Load() > 8 {
		t.Errorf("%v: %d calls of emit, %d started", err, calls, started.Load())
	}
}

func TestInParallelStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var started atomic.Int64
	err := InParallel(ctx, 4, numbers(1000), func(ctx context.Context, i int) (int, error) {
		if started.Add(1) == 8 {
			cancel()
		}
		return i, ctx.Err()
	}, func(int) error { return nil })
	if !errors.Is(err, context.Canceled) || started.Load() > 12 {
		t.Errorf("%v after %d", err, started.Load())
	}
}
