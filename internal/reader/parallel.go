package reader

import (
	"context"
	"runtime"
	"sync"

	"github.com/ctlplne/datactl/internal/connector"
)

// mostParallel bounds the inspections of one source that run at once, whatever
// its budget allows: each holds a parser process and what it has found.
const mostParallel = 16

// Width is how many objects of a session may be inspected at once: what the
// session says its budget allows, but no more than there are processors. A
// session that says nothing is used by one goroutine.
func Width(s connector.Session) int {
	p, ok := s.(connector.ParallelReader)
	if !ok {
		return 1
	}
	return max(1, min(p.ParallelReads(), runtime.NumCPU(), mostParallel))
}

// InParallel does the work for every item on up to width goroutines and hands
// each result to emit, which runs on the caller's goroutine, one result at a
// time and in the order in which they are ready. No more than width items are
// taken up and not yet handed on. After the first error nothing new is started,
// what is running is told to stop, and every result that is complete is still
// handed to emit, unless emit itself failed.
func InParallel[I, R any](ctx context.Context, width int, items []I, do func(context.Context, I) (R, error), emit func(R) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type done struct {
		result R
		err    error
	}
	out := make(chan done)
	var wg sync.WaitGroup
	next, running := 0, 0
	var first error
	emitting := true
	for {
		for running < max(width, 1) && next < len(items) && first == nil && ctx.Err() == nil {
			item := items[next]
			next++
			running++
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, err := do(ctx, item)
				out <- done{r, err}
			}()
		}
		if running == 0 {
			break
		}
		d := <-out
		running--
		err := d.err
		if err == nil && emitting {
			if err = emit(d.result); err != nil {
				emitting = false
			}
		}
		if err != nil && first == nil {
			first = err
			cancel()
		}
	}
	wg.Wait()
	if first == nil && next < len(items) {
		return context.Cause(ctx)
	}
	return first
}
