package s3

import (
	"context"
	"io"
	"strconv"
	"sync"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// TestParallelReadsStayWithinTheBudget reads many objects from as many
// goroutines as the session allows; the race detector watches.
func TestParallelReadsStayWithinTheBudget(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"a": simpleKeys(40)})
	s := testSession(t, f.srv.URL, nil, connector.Budget{MaxConcurrency: 3})
	if n := s.ParallelReads(); n != 3 {
		t.Fatalf("%d parallel reads under a budget of 3", n)
	}
	var refs []connector.Ref
	if err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
		if o.Kind == "file" {
			refs = append(refs, o.Ref)
		}
		return nil
	}, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	next := make(chan connector.Ref)
	var wg sync.WaitGroup
	for range s.ParallelReads() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ref := range next {
				body, _, err := s.OpenObject(context.Background(), ref, connector.ReadPlan{Mode: "full"})
				if err != nil {
					t.Error(strconv.Quote(ref.Path), err)
					continue
				}
				_, _ = io.Copy(io.Discard, body)
				_ = body.Close()
			}
		}()
	}
	for _, r := range refs {
		next <- r
	}
	close(next)
	wg.Wait()
	// A byte budget is paced for each stream, so there is only one.
	if n := testSession(t, f.srv.URL, nil, connector.Budget{BytesPerSecond: 1000, MaxConcurrency: 8}).ParallelReads(); n != 1 {
		t.Errorf("%d parallel reads under a byte budget", n)
	}
}
