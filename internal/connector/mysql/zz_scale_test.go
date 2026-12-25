//go:build connectors

package mysql

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// tableCount is the number of tables the scale test creates. The requirement is
// fifty thousand; DATACTL_TEST_TABLES lowers it on a machine that cannot wait.
func tableCount() int {
	if v := os.Getenv("DATACTL_TEST_TABLES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return 50_000
}

func TestFiftyThousandTablesAreListedAPageAtATime(t *testing.T) {
	n := tableCount()
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("scale")
		d := quoteIdent(db)
		engine := "MEMORY" // a dictionary entry and no file: the cheapest table to create
		if e.maria() {
			engine = "MyISAM"
		}
		start := time.Now()
		var wg sync.WaitGroup
		var next atomic.Int64
		var firstErr atomic.Value
		for w := 0; w < 8; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(next.Add(1))
					if i > n {
						return
					}
					if _, err := e.f.root.ExecContext(context.Background(), fmt.Sprintf("CREATE TABLE %s.t%06d (id INT PRIMARY KEY, v VARCHAR(20), w INT) ENGINE=%s", d, i, engine)); err != nil {
						firstErr.CompareAndSwap(nil, err)
						return
					}
				}
			}()
		}
		wg.Wait()
		if err := firstErr.Load(); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: created %d tables in %s", e.kind(), n, time.Since(start).Round(time.Second))
		// Dropping fifty thousand tables takes as long as creating them. A server this
		// test started is discarded with its container; a server named by an
		// environment variable keeps the database, which is named in the log.
		t.Logf("database %s holds %d tables", db, n)
		if !e.f.srv.External() || n > 5000 {
			e.keep = map[string]bool{db: true}
		}
		u, pw := e.scanUser(db)
		s := e.open(u, pw, "databases", db)

		var peak atomic.Uint64
		stop := make(chan struct{})
		done := make(chan struct{})
		runtime.GC()
		var base runtime.MemStats
		runtime.ReadMemStats(&base)
		go func() {
			defer close(done)
			var m runtime.MemStats
			for {
				select {
				case <-stop:
					return
				case <-time.After(20 * time.Millisecond):
				}
				runtime.ReadMemStats(&m)
				if m.HeapAlloc > peak.Load() {
					peak.Store(m.HeapAlloc)
				}
			}
		}()
		tables, checkpoints, sinceCheckpoint, maxBetween := 0, 0, 0, 0
		began := time.Now()
		err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
			if o.Kind == "table" {
				tables++
				sinceCheckpoint++
				maxBetween = max(maxBetween, sinceCheckpoint)
			}
			return nil
		}, func(string) error {
			checkpoints++
			sinceCheckpoint = 0
			return nil
		})
		close(stop)
		<-done
		if err != nil {
			t.Fatal(err)
		}
		took := time.Since(began)
		growth := int64(peak.Load()) - int64(base.HeapAlloc)
		t.Logf("%s: listed %d tables in %s with %d checkpoints, at most %d tables between two of them; peak heap %d MiB above the start", e.kind(), tables, took.Round(time.Second), checkpoints, maxBetween, growth>>20)
		if tables != n {
			t.Fatalf("listed %d of %d tables", tables, n)
		}
		if maxBetween > pageSize || checkpoints < n/pageSize {
			t.Errorf("tables are not paged: %d checkpoints, %d tables between two of them", checkpoints, maxBetween)
		}
		if growth > 96<<20 {
			t.Errorf("the heap grew by %d MiB while listing %d tables", growth>>20, n)
		}
		// A resume from the middle lists only the rest.
		var cursorMid string
		count := 0
		stopErr := fmt.Errorf("enough")
		_ = s.Discover(context.Background(), connector.Scope{}, "", func(connector.Object) error { return nil }, func(c string) error {
			if count++; count == 40 {
				cursorMid = c
				return stopErr
			}
			return nil
		})
		rest := 0
		if err := s.Discover(context.Background(), connector.Scope{}, cursorMid, func(o connector.Object) error {
			if o.Kind == "table" {
				rest++
			}
			return nil
		}, func(string) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if want := n - 40*pageSize; rest != want {
			t.Errorf("after resuming at checkpoint 40, %d tables were listed, want %d", rest, want)
		}
		est, err := s.Estimate(context.Background(), connector.Scope{})
		if err != nil || est.Objects != int64(n) {
			t.Errorf("estimate: %+v %v", est, err)
		}
		// Check does not walk every table.
		cs := time.Now()
		rep, err := s.Check(context.Background())
		if err != nil || rep.Properties["tables_visible"] != strconv.Itoa(n) {
			t.Errorf("check: %v %v", err, rep.Properties["tables_visible"])
		}
		t.Logf("Check took %s", time.Since(cs).Round(time.Millisecond))
	})
}
