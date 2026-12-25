package scan_test

import (
	"context"
	"fmt"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/reader"
)

// crowded is a store whose sessions read several objects at once. It notes how
// many reads overlap and how often each object is opened.
type crowded struct {
	*connectortest.Memory
	inFlight, most, opens atomic.Int64
	mu                    sync.Mutex
	each                  map[string]int
	// onOpen is told the number of the read.
	onOpen func(int64)
}

func (c *crowded) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	s, err := c.Memory.Open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &crowdedSession{Session: s, ObjectReader: s.(connector.ObjectReader), c: c}, nil
}

type crowdedSession struct {
	connector.Session
	connector.ObjectReader
	c *crowded
}

func (s *crowdedSession) ParallelReads() int { return 4 }

func (s *crowdedSession) OpenObject(ctx context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	c := s.c
	n := c.inFlight.Add(1)
	defer c.inFlight.Add(-1)
	for m := c.most.Load(); n > m && !c.most.CompareAndSwap(m, n); m = c.most.Load() {
	}
	c.mu.Lock()
	c.each[ref.Path]++
	c.mu.Unlock()
	if c.onOpen != nil {
		c.onOpen(c.opens.Add(1))
	}
	// Give the others time to come in.
	for end := time.Now().Add(time.Second); c.most.Load() < 2 && time.Now().Before(end); {
		runtime.Gosched()
	}
	return s.ObjectReader.OpenObject(ctx, ref, plan)
}

var crowd = &crowded{Memory: connectortest.New("memory-crowd")}

func init() { connector.Register(crowd) }

func newCrowd(t *testing.T, files int) *fixture {
	t.Helper()
	crowd.Set(func(m *connectortest.Memory) {
		m.Clear()
		for i := range files {
			m.Files[fmt.Sprintf("f/%04d.txt", i)] = fmt.Sprintf("file %d holds CARD-%03d and nothing more", i, i%900)
		}
	})
	crowd.most.Store(0)
	crowd.opens.Store(0)
	crowd.each, crowd.onOpen = map[string]int{}, nil
	f := newFixture(t, "full")
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE sources SET kind = 'memory-crowd'")
		return err
	})
	return f
}

func (f *fixture) count(t *testing.T, sql string) (n int) {
	t.Helper()
	f.tx(t, func(ctx context.Context, tx db.Tx) error { return tx.QueryRow(ctx, sql).Scan(&n) })
	return n
}

// TestObjectsAreInspectedAtOnceAndStoredTogether: as many reads overlap as the
// session and the processors allow, every object is read once, and what is
// found is stored by far fewer transactions than there are objects.
func TestObjectsAreInspectedAtOnceAndStoredTogether(t *testing.T) {
	const files = 250
	f := newCrowd(t, files)
	// One parser serves the whole content of one scan and ends with it.
	var made, ended, parsed atomic.Int64
	f.x.NewParser = func() (reader.Parser, func()) {
		made.Add(1)
		return func(ctx context.Context, name string, r io.Reader, lim parse.Limits, sink parse.Sink) (parse.Result, error) {
			parsed.Add(1)
			return parse.Parse(ctx, name, r, lim, sink)
		}, func() { ended.Add(1) }
	}
	status, counts := f.run(t, "full")
	if made.Load() != 1 || ended.Load() != 1 || parsed.Load() != files {
		t.Errorf("%d parsers made, %d ended, %d documents parsed by it", made.Load(), ended.Load(), parsed.Load())
	}
	if status != "succeeded" || counts.Inspected["complete"] != files || counts.FindingsAdded != files {
		t.Fatalf("%s %+v", status, counts)
	}
	if want := int64(min(4, runtime.NumCPU())); want > 1 && (crowd.most.Load() < 2 || crowd.most.Load() > want) {
		t.Errorf("%d reads at once, want between 2 and %d", crowd.most.Load(), want)
	}
	if len(crowd.each) != files {
		t.Errorf("%d objects opened", len(crowd.each))
	}
	for path, n := range crowd.each {
		if n != 1 {
			t.Errorf("%s was opened %d times", path, n)
		}
	}
	// The transaction that wrote each row last is the one of its inspection.
	if n := f.count(t, "SELECT count(DISTINCT xmin::text) FROM objects"); n > 10 {
		t.Errorf("%d transactions stored %d inspections", n, files)
	}
}

// A scan that somebody cancels stores nothing more, and the next one reads
// exactly what has not been stored.
func TestACancelledParallelScanLeavesAnExactCheckpoint(t *testing.T) {
	const files = 450
	f := newCrowd(t, files)
	var once sync.Once
	crowd.onOpen = func(n int64) {
		if n == 230 {
			once.Do(func() {
				f.tx(t, func(ctx context.Context, tx db.Tx) error {
					_, err := tx.Exec(ctx, "UPDATE scans SET status = 'cancelled' WHERE status = 'running'")
					return err
				})
			})
		}
	}
	status, _ := f.run(t, "full")
	stored := f.count(t, "SELECT count(*) FROM objects WHERE content_at IS NOT NULL")
	withFindings := f.count(t, "SELECT count(DISTINCT object_id) FROM findings")
	if status != "cancelled" || stored < 100 || stored >= files || withFindings != stored {
		t.Fatalf("%s: %d stored, %d with findings", status, stored, withFindings)
	}
	if opened := len(crowd.each); opened > 330 {
		t.Errorf("%d objects were opened after a cancellation at the 230th", opened)
	}
	crowd.each, crowd.onOpen = map[string]int{}, nil
	status, counts := f.run(t, "full")
	if status != "succeeded" || f.count(t, "SELECT count(*) FROM objects WHERE content_state = 'complete'") != files {
		t.Fatalf("%s %+v", status, counts)
	}
	// A new scan reads everything that the cancelled one did not store, and
	// what it stored is not read again.
	if len(crowd.each) != files-stored {
		t.Errorf("%d objects opened, %d were left", len(crowd.each), files-stored)
	}
}
