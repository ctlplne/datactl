package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
)

// batch returns a snapshot for inspection by gateway tests. Production uploads
// go through forUpload, which also enforces the durability boundary.
func (s *spool) batch(n int) []gatewayctl.Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]gatewayctl.Record(nil), s.pending[:min(n, len(s.pending))]...)
}

// slowDisk lets each flush proceed only after the test has inspected the
// queue. Every wait has a deadline, including unexpected extra flushes.
type slowDisk struct {
	calls   atomic.Int64
	entered chan struct{}
	release chan error
}

func newSlowDisk(t *testing.T) *slowDisk {
	d := &slowDisk{entered: make(chan struct{}, 10), release: make(chan error, 10)}
	t.Cleanup(func() { close(d.release) })
	return d
}

func (d *slowDisk) sync(*os.File) error {
	d.calls.Add(1)
	select {
	case d.entered <- struct{}{}:
	case <-time.After(15 * time.Second):
		return errors.New("unexpected disk flush")
	}
	select {
	case err := <-d.release:
		return err
	case <-time.After(15 * time.Second):
		return errors.New("test disk was never released")
	}
}

func (d *slowDisk) started(t *testing.T) {
	t.Helper()
	select {
	case <-d.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("disk flush did not start")
	}
}

func intends(s *spool, n int, prefix string) chan error {
	out := make(chan error, n)
	for i := range n {
		go func() {
			id := fmt.Sprintf("%s%d", prefix, i)
			out <- s.intend(intent{RequestID: id, Request: decision.Request{ID: id}})
		}()
	}
	return out
}

func waitForGroup(t *testing.T, s *spool, n int) {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	end := time.After(10 * time.Second)
	for {
		s.mu.Lock()
		waiting := s.next.waiting
		s.mu.Unlock()
		if waiting == n {
			return
		}
		select {
		case <-tick.C:
		case <-end:
			t.Fatalf("waiting for flush: %d requests, want %d", waiting, n)
		}
	}
}

func TestRequestsShareOnlyAFlushThatCoversTheirWrites(t *testing.T) {
	dir := t.TempDir()
	d := newSlowDisk(t)
	s, err := openSpoolOn(dir, 0, d.sync)
	if err != nil {
		t.Fatal(err)
	}
	first := intends(s, 1, "first")
	d.started(t)
	const n = 50
	together := intends(s, n, "together")
	waitForGroup(t, s, n)
	d.release <- nil
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	d.started(t)
	select {
	case <-together:
		t.Fatal("an operation relied on a flush that started before its append")
	default:
	}
	d.release <- nil
	for range n {
		if err := <-together; err != nil {
			t.Fatal(err)
		}
	}
	if d.calls.Load() != 2 {
		t.Fatalf("%d flushes for two groups", d.calls.Load())
	}
	d.release <- nil
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = openSpool(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	if s.depth() != n+1 {
		t.Fatalf("%d operations after restart, want %d", s.depth(), n+1)
	}
}

func TestAFailingFlushRefusesEverybodyWhoWaitsForIt(t *testing.T) {
	dir := t.TempDir()
	d := newSlowDisk(t)
	s, err := openSpoolOn(dir, 0, d.sync)
	if err != nil {
		t.Fatal(err)
	}
	first := intends(s, 1, "first")
	d.started(t)
	together := intends(s, 10, "together")
	waitForGroup(t, s, 10)
	// A second sync of this file would succeed without restoring the lost
	// pages. The store must rewrite them before any new success.
	if err := os.Truncate(filepath.Join(dir, "records.jsonl"), 0); err != nil {
		t.Fatal(err)
	}
	d.release <- errors.New("writeback failed")
	if err := <-first; !errors.Is(err, errSpoolFull) {
		t.Errorf("first request: %v", err)
	}
	for range 10 {
		if err := <-together; !errors.Is(err, errSpoolFull) {
			t.Errorf("a request that waited meanwhile: %v", err)
		}
	}
	d.release <- nil
	if err := <-intends(s, 1, "after"); err != nil {
		t.Fatalf("the disk works again: %v", err)
	}
	d.release <- nil
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = openSpool(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	if s.depth() != 12 {
		t.Fatalf("repaired store holds %d intents, want all 12", s.depth())
	}
}

func TestAHangingFlushRefusesAfterItsTime(t *testing.T) {
	d := newSlowDisk(t)
	s, err := openSpoolOn(t.TempDir(), 0, d.sync)
	if err != nil {
		t.Fatal(err)
	}
	s.limit = 300 * time.Millisecond
	first := intends(s, 1, "first")
	d.started(t)
	together := intends(s, 5, "together")
	for _, waiting := range []chan error{first, together, together, together, together, together} {
		if err := <-waiting; !errors.Is(err, errSpoolFull) {
			t.Errorf("behind a hanging disk: %v", err)
		}
	}
	if err := s.close(); !errors.Is(err, errSpoolFull) {
		t.Errorf("closing on a hanging disk: %v", err)
	}
	if err := <-intends(s, 1, "closed"); !errors.Is(err, errSpoolFull) {
		t.Fatal("a request entered after shutdown")
	}
	d.release <- nil
	d.release <- nil
	select {
	case <-s.final.done:
	case <-time.After(10 * time.Second):
		t.Fatal("file did not close when the disk returned")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
}

func TestRecordCannotLeaveBeforeItsChainIsDurable(t *testing.T) {
	d := newSlowDisk(t)
	s, err := openSpoolOn(t.TempDir(), 0, d.sync)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.record(gatewayctl.Record{Request: decision.Request{ID: "operation"}}); err != nil {
		t.Fatal(err)
	}
	d.release <- errors.New("writeback failed")
	if batch, err := s.forUpload(1); !errors.Is(err, errSpoolFull) || len(batch) != 0 {
		t.Fatal("an unflushed record could be uploaded")
	}
	if batch, err := s.forUpload(1); err != nil || len(batch) != 1 || batch[0].Seq != 1 {
		t.Fatal("the repaired record did not keep its position")
	}
	d.release <- nil
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
}

func TestFileReceiverSeesNoBytesWhenTheIntentFlushFails(t *testing.T) {
	a := newAPI(t, func(o *rigOptions) {
		previous := o.bundle
		o.bundle = func(b *bundle.Bundle) {
			previous(b)
			b.Routes[0].Kind, b.Routes[0].Protocol = "file", "http"
		}
	})
	var fail atomic.Bool
	s := a.g.spool
	s.mu.Lock()
	s.sync = func(f *os.File) error {
		if fail.Swap(false) {
			return errors.New("writeback failed")
		}
		return datasync(f)
	}
	s.mu.Unlock()
	send := func(text string) reply {
		return a.do(http.MethodPut, "/file/partner/notes.txt", []byte(text), map[string]string{"Content-Type": "text/plain"})
	}
	if send("First delivery").status != http.StatusOK || a.partner.count() != 1 || string(a.partner.last()) != "First delivery" {
		t.Fatal("the initial permitted delivery failed")
	}
	fail.Store(true)
	if send("Stop this delivery").status != http.StatusServiceUnavailable || a.partner.count() != 1 {
		t.Fatal("the failed flush did not prevent transmission")
	}
	if send("Last delivery").status != http.StatusOK || a.partner.count() != 2 || string(a.partner.last()) != "Last delivery" {
		t.Fatal("the next permitted delivery did not reach the receiver intact")
	}
}

func BenchmarkIntend(b *testing.B) {
	var flushes atomic.Int64
	s, err := openSpoolOn(b.TempDir(), 256<<20, func(f *os.File) error {
		flushes.Add(1)
		return datasync(f)
	})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = s.close() }()
	var n atomic.Int64
	var uploader sync.Mutex
	b.SetParallelism(8)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := n.Add(1)
			id := fmt.Sprint(i)
			if err := s.intend(intent{RequestID: id, Request: decision.Request{ID: id}}); err != nil {
				b.Error(err)
				return
			}
			if err := s.record(gatewayctl.Record{Request: decision.Request{ID: id}}); err != nil {
				b.Error(err)
				return
			}
			if i%1000 == 0 {
				uploader.Lock()
				recs, err := s.forUpload(1000)
				if err == nil && len(recs) > 0 {
					err = s.ack(recs[len(recs)-1].Seq)
				}
				uploader.Unlock()
				if err != nil {
					b.Error(err)
					return
				}
			}
		}
	})
	b.StopTimer()
	b.ReportMetric(float64(flushes.Load())/float64(b.N), "flushes/op")
}

func TestAcknowledgementCannotDiscardUnsentRecords(t *testing.T) {
	var sent atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b gatewayctl.Batch
		if json.NewDecoder(r.Body).Decode(&b) != nil || len(b.Records) != 1 {
			http.Error(w, "unexpected batch", http.StatusBadRequest)
			return
		}
		sent.Store(b.Records[0].Seq)
		_ = json.NewEncoder(w).Encode(gatewayctl.Accepted{Through: 2})
	}))
	defer server.Close()
	r := newRig(t, func(o *rigOptions) {
		o.cfg = func(c *Config) {
			c.Control = server.Client()
			c.ServerURL = server.URL
		}
	})
	for _, id := range []string{"first", "second"} {
		if err := r.g.spool.record(gatewayctl.Record{Request: decision.Request{ID: id}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.g.sendRecords(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if pending := r.g.spool.batch(2); sent.Load() != 1 || len(pending) != 1 || pending[0].Seq != 2 {
		t.Fatal("the receiver confirmed an operation it had not seen")
	}
}

// The uploader can reuse a completed durability barrier. Replaying a batch
// after a lost response must keep its record identities and cost no new flush.
func TestUploadingAConfirmedDecisionNeedsNoExtraFlush(t *testing.T) {
	var calls atomic.Int64
	s, err := openSpoolOn(t.TempDir(), 0, func(f *os.File) error {
		calls.Add(1)
		return datasync(f)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	if err := s.recordBeforeRelease(gatewayctl.Record{Request: decision.Request{ID: "operation"}}); err != nil {
		t.Fatal(err)
	}
	first, err := s.forUpload(1)
	if err != nil || len(first) != 1 {
		t.Fatal("missing first upload")
	}
	retry, err := s.forUpload(1)
	if err != nil || len(retry) != 1 || first[0].Digest != retry[0].Digest || calls.Load() != 1 {
		t.Fatalf("the same record was changed or flushed %d times", calls.Load())
	}
}

// An isolated delivery on a quiet site must not leave the acknowledged
// request on disk indefinitely.
func TestIdleUploadReclaimsAcknowledgedTail(t *testing.T) {
	dir := t.TempDir()
	s, err := openSpool(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	for range 8 {
		if err := s.record(gatewayctl.Record{Request: decision.Request{ID: "operation"}}); err != nil {
			t.Fatal(err)
		}
		batch, err := s.forUpload(1)
		if err != nil || len(batch) != 1 {
			t.Fatal("the operation could not be uploaded")
		}
		if err := s.ack(batch[0].Seq); err != nil {
			t.Fatal(err)
		}
	}
	if s.rewrites != 0 {
		t.Fatalf("eight separate deliveries rewrote the store %d times", s.rewrites)
	}
	s.lastAck = time.Now().Add(-time.Hour)
	if batch, err := s.forUpload(1); err != nil || len(batch) != 0 {
		t.Fatal("an idle upload replayed acknowledged work")
	}
	if s.dead != 0 || s.rewrites != 1 {
		t.Fatal("the acknowledged tail was not reclaimed")
	}
	b, err := os.ReadFile(filepath.Join(dir, "records.jsonl"))
	if err != nil || bytes.Contains(b, []byte("operation")) {
		t.Fatal("an acknowledged operation stayed on disk while idle")
	}
}
