package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
)

// TestDrainingABacklogDoesNotRewriteItForEveryBatch: after the control plane
// was away, a gateway holds many records and sends them in batches while it
// goes on deciding. Writing the file anew for every batch costs the square of
// the backlog, and every new record waits for it.
func TestDrainingABacklogDoesNotRewriteItForEveryBatch(t *testing.T) {
	dir := t.TempDir()
	s, err := openSpool(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	const n, batch = 20_000, 200
	for i := range n {
		if err := s.record(gatewayctl.Record{Request: decision.Request{ID: fmt.Sprintf("req%d", i)}}); err != nil {
			t.Fatal(err)
		}
	}
	full := s.size
	if full < 8<<20 {
		t.Fatalf("the backlog is only %d bytes, so it shows nothing", full)
	}
	for through := int64(batch); through <= n; through += batch {
		if err := s.ack(through); err != nil {
			t.Fatal(err)
		}
		if through == n/2 {
			// A restart in the middle finds exactly what still waits.
			if err := s.close(); err != nil {
				t.Fatal(err)
			}
			rewrites, written := s.rewrites, s.rewritten
			if s, err = openSpool(dir, 0); err != nil {
				t.Fatal(err)
			}
			if d := s.depth(); d != n/2 {
				t.Fatalf("%d records wait after a restart, want %d", d, n/2)
			}
			s.rewrites, s.rewritten = rewrites, written
		}
	}
	if s.depth() != 0 {
		t.Fatalf("%d records still wait", s.depth())
	}
	if s.rewrites > 10 || s.rewritten > 2*full {
		t.Errorf("draining %d bytes wrote the file anew %d times, %d bytes in all", full, s.rewrites, s.rewritten)
	}
	if st, err := os.Stat(filepath.Join(dir, "records.jsonl")); err != nil || st.Size() > 4<<10 {
		t.Errorf("the drained file: %v, %v", st, err)
	}
}

// A store that is nearly full takes records again as soon as the control plane
// has some of them.
func TestAFullStoreHasRoomAfterAnUpload(t *testing.T) {
	s, err := openSpool(t.TempDir(), 6<<20)
	if err != nil {
		t.Fatal(err)
	}
	add := func() error { return s.record(gatewayctl.Record{Request: decision.Request{ID: "req"}}) }
	for err == nil {
		err = add()
	}
	held := s.depth()
	if err := s.ack(held / 5); err != nil {
		t.Fatal(err)
	}
	if err := add(); err != nil {
		t.Errorf("after the upload of a fifth of %d records: %v", held, err)
	}
}
