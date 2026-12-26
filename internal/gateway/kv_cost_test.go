package gateway

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
)

// TestOneEntryDoesNotWaitForAnothersDisk: a write that hangs in its flush holds
// up nobody else.
func TestOneEntryDoesNotWaitForAnothersDisk(t *testing.T) {
	key, _ := crypto.GenerateKey()
	k, err := openKV(t.TempDir(), key, 10, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	d := newSlowDisk(t)
	k.sync = d.sync
	done := make(chan error, 2)
	for _, id := range []string{"a", "b"} {
		go func() { done <- k.put("ns", id, id, time.Now().Add(time.Hour)) }()
	}
	d.started(t)
	d.started(t)
	d.release <- nil
	d.release <- nil
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	var got string
	if !k.get("ns", "b", &got) || got != "b" || k.n != 2 {
		t.Errorf("%q, %d entries", got, k.n)
	}
}

// Two writers can prepare files in parallel, but only one can take the final
// slot. There must also be a limit on temporary files before a write finishes.
func TestParallelWritesRespectBothStoreLimits(t *testing.T) {
	key, _ := crypto.GenerateKey()
	k, err := openKV(t.TempDir(), key, 2, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(time.Hour)
	if err := k.put("ns", "existing", "existing", until); err != nil {
		t.Fatal(err)
	}
	d := newSlowDisk(t)
	k.sync = d.sync
	results := make(chan error, 2)
	for _, id := range []string{"next", "other"} {
		go func() { results <- k.put("ns", id, id, until) }()
	}
	d.started(t)
	d.started(t)
	if err := k.put("ns", "extra", "extra", until); !errors.Is(err, errKVFull) {
		t.Fatal("admitted an additional temporary file")
	}
	d.release <- nil
	d.release <- nil
	var accepted int
	for range 2 {
		switch err := <-results; {
		case err == nil:
			accepted++
		case !errors.Is(err, errKVFull):
			t.Fatal(err)
		}
	}
	files, err := os.ReadDir(k.dir)
	if err != nil || accepted != 1 || len(files) != 2 || k.n != 2 {
		t.Fatal("a concurrent write exceeded the store limit or left a temporary file")
	}
	var stored string
	if !k.get("ns", "existing", &stored) || stored != "existing" {
		t.Fatal("a concurrent write removed an unrelated entry")
	}
}
