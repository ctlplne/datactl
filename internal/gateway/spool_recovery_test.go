package gateway

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
)

// A gateway can crash after forwarding the last request that fit. It must
// still start, upload that operation as uncertain and resume the chain.
func TestRestartAtCapacityKeepsConfirmedIntent(t *testing.T) {
	const capacity = 32 << 10
	dir := t.TempDir()
	s, err := openSpool(dir, capacity)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		id := fmt.Sprint(i)
		err = s.intend(intent{RequestID: id, Request: decision.Request{ID: id}})
		if errors.Is(err, errSpoolFull) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	n := len(s.open)
	if n == 0 {
		t.Fatal("no operation admitted")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = openSpool(dir, capacity)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	recovered := s.batch(n + 1)
	if len(recovered) != n {
		t.Fatalf("recovered %d operations, confirmed %d", len(recovered), n)
	}
	found := map[string]bool{}
	for _, rec := range recovered {
		if rec.Release.Status != "unknown" || found[rec.Request.ID] {
			t.Fatal("lost the uncertainty or duplicated a request after restart")
		}
		found[rec.Request.ID] = true
	}
	for i := range n {
		if !found[fmt.Sprint(i)] {
			t.Fatalf("missing operation %d after restart", i)
		}
	}
	last := recovered[n-1]
	if err := s.ack(last.Seq); err != nil {
		t.Fatal(err)
	}
	if err := s.record(gatewayctl.Record{Request: decision.Request{ID: "next"}}); err != nil {
		t.Fatal(err)
	}
	if next := s.batch(2); len(next) != 1 || next[0].Seq != last.Seq+1 || next[0].Prev != last.Digest {
		t.Fatal("new operation does not follow the recovered records")
	}
}

// Only an unfinished final line can be ignored. A complete, unknown entry is
// damage and must remain available to the operator.
func TestSpoolRejectsIncompleteEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "records.jsonl")
	const invalid = "{}\n"
	if err := os.WriteFile(path, []byte(invalid), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := openSpool(dir, 0); err == nil {
		_ = s.close()
		t.Fatal("accepted a complete line with no record type")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != invalid {
		t.Fatal("damaged evidence was changed")
	}
}

// A crash can cut the final observation after a durable intent. Reopen
// snapshots of the legacy JSONL format at both sides of its newline.
func TestTornRecordRecoversOneUnknownInFollowingChain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "records.jsonl")
	s, err := openSpool(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.record(gatewayctl.Record{Request: decision.Request{ID: "prior"}}); err != nil {
		t.Fatal(err)
	}
	sent, err := s.forUpload(1)
	if err != nil || len(sent) != 1 {
		t.Fatal("the first operation was not durable")
	}
	if err := s.ack(sent[0].Seq); err != nil {
		t.Fatal(err)
	}
	req := decision.Request{ID: "second"}
	if err := s.intend(intent{RequestID: req.ID, Request: req}); err != nil {
		t.Fatal(err)
	}
	prefix, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.record(gatewayctl.Record{Request: req, Release: gatewayctl.Release{Status: "forwarded"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	all, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{int(prefix.Size()), int(prefix.Size()) + 1, len(all) - 1, len(all)} {
		image := t.TempDir()
		if err := os.WriteFile(filepath.Join(image, "copy-id"), []byte(s.identity()), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(image, "records.jsonl"), all[:n], 0o600); err != nil {
			t.Fatal(err)
		}
		reopened, err := openSpool(image, 0)
		if err != nil {
			t.Fatal(err)
		}
		got, err := reopened.forUpload(10)
		if err != nil || len(got) != 1 || reopened.identity() != s.identity() ||
			got[0].Seq != sent[0].Seq+1 || got[0].Prev != sent[0].Digest || got[0].Request.ID != req.ID {
			t.Fatalf("cut at %d changed the identity, number, chain or set of waiting records", n)
		}
		want := "unknown"
		if n == len(all) {
			want = "forwarded"
		}
		if got[0].Release.Status != want {
			t.Fatalf("cut at %d, expected %s", n, want)
		}
		if err := reopened.close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A syntactically valid, changed final observation cannot be sent with its
// old digest. There is no subsequent record to reveal the mismatch.
func TestSpoolRejectsChangedFinalObservation(t *testing.T) {
	dir := t.TempDir()
	s, err := openSpool(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.record(gatewayctl.Record{Request: decision.Request{ID: "original"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "records.jsonl")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(b, []byte("original"), []byte("changed"), 1)
	if bytes.Equal(b, changed) {
		t.Fatal("test did not change the observation")
	}
	if err := os.WriteFile(path, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if bad, err := openSpool(dir, 0); err == nil {
		_ = bad.close()
		t.Fatal("accepted changed evidence")
	}
}
