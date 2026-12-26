package load

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestLoadObserveRecordDrainBeforeJoiningScan(t *testing.T) {
	other := make(chan error, 1)
	scanErr, drainErr := errors.New("scan"), errors.New("drain")
	other <- scanErr
	err := observeDuringScan(other, func() error {
		if len(other) != 1 {
			t.Error("waiting for the scan hid the record drain interval")
		}
		return drainErr
	})
	if len(other) != 0 || !errors.Is(err, drainErr) || !errors.Is(err, scanErr) {
		t.Fatal("lost a drain or scan failure")
	}
}

func TestLoadMeasuresDrainFromLastCompletionNotLastScheduledRequest(t *testing.T) {
	start := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	sent := []Sent{{Due: start, Total: 3 * time.Second}, {Due: start.Add(time.Second), Total: time.Second}}
	if got := lastCompletion(sent); !got.Equal(start.Add(3 * time.Second)) {
		t.Fatal("late completion of an earlier request was ignored")
	}
}

func TestLoadDecisionRecordsMatchWhatTheApplicationReceived(t *testing.T) {
	sent := []Sent{
		{Arrived: 1, Status: http.StatusOK, AppBytes: 8, Digest: "prompt-A", Decision: "response-1", AppDigest: "answer-A"},
		{Arrived: 1, Status: http.StatusOK, AppBytes: 8, Digest: "prompt-B", Decision: "response-2", AppDigest: "answer-B"},
	}
	for _, sample := range []struct {
		name, first, second string
		forwarded, valid    bool
	}{
		{"matched", "answer-A", "answer-B", true, true},
		{"swapped", "answer-B", "answer-A", true, false},
		{"interrupted", "answer-A", "answer-B", false, false},
		{"missing", "", "answer-B", true, false},
	} {
		t.Run(sample.name, func(t *testing.T) {
			index := newRecordIndex()
			add := func(action, request, op, id, digest string, seq, n int64, forwarded bool) {
				index.add(recordedRelease{action: action, request: request, operation: op, decision: id, decidedRequest: request, scope: "one", digest: digest, sequence: seq, bytes: n, forwarded: forwarded})
			}
			add("model.submit", "a", "a", "s1", "prompt-A", 1, requestSize, true)
			add("model.submit", "b", "b", "s2", "prompt-B", 2, requestSize, true)
			add("model.response", "c", "a", "response-1", sample.first, 3, 8, sample.forwarded)
			add("model.response", "d", "b", "response-2", sample.second, 4, 8, true)
			without, twice := index.compare(sent)
			if (without == 0 && twice == 0) != sample.valid {
				t.Fatalf("%d missing, %d duplicates", without, twice)
			}
		})
	}
}
