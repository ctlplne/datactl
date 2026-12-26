package load

import (
	"errors"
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
		{Arrived: 1, Digest: "prompt-A", Decision: "response-1", AppDigest: "answer-A"},
		{Arrived: 1, Digest: "prompt-B", Decision: "response-2", AppDigest: "answer-B"},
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
			index.add("model.submit", "s1", "prompt-A", true)
			index.add("model.submit", "s2", "prompt-B", true)
			index.add("model.response", "response-1", sample.first, sample.forwarded)
			index.add("model.response", "response-2", sample.second, true)
			without, twice := index.compare(sent)
			if (without == 0 && twice == 0) != sample.valid {
				t.Fatalf("%d missing, %d duplicates", without, twice)
			}
		})
	}
}
