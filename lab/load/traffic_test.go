package load

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEmptyResponseSetHasNoPassingLatencySample(t *testing.T) {
	r := &Result{}
	if failed := latency(r, "gateway", []Sent{{Error: "timeout"}}, true); failed != 1 {
		t.Fatal("the missing response was not counted")
	}
	for _, metric := range r.Metrics {
		if metric.Met != nil && *metric.Met {
			t.Fatal("a missing latency sample passed its target")
		}
	}
}

func TestWrongModelAnswerIsAnError(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"another answer"}}]}`))
	}))
	defer bad.Close()
	_, body := prompt("w0", 0)
	if err := send(t.Context(), bad.Client(), bad.URL, "", body, &Sent{}); err == nil {
		t.Fatal("counted an incorrect business answer as success")
	}
}

func TestOnlyIndependentlyMatchedDeliveriesHaveLatencySamples(t *testing.T) {
	r := &Result{}
	sent := []Sent{
		{Total: 90 * time.Millisecond, StandIn: 40 * time.Millisecond, Arrived: 1, Digest: "receipt", Decision: "decision"},
		{Arrived: 0, Decision: "missing"},
		{Arrived: 2, Digest: "duplicate", Decision: "twice"},
		{Arrived: 1, Digest: "receipt"},
		{Arrived: 1, Decision: "decision"},
	}
	if failed := latency(r, "gateway", sent, true); failed != 4 {
		t.Fatalf("counted %d unmatched requests, expected 4", failed)
	}
	if r.value("gateway.requests") != 5 || r.value("gateway.errors") != 4 || r.value("gateway.added.p99") != 50 {
		t.Fatal("incorrect latency or request denominator")
	}
	for _, m := range r.Metrics {
		if m.ID == "gateway.added.p99" && (m.Met == nil || *m.Met) {
			t.Fatal("a p99 equal to the strict threshold passed")
		}
	}
}
