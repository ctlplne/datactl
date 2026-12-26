package load

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Exercise the HTTP client's response path without opening a listener.
type inProcessModel struct{ http.Handler }

func (model inProcessModel) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	recorder := httptest.NewRecorder()
	model.ServeHTTP(recorder, r)
	return recorder.Result(), nil
}

// The business answer is correct but belongs to a different request.
func TestLoadRejectsSwappedCompletion(t *testing.T) {
	model := inProcessModel{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Datactl-Decision", "decision")
		_, _ = io.WriteString(w, `{"id":"cmpl-load-request-a1-000000002","object":"chat.completion","model":"stand-in","choices":[{"index":0,"message":{"role":"assistant","content":"The plan is on schedule."},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":6,"total_tokens":1006}}`)
	})}
	key, body := prompt("a1", 1)
	if err := send(t.Context(), &http.Client{Transport: model}, "http://standin.test", "", body, &Sent{Key: key}); err == nil {
		t.Fatal("a different request's completion was accepted")
	}
}

func TestLoadReceiptsAreUniqueForEachCompletion(t *testing.T) {
	model := &standIn{seen: map[string]served{}}
	client := &http.Client{Transport: inProcessModel{http.HandlerFunc(model.answer)}}
	seen := map[string]bool{}
	for _, n := range []int{0, 89999} {
		key, body := prompt("s1", n)
		x := Sent{Key: key}
		if err := send(t.Context(), client, "http://standin.test", "", body, &x); err != nil {
			t.Fatal("the original prompt and answer did not round trip")
		}
		m := model.seen[key]
		if m.times != 1 || m.digest == "" || x.AppDigest == "" || seen[x.AppDigest] {
			t.Fatal("model delivery or application receipt was missing or ambiguous")
		}
		seen[x.AppDigest] = true
	}
}

// startGateway sends a readiness probe before drive creates scheduled entries.
func TestLoadReadinessProbeChecksItsOwnCompletion(t *testing.T) {
	model := &standIn{seen: map[string]served{}}
	client := &http.Client{Transport: inProcessModel{http.HandlerFunc(model.answer)}}
	_, body := prompt("w0", 0)
	var probe Sent
	if err := send(t.Context(), client, "http://standin.test", "", body, &probe); err != nil {
		t.Fatal("a valid readiness answer was rejected")
	}
}

func TestLoadCorrectIDDoesNotExcuseWrongBusinessAnswer(t *testing.T) {
	model := inProcessModel{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"id":"cmpl-load-request-a1-000000001","choices":[{"message":{"role":"assistant","content":"different text"}}]}`)
	})}
	key, body := prompt("a1", 1)
	if err := send(t.Context(), &http.Client{Transport: model}, "http://standin.test", "", body, &Sent{Key: key}); err == nil {
		t.Fatal("a matching completion identifier hid a wrong answer")
	}
}
