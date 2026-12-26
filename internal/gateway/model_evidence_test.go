package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
)

// Both boundaries run in memory. The gateway uses its real enforcement
// policy, classifier, encoder and on-disk spool.
type bufferedModel func(*http.Request) (*http.Response, error)

func (m bufferedModel) RoundTrip(r *http.Request) (*http.Response, error) { return m(r) }

const maskModelCard = "{id: protect, effect: allow, obligations: [{type: redact, classes: [payment.pan], strategy: mask}], match: {fact: action, op: eq, value: model.response}}"
const modelPrompt = `{"model":"test","messages":[{"role":"user","content":"Shipping update"}]}`
const modelAnswer = `{"choices":[{"message":{"role":"assistant","content":"On schedule."}}]}`

func modelExchange(t *testing.T, policyRule, body string, received func(*spool)) (*Gateway, *http.Request) {
	t.Helper()
	r := newRig(t, func(o *rigOptions) {
		if policyRule != "" {
			o.policy = strings.Replace(channelPolicy, "rules:\n", "rules:\n  - "+policyRule+"\n", 1)
		}
		o.bundle = func(b *bundle.Bundle) {
			b.Destinations = []bundle.Destination{{ID: "dst_model", Kind: "model", Trust: "approved", Locality: "local", Hosts: []bundle.Host{{Host: "model.example", Port: 443}}}}
			b.Routes = []bundle.Route{{Name: "test", Kind: "model", Protocol: "openai", Upstream: "https://model.example", DestinationID: "dst_model"}}
			b.Agents[0].Routes = []string{"test"}
		}
	})
	r.g.upstream = bufferedModel(func(req *http.Request) (*http.Response, error) {
		defer req.Body.Close()
		b, err := io.ReadAll(req.Body)
		if err != nil || string(b) != modelPrompt {
			t.Error("receiver did not get the expected request")
		}
		if received != nil {
			received(r.g.spool)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	req := httptest.NewRequest(http.MethodPost, "/model/test/v1/chat/completions", strings.NewReader(modelPrompt))
	req.Header.Set("Authorization", "Bearer "+r.token)
	return r.g, req
}

type replyWriter struct {
	*httptest.ResponseRecorder
	beforeHeader func()
	fault        string
}

func (w *replyWriter) WriteHeader(code int) {
	if w.beforeHeader != nil {
		w.beforeHeader()
	}
	w.ResponseRecorder.WriteHeader(code)
}

func (w *replyWriter) Write(p []byte) (int, error) {
	switch w.fault {
	case "write":
		return 0, io.ErrClosedPipe
	case "short":
		return w.ResponseRecorder.Write(p[:len(p)/2])
	}
	return w.ResponseRecorder.Write(p)
}

func (w *replyWriter) FlushError() error {
	switch w.fault {
	case "flush":
		return io.ErrClosedPipe
	case "unsupported":
		return http.ErrNotSupported
	}
	w.ResponseRecorder.Flush()
	return nil
}

func responsePair(t *testing.T, s *spool, status string) gatewayctl.Record {
	t.Helper()
	recs := s.batch(3)
	if len(recs) != 2 || recs[0].Request.Action != decision.ActionModelSubmit || recs[0].Release.Status != "forwarded" || recs[1].Request.Action != decision.ActionModelResponse || recs[1].Release.Status != status {
		t.Fatalf("missing submission or expected %s response, got %d records", status, len(recs))
	}
	x, y := recs[0], recs[1]
	if x.Request.ID == "" || x.Request.Operation != x.Request.ID || y.Request.Operation != x.Request.ID || x.Request.ID == y.Request.ID || y.Decision.RequestID != y.Request.ID || y.Prev != x.Digest {
		t.Error("the separate decisions cannot be joined to the original submission")
	}
	return y
}

func TestBufferedModelEvidenceBeforeRelease(t *testing.T) {
	for _, tc := range []struct {
		name, rule, body, status string
	}{
		{"unaltered", "", modelAnswer, "forwarded"},
		{"redacted", maskModelCard, strings.Replace(modelAnswer, "On schedule.", "Card number "+card(), 1), "transformed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, req := modelExchange(t, tc.rule, tc.body, nil)
			s := g.spool
			var synced atomic.Int32
			s.sync = func(f *os.File) error {
				if err := datasync(f); err != nil {
					return err
				}
				synced.Add(1)
				return nil
			}
			image := t.TempDir()
			w := &replyWriter{ResponseRecorder: httptest.NewRecorder()}
			w.beforeHeader = func() {
				if synced.Load() != 2 {
					t.Error("the response header preceded a durable intent")
				}
				// Restart with precisely what was on disk when the first
				// header left, without the later release observation.
				for _, name := range []string{"copy-id", "records.jsonl"} {
					b, err := os.ReadFile(filepath.Join(s.dir, name))
					if err != nil {
						t.Fatal(err)
					}
					if err = os.WriteFile(filepath.Join(image, name), b, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			g.ServeHTTP(w, req)
			if w.Code != http.StatusOK || (tc.status == "forwarded" && w.Body.String() != tc.body) || (tc.status == "transformed" && (strings.Contains(w.Body.String(), card()) || !strings.Contains(w.Body.String(), "****"))) {
				t.Fatal("the client did not receive the permitted answer")
			}
			y := responsePair(t, s, tc.status)
			if y.Decision.ID != w.Header().Get("Datactl-Decision") || y.Release.Digest != digest(w.Body.Bytes()) || y.Release.Bytes != int64(w.Body.Len()) {
				t.Error("client headers or bytes do not match the final observation")
			}
			for range 2 {
				replayed, err := openSpool(image, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = replayed.close() })
				recovered := responsePair(t, replayed, "unknown")
				if recovered.Decision.ID != y.Decision.ID || recovered.Release.Digest != y.Release.Digest || recovered.Release.Bytes != y.Release.Bytes {
					t.Error("interrupted recovery lost the exact proposed release")
				}
				for range 2 {
					if err = replayed.close(); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}

func TestBufferedModelEvidenceRefusals(t *testing.T) {
	for _, fault := range []string{"capacity", "writeback", "denied"} {
		t.Run(fault, func(t *testing.T) {
			rule := ""
			want := http.StatusServiceUnavailable
			if fault == "denied" {
				rule = "{id: stop-answer, tier: guardrail, effect: deny, code: restricted_class, reason: Keep this answer local., match: {fact: action, op: eq, value: model.response}}"
				want = http.StatusForbidden
			}
			g, req := modelExchange(t, rule, modelAnswer, func(s *spool) {
				s.mu.Lock()
				defer s.mu.Unlock()
				switch fault {
				case "capacity":
					// Preserve the resource reservation for the already
					// admitted submission, without room for a second intent.
					s.max = s.size + s.reserved
				case "writeback":
					s.sync = func(*os.File) error { return errors.New("test disk error") }
				}
			})
			w := httptest.NewRecorder()
			g.ServeHTTP(w, req)
			if w.Code != want || bytes.Contains(w.Body.Bytes(), []byte("On schedule.")) || w.Header().Get("Datactl-Decision") != "" {
				t.Errorf("an unconfirmed or denied response escaped with status %d", w.Code)
			}
			if fault == "capacity" {
				recs := g.spool.batch(3)
				if len(recs) == 0 || recs[0].Release.Status != "forwarded" || len(recs) > 1 && recs[1].Release.Status != "withheld" {
					t.Error("the capacity limit lost or misrepresented a release")
				}
				return
			}
			responsePair(t, g.spool, "withheld")
		})
	}
}

func TestBufferedModelEvidenceClientFailure(t *testing.T) {
	for _, fault := range []string{"cancel", "write", "short", "flush", "unsupported"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			g, req := modelExchange(t, "", modelAnswer, func(*spool) {
				if fault == "cancel" {
					cancel()
				}
			})
			w := &replyWriter{ResponseRecorder: httptest.NewRecorder(), fault: fault}
			g.ServeHTTP(w, req.WithContext(ctx))
			if fault == "cancel" && (w.Body.Len() != 0 || w.Header().Get("Datactl-Decision") != "") {
				t.Error("attempted to release an answer to a canceled application")
			}
			want := "interrupted"
			if fault == "unsupported" {
				want = "unknown"
			}
			r := responsePair(t, g.spool, want)
			if fault == "short" && (r.Release.Bytes != int64(w.Body.Len()) || r.Release.Digest != digest(w.Body.Bytes())) {
				t.Error("the evidence described the full response after a partial write")
			}
			if r.Release.Note == "" {
				t.Error("missing explanation for incomplete delivery")
			}
			if fault == "cancel" && (r.Release.Bytes != 0 || r.Release.Digest != "") {
				t.Error("reported bytes for a canceled release")
			}
		})
	}
}

func TestBufferedModelEvidenceBindsInputAndOutput(t *testing.T) {
	raw := strings.Replace(modelAnswer, "On schedule.", "Card number "+card(), 1)
	g, req := modelExchange(t, maskModelCard, raw, nil)
	// A whitespace-only wire difference makes the input distinct from
	// the encoded submission at the model, without changing its meaning.
	req.Body = io.NopCloser(strings.NewReader(modelPrompt + "\n"))
	req.ContentLength++
	w := httptest.NewRecorder()
	g.ServeHTTP(w, req)
	responsePair(t, g.spool, "transformed")
	for i, rec := range g.spool.batch(2) {
		wire := []string{modelPrompt + "\n", raw}[i]
		observed := []string{modelPrompt, w.Body.String()}[i]
		if rec.Request.Content == nil || rec.Request.Content.Digest != digest([]byte(wire)) || rec.Release.Digest != digest([]byte(observed)) {
			t.Errorf("decision %d failed to distinguish inspected and released bytes", i)
		}
		b, err := json.Marshal(rec.Request)
		if err != nil || digest(b) != rec.Decision.RequestDigest {
			t.Errorf("decision %d no longer matches the request it covers", i)
		}
	}
}
