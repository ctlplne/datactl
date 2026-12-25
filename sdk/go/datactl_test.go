package datactl

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// fake is a gateway that answers like the contract says, to test the client.
func fake(t *testing.T, allow bool, valid bool) (*httptest.Server, *[]string) {
	var calls []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer dctl_svc_x" {
			w.WriteHeader(401)
			return
		}
		b, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/v1/decisions", "/v1/decisions/stream":
			out := map[string]any{"decision_id": "dcn_1", "outcome": "deny", "digest": "sha256:x"}
			if allow {
				var in struct {
					Content struct{ File struct{ Data string } }
				}
				_ = json.Unmarshal(b, &in)
				out = map[string]any{"decision_id": "dcn_1", "outcome": "allow", "verdict": "v.v.v", "digest": "sha256:x"}
			}
			_ = json.NewEncoder(w).Encode(out)
		case "/v1/verdicts/check":
			_ = json.NewEncoder(w).Encode(map[string]any{"valid": valid, "code": "verdict_other_content"})
		case "/v1/receipts":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(s.Close)
	return s, &calls
}

func TestTransferSendsOnlyWhatIsAllowed(t *testing.T) {
	s, calls := fake(t, true, true)
	c := &Client{BaseURL: s.URL, Token: "dctl_svc_x"}
	var sent []byte
	d, err := c.Transfer(context.Background(), Request{Action: "file.transfer", Destination: Destination{ID: "dst_1"}}, []byte("hello"), func(_ context.Context, b []byte) (int, error) {
		sent = b
		return 200, nil
	})
	if err != nil || !d.Allowed() || string(sent) != "hello" {
		t.Fatalf("%v %v %q", err, d, sent)
	}
	if got := *calls; len(got) != 3 || got[2] != "/v1/receipts" {
		t.Fatalf("calls: %v", got)
	}
}

func TestTransferDoesNotSendWhenRefusedOrVerdictFails(t *testing.T) {
	for name, tc := range map[string]struct{ allow, valid bool }{"refused": {false, true}, "bad verdict": {true, false}} {
		s, _ := fake(t, tc.allow, tc.valid)
		c := &Client{BaseURL: s.URL, Token: "dctl_svc_x"}
		called := false
		_, err := c.Transfer(context.Background(), Request{Action: "file.transfer", Destination: Destination{ID: "dst_1"}}, []byte("x"), func(context.Context, []byte) (int, error) {
			called = true
			return 200, nil
		})
		if err == nil || called {
			t.Errorf("%s: err=%v sent=%v", name, err, called)
		}
	}
}

func TestErrorsCarryTheCode(t *testing.T) {
	s, _ := fake(t, true, true)
	c := &Client{BaseURL: s.URL, Token: "wrong"}
	if _, err := c.Decide(context.Background(), Request{Action: "file.transfer"}); err == nil {
		t.Fatal("no error")
	} else if e, ok := err.(*Error); !ok || e.Status != 401 {
		t.Fatalf("%v", err)
	}
}

func TestDigest(t *testing.T) {
	if Digest([]byte("abc")) != "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal("digest")
	}
}

// In a deployment that only observes, the gateway says so, and nothing is held
// back.
func TestObserveModeDoesNotBlock(t *testing.T) {
	var paths []string
	var got []byte
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/v1/decisions/stream" {
			got = b
			_, _ = w.Write([]byte(`{"decision_id":"dcn_1","outcome":"deny","enforced":false,"digest":"sha256:x"}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer s.Close()
	c := &Client{BaseURL: s.URL, Token: "dctl_svc_x"}
	sent := false
	d, err := c.Transfer(context.Background(), Request{Action: "file.transfer", Destination: Destination{ID: "dst_1"}}, []byte("hello"), func(context.Context, []byte) (int, error) {
		sent = true
		return 200, nil
	})
	if err != nil || !sent || !d.Allowed() || string(got) != "hello" {
		t.Fatalf("err=%v sent=%v streamed=%q", err, sent, got)
	}
	if len(paths) != 2 || paths[1] != "/v1/receipts" {
		t.Fatalf("calls: %v", paths)
	}
}

// An answer that does not say whether it is enforced is treated as enforced.
func TestAnAnswerWithoutEnforcedIsEnforced(t *testing.T) {
	if (&Decision{Outcome: "deny"}).Allowed() {
		t.Fatal("a refusal was allowed")
	}
}
