package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/parse"
)

func (a *api) check(q VerdictQuestion) VerdictAnswer {
	a.t.Helper()
	var v VerdictAnswer
	a.do(http.MethodPost, "/v1/verdicts/check", q, nil).into(a.t, &v)
	return v
}

func (a *api) allowedText(text string) (*AppDecision, VerdictQuestion) {
	a.t.Helper()
	d, r := a.decide(AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{Text: text}}, nil)
	if d.Verdict == "" {
		a.t.Fatalf("not allowed: %d %s", r.status, r.body)
	}
	return d, VerdictQuestion{Verdict: d.Verdict, Digest: d.Digest, Destination: "dst_partner", Action: string(decision.ActionFileTransfer)}
}

// Item 1.
func TestVerdictEndsWhenThePolicyOrTheDestinationChanges(t *testing.T) {
	a := newAPI(t)
	_, q := a.allowedText("Figures for the partner.")
	for name, c := range map[string]struct {
		change, undo func(*bundle.Bundle)
		code         string
	}{
		"another policy set digest":  {func(b *bundle.Bundle) { b.PolicyDigest = "sha256:other" }, func(b *bundle.Bundle) { b.PolicyDigest = "sha256:1" }, VerdictPolicy},
		"another policy set":         {func(b *bundle.Bundle) { b.PolicySet = "pol_other" }, func(b *bundle.Bundle) { b.PolicySet = "pol_test" }, VerdictPolicy},
		"destination loses approval": {func(b *bundle.Bundle) { b.Destinations[0].Trust = "unapproved" }, func(b *bundle.Bundle) { b.Destinations[0].Trust = "approved_external" }, VerdictDestChanged},
		"destination moves":          {func(b *bundle.Bundle) { b.Destinations[0].Locality = "local" }, func(b *bundle.Bundle) { b.Destinations[0].Locality = "external" }, VerdictDestChanged},
		"destination retired": {func(b *bundle.Bundle) { b.Destinations[0].ID = "dst_new"; b.Routes[0].DestinationID = "dst_new" }, func(b *bundle.Bundle) {
			b.Destinations[0].ID = "dst_partner"
			b.Routes[0].DestinationID = "dst_partner"
		}, VerdictOtherDest},
	} {
		a.publish(c.change)
		if v := a.check(q); v.Valid || v.Code != c.code {
			t.Errorf("%s: %+v, want %s", name, v, c.code)
		}
		a.publish(c.undo)
		if v := a.check(q); !v.Valid {
			t.Errorf("%s undone: %+v", name, v)
		}
	}
}

// Item 2.
func TestVerdictHoldsAtEveryCopyOfAGatewayAndNowhereElse(t *testing.T) {
	a := newAPI(t)
	_, q := a.allowedText("Figures for the partner.")
	copyOf := func(token string) *api {
		t.Helper()
		cfg := a.g.cfg
		cfg.StateDir, cfg.Token = t.TempDir(), token
		g, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = g.spool.close() })
		r := &rig{t: t, g: g, clock: a.clock, b: a.b, token: a.token, agent: a.agent}
		r.install()
		srv := httptest.NewServer(g)
		t.Cleanup(srv.Close)
		return &api{rig: r, srv: srv, partner: a.partner}
	}
	if v := copyOf(a.g.cfg.Token).check(q); !v.Valid {
		t.Errorf("another copy of the same gateway refuses the verdict: %+v", v)
	}
	if v := copyOf(crypto.NewToken("svc")).check(q); v.Valid || v.Code != VerdictMalformed {
		t.Errorf("another gateway accepts the verdict: %+v", v)
	}
	// A receiver of a callback has no token; the public half is open to it.
	resp, err := http.Get(a.srv.URL + "/v1/keys")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var keys struct {
		Key string `json:"verdict_key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&keys); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the public key is not open: %d %v", resp.StatusCode, err)
	}
	if _, err := crypto.ParsePublicKey(keys.Key); err != nil {
		t.Fatal(err)
	}
}

// Item 3.
func TestIdempotencyKeepsNoContent(t *testing.T) {
	a := newAPI(t, func(o *rigOptions) {
		o.policy = strings.Replace(channelPolicy, "  - id: partner-transfer\n", `  - id: minimised-transfer
    effect: allow
    match:
      all:
        - {fact: destination.id, op: eq, value: dst_partner}
        - {fact: content.fields, op: has_any, value: ["order.status"]}
    obligations:
      - {type: minimize, allow_fields: [order.status, order.id]}
  - id: partner-transfer
`, 1)
	})
	req := AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{Record: json.RawMessage(`{"order":{"id":"HO-1001","status":"in transit","note":"zebra-marker-text"}}`)}}
	h := map[string]string{"Idempotency-Key": "k1"}
	d1, r := a.decide(req, h)
	if d1.Content == nil || strings.Contains(d1.Content.Text, "zebra") {
		t.Fatalf("not minimised: %s", r.body)
	}
	seal := a.g.sealKey().Derive("api-store")
	_ = seal
	// What the store holds, opened with its key, has neither the content that
	// was released nor what was removed.
	entries, _ := os.ReadDir(filepath.Join(a.g.cfg.StateDir, "api"))
	for _, e := range entries {
		raw, _ := os.ReadFile(filepath.Join(a.g.cfg.StateDir, "api", e.Name()))
		if bytes.Contains(raw, []byte("in transit")) {
			t.Error("released content in the clear")
		}
	}
	var stored idemEntry
	if !a.g.store.get("idem", a.agent+"|k1", &stored) {
		t.Fatal("no entry")
	}
	if bytes.Contains(stored.Body, []byte("in transit")) || bytes.Contains(stored.Body, []byte("zebra")) {
		t.Errorf("the idempotency entry keeps content: %s", stored.Body)
	}
	d2, r2 := a.decide(req, h)
	if !d2.Replay || d2.Content == nil || d2.Content.Text != d1.Content.Text || d2.Digest != d1.Digest || d2.Verdict != d1.Verdict {
		t.Fatalf("the replay does not give the same answer: %s", r2.body)
	}
	// When the recomputed content is not what was decided, the key conflicts.
	stored.Body = bytes.Replace(stored.Body, []byte(d1.Digest), []byte(sha([]byte("x"))), 1)
	if err := a.g.store.put("idem", a.agent+"|k1", stored, a.clock.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, r := a.decide(req, h); r.status != http.StatusUnprocessableEntity || !strings.Contains(string(r.body), "idempotency_conflict") {
		t.Fatalf("a replay that does not match the digest: %d %s", r.status, r.body)
	}
}

// Item 4.
func TestInspectionWithABadCallbackAddressIsRefused(t *testing.T) {
	a := newAPI(t)
	for _, u := range []string{"http://[::1", "http://bad host/x", "://", "%zz"} {
		_, r := a.startInspection([]byte("a,b\n"), "a.csv", func(in *InspectionStart) { in.Callback = &Callback{URL: u} })
		if r.status != http.StatusBadRequest {
			t.Errorf("%q: %d %s", u, r.status, r.body)
		}
	}
}

// Item 5.
func TestAbandonedUploadsAreForgotten(t *testing.T) {
	a := newAPI(t)
	ins, _ := a.startInspection([]byte("a,b\n1,2\n"), "a.csv", nil)
	a.putPart(ins.ID, 1, []byte("a,b\n"))
	a.clock.add(receivingIdle + time.Minute)
	a.g.jobs.expire()
	var got Inspection
	a.do(http.MethodGet, "/v1/inspections/"+ins.ID, nil, nil).into(t, &got)
	if got.State != "cancelled" {
		t.Fatalf("state %s", got.State)
	}
	a.clock.add(resultRetention + time.Hour)
	a.g.jobs.expire()
	if r := a.do(http.MethodGet, "/v1/inspections/"+ins.ID, nil, nil); r.status != http.StatusNotFound {
		t.Errorf("still in memory: %d", r.status)
	}
	if _, err := os.Stat(filepath.Join(a.g.cfg.StateDir, "inspect", ins.ID)); err == nil {
		t.Error("still on disk")
	}
}

// Item 6.
func TestRoomIsReservedForAnnouncedSizes(t *testing.T) {
	a := newAPI(t, func(o *rigOptions) { o.cfg = func(c *Config) { c.InspectDiskBytes = 10_000 } })
	data := bytes.Repeat([]byte("a"), 6000)
	ins, r := a.startInspection(data, "1.txt", nil)
	if r.status != 201 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if _, r := a.startInspection(bytes.Repeat([]byte("b"), 6000), "2.txt", nil); r.status != http.StatusInsufficientStorage {
		t.Fatalf("a second upload was promised room that the first already has: %d", r.status)
	}
	a.do(http.MethodDelete, "/v1/inspections/"+ins.ID, nil, nil)
	if _, r := a.startInspection(bytes.Repeat([]byte("b"), 6000), "2.txt", nil); r.status != 201 {
		t.Fatalf("cancelling did not give the room back: %d", r.status)
	}
}

// Item 7. Run with -race.
func TestCancelWhileInspecting(t *testing.T) {
	started, release := make(chan struct{}, 8), make(chan struct{})
	a := newAPI(t, func(o *rigOptions) {
		o.cfg = func(c *Config) {
			c.Parse = func(ctx context.Context, name string, r io.Reader, lim parse.Limits, sink parse.Sink) (parse.Result, error) {
				started <- struct{}{}
				<-release
				return parse.Parse(ctx, name, r, lim, sink)
			}
		}
	})
	data := bytes.Repeat([]byte("steady line of text\n"), 4000)
	for range 4 {
		ins := upload(t, a, data, "x.txt", 8<<10)
		<-started
		done := make(chan struct{})
		go func() {
			defer close(done)
			a.do(http.MethodDelete, "/v1/inspections/"+ins.ID, nil, nil)
		}()
		release <- struct{}{}
		<-done
		if got := a.waitState(ins.ID, "cancelled", "done", "failed"); got.State == "failed" {
			t.Fatalf("a cancelled inspection failed: %+v", got.Error)
		}
	}
}

// restartAPI stops the gateway and starts a new process over the same state.
func (a *api) restart(change func(*Config)) {
	a.t.Helper()
	a.srv.Close()
	a.cancel()
	a.wg.Wait()
	_ = a.g.spool.close()
	cfg := a.g.cfg
	if change != nil {
		change(&cfg)
	}
	g, err := New(cfg)
	if err != nil {
		a.t.Fatal(err)
	}
	a.g = g
	a.install()
	ctx, cancel := contextWithCancel()
	a.cancel = cancel
	a.wg.Add(1)
	go func() { defer a.wg.Done(); g.jobs.run(ctx) }()
	a.srv = httptest.NewServer(g)
	a.t.Cleanup(a.srv.Close)
}

func withHook(hook *sink) func(*rigOptions) {
	return func(o *rigOptions) {
		prev := o.bundle
		hh, hp := hostPortOf(&testing.T{}, hook.URL)
		o.bundle = func(b *bundle.Bundle) {
			if prev != nil {
				prev(b)
			}
			b.Destinations = append(b.Destinations, bundle.Destination{ID: "dst_hook", Name: "Hook", Kind: "application", Trust: "approved", Locality: "local", Hosts: []bundle.Host{{Host: hh, Port: hp}}})
		}
	}
}

// Item 8.
func TestPendingCallbacksSurviveARestart(t *testing.T) {
	hook := newSink(t)
	var block atomic.Bool
	block.Store(true)
	gate := make(chan struct{})
	hook.Config.Handler = func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if block.Load() {
				select {
				case <-r.Context().Done():
				case <-gate:
				}
				return
			}
			next.ServeHTTP(w, r)
		})
	}(hook.Config.Handler)
	defer close(gate)
	a := newAPI(t, withHook(hook))
	data := []byte("id,name\n1,Parts\n")
	ins, _ := a.startInspection(data, "p.csv", func(in *InspectionStart) { in.Callback = &Callback{URL: hook.URL + "/done"} })
	a.putPart(ins.ID, 1, data)
	a.do(http.MethodPost, "/v1/inspections/"+ins.ID+"/complete", CompleteInspection{Parts: 1}, nil)
	a.waitState(ins.ID, "done")
	block.Store(false)
	a.restart(nil)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var got Inspection
		a.do(http.MethodGet, "/v1/inspections/"+ins.ID, nil, nil).into(t, &got)
		if got.Callback == "delivered" && hook.count() >= 1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the callback that was pending when the process stopped never arrived")
}

// Item 8, a result too large to send.
func TestOversizedCallbackIsMarkedFailed(t *testing.T) {
	hook := newSink(t)
	a := newAPI(t, withHook(hook))
	data := []byte("id,name\n1,Parts\n")
	ins, _ := a.startInspection(data, "p.csv", func(in *InspectionStart) { in.Callback = &Callback{URL: hook.URL + "/done"} })
	a.putPart(ins.ID, 1, data)
	a.g.jobs.payloadMax = 10
	a.do(http.MethodPost, "/v1/inspections/"+ins.ID+"/complete", CompleteInspection{Parts: 1}, nil)
	a.waitState(ins.ID, "done")
	deadline := time.Now().Add(5 * time.Second)
	var got Inspection
	for time.Now().Before(deadline) {
		a.do(http.MethodGet, "/v1/inspections/"+ins.ID, nil, nil).into(t, &got)
		if got.Callback == "failed" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got.Callback != "failed" || got.CallbackError == "" {
		t.Fatalf("callback %q reason %q", got.Callback, got.CallbackError)
	}
}

// Item 9.
func TestQueuedInspectionsAreNotLostWhenSlotsShrink(t *testing.T) {
	a := newAPI(t, func(o *rigOptions) { o.cfg = func(c *Config) { c.InspectQueue = 40 } })
	a.cancel() // no worker takes anything: the jobs stay queued
	a.wg.Wait()
	data := []byte("id,name\n1,Parts\n")
	var ids []string
	for range 30 {
		ids = append(ids, upload(t, a, data, "p.csv", len(data)).ID)
	}
	a.restart(func(c *Config) { c.InspectQueue = 1 })
	for _, id := range ids {
		a.waitState(id, "done")
	}
}

// Item 10.
func TestTheAnswerSaysWhetherItIsEnforced(t *testing.T) {
	for _, mode := range []decision.Mode{decision.ModeEnforce, decision.ModeObserve} {
		a := newAPI(t, func(o *rigOptions) {
			prev := o.bundle
			o.bundle = func(b *bundle.Bundle) {
				prev(b)
				b.Mode = mode
			}
		})
		d, r := a.decide(AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{Text: "card_number: " + card()}}, nil)
		var raw map[string]any
		r.into(t, &raw)
		if got, want := raw["enforced"], mode == decision.ModeEnforce; got != want {
			t.Errorf("%s: enforced = %v", mode, got)
		}
		_ = d
	}
}

// Item 11, the gateway's side: a file name is percent-encoded in its header.
func TestStreamedFileNameIsDecoded(t *testing.T) {
	var names []string
	a := newAPI(t, func(o *rigOptions) {
		o.cfg = func(c *Config) {
			c.Parse = func(ctx context.Context, name string, r io.Reader, lim parse.Limits, sink parse.Sink) (parse.Result, error) {
				names = append(names, name)
				return parse.Parse(ctx, name, r, lim, sink)
			}
		}
	})
	meta := base64.RawURLEncoding.EncodeToString(mustJSON(t, AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest()}))
	if r := a.do(http.MethodPost, "/v1/decisions/stream", []byte("a,b\n1,2\n"), map[string]string{"Datactl-Request": meta, "Datactl-Filename": "%C5%81%C3%B3d%C5%BA.csv"}); r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if len(names) != 1 || names[0] != "Łódź.csv" {
		t.Fatalf("parsed as %q", names)
	}
}

// The documented way to check a callback's signature, written with nothing of
// this repository.
func TestCallbackSignatureCanBeCheckedAsDocumented(t *testing.T) {
	hook := newSink(t)
	a := newAPI(t, withHook(hook))
	data := []byte("id,name\n1,Parts\n")
	ins, _ := a.startInspection(data, "p.csv", func(in *InspectionStart) { in.Callback = &Callback{URL: hook.URL + "/done"} })
	a.putPart(ins.ID, 1, data)
	a.do(http.MethodPost, "/v1/inspections/"+ins.ID+"/complete", CompleteInspection{Parts: 1}, nil)
	a.waitState(ins.ID, "done")
	deadline := time.Now().Add(10 * time.Second)
	for hook.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	resp, err := http.Get(a.srv.URL + "/v1/keys")
	if err != nil {
		t.Fatal(err)
	}
	var keys struct {
		Key string `json:"verdict_key"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&keys)
	_ = resp.Body.Close()
	b64, ok := strings.CutPrefix(keys.Key, "ed25519:decision-receipt:")
	public, err := base64.StdEncoding.DecodeString(b64)
	if !ok || err != nil {
		t.Fatalf("key %q", keys.Key)
	}
	parts := strings.Split(hook.sigs[0], ".")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	message := append([]byte("datactl/decision-receipt/v1\x00"), parts[0]+"."+parts[1]...)
	if !ed25519.Verify(public, message, sig) {
		t.Fatal("the documented check fails")
	}
}
