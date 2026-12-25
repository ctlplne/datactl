package mcp_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/mcp"
)

type rawResp struct {
	*http.Response
	Body []byte
}

func doRaw(t testing.TB, env *httpEnv, method string, hdr map[string]string, body string) rawResp {
	t.Helper()
	req, err := http.NewRequest(method, env.ts.URL, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := env.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return rawResp{resp, b}
}

func initBody(rev mcp.Revision) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":%q,"capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}`, rev)
}

// openSession initialises a legacy session and returns its id.
func openSession(t testing.TB, env *httpEnv, rev mcp.Revision) string {
	t.Helper()
	r := doRaw(t, env, http.MethodPost, nil, initBody(rev))
	if r.StatusCode != http.StatusOK {
		t.Fatalf("initialize: %d %s", r.StatusCode, r.Body)
	}
	sid := r.Header.Get(mcp.HeaderSessionID)
	if sid == "" {
		t.Fatal("no session id")
	}
	hdr := map[string]string{mcp.HeaderSessionID: sid, mcp.HeaderProtocolVersion: string(rev)}
	if n := doRaw(t, env, http.MethodPost, hdr, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); n.StatusCode != http.StatusAccepted {
		t.Fatalf("initialized: %d", n.StatusCode)
	}
	return sid
}

func TestHTTPSessionRules(t *testing.T) {
	s := newTestServer(t, nil)
	env := startHTTP(t, s, mcp.StreamableServerOptions{})
	rev := mcp.Rev20251125
	sid := openSession(t, env, rev)
	good := map[string]string{mcp.HeaderSessionID: sid, mcp.HeaderProtocolVersion: string(rev)}
	list := `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	check := func(name string, hdr map[string]string, body string, want int) {
		t.Helper()
		if r := doRaw(t, env, http.MethodPost, hdr, body); r.StatusCode != want {
			t.Errorf("%s: status %d (%s), want %d", name, r.StatusCode, r.Body, want)
		}
	}
	check("ok", good, list, http.StatusOK)
	check("no session", map[string]string{mcp.HeaderProtocolVersion: string(rev)}, list, http.StatusBadRequest)
	check("unknown session", map[string]string{mcp.HeaderSessionID: "nope", mcp.HeaderProtocolVersion: string(rev)}, list, http.StatusNotFound)
	check("no version header", map[string]string{mcp.HeaderSessionID: sid}, list, http.StatusBadRequest)
	check("version mismatch", map[string]string{mcp.HeaderSessionID: sid, mcp.HeaderProtocolVersion: string(mcp.Rev20250618)}, list, http.StatusBadRequest)
	check("unknown version", map[string]string{mcp.HeaderSessionID: sid, mcp.HeaderProtocolVersion: "1999-01-01"}, list, http.StatusBadRequest)
	check("wrong content type", map[string]string{mcp.HeaderSessionID: sid, mcp.HeaderProtocolVersion: string(rev), "Content-Type": "text/plain"}, list, http.StatusUnsupportedMediaType)
	check("bad json", good, `{"jsonrpc":"2.0",`, http.StatusBadRequest)
	check("batch refused on 2025-11-25", good, "["+list+"]", http.StatusBadRequest)
	check("duplicate keys refused", good, `{"jsonrpc":"2.0","id":3,"id":4,"method":"ping"}`, http.StatusBadRequest)
	// GET without Accept SSE
	if r := doRaw(t, env, http.MethodGet, map[string]string{mcp.HeaderSessionID: sid, mcp.HeaderProtocolVersion: string(rev), "Accept": "application/json"}, ""); r.StatusCode != http.StatusNotAcceptable {
		t.Errorf("GET without SSE accept: %d", r.StatusCode)
	}
	if r := doRaw(t, env, http.MethodPut, good, ""); r.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("PUT: %d", r.StatusCode)
	}
	if r := doRaw(t, env, http.MethodDelete, good, ""); r.StatusCode != http.StatusNoContent {
		t.Errorf("DELETE: %d", r.StatusCode)
	}
	check("after delete", good, list, http.StatusNotFound)
	if env.srv.SessionCount() != 0 {
		t.Errorf("sessions left: %d", env.srv.SessionCount())
	}
}

func TestHTTPLenientVersionHeaderAndBatch(t *testing.T) {
	s := newTestServer(t, nil)
	env := startHTTP(t, s, mcp.StreamableServerOptions{LenientVersionHeader: true})
	sid := openSession(t, env, mcp.Rev20250326)
	hdr := map[string]string{mcp.HeaderSessionID: sid}
	r := doRaw(t, env, http.MethodPost, hdr, `[{"jsonrpc":"2.0","id":10,"method":"ping"},{"jsonrpc":"2.0","id":11,"method":"tools/list"}]`)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("batch: %d %s", r.StatusCode, r.Body)
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(r.Body, &arr); err != nil || len(arr) != 2 {
		t.Fatalf("batch response: %s", r.Body)
	}
}

func TestHTTPOriginAndHost(t *testing.T) {
	s := newTestServer(t, nil)
	env := startHTTP(t, s, mcp.StreamableServerOptions{AllowedOrigins: []string{"https://app.example"}})
	cases := []struct {
		origin string
		want   int
	}{{"", http.StatusOK}, {"https://app.example", http.StatusOK}, {"https://evil.example", http.StatusForbidden}, {env.ts.URL, http.StatusOK}, {"null", http.StatusForbidden}}
	for _, c := range cases {
		hdr := map[string]string{}
		if c.origin != "" {
			hdr["Origin"] = c.origin
		}
		if r := doRaw(t, env, http.MethodPost, hdr, initBody(mcp.Rev20251125)); r.StatusCode != c.want {
			t.Errorf("origin %q: %d want %d", c.origin, r.StatusCode, c.want)
		}
	}
	// the refusal body is a JSON-RPC error without an id
	r := doRaw(t, env, http.MethodPost, map[string]string{"Origin": "https://evil.example"}, initBody(mcp.Rev20251125))
	if m, err := mcp.Parse(r.Body, mcp.Limits{}); err != nil || m.Kind != mcp.KindError || !m.ID.IsNull() {
		t.Errorf("origin refusal body: %s", r.Body)
	}
	env2 := startHTTP(t, s, mcp.StreamableServerOptions{AllowedHosts: []string{"mcp.internal"}})
	if r := doRaw(t, env2, http.MethodPost, nil, initBody(mcp.Rev20251125)); r.StatusCode != http.StatusForbidden {
		t.Errorf("host allowlist: %d", r.StatusCode)
	}
}

func TestHTTPBodyLimit(t *testing.T) {
	s := newTestServer(t, nil)
	env := startHTTP(t, s, mcp.StreamableServerOptions{Limits: mcp.Limits{MaxMessageBytes: 2048}})
	big := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"pad":"` + strings.Repeat("x", 4096) + `"}}`
	if r := doRaw(t, env, http.MethodPost, nil, big); r.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d", r.StatusCode)
	}
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestSessionExpiryAndBounds(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	s := newTestServer(t, nil)
	env := startHTTP(t, s, mcp.StreamableServerOptions{SessionIdleTimeout: time.Minute, MaxSessions: 3, Now: clk.Now})
	rev := mcp.Rev20251125
	a := openSession(t, env, rev)
	openSession(t, env, rev)
	openSession(t, env, rev)
	if r := doRaw(t, env, http.MethodPost, nil, initBody(rev)); r.StatusCode != http.StatusServiceUnavailable || r.Header.Get("Retry-After") == "" {
		t.Fatalf("session limit: %d", r.StatusCode)
	}
	hdr := map[string]string{mcp.HeaderSessionID: a, mcp.HeaderProtocolVersion: string(rev)}
	clk.Add(30 * time.Second)
	if r := doRaw(t, env, http.MethodPost, hdr, `{"jsonrpc":"2.0","id":5,"method":"ping"}`); r.StatusCode != http.StatusOK {
		t.Fatalf("session a should be live: %d", r.StatusCode)
	}
	clk.Add(45 * time.Second) // a was touched 45s ago; the other two are 75s idle
	env.srv.Sweep()
	if n := env.srv.SessionCount(); n != 1 {
		t.Fatalf("after sweep: %d sessions, want 1", n)
	}
	clk.Add(2 * time.Minute)
	if r := doRaw(t, env, http.MethodPost, hdr, `{"jsonrpc":"2.0","id":6,"method":"ping"}`); r.StatusCode != http.StatusNotFound {
		t.Fatalf("expired session answered %d", r.StatusCode)
	}
	if env.srv.SessionCount() != 0 {
		t.Fatalf("expired session not removed")
	}
	// capacity is free again
	openSession(t, env, rev)
}

func TestClientSurfacesSessionExpiry(t *testing.T) {
	s := newTestServer(t, nil)
	env := startHTTP(t, s, mcp.StreamableServerOptions{})
	cs := connect(t, env.transport(t, nil), mcp.Rev20251125)
	if !env.srv.CloseSession(cs.SessionID()) {
		t.Fatal("no such session")
	}
	_, err := cs.Tools(context.Background())
	if err == nil || !strings.Contains(err.Error(), "session") {
		t.Fatalf("expected a session error, got %v", err)
	}
}

func TestModernHeaderValidation(t *testing.T) {
	s := newTestServer(t, nil)
	env := startHTTP(t, s, mcp.StreamableServerOptions{})
	meta := func(v string) string {
		return fmt.Sprintf(`"_meta":{"io.modelcontextprotocol/protocolVersion":%q,"io.modelcontextprotocol/clientInfo":{"name":"c","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}`, v)
	}
	call := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"a"},%s}}`, meta("2026-07-28"))
	good := map[string]string{mcp.HeaderProtocolVersion: "2026-07-28", mcp.HeaderMethod: "tools/call", mcp.HeaderName: "echo"}
	code := func(r rawResp) int {
		m, err := mcp.Parse(r.Body, mcp.Limits{})
		if err != nil || m.Error == nil {
			return 0
		}
		return m.Error.Code
	}
	if r := doRaw(t, env, http.MethodPost, good, call); r.StatusCode != http.StatusOK {
		t.Fatalf("good: %d %s", r.StatusCode, r.Body)
	}
	b64 := map[string]string{mcp.HeaderProtocolVersion: "2026-07-28", mcp.HeaderMethod: "tools/call", mcp.HeaderName: mcp.EncodeHeaderValue("echo")}
	if r := doRaw(t, env, http.MethodPost, b64, call); r.StatusCode != http.StatusOK {
		t.Fatalf("encoded name: %d", r.StatusCode)
	}
	if got := mcp.EncodeHeaderValue("=?base64?x?="); !strings.HasPrefix(got, "=?base64?") || got == "=?base64?x?=" {
		t.Fatalf("sentinel lookalike must be encoded: %s", got)
	}
	bad := func(name string, mod map[string]string, want int) {
		h := map[string]string{}
		for k, v := range good {
			h[k] = v
		}
		for k, v := range mod {
			if v == "" {
				delete(h, k)
			} else {
				h[k] = v
			}
		}
		r := doRaw(t, env, http.MethodPost, h, call)
		if r.StatusCode != http.StatusBadRequest || code(r) != want {
			t.Errorf("%s: status %d code %d (%s)", name, r.StatusCode, code(r), r.Body)
		}
	}
	bad("missing version header", map[string]string{mcp.HeaderProtocolVersion: ""}, mcp.CodeHeaderMismatch)
	bad("missing method header", map[string]string{mcp.HeaderMethod: ""}, mcp.CodeHeaderMismatch)
	bad("wrong method header", map[string]string{mcp.HeaderMethod: "tools/list"}, mcp.CodeHeaderMismatch)
	bad("missing name header", map[string]string{mcp.HeaderName: ""}, mcp.CodeHeaderMismatch)
	bad("wrong name header", map[string]string{mcp.HeaderName: "fail"}, mcp.CodeHeaderMismatch)
	// declared version unknown to the server: UnsupportedProtocolVersion with the supported list
	unk := strings.ReplaceAll(call, "2026-07-28", "2099-01-01")
	r := doRaw(t, env, http.MethodPost, map[string]string{mcp.HeaderProtocolVersion: "2099-01-01", mcp.HeaderMethod: "tools/call", mcp.HeaderName: "echo"}, unk)
	var e mcp.UnsupportedVersionData
	if r.StatusCode != http.StatusBadRequest || code(r) != mcp.CodeUnsupportedProtocol {
		t.Fatalf("unsupported: %d %s", r.StatusCode, r.Body)
	}
	m, _ := mcp.Parse(r.Body, mcp.Limits{})
	_ = json.Unmarshal(m.Error.Data, &e)
	if len(e.Supported) == 0 || e.Requested != "2099-01-01" {
		t.Fatalf("data: %+v", e)
	}
	// unknown method is 404 with -32601 (distinguishes it from a legacy 404)
	nm := fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"no/such","params":{%s}}`, meta("2026-07-28"))
	r = doRaw(t, env, http.MethodPost, map[string]string{mcp.HeaderProtocolVersion: "2026-07-28", mcp.HeaderMethod: "no/such"}, nm)
	if r.StatusCode != http.StatusNotFound || code(r) != mcp.CodeMethodNotFound {
		t.Fatalf("unknown method: %d %s", r.StatusCode, r.Body)
	}
	// no sessions, no GET stream, Mcp-Session-Id ignored
	if r := doRaw(t, env, http.MethodGet, map[string]string{mcp.HeaderProtocolVersion: "2026-07-28", "Accept": "text/event-stream"}, ""); r.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", r.StatusCode)
	}
	if r := doRaw(t, env, http.MethodDelete, map[string]string{mcp.HeaderProtocolVersion: "2026-07-28"}, ""); r.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("DELETE: %d", r.StatusCode)
	}
	h := map[string]string{mcp.HeaderProtocolVersion: "2026-07-28", mcp.HeaderMethod: "tools/call", mcp.HeaderName: "echo", mcp.HeaderSessionID: "ignored"}
	if r := doRaw(t, env, http.MethodPost, h, call); r.StatusCode != http.StatusOK || r.Header.Get(mcp.HeaderSessionID) != "" {
		t.Errorf("session id handling: %d %q", r.StatusCode, r.Header.Get(mcp.HeaderSessionID))
	}
	if env.srv.SessionCount() != 0 {
		t.Error("modern requests must not create sessions")
	}
}

// gated is a handler that streams progress, waits, then answers.
func gatedHandler(gate chan struct{}) mcp.Handler {
	s := mcp.NewServer(mcp.Implementation{Name: "g", Version: "1"}, nil)
	_ = mcp.AddTool(s, mcp.Tool{Name: "gated"}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
		_ = r.Progress(ctx, 1, nil, "one")
		<-gate
		_ = r.Progress(ctx, 2, nil, "two")
		return &mcp.CallToolResult{Content: []mcp.Content{mcp.TextContent("final")}}, nil, nil
	})
	return s
}

func readSSEEvents(t testing.TB, r io.Reader, stop func(id, data string) bool) {
	t.Helper()
	br := bufio.NewReader(r)
	var id, data string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("stream ended early: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case strings.HasPrefix(line, "id: "):
			id = line[4:]
		case strings.HasPrefix(line, "data: "):
			data = line[6:]
		case line == "":
			if data != "" || id != "" {
				if stop(id, data) {
					return
				}
			}
			id, data = "", ""
		}
	}
}

func TestResumeAfterBrokenStream(t *testing.T) {
	gate := make(chan struct{})
	env := startHTTP(t, gatedHandler(gate), mcp.StreamableServerOptions{})
	rev := mcp.Rev20251125
	sid := openSession(t, env, rev)
	hdr := map[string]string{mcp.HeaderSessionID: sid, mcp.HeaderProtocolVersion: string(rev)}
	call := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"gated","_meta":{"progressToken":"p"}}}`
	req, _ := http.NewRequest(http.MethodPost, env.ts.URL, strings.NewReader(call))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := env.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var lastID string
	readSSEEvents(t, resp.Body, func(id, data string) bool {
		if data != "" && strings.Contains(data, "notifications/progress") {
			lastID = id
			return true
		}
		if id != "" && data == "" {
			lastID = id // priming event
		}
		return false
	})
	_ = resp.Body.Close() // the connection breaks; the request keeps running
	close(gate)
	// resume: everything after the first progress, ending with the response
	greq, _ := http.NewRequest(http.MethodGet, env.ts.URL, nil)
	greq.Header.Set("Accept", "text/event-stream")
	greq.Header.Set(mcp.HeaderLastEventID, lastID)
	for k, v := range hdr {
		greq.Header.Set(k, v)
	}
	gresp, err := env.ts.Client().Do(greq)
	if err != nil {
		t.Fatal(err)
	}
	defer gresp.Body.Close()
	if gresp.StatusCode != http.StatusOK {
		t.Fatalf("resume status %d", gresp.StatusCode)
	}
	var seen []string
	readSSEEvents(t, gresp.Body, func(id, data string) bool {
		seen = append(seen, data)
		return strings.Contains(data, `"id":7`)
	})
	if len(seen) != 2 || !strings.Contains(seen[0], `"progress":2`) || !strings.Contains(seen[1], "final") {
		t.Fatalf("resumed events: %v", seen)
	}
	// an unknown cursor cannot be resumed
	greq2, _ := http.NewRequest(http.MethodGet, env.ts.URL, nil)
	greq2.Header.Set("Accept", "text/event-stream")
	greq2.Header.Set(mcp.HeaderLastEventID, "zzz.4")
	for k, v := range hdr {
		greq2.Header.Set(k, v)
	}
	g2, err := env.ts.Client().Do(greq2)
	if err != nil {
		t.Fatal(err)
	}
	g2.Body.Close()
	if g2.StatusCode != http.StatusConflict {
		t.Fatalf("unknown stream: %d", g2.StatusCode)
	}
}

func TestClientResumesBrokenStreamAutomatically(t *testing.T) {
	gate := make(chan struct{})
	h := gatedHandler(gate)
	var kills atomic.Int32
	cutNow := make(chan struct{})
	env := startHTTP(t, h, mcp.StreamableServerOptions{})
	// A round tripper that cuts the first POST event stream after the first event.
	env.rt = cutOnce{env.rt, &kills, cutNow}
	cs := connect(t, env.transport(t, nil), mcp.Rev20251125)
	go func() {
		<-cutNow
		close(gate)
	}()
	res, err := cs.CallTool(context.Background(), "gated", nil, mcp.WithProgress(func(mcp.ProgressParams) {}))
	if err != nil || res.Content[0].Text != "final" {
		t.Fatalf("%+v %v", res, err)
	}
	if kills.Load() != 1 {
		t.Fatalf("stream was never cut: %d", kills.Load())
	}
}

// cutOnce closes the body of the first tools/call event stream after its first event.
type cutOnce struct {
	http.RoundTripper
	n   *atomic.Int32
	cut chan struct{}
}

func (c cutOnce) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.RoundTripper.RoundTrip(r)
	if err != nil || r.Method != http.MethodPost || !strings.Contains(resp.Header.Get("Content-Type"), "event-stream") || c.n.Load() > 0 {
		return resp, err
	}
	resp.Body = &cutBody{ReadCloser: resp.Body, onCut: func() { c.n.Add(1); close(c.cut) }}
	return resp, nil
}

type cutBody struct {
	io.ReadCloser
	onCut func()
	seen  int
	cut   bool
}

func (b *cutBody) Read(p []byte) (int, error) {
	if b.cut {
		return 0, io.ErrUnexpectedEOF
	}
	n, err := b.ReadCloser.Read(p)
	b.seen += strings.Count(string(p[:n]), "progress")
	if b.seen > 0 {
		b.cut = true
		b.onCut()
		_ = b.Close()
	}
	return n, err
}
