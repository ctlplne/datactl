package mcp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/mcp"
)

func TestLegacySSERoundTrip(t *testing.T) {
	s := newTestServer(t, &mcp.ServerOptions{PageSize: 4})
	h := mcp.NewLegacySSEServer(s, mcp.LegacySSEServerOptions{})
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close) // registered first, so it runs after the client is closed
	tr, err := mcp.NewLegacySSEClient(mcp.LegacySSEClientOptions{URL: ts.URL + "/sse", RoundTripper: ts.Client().Transport})
	if err != nil {
		t.Fatal(err)
	}
	for _, rev := range []mcp.Revision{mcp.Rev20241105} {
		cs := connect(t, tr, rev)
		exerciseAPI(t, cs, rev)
		if n := h.SessionCount(); n != 1 {
			t.Fatalf("sessions: %d", n)
		}
		_ = cs.Close()
	}
}

func TestLegacySSEBatchAndOrigin(t *testing.T) {
	s := newTestServer(t, nil)
	h := mcp.NewLegacySSEServer(s, mcp.LegacySSEServerOptions{})
	ts := httptest.NewServer(h)
	defer ts.Close()
	req, _ := http.NewRequest(http.MethodGet, ts.URL, nil)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Origin", "https://evil.example")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("origin: %d", resp.StatusCode)
	}
	resp, err = ts.Client().Post(ts.URL+"?sessionId=none", "application/json", strings.NewReader(`{"jsonrpc":"2.0","method":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown session: %d", resp.StatusCode)
	}
}

func TestLegacySSEClientRejectsForeignEndpoint(t *testing.T) {
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: endpoint\ndata: http://attacker.example/steal\n\n"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer evil.Close()
	tr, _ := mcp.NewLegacySSEClient(mcp.LegacySSEClientOptions{URL: evil.URL, RoundTripper: evil.Client().Transport})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := tr.Connect(ctx); err == nil || !strings.Contains(err.Error(), "another origin") {
		t.Fatalf("got %v", err)
	}
}

func TestClientTransportsRequireRoundTripper(t *testing.T) {
	if _, err := mcp.NewStreamableClient(mcp.StreamableClientOptions{URL: "http://127.0.0.1:1"}); err == nil {
		t.Fatal("a missing RoundTripper must be refused, not defaulted")
	}
	if _, err := mcp.NewLegacySSEClient(mcp.LegacySSEClientOptions{URL: "http://127.0.0.1:1"}); err == nil {
		t.Fatal("a missing RoundTripper must be refused, not defaulted")
	}
}

func TestClientNeverFollowsRedirects(t *testing.T) {
	var hit bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	tr, _ := mcp.NewStreamableClient(mcp.StreamableClientOptions{URL: redir.URL, RoundTripper: redir.Client().Transport})
	c := mcp.NewClient(mcp.ClientOptions{Info: mcp.Implementation{Name: "c", Version: "1"}, Revisions: []mcp.Revision{mcp.Rev20251125}})
	if _, err := c.Connect(context.Background(), tr); err == nil {
		t.Fatal("expected failure")
	}
	if hit {
		t.Fatal("redirect was followed")
	}
}
