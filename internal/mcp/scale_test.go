package mcp_test

import (
	"net/http"
	"runtime"
	"sync"
	"testing"

	"github.com/ctlplne/datactl/internal/mcp"
)

func heapMB() float64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.HeapAlloc) / (1 << 20)
}

// TestThousandConcurrentSessions opens 1,000 live sessions, uses each, and
// checks that memory stays bounded and everything is released afterwards.
func TestThousandConcurrentSessions(t *testing.T) {
	const n = 1000
	s := newTestServer(t, nil)
	env := startHTTP(t, s, mcp.StreamableServerOptions{MaxSessions: n})
	rev := mcp.Rev20251125
	before := heapMB()
	goBefore := runtime.NumGoroutine()
	ids := make([]string, n)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			ids[i] = openSession(t, env, rev)
			hdr := map[string]string{mcp.HeaderSessionID: ids[i], mcp.HeaderProtocolVersion: string(rev)}
			if r := doRaw(t, env, http.MethodPost, hdr, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"x"}}}`); r.StatusCode != http.StatusOK {
				t.Errorf("call: %d", r.StatusCode)
			}
		}()
	}
	wg.Wait()
	if got := env.srv.SessionCount(); got != n {
		t.Fatalf("sessions: %d", got)
	}
	perSession := (heapMB() - before) * 1024 / n
	t.Logf("heap per session: %.1f KiB; goroutines +%d", perSession, runtime.NumGoroutine()-goBefore)
	if perSession > 96 {
		t.Fatalf("memory per session %.1f KiB exceeds the bound", perSession)
	}
	// session 1,001 is refused, not queued
	if r := doRaw(t, env, http.MethodPost, nil, initBody(rev)); r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("over capacity: %d", r.StatusCode)
	}
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			hdr := map[string]string{mcp.HeaderSessionID: ids[i], mcp.HeaderProtocolVersion: string(rev)}
			doRaw(t, env, http.MethodDelete, hdr, "")
		}()
	}
	wg.Wait()
	if got := env.srv.SessionCount(); got != 0 {
		t.Fatalf("sessions left: %d", got)
	}
	if after := heapMB(); after-before > 16 {
		t.Fatalf("memory not released: +%.1f MiB", after-before)
	}
}
