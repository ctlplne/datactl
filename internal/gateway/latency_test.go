package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/decision"
)

// TestDecisionLatency measures the time that one decision with 4 KiB of text
// adds, in process (the handler alone) and over loopback HTTP. It prints the
// percentiles; the bound only catches something badly wrong.
func TestDecisionLatency(t *testing.T) {
	a := newAPI(t)
	body := strings.Repeat("Quarterly figures for the partner: revenue grew and costs fell. ", 64)[:4096]
	raw, _ := json.Marshal(AppRequest{Action: decision.ActionFileTransfer, Destination: partnerDest(), Content: ContentIn{Text: body}})
	const n = 400
	measure := func(call func()) []time.Duration {
		for range 20 { // warm up
			call()
		}
		out := make([]time.Duration, n)
		for i := range out {
			s := time.Now()
			call()
			out[i] = time.Since(s)
		}
		slices.Sort(out)
		return out
	}
	inproc := measure(func() {
		req := httptest.NewRequest(http.MethodPost, "/v1/decisions", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+a.token)
		w := httptest.NewRecorder()
		a.g.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	})
	loop := measure(func() {
		req, _ := http.NewRequest(http.MethodPost, a.srv.URL+"/v1/decisions", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+a.token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	})
	pct := func(d []time.Duration, p float64) time.Duration { return d[int(float64(len(d)-1)*p)] }
	load, _ := os.ReadFile("/proc/loadavg")
	t.Logf("4 KiB decision, in process: p50 %v p95 %v p99 %v", pct(inproc, .5), pct(inproc, .95), pct(inproc, .99))
	t.Logf("4 KiB decision, loopback HTTP: p50 %v p95 %v p99 %v (load %s)", pct(loop, .5), pct(loop, .95), pct(loop, .99), strings.TrimSpace(string(load)))
	if pct(inproc, .99) > time.Second {
		t.Fatalf("a decision of 4 KiB takes %v at p99", pct(inproc, .99))
	}
}

// TestICAPLatency measures one REQMOD with 4 KiB of text over loopback, on a
// connection that is reused as a proxy reuses it.
func TestICAPLatency(t *testing.T) {
	r := newICAPRig(t, ICAPOptions{})
	host := partnerHost(r.api)
	body := []byte(strings.Repeat("Quarterly figures for the partner: revenue grew and costs fell. ", 64)[:4096])
	c := r.dial()
	const n = 400
	call := func() {
		if a := c.reqmod(host, "text/plain", "", body, icapOpts{allow204: true}); a.code != 204 {
			t.Fatalf("%d %s", a.code, a.http)
		}
	}
	for range 20 {
		call()
	}
	out := make([]time.Duration, n)
	for i := range out {
		if i%500 == 499 {
			c = r.dial()
		}
		s := time.Now()
		call()
		out[i] = time.Since(s)
	}
	slices.Sort(out)
	pct := func(p float64) time.Duration { return out[int(float64(len(out)-1)*p)] }
	t.Logf("4 KiB ICAP REQMOD, loopback: p50 %v p95 %v p99 %v", pct(.5), pct(.95), pct(.99))
}
