package gateway_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/gateway"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/ids"
)

// another starts one more process with the token of the first gateway and a
// state directory of its own, as a second replica in a cluster does.
func (w *world) another(dir string) (url string, g *gateway.Gateway, stop func()) {
	w.t.Helper()
	cfg := w.cfg
	cfg.StateDir, cfg.PublicURL = dir, "http://copy.test"
	g, err := gateway.New(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); g.Run(ctx) }()
	srv := httptest.NewServer(g)
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			srv.Close()
			cancel()
			<-done
		}
	}
	w.t.Cleanup(stop)
	w.eventually("the copy is ready", func() bool { return g.Ready() == nil })
	return srv.URL, g, stop
}

// refused sends n requests that the policy refuses to one copy. Each one leaves
// a record, and the task reference tells the records apart.
func (w *world) refused(url string, n int) {
	w.t.Helper()
	was := w.gw.URL
	w.gw.URL = url
	defer func() { w.gw.URL = was }()
	for range n {
		if a := w.post("/model/outside-model/v1/chat/completions", chat("Status?"), "application/json"); a.code != "destination_unapproved" {
			w.t.Fatalf("%d %s", a.status, a.body)
		}
	}
}

func (w *world) owner() *pgx.Conn {
	w.t.Helper()
	c, err := pgx.Connect(context.Background(), w.OwnerDSN)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func (w *world) tenant() (id ids.UUID) {
	w.t.Helper()
	var s string
	if err := w.owner().QueryRow(context.Background(), "SELECT id::text FROM datactl.tenants LIMIT 1").Scan(&s); err != nil {
		w.t.Fatal(err)
	}
	id, err := ids.ParseUUID(s)
	if err != nil {
		w.t.Fatal(err)
	}
	return id
}

func (w *world) refusals() int {
	w.t.Helper()
	var p api.Page[gatewayctl.DecisionSummary]
	w.admin.Must("GET", "/api/v1/decisions?limit=500", nil, &p)
	n := 0
	for _, d := range p.Items {
		if d.Code == "destination_unapproved" {
			n++
		}
	}
	return n
}

func (w *world) shown() gatewayctl.Gateway {
	w.t.Helper()
	var gs api.Page[gatewayctl.Group]
	w.admin.Must("GET", "/api/v1/gateway-groups", nil, &gs)
	if len(gs.Items) != 1 || len(gs.Items[0].Gateways) != 1 {
		w.t.Fatalf("%+v", gs)
	}
	return gs.Items[0].Gateways[0]
}

// TestCopiesOfAGatewayKeepTheirRecords runs a gateway as several processes,
// the way a cluster does. Every copy counts its records from one, and so does
// a copy that comes back with an empty disk. None may take the records of
// another for its own.
func TestCopiesOfAGatewayKeepTheirRecords(t *testing.T) {
	w := start(t)
	url, _, stop := w.another(t.TempDir())
	w.refused(w.gw.URL, 5)
	w.eventually("the records of the first copy", func() bool { return w.refusals() == 5 })
	w.refused(url, 4)
	w.eventually("the records of the second copy", func() bool { return w.refusals() == 9 })
	// A copy reports what it applied a moment after it works.
	both := func() bool { g := w.shown(); return len(g.Copies) == 2 && g.Protection == "active" }
	w.eventually("two copies with the newest policy", both)
	if g := w.shown(); g.RecordGap {
		t.Fatalf("two copies: %+v", g)
	}

	// The second one is replaced by a pod with an empty disk.
	stop()
	w.eventually("the copy said goodbye", func() bool { return len(w.shown().Copies) == 1 })
	url, _, _ = w.another(t.TempDir())
	w.refused(url, 3)
	w.eventually("the records of the new copy", func() bool { return w.refusals() == 12 })
	w.eventually("the new copy with the newest policy", both)
	if g := w.shown(); g.RecordGap {
		t.Errorf("after the replacement: %+v", g)
	}
}

// TestACopyThatDisappearsIsReported kills a copy while the control plane does
// not hear it. Its last records are gone, and the operator has to see that.
func TestACopyThatDisappearsIsReported(t *testing.T) {
	w := start(t)
	dir := t.TempDir()
	real := w.cfg.ServerURL
	// Reports arrive, records do not: the way to the server is half broken.
	half := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/records") {
			http.Error(rw, "no", http.StatusBadGateway)
			return
		}
		req, _ := http.NewRequestWithContext(r.Context(), r.Method, real+r.URL.RequestURI(), r.Body)
		req.Header = r.Header.Clone()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(rw, "no", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, v := range resp.Header {
			rw.Header()[k] = v
		}
		rw.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(rw, resp.Body)
	}))
	defer half.Close()
	w.cfg.ServerURL = half.URL
	url, g, stop := w.another(dir)
	w.cfg.ServerURL = real
	w.refused(url, 3)
	g.Beat()
	w.eventually("the copy reports records that wait", func() bool {
		for _, c := range w.shown().Copies {
			if c.Waiting == 3 {
				return true
			}
		}
		return false
	})
	// It never comes back. Two minutes later nobody can say that all is well.
	if _, err := w.owner().Exec(context.Background(), "UPDATE datactl.gateway_copies SET heartbeat_at = now() - interval '2 minutes' WHERE waiting = 3"); err != nil {
		t.Fatal(err)
	}
	got := w.shown()
	if got.Protection != "degraded" || !strings.Contains(got.Why, "3") {
		t.Fatalf("%s: %s", got.Protection, got.Why)
	}
	if n, err := w.ctl.Tidy(context.Background(), w.tenant()); err != nil || n != 0 {
		t.Errorf("two minutes are too soon for the trail: %d %v", n, err)
	}
	if _, err := w.owner().Exec(context.Background(), "UPDATE datactl.gateway_copies SET heartbeat_at = now() - interval '2 hours' WHERE waiting = 3"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{1, 0} { // once
		if n, err := w.ctl.Tidy(context.Background(), w.tenant()); err != nil || n != want {
			t.Errorf("recorded %d silent copies, want %d (%v)", n, want, err)
		}
	}
	// The disk was not lost after all: its records arrive, and the remark goes.
	stop()
	_, _, _ = w.another(dir)
	w.eventually("the records that waited", func() bool { return w.refusals() == 3 })
	w.eventually("nothing is missing any more", func() bool {
		g := w.shown()
		return g.Protection == "active" && !g.RecordGap && len(g.Copies) == 2
	})
}

// TestTwoProcessesWithTheSameDisk clones the state directory of a gateway, as
// a snapshot of a virtual machine does. Both count from the same number.
func TestTwoProcessesWithTheSameDisk(t *testing.T) {
	w := start(t)
	dir, clone := t.TempDir(), t.TempDir()
	url, _, stop := w.another(dir)
	w.refused(url, 2)
	w.eventually("the first records", func() bool { return w.refusals() == 2 })
	stop()
	if err := os.CopyFS(clone, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	a, _, _ := w.another(dir)
	b, _, _ := w.another(clone)
	w.refused(a, 3)
	w.eventually("the records of the original", func() bool { return w.refusals() == 5 })
	w.refused(b, 4)
	w.eventually("the records of the clone", func() bool { return w.refusals() == 9 })
	w.eventually("the clone is a copy of its own", func() bool {
		g := w.shown()
		return !g.RecordGap && g.Protection == "active" && len(g.Copies) == 3
	})
	var events api.Page[struct {
		Action string `json:"action"`
	}]
	w.admin.Must("GET", "/api/v1/audit/events?action=gateway.state_copied", nil, &events)
	if len(events.Items) != 1 {
		t.Errorf("the trail has %d remarks about the copied directory", len(events.Items))
	}
}
