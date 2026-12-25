package ai_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/ai"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/jobs"
)

// The work runs in the background as the server runs it: by schedule, through
// the queue, with the cases looked at afterwards.
func TestScheduledDiscoveryRunsThroughTheQueue(t *testing.T) {
	w := newWorld(t)
	server := newToolServer(t, map[string]string{"find_order": "Find an order"})
	d := w.source("Orders", "mcp", server.URL, map[string]any{"schedule": "daily"})
	for range 3 { // asking again queues nothing twice
		if err := w.ai.Tidy(context.Background(), w.tenant); err != nil {
			t.Fatal(err)
		}
	}
	if n := w.count("SELECT count(*) FROM jobs WHERE kind LIKE 'ai.%'"); n != 2 {
		t.Fatalf("%d jobs queued", n)
	}
	runner := jobs.NewRunner(w.DB, slog.New(slog.NewTextHandler(w.Log, nil)), jobs.Options{Owner: "test", Queues: []string{"default"}, Concurrency: 2})
	for kind, h := range w.ai.Handlers() {
		runner.Handle(kind, h)
	}
	runner.Handle(cases.JobEvaluateAI, w.cases.HandleAI)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); runner.Run(ctx) }()
	defer func() { stop(); <-done }()
	deadline := time.Now().Add(60 * time.Second)
	for w.count("SELECT count(*) FROM jobs WHERE state <> 'succeeded'") > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("jobs did not finish: %d left\n%s", w.count("SELECT count(*) FROM jobs WHERE state <> 'succeeded'"), w.Log.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	var p struct {
		Items []ai.DiscoverySource `json:"items"`
	}
	w.admin.Must("GET", "/api/v1/ai/discovery", nil, &p)
	if len(p.Items) != 1 || p.Items[0].ID != d.ID || p.Items[0].State != "ok" || p.Items[0].LastOK == nil {
		t.Fatalf("%+v", p.Items)
	}
	w.asset("mcp_tool", "find_order")
	// Not due again for a day.
	if err := w.ai.Tidy(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	if n := w.count("SELECT count(*) FROM jobs WHERE kind = 'ai.discover'"); n != 1 {
		t.Fatalf("%d discovery jobs", n)
	}
}

// A new tool that an agent used before discovery read it is still new.
func TestAToolSeenInUseFirstIsStillNew(t *testing.T) {
	server := newToolServer(t, map[string]string{"find_order": "Find an order"})
	g := newGatewayWorld(t, server.URL)
	d := g.source("Orders", "mcp", server.URL, nil)
	g.run(d)
	server.set("wipe", "Remove every order")
	g.decided(time.Now().Add(-time.Minute), "gateway.mcp", "tool.call", "allow", g.destination, "tool", "orders/wipe")
	g.observe()
	if got := g.reviews(); len(got) != 0 {
		t.Fatalf("nothing to compare yet: %+v", got)
	}
	g.run(d)
	g.run(d)
	if got := g.reviews(); len(got) != 1 || got[0].Kind != "new_tool" || got[0].AssetName != "wipe" {
		t.Fatalf("reviews: %+v", got)
	}
}
