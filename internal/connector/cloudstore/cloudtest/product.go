// Package cloudtest runs the product around a cloud account connector, so that
// the connector of each provider can be tested from the source to the answers
// of the API: scan, coverage, proposals, changes and access, with PostgreSQL.
package cloudtest

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/cloud"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/explorer"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/secretref"
	"github.com/ctlplne/datactl/internal/sources"
)

// Product is the API with a worker that scans.
type Product struct {
	*apitest.Env
	Admin *apitest.Client
}

// Start builds the product. The connectors have to be registered. dirs are
// folders of the host whose files sources may name, for credentials that a
// platform projects into a file.
func Start(t *testing.T, dirs ...string) *Product {
	t.Helper()
	p := &Product{}
	var runner *jobs.Runner
	p.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		eng := classify.NewEngine(classify.Options{Detectors: detect.Builtin(), Bundle: detect.BundleEvidence})
		place := secretref.Place{Dirs: dirs}
		x := &scan.Executor{Secrets: place, DB: e.DB, Keys: e.Keys, Log: quiet, Parse: parse.Parse, Limits: parse.DefaultLimits(), Worker: "test", AfterScan: cloud.AfterScan,
			Engine: func(context.Context, ids.UUID) (*classify.Engine, error) { return eng, nil }}
		runner = jobs.NewRunner(e.DB, quiet, jobs.Options{Owner: "test", Queues: []string{"scan"}, Poll: 20 * time.Millisecond})
		runner.Handle(scan.JobKind, x.Handle)
		return []api.Extension{&sources.Service{DB: e.DB, Keys: e.Keys, Exec: x, Secrets: place}, &cloud.Service{DB: e.DB},
			&explorer.Service{DB: e.DB}, &access.Service{DB: e.DB, Changed: func(context.Context, db.Tx, ids.UUID, ids.UUID) error { return nil }}}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); runner.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	p.Admin = p.Env.Admin(t)
	return p
}

// Source adds a source that inspects no content.
func (p *Product) Source(t *testing.T, kind, name string, settings, secrets map[string]string) sources.Source {
	t.Helper()
	var src sources.Source
	p.Admin.Must("POST", "/api/v1/sources", map[string]any{"kind": kind, "name": name, "description": "", "site_id": "", "environment": "production",
		"settings": settings, "secrets": secrets, "scope": map[string]any{}, "budget": map[string]any{"requests_per_second": 10000},
		"read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	return src
}

// Activate checks a source and makes it active.
func (p *Product) Activate(t *testing.T, source string) {
	t.Helper()
	var chk sources.CheckResult
	p.Admin.Must("POST", "/api/v1/sources/"+source+"/check", map[string]any{}, &chk)
	if !chk.OK {
		t.Fatalf("check: %+v", chk.Report)
	}
	p.Admin.Must("POST", "/api/v1/sources/"+source+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
}

// Scan runs a full scan and waits for it.
func (p *Product) Scan(t *testing.T, source string) sources.Scan {
	t.Helper()
	var sc sources.Scan
	p.Admin.Must("POST", "/api/v1/sources/"+source+"/scans", map[string]any{"kind": "full"}, &sc)
	deadline := time.Now().Add(2 * time.Minute)
	for sc.FinishedAt == nil {
		if time.Now().After(deadline) {
			t.Fatalf("scan did not finish: %+v", sc)
		}
		time.Sleep(30 * time.Millisecond)
		p.Admin.Must("GET", "/api/v1/scans/"+sc.ID, nil, &sc)
	}
	return sc
}

// Stores lists the stores of the cloud accounts.
func (p *Product) Stores(t *testing.T) []cloud.Store {
	t.Helper()
	var page api.Page[cloud.Store]
	p.Admin.Must("GET", "/api/v1/cloud/stores?limit=500", nil, &page)
	return page.Items
}

// Store finds one store by the ID of the provider.
func (p *Product) Store(t *testing.T, providerID string) cloud.Store {
	t.Helper()
	list := p.Stores(t)
	i := slices.IndexFunc(list, func(s cloud.Store) bool { return s.ProviderID == providerID })
	if i < 0 {
		t.Fatalf("no store %s in the list", providerID)
	}
	return list[i]
}

// Access is the answer of the API about who has an action on a store.
func (p *Product) Access(t *testing.T, providerID, action string) string {
	t.Helper()
	status, _, raw := p.Admin.Download("/api/v1/objects/" + p.Store(t, providerID).ID + "/access?action=" + action)
	if status != 200 {
		t.Fatalf("access: %d", status)
	}
	return string(raw)
}
