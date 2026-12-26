package databricks

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/activity"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
	"github.com/ctlplne/datactl/internal/stewards"
)

func init() { connector.Register(New()) }

type product struct {
	*apitest.Env
	t      *testing.T
	exec   *scan.Executor
	tenant ids.UUID
	admin  *apitest.Client
	source string
	feeds  *activity.Service
}

func newProduct(t *testing.T, f *fake) *product {
	t.Helper()
	p := &product{t: t}
	eng := classify.NewEngine(classify.Options{Detectors: detect.Builtin()})
	p.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		p.exec = &scan.Executor{DB: e.DB, Keys: e.Keys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Worker: "test", Parse: parse.Parse, Limits: parse.DefaultLimits(),
			Engine: func(context.Context, ids.UUID) (*classify.Engine, error) { return eng, nil }}
		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		p.feeds = &activity.Service{DB: e.DB, Keys: e.Keys, Exec: p.exec, Log: log,
			Cases: &cases.Service{DB: e.DB, Exec: p.exec, Stewards: &stewards.Service{DB: e.DB}, Log: log}}
		return []api.Extension{&sources.Service{DB: e.DB, Keys: e.Keys, Exec: p.exec}, p.feeds, &access.Service{DB: e.DB}}
	})
	p.admin = p.Admin(t)
	if err := p.DB.Lookup(context.Background(), func(ctx context.Context, tx db.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM datactl.tenant_list() LIMIT 1").Scan(&id); err != nil {
			return err
		}
		var err error
		p.tenant, err = ids.ParseUUID(id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var src sources.Source
	p.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": Kind, "name": "Warehouse", "description": "", "site_id": "", "environment": "production",
		"settings": f.settings(nil), "secrets": map[string]string{"client_secret": scanSecret},
		"scope": map[string]any{}, "budget": map[string]any{"requests_per_second": 2000}, "read_mode": "sample", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	p.source = src.ID
	p.admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, nil)
	p.admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
	return p
}

// scan runs one scan of the given kind to its end.
func (p *product) scan(kind string) {
	p.t.Helper()
	p.admin.Must("POST", "/api/v1/sources/"+p.source+"/scans", map[string]any{"kind": kind}, nil)
	for range 100 {
		j := &jobs.Job{Tenant: p.tenant}
		var id string
		found := true
		p.tx(func(ctx context.Context, tx db.Tx) error {
			err := tx.QueryRow(ctx, `UPDATE jobs SET state = 'leased', lease_owner = 'test', lease_until = now() + interval '5 minutes', fence = fence + 1, attempts = attempts + 1
				WHERE id = (SELECT id FROM jobs WHERE state = 'queued' ORDER BY created_at, id LIMIT 1) RETURNING id::text, kind, payload, attempts, max_attempts, fence`).
				Scan(&id, &j.Kind, &j.Payload, &j.Attempt, &j.Max, &j.Fence)
			if db.IsNoRows(err) {
				found, err = false, nil
			}
			return err
		})
		if !found {
			return
		}
		var err error
		if j.ID, err = ids.ParseUUID(id); err != nil {
			p.t.Fatal(err)
		}
		if j.Kind == scan.JobKind {
			if _, err := p.exec.Handle(context.Background(), j); err != nil {
				p.t.Logf("scan ended with: %v", err)
			}
		}
		p.tx(func(ctx context.Context, tx db.Tx) error {
			_, err := tx.Exec(ctx, "UPDATE jobs SET state = 'succeeded', lease_owner = NULL, lease_until = NULL WHERE id = $1", id)
			return err
		})
	}
	p.t.Fatal("the jobs never end")
}

func (p *product) tx(fn func(ctx context.Context, tx db.Tx) error) {
	p.t.Helper()
	if err := p.DB.InTenant(context.Background(), p.tenant, fn); err != nil {
		p.t.Fatal(err)
	}
}

func (p *product) list(sql string, args ...any) (out []string) {
	p.t.Helper()
	p.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT COALESCE(array_agg(x ORDER BY x), '{}') FROM ("+sql+") AS t(x)", args...).Scan(&out)
	})
	return out
}

// lastScan returns the status of the newest scan and its counts.
func (p *product) lastScan() string {
	p.t.Helper()
	return strings.Join(p.list("SELECT status || ' ' || counts::text FROM scans ORDER BY created_at DESC, id DESC LIMIT 1"), "")
}

// The whole pipeline: a scan stores the catalogue, samples tables and files,
// finds the personal data and keeps the grants; the product explains a reader,
// and the history reaches the timeline.
func TestAScanStoresFindingsExplainsAReaderAndTakesTheHistory(t *testing.T) {
	f := newFake(t)
	estate(f)
	addHistory(f)
	p := newProduct(t, f)
	p.scan("full")
	if s := p.lastScan(); !strings.HasPrefix(s, "succeeded") && !strings.HasPrefix(s, "partial") {
		t.Fatalf("scan: %s", s)
	}
	states := strings.Join(p.list("SELECT provider_id || ' ' || content_state FROM objects WHERE kind IN ('table', 'file')"), "\n")
	for _, want := range []string{"/table/main/sales/customers masked", "/table/main/sales/orders sampled", "x complete"} {
		if !strings.Contains(states, want) {
			t.Errorf("lacks %q in\n%s", want, states)
		}
	}
	found := strings.Join(p.list("SELECT DISTINCT o.provider_id FROM findings f JOIN objects o ON o.id = f.object_id"), "\n")
	for _, want := range []string{"/table/main/sales/customers", "people%20%231.csv"} {
		if !strings.Contains(found, want) {
			t.Errorf("nothing was found in %s: %s", want, found)
		}
	}
	if s := p.lastScan(); strings.Contains(s, `"dangling": `) && !strings.Contains(s, `"dangling": 0`) {
		t.Errorf("facts name things that are not stored: %s", s)
	}
	for _, q := range []string{"SELECT row_to_json(o)::text FROM objects o", "SELECT row_to_json(f)::text FROM findings f", "SELECT counts::text FROM scans", "SELECT row_to_json(p)::text FROM principals p"} {
		for _, row := range p.list(q) {
			for _, secret := range []string{"ingrid.solheim", "ola.berg", "value-of-", "activation-secret", scanSecret} {
				if strings.Contains(row, secret) {
					t.Errorf("stored: %s", row)
				}
			}
		}
	}
	object := p.list("SELECT id::text FROM objects WHERE provider_id LIKE '%/table/main/sales/customers'")
	who := p.list("SELECT id::text FROM principals WHERE name = $1", ana)
	if len(object) != 1 || len(who) != 1 {
		t.Fatalf("%v %v", object, who)
	}
	oid, _ := ids.ParseUUID(object[0])
	pid, _ := ids.ParseUUID(who[0])
	var x access.Explanation
	p.admin.Must("GET", "/api/v1/objects/"+ids.Format("obj", oid)+"/access/"+ids.Format("prn", pid), nil, &x)
	if x.State != access.Allowed || len(x.Paths) == 0 {
		t.Errorf("%+v", x)
	}

	var feed activity.Feed
	p.admin.Must("POST", "/api/v1/sources/"+p.source+"/activity-feeds", map[string]any{"kind": activity.FeedDatabricks, "name": "history"}, &feed)
	id, err := ids.Parse("afd", feed.ID)
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		res, err := p.feeds.Collect(context.Background(), p.tenant, id, nil)
		if err != nil || res.State == "blind" {
			t.Fatalf("%+v %v", res, err)
		}
	}
	got := p.list(`SELECT pr.name || ' ' || o.provider_id FROM activity a JOIN principals pr ON pr.id = a.principal_id JOIN objects o ON o.id = a.object_id`)
	if len(got) != 2 || got[0] != ana+" "+base+"/table/main/sales/customers" || !strings.HasSuffix(got[1], "/2026/q4.txt") {
		t.Errorf("%v; unresolved: %v", got, p.list("SELECT principal_ref || ' ' || object_ref FROM activity"))
	}
}
