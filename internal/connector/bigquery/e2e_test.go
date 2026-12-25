package bigquery

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
)

func init() { connector.Register(New()) }

type product struct {
	*apitest.Env
	t      *testing.T
	exec   *scan.Executor
	tenant ids.UUID
	admin  *apitest.Client
	source string
}

func newProduct(t *testing.T, f *fake) *product {
	t.Helper()
	p := &product{t: t}
	eng := classify.NewEngine(classify.Options{Detectors: detect.Builtin()})
	p.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		p.exec = &scan.Executor{DB: e.DB, Keys: e.Keys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Worker: "test", Parse: parse.Parse, Limits: parse.DefaultLimits(),
			Engine: func(context.Context, ids.UUID) (*classify.Engine, error) { return eng, nil }}
		return []api.Extension{&sources.Service{DB: e.DB, Keys: e.Keys, Exec: p.exec}}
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
	p.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": Kind, "name": "BigQuery", "description": "", "site_id": "", "environment": "production",
		"settings": map[string]string{"project": "proj-one-12345", "credential_mode": ModeServiceAccountKey}, "secrets": map[string]string{"service_account_key": keyFile(scanEmail)},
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

// The whole pipeline: a scan stores the catalogue, samples tables, finds the
// personal data and keeps the grants.
func TestAScanStoresFindingsAndReadersAndNeverCallsATaggedOrFilteredTableClean(t *testing.T) {
	f := newFake(t)
	estate(f)
	mail := "ingrid.solheim" + "@" + "nordvik-invented.no"
	for _, r := range f.rows["sales.orders"] {
		r.(obj)["f"].([]any)[3] = v(obj{"f": []any{v(mail), v([]any{})}})
	}
	p := newProduct(t, f)
	p.scan("full")
	if s := p.lastScan(); !strings.HasPrefix(s, "succeeded") && !strings.HasPrefix(s, "partial") {
		t.Fatalf("scan: %s", s)
	}
	states := strings.Join(p.list("SELECT path || ' ' || content_state || ' ' || state FROM objects WHERE kind IN ('table','view','external_table','snapshot')"), "\n")
	for _, want := range []string{"sales/orders partial present", "sales/filtered sampled present", " complete present", "reports/v_sales unsupported unsupported", "sales/snap empty present"} {
		if !strings.Contains(states, want) {
			t.Errorf("lacks %q in\n%s", want, states)
		}
	}
	if found := p.list("SELECT DISTINCT o.path FROM findings f JOIN objects o ON o.id = f.object_id"); len(found) != 1 || found[0] != "sales/orders" {
		t.Errorf("findings on %v", found)
	}
	if n := p.list("SELECT count(*)::text FROM grants WHERE ended_at IS NULL"); n[0] == "0" {
		t.Error("no grants were stored")
	}
	if s := p.lastScan(); strings.Contains(s, `"dangling_access": `) && !strings.Contains(s, `"dangling_access": 0`) {
		t.Errorf("facts name things that are not stored: %s", s)
	}
	for _, q := range []string{"SELECT row_to_json(o)::text FROM objects o", "SELECT row_to_json(f)::text FROM findings f", "SELECT counts::text FROM scans"} {
		for _, row := range p.list(q) {
			if strings.Contains(row, mail) || strings.Contains(row, "value-") {
				t.Errorf("a value is stored: %s", row)
			}
		}
	}
}

func TestSignInThroughTheMetadataServerAndFederation(t *testing.T) {
	f := newFake(t)
	estate(f)
	old := metadataURL
	metadataURL = f.srv.URL
	t.Cleanup(func() { metadataURL = old })
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/token", []byte("platform-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for mode, set := range map[string]map[string]string{
		ModeMetadata:   {},
		ModeFederation: {"audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x", "subject_token_file": dir + "/token", "service_account_email": scanEmail},
	} {
		set["credential_mode"] = mode
		cfg := f.config(set)
		cfg.ReadFile = connectortest.ReadFile
		s, err := New().Open(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := s.Check(context.Background())
		if err != nil || rep.Identity != "service account "+scanEmail || !rep.Reachable {
			t.Errorf("%s: %+v %v", mode, rep, err)
		}
		_ = s.Close()
	}
}

// lastScan returns the status of the newest scan and its counts.
func (p *product) lastScan() string {
	p.t.Helper()
	return strings.Join(p.list("SELECT status || ' ' || counts::text FROM scans ORDER BY created_at DESC, id DESC LIMIT 1"), "")
}
