package googleworkspace

// The connector inside the product: sources created through the API, scans run
// by the scan executor, and the inventory read back from PostgreSQL.

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector"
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
	use(t, f)
	p := &product{t: t}
	eng := classify.NewEngine(classify.Options{})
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
	p.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": Kind, "name": "Workspace", "description": "", "site_id": "", "environment": "production",
		"settings": map[string]string{"customer_id": "C0test", "admin_email": admin, "users": "*", "exclude_users": "eve@example.test", "credential_mode": ModeServiceAccountKey},
		"secrets":  map[string]string{"service_account_key": keyFile(scanSA)},
		"scope":    map[string]any{}, "budget": map[string]any{"requests_per_second": 10000}, "read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	p.source = src.ID
	var report connector.CheckReport
	p.admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, &report)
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

// readers tells who the inventory says can reach an item.
func (p *product) readers(id string) []string {
	p.t.Helper()
	return p.list(`SELECT p.provider_id FROM grants g JOIN principals p ON p.id = g.principal_id JOIN objects o ON o.id = g.object_id
		WHERE o.provider_id = $1 AND g.ended_at IS NULL`, id)
}

// lastScan returns the status of the newest scan and its counts.
func (p *product) lastScan() string {
	p.t.Helper()
	return strings.Join(p.list("SELECT status || ' ' || counts::text FROM scans ORDER BY created_at DESC, id DESC LIMIT 1"), "")
}

func TestAScanOfChangesEndsTheReaderThatAFileLost(t *testing.T) {
	f := estate(t)
	p := newProduct(t, f)
	p.scan("full")
	const budget, ledger, drive = "gws://C0test/file/f1", "gws://C0test/file/s1", "gws://C0test/drive/drv1"
	before, inherited, members := p.readers(budget), p.readers(ledger), p.readers(drive)
	if !slices.Contains(before, "gws:anyone:link") || len(inherited) != 2 || len(members) != 1 {
		t.Fatalf("after the full scan: %v %v %v (%s)", before, inherited, members, p.lastScan())
	}
	// The link is switched off; the shared file is renamed; the drive's root is
	// not touched.
	f.edit(func() {
		f.files["f1"].perms = slices.DeleteFunc(f.files["f1"].perms, func(x permission) bool { return x.Type == "anyone" })
		f.record(gChange{file: "f1"}, "u:ana@example.test")
		f.files["s1"].name = "ledger-2024.txt"
		f.record(gChange{file: "s1"}, "d:drv1")
	})
	p.scan("changes")
	if got := p.lastScan(); !strings.HasPrefix(got, "succeeded") || strings.Contains(got, "relisted") || strings.Contains(got, "access_incomplete") {
		t.Fatalf("the scan of changes: %s", got)
	}
	want := slices.DeleteFunc(slices.Clone(before), func(x string) bool { return x == "gws:anyone:link" })
	if got := p.readers(budget); !slices.Equal(got, want) {
		t.Fatalf("readers %v, want %v", got, want)
	}
	// What the shared file inherits is part of what Google reports for the file,
	// so it was read again and stays.
	if got := p.readers(ledger); !slices.Equal(got, inherited) {
		t.Fatalf("inherited readers %v, want %v", got, inherited)
	}
	if got := p.readers(drive); !slices.Equal(got, members) {
		t.Fatalf("drive members %v, want %v", got, members)
	}
	if got := p.list("SELECT name FROM objects WHERE provider_id = $1", ledger); !slices.Equal(got, []string{"ledger-2024.txt"}) {
		t.Fatalf("%v", got)
	}
}

// A file that is really gone keeps its name until a complete listing says so.
func TestAFileRemovedFromTheFeedIsDecidedByTheNextListing(t *testing.T) {
	f := estate(t)
	p := newProduct(t, f)
	p.scan("full")
	f.edit(func() {
		delete(f.files, "f2")
		f.record(gChange{file: "f2", removed: true}, "u:ana@example.test")
	})
	row := "SELECT name || ' ' || state || ' ' || (missing_since IS NOT NULL)::text || ' ' || (removed_at IS NOT NULL)::text FROM objects WHERE provider_id = $1"
	p.scan("changes")
	if got := p.list(row, "gws://C0test/file/f2"); !slices.Equal(got, []string{"memo present true false"}) {
		t.Fatalf("after the feed: %v (%s)", got, p.lastScan())
	}
	p.scan("full")
	if got := p.list(row, "gws://C0test/file/f2"); !slices.Equal(got, []string{"memo present true true"}) {
		t.Fatalf("after a listing without it: %v", got)
	}
}

func TestWhatIsUnderAClosedMyDriveIsNotCalledMissing(t *testing.T) {
	f := estate(t)
	p := newProduct(t, f)
	p.scan("full")
	under := "SELECT provider_id FROM objects WHERE path LIKE 'users/ana@example.test%' AND missing_since IS NULL AND removed_at IS NULL"
	known := p.list(under)
	// Every item has its place under the drive, or nothing could protect it.
	if orphans := p.list(`SELECT provider_id FROM objects WHERE path LIKE 'users/%' AND kind <> 'drive' AND parent_id IS NULL`); len(orphans) != 0 {
		t.Fatalf("without a parent: %v", orphans)
	}
	f.setHook(func(w http.ResponseWriter, r *http.Request, ti tokenInfo) bool {
		if r.URL.Path == "/drive/v3/files" && r.URL.Query().Get("corpora") == "user" && ti.sub == "ana@example.test" {
			apiErr(w, http.StatusForbidden, "insufficientPermissions")
			return true
		}
		return false
	})
	p.scan("full")
	if got := p.list(under); !slices.Equal(got, known) {
		t.Fatalf("items under a denied drive: %v, want %v (%s)", got, known, p.lastScan())
	}
}
