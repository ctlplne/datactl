package exposure_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/exposure"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
	"github.com/ctlplne/datactl/internal/stewards"
)

var estate = connectortest.NewEstate("estate")

func init() { connector.Register(estate) }

// silent reaches nobody.
type silent struct{}

func (silent) Ways(context.Context, db.Tx, ids.UUID, ids.UUID) ([]cases.Way, error) { return nil, nil }
func (silent) Send(context.Context, db.Tx, ids.UUID, ids.UUID, ids.UUID, cases.Note) error {
	return nil
}
func (silent) Room(context.Context, db.Tx, ids.UUID) (string, error) { return "", nil }
func (silent) Told(context.Context, db.Tx, ids.UUID) ([]cases.Told, error) {
	return nil, nil
}

type world struct {
	*apitest.Env
	t        *testing.T
	svc      *exposure.Service
	exec     *scan.Executor
	handlers map[string]jobs.Handler
	tenant   ids.UUID
	source   ids.UUID
	srcID    string
	skew     time.Duration

	admin, analyst, approver *apitest.Client
}

func newWorld(t *testing.T, lines ...string) *world {
	t.Helper()
	w := &world{t: t}
	estate.Reset(lines...)
	now := func() time.Time { return time.Now().Add(w.skew) }
	w.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		look := func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
			return exposure.Enqueue(ctx, tx, tenant, source)
		}
		w.exec = &scan.Executor{DB: e.DB, Keys: e.Keys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Worker: "test", Now: now, AfterAccess: look, AfterScan: look}
		owners := &stewards.Service{DB: e.DB, Changed: look, Now: now}
		ch := &changes.Service{DB: e.DB, Exec: w.exec, Ended: look, Now: now}
		cs := &cases.Service{DB: e.DB, Exec: w.exec, Stewards: owners, Messenger: silent{}, Now: now}
		ac := &access.Service{DB: e.DB, Changed: look, Now: now}
		w.svc = &exposure.Service{DB: e.DB, Now: now, Cases: cs, Changes: ch, BatchSize: 2}
		w.handlers = ch.Handlers()
		w.handlers[scan.JobKind] = w.exec.Handle
		w.handlers[cases.JobEvaluate] = cs.Handle
		w.handlers[exposure.JobCompute] = w.svc.Handle
		return []api.Extension{&sources.Service{DB: e.DB, Keys: e.Keys, Exec: w.exec}, ac, owners, ch, cs, w.svc}
	})
	w.admin = w.Admin(t)
	if err := w.DB.Lookup(context.Background(), func(ctx context.Context, tx db.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM datactl.tenant_list() LIMIT 1").Scan(&id); err != nil {
			return err
		}
		var err error
		w.tenant, err = ids.ParseUUID(id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var src sources.Source
	w.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "estate", "name": "Estate", "description": "", "site_id": "", "environment": "production",
		"settings": map[string]string{"label": "x", "change_user": "fixer"}, "secrets": map[string]string{"change_password": "correct horse"}, "scope": map[string]any{}, "budget": map[string]any{},
		"read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, nil)
	w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
	w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/scans", map[string]any{"kind": "full"}, nil)
	w.srcID = src.ID
	var err error
	if w.source, err = ids.Parse("src", src.ID); err != nil {
		t.Fatal(err)
	}
	w.work()
	w.analyst = w.admin.Join("ana@halden.example", apitest.Role("security_analyst"))
	w.approver = w.admin.Join("omar@halden.example", apitest.Role("approver"))
	return w
}

func (w *world) tx(fn func(ctx context.Context, tx db.Tx) error) {
	w.t.Helper()
	if err := w.DB.InTenant(context.Background(), w.tenant, fn); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) exec1(sql string, args ...any) {
	w.t.Helper()
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, sql, args...)
		return err
	})
}

// work runs the queued jobs in this process until none is left.
func (w *world) work() {
	w.t.Helper()
	for range 200 {
		j := &jobs.Job{Tenant: w.tenant}
		var id string
		found := true
		w.tx(func(ctx context.Context, tx db.Tx) error {
			err := tx.QueryRow(ctx, `UPDATE jobs SET state = 'leased', lease_owner = 'test', lease_until = now() + interval '1 minute', fence = fence + 1, attempts = attempts + 1
				WHERE id = (SELECT id FROM jobs WHERE state = 'queued' ORDER BY created_at, id LIMIT 1) RETURNING id::text, kind, payload, attempts, max_attempts, fence`).
				Scan(&id, &j.Kind, &j.Payload, &j.Attempt, &j.Max, &j.Fence)
			if db.IsNoRows(err) {
				found = false
				return nil
			}
			return err
		})
		if !found {
			return
		}
		var err error
		if j.ID, err = ids.ParseUUID(id); err != nil {
			w.t.Fatal(err)
		}
		if _, err := w.handlers[j.Kind](context.Background(), j); err != nil {
			w.t.Fatalf("%s: %v", j.Kind, err)
		}
		w.exec1("UPDATE jobs SET state = 'succeeded', lease_owner = NULL, lease_until = NULL WHERE id = $1", id)
	}
	w.t.Fatal("the jobs never end")
}

// found records what a content scan would have found in a file.
func (w *world) found(file, tier string, occurrences int) {
	w.t.Helper()
	w.exec1("UPDATE objects SET content_state = 'complete', max_tier = $2, content_at = now(), content_revision = revision WHERE path = $1", file, tier)
	if tier != "" {
		w.exec1(`INSERT INTO findings (tenant_id, id, source_id, object_id, class_id, tier, confidence, occurrences)
			SELECT tenant_id, $2, source_id, id, 'personal.email', $3, 0.9, $4 FROM objects WHERE path = $1`, file, ids.New().String(), tier, occurrences)
	}
	w.exec1("UPDATE exposure_sources SET dirty = dirty + 1")
}

// rank brings the ranks up to date.
func (w *world) rank() {
	w.t.Helper()
	if _, err := w.svc.Tick(context.Background(), w.tenant); err != nil {
		w.t.Fatal(err)
	}
	w.work()
}

// collect reads the permissions again, as the next scan would.
func (w *world) collect() {
	w.t.Helper()
	if _, err := w.exec.CollectAccess(context.Background(), w.tenant, w.source); err != nil {
		w.t.Fatal(err)
	}
	w.work()
}

// list returns the ranked list by path.
func (w *world) list(c *apitest.Client) ([]string, map[string]exposure.Item) {
	w.t.Helper()
	var page api.Page[exposure.Item]
	c.Must("GET", "/api/v1/exposure", nil, &page)
	var order []string
	by := map[string]exposure.Item{}
	for _, x := range page.Items {
		order = append(order, x.Path)
		by[x.Path] = x
	}
	return order, by
}

func (w *world) detail(object string) exposure.Detail {
	w.t.Helper()
	var d exposure.Detail
	w.analyst.Must("GET", "/api/v1/exposure/"+object, nil, &d)
	return d
}

func factor(d exposure.Detail, name string) exposure.Factor {
	for _, f := range d.Factors {
		if f.Name == name {
			return f
		}
	}
	return exposure.Factor{}
}

// principal returns the public ID of an account by name.
func (w *world) principal(name string) string {
	w.t.Helper()
	var id string
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text FROM principals WHERE name = $1", name).Scan(&id)
	})
	u, err := ids.ParseUUID(id)
	if err != nil {
		w.t.Fatal(err)
	}
	return ids.Format("prn", u)
}
