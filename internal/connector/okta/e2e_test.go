package okta_test

import (
	"context"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector/okta"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
)

func init() { okta.Register() }

type marker struct{}

func (marker) Info() classify.DetectorInfo {
	return classify.DetectorInfo{ID: "m", Classes: []string{"payment.pan"}, Version: "1", Kind: "pattern", MaxSpan: 8}
}

var markerRE = regexp.MustCompile(`MARK-\d{3}`)

func (marker) Find(in *classify.Input, emit func(classify.Match)) {
	for _, loc := range markerRE.FindAllStringIndex(in.Text, -1) {
		emit(classify.Match{Class: "payment.pan", Start: loc[0], End: loc[1], Confidence: 0.95, Signals: []classify.Signal{{Kind: "format", Detail: "marker", Weight: 1}}})
	}
}

type product struct {
	*apitest.Env
	t        *testing.T
	handlers map[string]jobs.Handler
	tenant   ids.UUID
}

// work runs the waiting jobs in this process.
func (p *product) work() {
	p.t.Helper()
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
		if _, err := p.handlers[j.Kind](context.Background(), j); err != nil {
			p.t.Fatalf("%s: %v", j.Kind, err)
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

func (p *product) strings(sql string, args ...any) []string {
	p.t.Helper()
	var out []string
	p.tx(func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				return err
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	return out
}

// TestFromScanToVerifiedChanges runs the product against the stand-in: check,
// listing, who is assigned, people linked to identities, and the reviewed
// removal of a group membership, given back.
func TestFromScanToVerifiedChanges(t *testing.T) {
	f := okta.NewFake(t)
	f.Users = []*okta.FUser{{ID: "u1", Status: "ACTIVE", Login: "ada@halden.example"}, {ID: "u2", Status: "DEPROVISIONED", Login: "cleo@halden.example"}}
	f.Groups = []*okta.FGroup{{ID: "g1", Type: "OKTA_GROUP", Members: []string{"u1", "u2"}}}
	f.Apps = []*okta.FApp{{ID: "a1", Status: "ACTIVE", SignOn: "SAML_2_0", Groups: []string{"g1"}}}

	p := &product{t: t}
	var exec *scan.Executor
	eng := classify.NewEngine(classify.Options{Detectors: []classify.Detector{marker{}}})
	p.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		exec = &scan.Executor{DB: e.DB, Keys: e.Keys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Worker: "test", Parse: parse.Parse, Limits: parse.DefaultLimits(),
			Engine: func(context.Context, ids.UUID) (*classify.Engine, error) { return eng, nil }}
		// As the server does after every read of permissions.
		exec.AfterAccess = func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
			_, err := access.LinkByEmail(ctx, tx, tenant, source)
			return err
		}
		svc := &changes.Service{DB: e.DB, Exec: exec}
		p.handlers = svc.Handlers()
		p.handlers[scan.JobKind] = exec.Handle
		return []api.Extension{&sources.Service{DB: e.DB, Keys: e.Keys, Exec: exec}, &access.Service{DB: e.DB}, svc}
	})
	admin := p.Admin(t)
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
	admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "okta", "name": "Okta", "description": "", "site_id": "", "environment": "production",
		"settings": f.Settings(map[string]string{"change_user": "0oaCHANGE", "change_key_id": "k2"}),
		"secrets":  map[string]string{"private_key": f.Secrets()["private_key"], "change_private_key": f.Secrets()["change_private_key"]},
		"scope":    map[string]any{}, "budget": map[string]any{"requests_per_second": 10000}, "read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, nil)
	admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
	admin.Must("POST", "/api/v1/sources/"+src.ID+"/scans", map[string]any{"kind": "full"}, nil)
	p.work()
	if s := p.strings("SELECT status || ' ' || error_detail FROM scans ORDER BY created_at DESC, id DESC LIMIT 1")[0]; !strings.HasPrefix(s, "succeeded") {
		t.Fatal(s)
	}
	linked := p.strings("SELECT i.email FROM principals p JOIN identities i ON i.id = p.identity_id ORDER BY i.email")
	if !slices.Equal(linked, []string{"ada@halden.example", "cleo@halden.example"}) {
		t.Errorf("people linked: %v", linked)
	}

	analyst := admin.Join("ana@halden.example", apitest.Role("security_analyst"))
	approver := admin.Join("omar@halden.example", apitest.Role("approver"))
	operator := admin.Join("kim@halden.example", apitest.Role("change_operator"))
	u, err := ids.ParseUUID(p.strings("SELECT m.id::text FROM memberships m JOIN principals p ON p.id = m.member_id WHERE m.ended_at IS NULL AND p.provider_id = 'okta:user:u1'")[0])
	if err != nil {
		t.Fatal(err)
	}
	run := func(c *changes.Change) {
		t.Helper()
		p.work()
		analyst.Must("GET", "/api/v1/changes/"+c.ID, nil, c)
		approver.Must("POST", "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": c.Digest, "note": "Agreed."}, nil)
		operator.Must("POST", "/api/v1/changes/"+c.ID+"/execute", map[string]any{}, nil)
		p.work()
		analyst.Must("GET", "/api/v1/changes/"+c.ID, nil, c)
	}
	var c changes.Change
	analyst.Must("POST", "/api/v1/changes", map[string]any{"title": "Fewer people", "reason": "They moved to another team.", "memberships": []string{ids.Format("mem", u)}, "grants": []string{}, "canary": 0}, &c)
	run(&c)
	if c.State != "verified" || slices.Contains(f.Group("g1").Members, "u1") {
		t.Fatalf("%s: %s %+v", c.State, c.Outcome, c.Observed)
	}
	var back changes.Change
	analyst.Must("POST", "/api/v1/changes/"+c.ID+"/reverse", map[string]any{"reason": "Needed after all."}, &back)
	run(&back)
	if !slices.Contains(f.Group("g1").Members, "u1") {
		t.Errorf("not given back: %s %s", back.State, back.Outcome)
	}
}
