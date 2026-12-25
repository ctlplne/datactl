package atlassian_test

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
	"github.com/ctlplne/datactl/internal/connector/atlassian"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
)

func init() { atlassian.Register() }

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

// TestFromScanToVerifiedChanges runs the product against the stand-in: both
// sources are checked and scanned, a restriction exception is removed after
// review and given back.
func TestFromScanToVerifiedChanges(t *testing.T) {
	f := atlassian.NewFake(t)
	const scanner, remover, alice, bob = "acc-scan", "acc-change", "alice", "bob"
	f.Groups["staff"] = []string{scanner, remover, alice, bob}
	f.Spaces = []*atlassian.FSpace{{ID: "10", Key: "ENG", Perms: []atlassian.FPerm{{ID: 1, Type: "group", Who: "staff", Key: "read", Target: "space"}}}}
	f.Pages = []*atlassian.FPage{{ID: "101", Space: "10", Title: "Salaries", Body: "MARK-123", Version: 1, Users: []string{scanner, remover, alice}}}
	f.Projects = []*atlassian.FProject{{ID: "500", Key: "PAY", Browse: []atlassian.FHolder{{Type: "group", Value: "staff"}}}}
	f.Levels["900"] = []atlassian.FHolder{{Type: "user", Value: scanner}, {Type: "user", Value: alice}}
	f.Issues = []*atlassian.FIssue{{ID: "2", Project: "500", Key: "PAY-2", Text: "MARK-456", Level: "900"}}

	p := &product{t: t}
	var exec *scan.Executor
	eng := classify.NewEngine(classify.Options{Detectors: []classify.Detector{marker{}}})
	p.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		exec = &scan.Executor{DB: e.DB, Keys: e.Keys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Worker: "test", Parse: parse.Parse, Limits: parse.DefaultLimits(),
			Engine: func(context.Context, ids.UUID) (*classify.Engine, error) { return eng, nil }}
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
	add := func(kind string, extra map[string]string, secrets map[string]string) string {
		t.Helper()
		var src sources.Source
		admin.Must("POST", "/api/v1/sources", map[string]any{"kind": kind, "name": kind, "description": "", "site_id": "", "environment": "production",
			"settings": f.Settings(extra), "secrets": secrets,
			"scope": map[string]any{}, "budget": map[string]any{"requests_per_second": 10000}, "read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
		admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, nil)
		admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
		return src.ID
	}
	lastScan := func() string {
		return p.strings("SELECT status || ' ' || counts::text || ' ' || error_detail FROM scans ORDER BY created_at DESC, id DESC LIMIT 1")[0]
	}
	scanNow := func(source, kind string) {
		t.Helper()
		admin.Must("POST", "/api/v1/sources/"+source+"/scans", map[string]any{"kind": kind}, nil)
		p.work()
		if s := lastScan(); !strings.HasPrefix(s, "succeeded") || strings.Contains(s, "relisted") && kind == "changes" {
			t.Fatal(s)
		}
	}
	confluence := add("confluence", map[string]string{"change_user": remover},
		map[string]string{"token": "stand-in-api-token-scan", "change_token": "stand-in-api-token-change"})
	scanNow(confluence, "full")
	jira := add("jira", nil, map[string]string{"token": "stand-in-api-token-scan"})
	scanNow(jira, "full")
	if got := p.strings("SELECT o.name FROM findings f JOIN objects o ON o.id = f.object_id ORDER BY o.name"); !slices.Equal(got, []string{"PAY-2.txt", "Salaries.txt"}) {
		t.Fatalf("findings on %v; %s", got, lastScan())
	}
	scanNow(confluence, "changes")
	scanNow(jira, "changes")

	analyst := admin.Join("ana@halden.example", apitest.Role("security_analyst"))
	approver := admin.Join("omar@halden.example", apitest.Role("approver"))
	operator := admin.Join("kim@halden.example", apitest.Role("change_operator"))
	public := func(prefix, v string) string {
		t.Helper()
		u, err := ids.ParseUUID(v)
		if err != nil {
			t.Fatal(err)
		}
		return ids.Format(prefix, u)
	}
	grant := public("agr", p.strings("SELECT g.id::text FROM grants g JOIN principals p ON p.id = g.principal_id WHERE g.ended_at IS NULL AND p.provider_id = 'atl:user:alice' AND g.change_ref LIKE '%restriction%'")[0])
	var c changes.Change
	analyst.Must("POST", "/api/v1/changes", map[string]any{"title": "Fewer readers", "reason": "No longer needed.", "memberships": []string{}, "grants": []string{grant}, "canary": 0}, &c)
	p.work()
	analyst.Must("GET", "/api/v1/changes/"+c.ID, nil, &c)
	if c.State != "proposed" {
		t.Fatalf("%s: %s", c.State, c.Outcome)
	}
	var losing []string
	for _, l := range c.Plan.Impact.Losses {
		losing = append(losing, l.Principal.Name+" "+l.Path)
	}
	if !slices.Equal(losing, []string{"Name alice confluence/ENG/101 Salaries"}) {
		t.Errorf("who loses access: %v", losing)
	}
	approver.Must("POST", "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": c.Digest, "note": "Agreed."}, nil)
	operator.Must("POST", "/api/v1/changes/"+c.ID+"/execute", map[string]any{}, nil)
	p.work()
	analyst.Must("GET", "/api/v1/changes/"+c.ID, nil, &c)
	if c.State != "verified" || slices.Contains(f.Page("101").Users, alice) {
		t.Fatalf("%s: %s %+v", c.State, c.Outcome, c.Observed)
	}
	var back changes.Change
	analyst.Must("POST", "/api/v1/changes/"+c.ID+"/reverse", map[string]any{"reason": "Needed after all."}, &back)
	p.work()
	analyst.Must("GET", "/api/v1/changes/"+back.ID, nil, &back)
	approver.Must("POST", "/api/v1/changes/"+back.ID+"/decision", map[string]any{"approve": true, "digest": back.Digest, "note": "Agreed."}, nil)
	operator.Must("POST", "/api/v1/changes/"+back.ID+"/execute", map[string]any{}, nil)
	p.work()
	analyst.Must("GET", "/api/v1/changes/"+back.ID, nil, &back)
	if !slices.Contains(f.Page("101").Users, alice) {
		t.Errorf("not given back: %s %s", back.State, back.Outcome)
	}
}
