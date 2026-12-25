package microsoft365_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector"
	m365 "github.com/ctlplne/datactl/internal/connector/microsoft365"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
)

func init() { m365.Register() }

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

// TestFromScanToVerifiedChange runs the product against the stand-in: check,
// discovery, classification, permissions, a reviewed removal of an anonymous
// link and of a direct grant, its observation, the way back, and a site that
// starts to refuse.
func TestFromScanToVerifiedChange(t *testing.T) {
	f := m365.NewFake(t)
	owners := &m365.FPerm{ID: "p-owners", Roles: []string{"owner"}, Sites: []string{"3"}}
	anyone := &m365.FPerm{ID: "p-anyone", Roles: []string{"read"}, Link: "anonymous", LinkType: "view"}
	direct := &m365.FPerm{ID: "p-pat", Roles: []string{"write"}, Users: []string{"11111111-0000-4000-8000-00000000000a"}}
	item := func(id, name, parent, content string, folder bool, perms ...*m365.FPerm) *m365.FItem {
		return &m365.FItem{ID: id, Name: name, Parent: parent, Content: content, Folder: folder, Version: 1, Perms: perms}
	}
	drive := &m365.FDrive{ID: "b!d", Name: "Documents", Items: []*m365.FItem{
		item("root", "root", "", "", true, owners),
		item("pub", "Public", "root", "", true, owners, anyone),
		item("list", "list.txt", "pub", "number MARK-123 of nobody", false),
		item("hr", "HR", "root", "", true, owners, direct),
		item("pay", "pay.txt", "hr", "pay", false),
	}}
	f.Sites = []*m365.FSite{{ID: "contoso.sharepoint.com,a,1", Name: "Finance", Drives: []*m365.FDrive{drive}}}
	f.Users = []*m365.FUser{{ID: "11111111-0000-4000-8000-00000000000a", UPN: "pat@contoso.example"}}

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
	var src sources.Source
	settings := f.Settings(map[string]string{"change_user": m365.ChangeApp})
	admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "microsoft365", "name": "Tenant", "description": "", "site_id": "", "environment": "production",
		"settings": settings, "secrets": map[string]string{"client_secret": "stand-in-scan-secret", "change_client_secret": "stand-in-change-secret"},
		"scope": map[string]any{}, "budget": map[string]any{"requests_per_second": 10000}, "read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	var report connector.CheckReport
	admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, &report)
	admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
	scanNow := func() {
		t.Helper()
		admin.Must("POST", "/api/v1/sources/"+src.ID+"/scans", map[string]any{"kind": "full"}, nil)
		p.work()
	}
	scanNow()
	if got := p.strings("SELECT o.name FROM findings f JOIN objects o ON o.id = f.object_id"); !slices.Equal(got, []string{"list.txt"}) {
		t.Fatalf("findings on %v; content states %v", got, p.strings("SELECT path || ' ' || content_state || ' ' || state FROM objects ORDER BY path"))
	}
	source, err := ids.Parse("src", src.ID)
	if err != nil {
		t.Fatal(err)
	}
	removal := func(perm string) string {
		t.Helper()
		got := p.strings(`SELECT id::text FROM memberships WHERE ended_at IS NULL AND change_ref LIKE '%' || $1 || '"%' AND source_id = $2`, perm, source.String())
		if len(got) != 1 {
			t.Fatalf("removable memberships of %s: %v", perm, got)
		}
		u, _ := ids.ParseUUID(got[0])
		return ids.Format("mem", u)
	}
	analyst := admin.Join("ana@halden.example", apitest.Role("security_analyst"))
	approver := admin.Join("omar@halden.example", apitest.Role("approver"))
	operator := admin.Join("kim@halden.example", apitest.Role("change_operator"))
	change := func(perm string) changes.Change {
		t.Helper()
		var c changes.Change
		analyst.Must("POST", "/api/v1/changes", map[string]any{"title": "Close what is open", "reason": "Nobody outside has business with it.",
			"memberships": []string{removal(perm)}, "grants": []string{}, "canary": 0}, &c)
		p.work()
		analyst.Must("GET", "/api/v1/changes/"+c.ID, nil, &c)
		if c.State != "proposed" {
			t.Fatalf("%s: %s", c.State, c.Outcome)
		}
		return c
	}
	run := func(c changes.Change) changes.Change {
		t.Helper()
		approver.Must("POST", "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": c.Digest, "note": "Agreed."}, nil)
		operator.Must("POST", "/api/v1/changes/"+c.ID+"/execute", map[string]any{}, nil)
		p.work()
		var out changes.Change
		analyst.Must("GET", "/api/v1/changes/"+c.ID, nil, &out)
		return out
	}
	losses := func(c changes.Change) []string {
		var out []string
		for _, l := range c.Plan.Impact.Losses {
			out = append(out, l.Principal.Name+" "+l.Path)
		}
		slices.Sort(out)
		return out
	}
	link := change("p-anyone")
	if got := losses(link); !slices.Equal(got, []string{"Anyone with the link sites/Finance/Documents/Public/list.txt"}) {
		t.Errorf("who loses access: %v", got)
	}
	if !strings.Contains(link.Plan.Recovery, "cannot be restored") || !strings.HasPrefix(link.Items[0].Undo, "Nothing.") || !strings.Contains(link.Items[0].Statement, "If-Match") {
		t.Errorf("the plan promises too much: %q %+v", link.Plan.Recovery, link.Items[0])
	}
	if done := run(link); done.State != "verified" {
		t.Fatalf("%s: %s %+v", done.State, done.Outcome, done.Observed)
	}
	if status, code := analyst.Do("POST", "/api/v1/changes/"+link.ID+"/reverse", map[string]any{"reason": "We want the link back."}, nil); status != 409 || code != "wrong_state" {
		t.Errorf("a removed link was offered back: %d %s", status, code)
	}

	grant := change("user:11111111-0000-4000-8000-00000000000a")
	if got := losses(grant); !slices.Equal(got, []string{"Name of 11111111-0000-4000-8000-00000000000a sites/Finance/Documents/HR/pay.txt"}) {
		t.Errorf("who loses access: %v", got)
	}
	if done := run(grant); done.State != "verified" {
		t.Fatalf("%s: %s %+v", done.State, done.Outcome, done.Observed)
	}
	var back changes.Change
	analyst.Must("POST", "/api/v1/changes/"+grant.ID+"/reverse", map[string]any{"reason": "Pat still works on payroll."}, &back)
	p.work()
	analyst.Must("GET", "/api/v1/changes/"+back.ID, nil, &back)
	if done := run(back); done.State != "verified" {
		t.Fatalf("%s: %s", done.State, done.Outcome)
	}
	if got := drive.Item("hr").Perms; len(got) != 2 || !slices.Equal(got[1].Users, direct.Users) {
		t.Errorf("the grant was not given back: %+v", got)
	}

	var writes []string
	for _, r := range f.Seen() {
		if r.Method == http.MethodDelete || strings.HasSuffix(r.Path, "/invite") {
			writes = append(writes, r.Method+" "+r.Path)
			if r.Method == http.MethodDelete && r.IfMatch == "" {
				t.Error("a removal without If-Match")
			}
		} else if r.Method != http.MethodGet && !strings.HasSuffix(r.Path, "/token") {
			t.Errorf("another write: %s %s", r.Method, r.Path)
		}
	}
	want := []string{"DELETE /v1.0/drives/b!d/items/pub/permissions/p-anyone", "DELETE /v1.0/drives/b!d/items/hr/permissions/p-pat", "POST /v1.0/drives/b!d/items/hr/invite"}
	if !slices.Equal(writes, want) {
		t.Errorf("writes: %v", writes)
	}

	// The site starts to refuse. Its content is unknown, not gone.
	f.Edit(func() { f.Sites[0].Denied = true })
	scanNow()
	scanNow()
	if got := p.strings("SELECT path FROM objects WHERE removed_at IS NOT NULL OR missing_since IS NOT NULL"); len(got) != 0 {
		t.Errorf("taken for gone: %v", got)
	}
	if got := p.strings("SELECT state FROM objects WHERE path = 'sites/Finance'"); !slices.Equal(got, []string{"denied"}) {
		t.Errorf("the site is %v", got)
	}
}
