package slack_test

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
	"github.com/ctlplne/datactl/internal/connector/slack"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
)

func init() { slack.Register() }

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
// listing, classification of messages, who can read, a scan of changes, and the
// reviewed removal of a public file link and of a guest.
func TestFromScanToVerifiedChanges(t *testing.T) {
	f := slack.NewFake(t)
	const alice, gina, bot = "U0ALICE", "U0GINA", "U0SCAN"
	f.Users = []*slack.FUser{{ID: bot, Name: "scan"}, {ID: "U0CHANGE", Name: "change"}, {ID: alice, Name: "alice"}, {ID: gina, Name: "gina", Guest: true}}
	f.Channels = []*slack.FChannel{{ID: "G0SEC", Name: "secret", Private: true, Members: []string{bot, "U0CHANGE", alice, gina},
		Messages: []*slack.FMessage{{TS: "1773920000.000100", User: alice, Text: "code MARK-123"}}}}
	f.Files = []*slack.FFile{{ID: "F1", Name: "flyer.txt", User: alice, Content: "open day", Channels: []string{"G0SEC"}, Link: true, Created: 1773140000}}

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
	admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "slack", "name": "Slack", "description": "", "site_id": "", "environment": "production",
		"settings": f.Settings(map[string]string{"change_user": "U0CHANGE"}), "secrets": map[string]string{"token": "stand-in-user-token-scan", "change_token": "stand-in-user-token-change"},
		"scope": map[string]any{}, "budget": map[string]any{"requests_per_second": 10000}, "read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, nil)
	admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
	scanNow := func(kind string) {
		t.Helper()
		admin.Must("POST", "/api/v1/sources/"+src.ID+"/scans", map[string]any{"kind": kind}, nil)
		p.work()
	}
	lastScan := func() string {
		return p.strings("SELECT status || ' ' || counts::text || ' ' || error_detail FROM scans ORDER BY created_at DESC, id DESC LIMIT 1")[0]
	}
	f.Tokens["stand-in-user-token-scan"].Scopes = slices.DeleteFunc(f.Tokens["stand-in-user-token-scan"].Scopes, func(s string) bool { return s == "usergroups:read" })
	scanNow("full")
	if s := lastScan(); !strings.HasPrefix(s, "succeeded") || !strings.Contains(s, "user groups were not read") {
		t.Errorf("a missing optional scope is noted and the scan stays complete: %s", s)
	}
	if got := p.strings("SELECT o.name FROM findings f JOIN objects o ON o.id = f.object_id"); !slices.Equal(got, []string{"2026-03-19.txt"}) {
		t.Fatalf("findings on %v; %s", got, lastScan())
	}
	if s := lastScan(); !strings.HasPrefix(s, "succeeded") || strings.Contains(s, "feed_problem") {
		t.Fatal(s)
	}
	f.Edit(func() {
		f.Channel("G0SEC").Messages = append(f.Channel("G0SEC").Messages, &slack.FMessage{TS: "1773921000.000100", User: gina, Text: "and MARK-456"})
	})
	scanNow("changes")
	if s := lastScan(); !strings.HasPrefix(s, "succeeded") || strings.Contains(s, "relisted") {
		t.Fatal(s)
	}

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
	grant := public("agr", p.strings("SELECT id::text FROM grants WHERE ended_at IS NULL AND change_ref LIKE '%unshare%'")[0])
	kick := public("mem", p.strings("SELECT id::text FROM memberships WHERE ended_at IS NULL AND change_ref LIKE '%kick%'")[0])
	var c changes.Change
	analyst.Must("POST", "/api/v1/changes", map[string]any{"title": "Close what is open", "reason": "Neither is needed any more.",
		"memberships": []string{kick}, "grants": []string{grant}, "canary": 0}, &c)
	p.work()
	analyst.Must("GET", "/api/v1/changes/"+c.ID, nil, &c)
	if c.State != "proposed" || !strings.Contains(c.Plan.Recovery, "cannot be taken back") && !strings.Contains(c.Plan.Recovery, "Not every step") {
		t.Fatalf("%s: %s %q", c.State, c.Outcome, c.Plan.Recovery)
	}
	var losing []string
	for _, l := range c.Plan.Impact.Losses {
		losing = append(losing, l.Principal.Name+" "+l.Path)
	}
	slices.Sort(losing)
	if !slices.Contains(losing, "Anyone with the public link slack/Acme/files/F1/flyer.txt") || !slices.Contains(losing, "gina slack/Acme/secret/2026-03-19.txt") {
		t.Errorf("who loses access: %v", losing)
	}
	approver.Must("POST", "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": c.Digest, "note": "Agreed."}, nil)
	operator.Must("POST", "/api/v1/changes/"+c.ID+"/execute", map[string]any{}, nil)
	p.work()
	analyst.Must("GET", "/api/v1/changes/"+c.ID, nil, &c)
	if c.State != "verified" {
		t.Fatalf("%s: %s %+v", c.State, c.Outcome, c.Observed)
	}
	if status, code := analyst.Do("POST", "/api/v1/changes/"+c.ID+"/reverse", map[string]any{"reason": "We want them back."}, nil); status != 409 || code != "wrong_state" {
		t.Errorf("a final change was offered back: %d %s", status, code)
	}
	if f.File("F1").Link || slices.Contains(f.Channel("G0SEC").Members, gina) {
		t.Error("the workspace did not change")
	}
}
