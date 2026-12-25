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

// newProduct runs the server in this process with one Microsoft 365 source
// that was checked and switched on.
func newProduct(t *testing.T, f *m365.Fake, extra map[string]string, mode string) (*product, *apitest.Client, sources.Source) {
	t.Helper()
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
	settings := f.Settings(extra)
	admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "microsoft365", "name": "Tenant", "description": "", "site_id": "", "environment": "production",
		"settings": settings, "secrets": map[string]string{"client_secret": "stand-in-scan-secret", "change_client_secret": "stand-in-change-secret"},
		"scope": map[string]any{}, "budget": map[string]any{"requests_per_second": 10000}, "read_mode": mode, "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	var report connector.CheckReport
	admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, &report)
	admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
	return p, admin, src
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

	p, admin, src := newProduct(t, f, map[string]string{"change_user": m365.ChangeApp}, "full")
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

// TestChangeScansAndGapsThroughTheProduct: a link that somebody removes in the
// tenant is gone after a scan of changes and everything else stays. Then a site,
// a OneDrive and a group stop answering: what was removed elsewhere is still
// noticed, what is under them stays and is said to be unconfirmed, nothing is
// taken for gone, and a change whose effect cannot be looked at is not called
// verified.
func TestChangeScansAndGapsThroughTheProduct(t *testing.T) {
	f := m365.NewFake(t)
	const pat, kim, staff = "11111111-0000-4000-8000-00000000000a", "11111111-0000-4000-8000-00000000000b", "22222222-0000-4000-8000-000000000001"
	item := func(id, name, parent string, folder bool, perms ...*m365.FPerm) *m365.FItem {
		return &m365.FItem{ID: id, Name: name, Parent: parent, Content: "text of " + id, Folder: folder, Version: 1, Perms: perms}
	}
	owners := func() *m365.FPerm {
		return &m365.FPerm{ID: "p-owners", Roles: []string{"owner"}, Sites: []string{"3"}}
	}
	anyone := &m365.FPerm{ID: "p-anyone", Roles: []string{"read"}, Link: "anonymous", LinkType: "view"}
	org := &m365.FPerm{ID: "p-org", Roles: []string{"read"}, Link: "organization", LinkType: "view"}
	toPat := &m365.FPerm{ID: "p-pat", Roles: []string{"write"}, Users: []string{pat}}
	toStaff := &m365.FPerm{ID: "p-staff", Roles: []string{"read"}, Groups: []string{staff}}
	finance := &m365.FDrive{ID: "b!f", Name: "Documents", Items: []*m365.FItem{
		item("root", "root", "", true, owners(), toStaff),
		item("pub", "Public", "root", true, owners(), toStaff, anyone, org),
		item("flyer", "flyer.txt", "pub", false),
		item("hr", "HR", "root", true, owners(), toPat),
		item("pay", "pay.txt", "hr", false),
	}}
	other := &m365.FDrive{ID: "b!o", Name: "Documents", Items: []*m365.FItem{
		item("root-o", "root", "", true, owners()),
		item("memo", "memo.txt", "root-o", false, &m365.FPerm{ID: "p-kim", Roles: []string{"read"}, Users: []string{kim}}),
	}}
	mine := &m365.FDrive{ID: "b!m", Name: "OneDrive", Items: []*m365.FItem{
		item("root-m", "root", "", true, &m365.FPerm{ID: "p-me", Roles: []string{"owner"}, Users: []string{kim}}),
		item("note", "note.txt", "root-m", false),
	}}
	f.Sites = []*m365.FSite{
		{ID: "contoso.sharepoint.com,a,1", Name: "Finance", Drives: []*m365.FDrive{finance}},
		{ID: "contoso.sharepoint.com,b,2", Name: "Other", Drives: []*m365.FDrive{other}},
	}
	f.Users = []*m365.FUser{{ID: pat, UPN: "pat@contoso.example"}, {ID: kim, UPN: "kim@contoso.example", Drives: []*m365.FDrive{mine}}}
	f.Groups = []*m365.FGroup{{ID: staff, Members: []string{kim}}}
	// The second site is named by its address, as an operator would.
	sites := "contoso.sharepoint.com,a,1 contoso.sharepoint.com:/sites/Other"
	p, admin, src := newProduct(t, f, map[string]string{"change_user": m365.ChangeApp, "onedrive": "true", "sites": sites, "lists": "false"}, "metadata")
	scanNow := func(kind string) {
		t.Helper()
		admin.Must("POST", "/api/v1/sources/"+src.ID+"/scans", map[string]any{"kind": kind}, nil)
		p.work()
	}
	// readers lists "who file" for every grant that is open.
	readers := func() []string {
		t.Helper()
		out := p.strings(`SELECT p.name || ' @ ' || o.name FROM grants g JOIN objects o ON o.id = g.object_id JOIN principals p ON p.id = g.principal_id
			WHERE g.ended_at IS NULL AND o.name IN ('flyer.txt', 'pay.txt', 'memo.txt', 'note.txt')`)
		slices.Sort(out)
		return out
	}
	has := func(list []string, part, file string) bool {
		return slices.ContainsFunc(list, func(x string) bool { return strings.Contains(x, part) && strings.HasSuffix(x, "@ "+file) })
	}
	lastScan := func() string {
		return p.strings("SELECT status || ' ' || counts::text || ' ' || error_detail FROM scans ORDER BY created_at DESC, id DESC LIMIT 1")[0]
	}

	scanNow("full")
	before := readers()
	if !has(before, "anyone with the link", "flyer.txt") || !has(before, "Direct grant", "pay.txt") || !has(before, "Direct grant", "memo.txt") {
		t.Fatalf("%v; %s", before, lastScan())
	}
	if s := lastScan(); strings.Contains(s, "feed_problem") || strings.Contains(s, "access_gaps") {
		t.Fatalf("the first scan: %s", s)
	}

	// Somebody removes the anonymous link from the folder, in the tenant.
	f.Edit(func() {
		it := finance.Item("pub")
		it.Perms = slices.DeleteFunc(slices.Clone(it.Perms), func(x *m365.FPerm) bool { return x.ID == "p-anyone" })
		f.Touch(it)
	})
	scanNow("changes")
	after := readers()
	if s := lastScan(); strings.Contains(s, "relisted") || strings.Contains(s, "access_incomplete") || !strings.HasPrefix(s, "succeeded") {
		t.Fatalf("the scan of changes: %s", s)
	}
	want := slices.DeleteFunc(slices.Clone(before), func(x string) bool { return strings.Contains(x, "anyone with the link") })
	if !slices.Equal(after, want) || len(want) == len(before) {
		t.Fatalf("after the changes:\n%q\nwant\n%q", after, want)
	}

	// The second site, Kim's OneDrive and the group stop answering, and Pat's
	// grant is taken away in the tenant.
	f.Edit(func() {
		f.Sites[1].Denied = true
		f.Groups[0].Denied = true
		it := finance.Item("hr")
		it.Perms = slices.DeleteFunc(slices.Clone(it.Perms), func(x *m365.FPerm) bool { return x.ID == "p-pat" })
		f.Touch(it)
	})
	f.Hook = refuse("/users/" + kim + "/drives")
	scanNow("full")
	scanNow("full")
	now := readers()
	if has(now, "write on sites/Finance/Documents/HR", "pay.txt") {
		t.Errorf("a removal elsewhere was not noticed: %q", now)
	}
	if !has(now, "Direct grant", "memo.txt") || !has(now, "Direct grant", "note.txt") {
		t.Errorf("what cannot be read was ended: %q", now)
	}
	if got := p.strings("SELECT path FROM objects WHERE removed_at IS NOT NULL OR missing_since IS NOT NULL"); len(got) != 0 {
		t.Errorf("taken for gone: %v", got)
	}
	if got := p.strings("SELECT name FROM objects WHERE state = 'denied'"); len(got) != 2 {
		t.Errorf("denied: %v", got)
	}
	if s := lastScan(); !strings.HasPrefix(s, "partial") || !strings.Contains(s, `"access_gaps": 3`) {
		t.Errorf("%s", s)
	}
	object := func(name string) string {
		t.Helper()
		u, err := ids.ParseUUID(p.strings("SELECT id::text FROM objects WHERE name = $1", name)[0])
		if err != nil {
			t.Fatal(err)
		}
		return ids.Format("obj", u)
	}
	var memo, pay, flyer access.ObjectAccess
	admin.Must("GET", "/api/v1/objects/"+object("memo.txt")+"/access", nil, &memo)
	admin.Must("GET", "/api/v1/objects/"+object("pay.txt")+"/access", nil, &pay)
	admin.Must("GET", "/api/v1/objects/"+object("flyer.txt")+"/access", nil, &flyer)
	said := func(a access.ObjectAccess) bool {
		return a.UnconfirmedSince != nil && slices.ContainsFunc(a.Limits, func(l string) bool { return strings.Contains(l, "could not be confirmed since") })
	}
	if !said(memo) || said(pay) {
		t.Errorf("memo %v %v; pay %v %v", memo.UnconfirmedSince, memo.Limits, pay.UnconfirmedSince, pay.Limits)
	}
	// The flyer is readable to a group whose members cannot be listed now.
	if !said(flyer) || len(memo.Items) == 0 {
		t.Errorf("flyer %v %v", flyer.UnconfirmedSince, flyer.Limits)
	}
	var why access.Explanation
	admin.Must("GET", "/api/v1/objects/"+object("memo.txt")+"/access/"+memo.Items[0].Principal.ID, nil, &why)
	if why.UnconfirmedSince == nil {
		t.Errorf("the explanation does not say it: %+v", why.Limits)
	}
	group, err := ids.ParseUUID(p.strings("SELECT id::text FROM principals WHERE provider_id = $1", "m365:group:"+staff)[0])
	if err != nil {
		t.Fatal(err)
	}
	var detail access.PrincipalDetail
	admin.Must("GET", "/api/v1/principals/"+ids.Format("prn", group), nil, &detail)
	if detail.MembersUnconfirmedSince == nil || len(detail.Members) != 1 {
		t.Errorf("group: %+v", detail)
	}

	// The operator sees what is closed, since when, why and how much is under it.
	var closed api.Page[access.GapInfo]
	admin.Must("GET", "/api/v1/sources/"+src.ID+"/access-gaps?limit=2", nil, &closed)
	if len(closed.Items) != 2 || closed.Next == "" {
		t.Fatalf("first page: %+v", closed)
	}
	var rest api.Page[access.GapInfo]
	admin.Must("GET", "/api/v1/sources/"+src.ID+"/access-gaps?after="+closed.Next, nil, &rest)
	seen := map[string]int64{}
	for _, g := range append(closed.Items, rest.Items...) {
		if g.Since.IsZero() || g.Reason == "" || (g.Object == "") == (g.Group == "") {
			t.Errorf("%+v", g)
		}
		seen[g.Kind+" "+g.Type+" "+g.Name] = g.Objects
	}
	if len(seen) != 3 || rest.Next != "" || seen["object site sites/Other"] != 3 || seen["object onedrive onedrive/kim@contoso.example"] != 3 || seen["group group Group "+staff] == 0 {
		t.Errorf("gaps: %v", seen)
	}
	// Somebody who may not read the access of this source learns nothing.
	outsider := admin.Join("eve@halden.example", apitest.Role("ai_developer"))
	if status, _ := outsider.Do("GET", "/api/v1/sources/"+src.ID+"/access-gaps", nil, nil); status != 403 && status != 404 {
		t.Errorf("status %d", status)
	}

	// Everything answers again: the gaps go.
	f.Hook = nil
	f.Edit(func() { f.Sites[1].Denied, f.Groups[0].Denied = false, false })
	scanNow("full")
	if got := p.strings("SELECT reason FROM access_gaps WHERE ended_at IS NULL"); len(got) != 0 {
		t.Errorf("gaps: %v", got)
	}
	var clear access.ObjectAccess
	admin.Must("GET", "/api/v1/objects/"+object("memo.txt")+"/access", nil, &clear)
	if clear.UnconfirmedSince != nil || !has(readers(), "Direct grant", "memo.txt") {
		t.Errorf("%+v", clear.Limits)
	}

	// A change whose effect cannot be looked at is not called verified.
	analyst := admin.Join("ana@halden.example", apitest.Role("security_analyst"))
	approver := admin.Join("omar@halden.example", apitest.Role("approver"))
	operator := admin.Join("kim@halden.example", apitest.Role("change_operator"))
	link := p.strings(`SELECT id::text FROM memberships WHERE ended_at IS NULL AND change_ref LIKE '%"l":"p-org"%'`)
	u, err := ids.ParseUUID(link[0])
	if err != nil {
		t.Fatal(err)
	}
	var c changes.Change
	analyst.Must("POST", "/api/v1/changes", map[string]any{"title": "Close the company link", "reason": "Not everybody needs it.", "memberships": []string{ids.Format("mem", u)}, "grants": []string{}, "canary": 0}, &c)
	p.work()
	analyst.Must("GET", "/api/v1/changes/"+c.ID, nil, &c)
	approver.Must("POST", "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": c.Digest, "note": "Agreed."}, nil)
	// The site refuses as soon as the removal has been made.
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete {
			f.Sites[0].Denied = true
		}
		return false
	}
	operator.Must("POST", "/api/v1/changes/"+c.ID+"/execute", map[string]any{}, nil)
	p.work()
	var done changes.Change
	analyst.Must("GET", "/api/v1/changes/"+c.ID, nil, &done)
	if done.State != "unverified" || done.Observed == nil || len(done.Observed.Unconfirmed) == 0 || len(done.Observed.StillThere) != 0 || !strings.Contains(done.Outcome, "could not be confirmed") {
		t.Fatalf("%s: %s %+v", done.State, done.Outcome, done.Observed)
	}
}

// refuse answers 403 for one request path of Graph.
func refuse(path string) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1.0"+path {
			return false
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":{"code":"accessDenied"}}`)
		return true
	}
}
