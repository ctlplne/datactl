package evidence_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/evidence"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/sources"
)

func (w *world) otherSource() string {
	w.t.Helper()
	var second sources.Source
	w.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "estate", "name": "Other", "description": "", "site_id": "", "environment": "test", "settings": map[string]string{}, "secrets": map[string]string{},
		"scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &second)
	return second.ID
}

func TestAScopedAuditorGetsOnlyTheirScope(t *testing.T) {
	w := newWorld(t, nil)
	change := w.change("support in finance", true)
	other := w.otherSource()
	mine := ids.Format("src", w.source)

	// Somebody who audits only the other source gets none of this.
	outsider := w.admin.Join("out@halden.example", apitest.RoleOn("auditor", other))
	e := w.export(outsider, map[string]any{"scope": rangeAll})
	bundle := w.fetch(w.principal("out@halden.example"), e.ID)
	files := unzip(t, bundle)
	if !e.Restricted {
		t.Error("the export does not say that it is restricted")
	}
	for name, data := range files {
		if bytes.Contains(data, []byte(change)) && name != "README.txt" {
			t.Errorf("%s names the change of another source", name)
		}
	}
	if len(bytes.TrimSpace(files["changes.jsonl"])) != 0 {
		t.Errorf("changes of another source: %s", files["changes.jsonl"])
	}
	gaps := map[string]map[string]any{}
	for _, g := range e.Gaps {
		gaps[g["code"].(string)] = g
	}
	for _, code := range []string{"changes.outside_scope", "audit.withheld", "section.denied"} {
		if gaps[code] == nil {
			t.Errorf("no gap %s in %v", code, e.Gaps)
		}
	}
	if gaps["audit.withheld"]["reason"] != "scope" {
		t.Errorf("withheld because of %v", gaps["audit.withheld"])
	}
	v := runVerifier(t, bundle, w.publicKeys("evidence-manifest"))
	if v.Exit != 2 {
		t.Errorf("the verifier says %s: %v", v.Verdict, v.codes())
	}
	// What they asked for by name is not found.
	if status, code := outsider.Do("POST", "/api/v1/evidence/exports", map[string]any{"scope": map[string]any{"kind": "changes", "changes": []string{change}}}, nil); status != http.StatusNotFound || code != "not_found" {
		t.Errorf("a change of another source: %d %s", status, code)
	}

	// Somebody who audits this source gets the change and its history, and
	// the rest of the chain as withheld records.
	insider := w.admin.Join("in@halden.example", apitest.RoleOn("auditor", mine))
	e = w.export(insider, map[string]any{"scope": rangeAll})
	bundle = w.fetch(w.principal("in@halden.example"), e.ID)
	files = unzip(t, bundle)
	if !bytes.Contains(files["changes.jsonl"], []byte(change)) {
		t.Error("the change of their source is missing")
	}
	if !bytes.Contains(files["audit.jsonl"], []byte(`"action":"change.approve"`)) {
		t.Error("the events of their change are missing")
	}
	if bytes.Contains(files["audit.jsonl"], []byte(`"action":"user.invite"`)) || bytes.Contains(files["audit.jsonl"], []byte(other)) {
		t.Error("events outside the scope are in the bundle")
	}
	if !bytes.Contains(files["audit.jsonl"], []byte(mine)) {
		t.Error("the events of their own source are missing")
	}
	if v := runVerifier(t, bundle, w.publicKeys("evidence-manifest")); v.Exit != 2 {
		t.Errorf("the verifier says %s: %v", v.Verdict, v.codes())
	}

	// Scoped people see only their own exports.
	var page api.Page[evidence.Export]
	insider.Must("GET", "/api/v1/evidence/exports", nil, &page)
	if len(page.Items) != 1 {
		t.Errorf("a scoped auditor lists %d exports", len(page.Items))
	}
	var tenantWide api.Page[evidence.Export]
	w.auditor.Must("GET", "/api/v1/evidence/exports", nil, &tenantWide)
	if len(tenantWide.Items) != 2 {
		t.Errorf("a tenant-wide auditor lists %d exports", len(tenantWide.Items))
	}
	if status, _ := outsider.Do("GET", "/api/v1/evidence/exports/"+e.ID, nil, nil); status != http.StatusNotFound {
		t.Errorf("an export of somebody else: %d", status)
	}
	if status, _ := outsider.Do("GET", "/api/v1/evidence/exports/"+e.ID+"/download", nil, nil); status != http.StatusNotFound {
		t.Errorf("a download of somebody else's export: %d", status)
	}
}

func TestAChangeAndEverythingRelatedToIt(t *testing.T) {
	w := newWorld(t, nil)
	first := w.change("support in finance", true)
	w.change("agent in support", true)
	// Take the first change back: the reversal belongs to the scope.
	var rev struct {
		ID string `json:"id"`
	}
	w.analyst.Must("POST", "/api/v1/changes/"+first+"/reverse", map[string]any{"reason": "It broke payroll."}, &rev)
	w.work()
	e := w.export(w.auditor, map[string]any{"scope": map[string]any{"kind": "changes", "changes": []string{first}}})
	bundle := w.fetch(w.principal("aud@halden.example"), e.ID)
	files := unzip(t, bundle)
	if n := bytes.Count(files["changes.jsonl"], []byte{'\n'}); n != 2 || !bytes.Contains(files["changes.jsonl"], []byte(rev.ID)) {
		t.Errorf("%d changes in the bundle, the reversal %s is expected: %s", n, rev.ID, files["changes.jsonl"])
	}
	var withheld, full int
	for _, line := range bytes.Split(bytes.TrimSpace(files["audit.jsonl"]), []byte{'\n'}) {
		if bytes.Contains(line, []byte("audit-withheld")) {
			withheld++
			if !bytes.Contains(line, []byte(`"reason":"unrelated"`)) {
				t.Errorf("withheld for another reason: %s", line)
			}
		} else {
			full++
			if !bytes.Contains(line, []byte(`"type":"change"`)) {
				t.Errorf("an event that is not about a change is in a bundle about changes: %s", line)
			}
		}
	}
	if full == 0 || withheld == 0 {
		t.Errorf("%d events and %d withheld records", full, withheld)
	}
	if bytes.Contains(files["decisions.jsonl"], []byte("dec_")) {
		t.Error("decisions in a bundle about changes")
	}
	v := runVerifier(t, bundle, w.publicKeys("evidence-manifest"))
	if v.Exit != 2 {
		t.Errorf("the verifier says %s: %v", v.Verdict, v.codes())
	}
	// A change that is not in the list is not in the bundle.
	if bytes.Count(files["changes.jsonl"], []byte("agent in support")) != 0 {
		t.Error("an unrelated change")
	}
}

func TestAnotherTenantNeverAppears(t *testing.T) {
	w := newWorld(t, nil)
	w.change("support in finance", true)
	other := w.NewTenant(t, "rival")
	otherUser := ids.New()
	if err := w.DB.InTenant(context.Background(), other, func(ctx context.Context, tx db.Tx) error {
		if err := audit.Append(ctx, tx, other, audit.Event{Actor: audit.Actor{Type: "user", ID: "usr_rivalrivalrivalrivalrival01"}, Action: "rival.secret_plan", Outcome: audit.Success,
			Target: audit.Target{Type: "change", ID: "chg_rivalrivalrivalrivalrival01"}}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO decisions (tenant_id, id, at, channel, action, outcome, mode, subject_id, record) VALUES ($1,$2,now(),'model','send','deny','enforce','agt_rival','{}')`, other.String(), ids.New().String())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e := w.export(w.auditor, map[string]any{"scope": rangeAll})
	bundle := w.fetch(w.principal("aud@halden.example"), e.ID)
	for name, data := range unzip(t, bundle) {
		for _, bad := range []string{"rival", ids.Format("ten", other), "agt_rival"} {
			if bytes.Contains(data, []byte(bad)) {
				t.Errorf("%s contains %q of another tenant", name, bad)
			}
		}
	}
	// Another tenant cannot see, list or download it.
	stranger := &authn.Principal{Kind: "user", Tenant: other, ID: otherUser, Access: authz.Resolve([]authz.Binding{{Role: "auditor", Scope: authz.Scope{Type: "tenant"}}}, false, time.Now())}
	u, _ := ids.Parse("evd", e.ID)
	if _, err := w.svc.Get(context.Background(), stranger, u); !errors.Is(err, evidence.ErrNotFound) {
		t.Errorf("get by another tenant: %v", err)
	}
	if _, err := w.svc.Open(context.Background(), stranger, u); !errors.Is(err, evidence.ErrNotFound) {
		t.Errorf("download by another tenant: %v", err)
	}
	if list, err := w.svc.List(context.Background(), stranger, ids.Nil, 10); err != nil || len(list) != 0 {
		t.Errorf("list by another tenant: %v %v", list, err)
	}
	var chunks int
	if err := w.DB.ReadTenant(context.Background(), other, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT (SELECT count(*) FROM evidence_chunks) + (SELECT count(*) FROM evidence_exports)").Scan(&chunks)
	}); err != nil || chunks != 0 {
		t.Errorf("another tenant sees %d rows of evidence: %v", chunks, err)
	}
}

func TestKeysRotateAndOldBundlesStayValid(t *testing.T) {
	w := newWorld(t, nil)
	w.change("support in finance", true)
	before := w.export(w.auditor, map[string]any{"scope": rangeAll})
	oldBundle := w.fetch(w.principal("aud@halden.example"), before.ID)
	oldKeys := w.publicKeys("evidence-manifest")
	time.Sleep(10 * time.Millisecond)
	w.tx(func(ctx context.Context, tx db.Tx) error {
		for _, p := range []crypto.Purpose{crypto.PurposeEvidence, crypto.PurposeAudit} {
			if err := w.Keys.Rotate(ctx, tx, w.tenant, p, 0, "test"); err != nil {
				return err
			}
		}
		return nil
	})
	w.change("agent in support", true)
	after := w.export(w.auditor, map[string]any{"scope": rangeAll})
	newBundle := w.fetch(w.principal("aud@halden.example"), after.ID)
	allKeys := w.publicKeys("evidence-manifest")
	if len(allKeys) != 2 {
		t.Fatalf("%d evidence keys", len(allKeys))
	}
	// Both bundles verify with the full key list; each only with its own key.
	for name, b := range map[string][]byte{"old": oldBundle, "new": newBundle} {
		if v := runVerifier(t, b, allKeys); v.Exit != 2 {
			t.Errorf("the %s bundle with every key: %s %v", name, v.Verdict, v.codes())
		}
	}
	if v := runVerifier(t, oldBundle, oldKeys); v.Exit != 2 {
		t.Errorf("the old bundle with the old key: %s %v", v.Verdict, v.codes())
	}
	if v := runVerifier(t, newBundle, oldKeys); v.Exit != 1 || !v.has("signature.unknown_signer") {
		t.Errorf("the new bundle with the old key: %s %v", v.Verdict, v.codes())
	}
	files := unzip(t, newBundle)
	if n := bytes.Count(files["keys.json"], []byte(`"retired_at"`)); n != 2 {
		t.Errorf("the key history of the new bundle shows %d retired keys: %s", n, files["keys.json"])
	}
	// The new bundle holds checkpoints of both audit keys, each valid at its time.
	if v := runVerifier(t, newBundle, allKeys); v.Contents["checkpoints.jsonl"] < 2 {
		t.Errorf("%v", v.Contents)
	}
}

func TestLimitsAreDeclaredNotHidden(t *testing.T) {
	w := newWorld(t, func(s *evidence.Service) {
		s.Limits = evidence.Limits{AuditEvents: 12, Checkpoints: 1, Changes: 1, Decisions: 1, Policies: 1, FileBytes: 1 << 20, BundleBytes: 1 << 30, Extend: 5}
	})
	w.change("support in finance", true)
	w.checkpoint()
	w.seedDecisions()
	w.change("agent in support", true)
	w.checkpoint()
	e := w.export(w.auditor, map[string]any{"scope": rangeAll})
	bundle := w.fetch(w.principal("aud@halden.example"), e.ID)
	got := map[string]bool{}
	for _, g := range e.Gaps {
		got[g["code"].(string)] = true
	}
	for _, code := range []string{"audit.truncated", "changes.truncated", "decisions.truncated"} {
		if !got[code] {
			t.Errorf("no gap %s in %v", code, e.Gaps)
		}
	}
	v := runVerifier(t, bundle, w.publicKeys("evidence-manifest"))
	if v.Exit != 2 {
		t.Fatalf("the verifier says %s: %v", v.Verdict, v.codes())
	}
	if v.Contents["audit.jsonl"] != 12 || v.Contents["changes.jsonl"] != 1 || v.Contents["decisions.jsonl"] != 1 {
		t.Errorf("contents %v", v.Contents)
	}
}

func TestAFullFileIsDeclaredNotFailed(t *testing.T) {
	w := newWorld(t, func(s *evidence.Service) {
		s.Limits = evidence.Limits{AuditEvents: 1000, Checkpoints: 100, Changes: 100, Decisions: 100, Policies: 10, FileBytes: 2000, BundleBytes: 1 << 30, Extend: 5}
	})
	w.change("support in finance", true)
	e := w.export(w.auditor, map[string]any{"scope": rangeAll})
	bundle := w.fetch(w.principal("aud@halden.example"), e.ID)
	v := runVerifier(t, bundle, w.publicKeys("evidence-manifest"))
	if v.Exit != 2 {
		t.Fatalf("the verifier says %s: %v", v.Verdict, v.codes())
	}
	got := map[string]bool{}
	for _, g := range v.Gaps {
		got[g.Code] = true
	}
	if !got["audit.truncated"] || !got["audit.unanchored"] {
		t.Errorf("gaps %v", v.Gaps)
	}
}

// extra is a section of another package.
type extra struct{ fail bool }

func (extra) Name() string { return "extra" }

func (c extra) Contribute(ctx context.Context, tx db.Tx, b *evidence.Contribution) error {
	f, err := b.File("extra.jsonl", "datactl.extra/v1", 10)
	if err != nil {
		return err
	}
	for i := range 3 {
		if err := f.Add(map[string]any{"schema": "datactl.extra/v1", "id": "ext_" + strings.Repeat("0", 25) + string(rune('a'+i)), "state": "open"}); err != nil {
			return err
		}
	}
	if c.fail {
		return errors.New("boom")
	}
	return nil
}

func TestOtherPackagesAddSections(t *testing.T) {
	w := newWorld(t, func(s *evidence.Service) { s.Sections = []evidence.Section{extra{}} })
	e := w.export(w.auditor, map[string]any{"scope": rangeAll})
	bundle := w.fetch(w.principal("aud@halden.example"), e.ID)
	if v := runVerifier(t, bundle, w.publicKeys("evidence-manifest")); v.Exit != 0 || v.Contents["extra.jsonl"] != 3 {
		t.Errorf("%s %v %v", v.Verdict, v.Contents, v.codes())
	}
	w2 := newWorld(t, func(s *evidence.Service) { s.Sections = []evidence.Section{extra{fail: true}} })
	e = w2.export(w2.auditor, map[string]any{"scope": rangeAll})
	got := false
	for _, g := range e.Gaps {
		got = got || g["code"] == "section.failed"
	}
	if !got {
		t.Errorf("a failing section is not declared: %v", e.Gaps)
	}
	if v := runVerifier(t, w2.fetch(w2.principal("aud@halden.example"), e.ID), w2.publicKeys("evidence-manifest")); v.Exit != 2 || v.Contents["extra.jsonl"] != 3 {
		t.Errorf("%s %v %v", v.Verdict, v.Contents, v.codes())
	}
}

func TestBundlesExpire(t *testing.T) {
	w := newWorld(t, func(s *evidence.Service) { s.Retention = 2 * time.Hour })
	e := w.export(w.auditor, map[string]any{"scope": rangeAll})
	if d := time.Until(e.ExpiresAt); d < time.Hour || d > 3*time.Hour {
		t.Errorf("the bundle expires in %v", d)
	}
	if n, err := w.svc.Tidy(context.Background(), w.tenant); err != nil || n != 0 {
		t.Fatalf("a bundle that is still kept was tidied: %d %v", n, err)
	}
	w.now = time.Now().Add(3 * time.Hour)
	if n, err := w.svc.Tidy(context.Background(), w.tenant); err != nil || n != 1 {
		t.Fatalf("tidy: %d %v", n, err)
	}
	var got evidence.Export
	w.auditor.Must("GET", "/api/v1/evidence/exports/"+e.ID, nil, &got)
	if got.State != "expired" {
		t.Errorf("the state is %s", got.State)
	}
	var chunks int
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM evidence_chunks").Scan(&chunks)
	})
	if chunks != 0 {
		t.Errorf("%d chunks are left", chunks)
	}
	if status, code := w.auditor.Do("GET", "/api/v1/evidence/exports/"+e.ID+"/download", nil, nil); status != http.StatusConflict || code != "wrong_state" {
		t.Errorf("download of an expired bundle: %d %s", status, code)
	}
	var list api.Page[audit.Record]
	w.auditor.Must("GET", "/api/v1/audit/events?action=evidence.expire", nil, &list)
	if len(list.Items) != 1 {
		t.Errorf("%d expiry records", len(list.Items))
	}
}

func TestABuildThatCannotFinishIsFailedAndCleanedUp(t *testing.T) {
	w := newWorld(t, nil)
	var e evidence.Export
	w.auditor.Must("POST", "/api/v1/evidence/exports", map[string]any{"scope": rangeAll}, &e)
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE evidence_exports SET scope = '{"kind":"nonsense"}'`)
		return err
	})
	w.work()
	w.auditor.Must("GET", "/api/v1/evidence/exports/"+e.ID, nil, &e)
	if e.State != "failed" || e.Problem == "" {
		t.Fatalf("%+v", e)
	}
	if status, code := w.auditor.Do("GET", "/api/v1/evidence/exports/"+e.ID+"/download", nil, nil); status != http.StatusConflict || code != "wrong_state" {
		t.Errorf("download of a failed build: %d %s", status, code)
	}
	var list api.Page[audit.Record]
	w.auditor.Must("GET", "/api/v1/audit/events?action=evidence.build", nil, &list)
	if len(list.Items) != 1 || list.Items[0].Outcome != audit.Failed {
		t.Errorf("%+v", list.Items)
	}
}

func TestASiteAuditorSeesTheDecisionsOfTheirGateways(t *testing.T) {
	w := newWorld(t, nil)
	var site struct {
		ID string `json:"id"`
	}
	w.admin.Must("POST", "/api/v1/sites", map[string]any{"name": "Pune", "region": "in", "detail": "full"}, &site)
	siteUUID, err := ids.Parse("sit", site.ID)
	if err != nil {
		t.Fatal(err)
	}
	gateway := func(name string, atSite bool) ids.UUID {
		id := ids.New()
		var siteArg *string
		if atSite {
			s := siteUUID.String()
			siteArg = &s
		}
		w.tx(func(ctx context.Context, tx db.Tx) error {
			_, err := tx.Exec(ctx, "INSERT INTO service_identities (tenant_id, id, kind, name, site_id, status) VALUES ($1,$2,'gateway',$3,$4,'active')", w.tenant.String(), id.String(), name, siteArg)
			return err
		})
		return id
	}
	here, elsewhere := gateway("gw-pune", true), gateway("gw-hq", false)
	for _, gw := range []ids.UUID{here, elsewhere, elsewhere} {
		w.tx(func(ctx context.Context, tx db.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO decisions (tenant_id, id, at, gateway_id, record_seq, channel, action, outcome, mode, subject_id, record) VALUES ($1,$2,now(),$3,$4,'model','send','deny','enforce','agt_1','{}')`,
				w.tenant.String(), ids.New().String(), gw.String(), time.Now().UnixNano()%1_000_000_000+int64(gw[15]))
			return err
		})
	}
	auditor := w.admin.Join("pune@halden.example", authn.RoleGrant{Role: "auditor", ScopeType: "site", ScopeID: site.ID})
	e := w.export(auditor, map[string]any{"scope": rangeAll})
	bundle := w.fetch(w.principal("pune@halden.example"), e.ID)
	v := runVerifier(t, bundle, w.publicKeys("evidence-manifest"))
	if v.Exit != 2 || v.Contents["decisions.jsonl"] != 1 {
		t.Fatalf("%s %v %v", v.Verdict, v.Contents, v.codes())
	}
	found := false
	for _, g := range e.Gaps {
		if g["code"] == "decisions.outside_scope" && g["count"] == float64(2) {
			found = true
		}
	}
	if !found {
		t.Errorf("the two decisions of the other gateway are not declared: %v", e.Gaps)
	}
	if !bytes.Contains(unzip(t, bundle)["decisions.jsonl"], []byte(ids.Format("svc", here))) {
		t.Error("the decision of the gateway at the site is missing")
	}
}
