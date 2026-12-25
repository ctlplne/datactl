package evidence_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/evidence"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/stewards"
)

func withSections(s *evidence.Service) {
	s.Sections = []evidence.Section{cases.Evidence{}, stewards.Evidence{}, access.Evidence{}}
}

func (w *world) named(table, prefix, name string) string {
	w.t.Helper()
	var id string
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text FROM "+table+" WHERE name = $1 ORDER BY id LIMIT 1", name).Scan(&id)
	})
	u, err := ids.ParseUUID(id)
	if err != nil {
		w.t.Fatal(err)
	}
	return ids.Format(prefix, u)
}

// look lets the case rules look at the source again.
func (w *world) look() {
	w.t.Helper()
	w.tx(func(ctx context.Context, tx db.Tx) error { return cases.Enqueue(ctx, tx, w.tenant, w.source, true) })
	w.work()
}

func lines(t *testing.T, b []byte) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte{'\n'}) {
		if len(l) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(l, &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

// TestWhoWasResponsible follows a problem from the rule that found it to the
// look that showed it gone, using only the bundle.
func TestWhoWasResponsible(t *testing.T) {
	w := newWorld(t, withSections)
	mine := ids.Format("src", w.source)
	dana := w.admin.Join("dana@halden.example", apitest.Role("data_owner"))
	owner := w.principal("dana@halden.example")

	// Dana accepts the responsibility, and an AI agent turns out to read payroll data.
	var s stewards.Stewardship
	w.admin.Must("POST", "/api/v1/stewardships", map[string]any{"target_type": "source", "target_id": mine, "role": "owner", "user_id": ids.Format("usr", owner.ID), "evidence": "Dana Voss runs payroll.", "answer_in_days": 0}, &s)
	dana.Must("POST", "/api/v1/stewardships/"+s.ID+"/answer", map[string]any{"accept": true, "note": "Yes, that is mine."}, nil)
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE objects SET max_tier = CASE WHEN name LIKE 'payroll%' THEN 'restricted' ELSE 'internal' END WHERE kind = 'file'")
		return err
	})
	w.admin.Must("PUT", "/api/v1/principals/"+w.named("principals", "prn", "agent")+"/identity", map[string]any{"identity_id": "", "kind": "agent", "name": "Support assistant", "email": "", "service_id": ""}, nil)
	w.look()
	var page api.Page[cases.Case]
	w.admin.Must("GET", "/api/v1/cases?kind=exposure", nil, &page)
	if len(page.Items) != 1 {
		t.Fatalf("%d cases", len(page.Items))
	}
	c := page.Items[0]
	dana.Must("POST", "/api/v1/cases/"+c.ID+"/take", map[string]any{"take_over": false}, nil)
	w.admin.Must("POST", "/api/v1/cases/"+c.ID+"/links", map[string]any{"type": "external", "ref": "https://tickets.halden.example/ACME-9", "note": "Mira Voss asked for it."}, nil)

	// Somebody wants to keep one access, and the rest is repaired.
	var a access.Approval
	w.analyst.Must("POST", "/api/v1/access-approvals", map[string]any{"principal_id": w.named("principals", "prn", "agent"), "object_id": w.named("objects", "obj", "orders.csv"), "action": "read",
		"reason": "The assistant answers questions about orders, says Ana Lind.", "until": time.Now().Add(60 * 24 * time.Hour)}, &a)
	dana.Enroll()
	dana.Must("POST", "/api/v1/access-approvals/"+a.ID+"/decision", map[string]any{"approve": true, "note": "Fine for Sam Ortiz."}, nil)
	chg := w.change("support in finance", true)
	w.admin.Must("POST", "/api/v1/cases/"+c.ID+"/links", map[string]any{"type": "change", "ref": chg, "note": ""}, nil)
	w.look()
	w.admin.Must("GET", "/api/v1/cases/"+c.ID, nil, &c)
	if c.State != "verified" {
		t.Fatalf("the case is %s: %+v", c.State, c.Events)
	}

	e := w.export(w.auditor, map[string]any{"scope": rangeAll})
	bundle := w.fetch(w.principal("aud@halden.example"), e.ID)
	files := unzip(t, bundle)
	got := lines(t, files["cases.jsonl"])
	if len(got) != 1 || got[0]["id"] != c.ID || got[0]["state"] != "verified" || got[0]["present"] != false || got[0]["source"] != mine || got[0]["taken_by"] != ids.Format("usr", owner.ID) {
		t.Fatalf("the case in the bundle: %v", got)
	}
	var history []string
	for _, x := range got[0]["events"].([]any) {
		history = append(history, x.(map[string]any)["event"].(string))
	}
	if h := strings.Join(history, " "); !strings.HasPrefix(h, "opened asked taken linked") || !strings.HasSuffix(h, "verified") {
		t.Errorf("its history: %s", h)
	}
	if asked := got[0]["asked"].([]any); len(asked) != 1 || asked[0].(map[string]any)["role"] != "owner" {
		t.Errorf("who was asked: %v", asked)
	}
	links := got[0]["links"].([]any)
	if len(links) != 2 || links[0].(map[string]any)["ref_digest"] == nil || links[1].(map[string]any)["ref"] != chg {
		t.Errorf("its links: %v", links)
	}
	if x := lines(t, files["ownership.jsonl"]); len(x) != 1 || x[0]["status"] != "accepted" || x[0]["target"] != mine || x[0]["user"] != ids.Format("usr", owner.ID) || x[0]["answered_at"] == nil {
		t.Errorf("ownership in the bundle: %v", x)
	}
	if x := lines(t, files["approvals.jsonl"]); len(x) != 1 || x[0]["id"] != a.ID || x[0]["state"] != "approved" || x[0]["decided_by"] == x[0]["asked_by"] || x[0]["decided_by"] != ids.Format("usr", owner.ID) {
		t.Errorf("approvals in the bundle: %v", x)
	}
	// Nothing that people typed and no name is in there.
	for _, name := range []string{"cases.jsonl", "ownership.jsonl", "approvals.jsonl", "README.txt"} {
		for _, secret := range []string{"Voss", "Lind", "Ortiz", "Dana", "Support assistant", "payroll", "orders", "tickets", "halden", "Estate"} {
			if bytes.Contains(files[name], []byte(secret)) {
				t.Errorf("%s contains %q", name, secret)
			}
		}
	}
	keys := w.publicKeys("evidence-manifest")
	if v := runVerifier(t, bundle, keys); v.Exit != 2 && v.Exit != 0 || v.Contents["cases.jsonl"] != 1 {
		t.Errorf("the verifier says %s: %v %v", v.Verdict, v.codes(), v.Contents)
	}

	// A bundle about the change brings what belongs to it.
	e = w.export(w.auditor, map[string]any{"scope": map[string]any{"kind": "changes", "changes": []string{chg}}})
	bundle = w.fetch(w.principal("aud@halden.example"), e.ID)
	files = unzip(t, bundle)
	for name, id := range map[string]string{"cases.jsonl": c.ID, "ownership.jsonl": s.ID, "approvals.jsonl": a.ID} {
		if x := lines(t, files[name]); len(x) != 1 || x[0]["id"] != id {
			t.Errorf("%s about the change: %v", name, x)
		}
	}
	if v := runVerifier(t, bundle, keys); v.Exit != 2 {
		t.Errorf("the verifier says %s: %v", v.Verdict, v.codes())
	}

	// Before any of it happened there is nothing, and an auditor of another
	// source learns only that there is more.
	old := time.Now().Add(-48 * time.Hour)
	e = w.export(w.auditor, map[string]any{"scope": map[string]any{"kind": "range", "from": old, "to": old.Add(time.Hour)}})
	files = unzip(t, w.fetch(w.principal("aud@halden.example"), e.ID))
	w.admin.Join("out@halden.example", apitest.RoleOn("auditor", w.otherSource()))
	outsider := w.principal("out@halden.example")
	x, err := w.svc.Request(context.Background(), outsider, evidence.RequestIn{Scope: evidence.Scope{Kind: "range"}})
	if err != nil {
		t.Fatal(err)
	}
	w.work()
	hidden := w.fetch(outsider, x.ID)
	for where, f := range map[string]map[string][]byte{"an earlier range": files, "another source": unzip(t, hidden)} {
		for _, name := range []string{"cases.jsonl", "ownership.jsonl", "approvals.jsonl"} {
			if data, ok := f[name]; !ok || len(data) != 0 {
				t.Errorf("%s in a bundle about %s: %s", name, where, data)
			}
		}
	}
	v := runVerifier(t, hidden, keys)
	if v.Exit != 2 {
		t.Errorf("the verifier says %s: %v", v.Verdict, v.codes())
	}
	for _, code := range []string{"cases.outside_scope", "ownership.outside_scope", "approvals.outside_scope"} {
		found := false
		for _, g := range v.Gaps {
			found = found || g.Code == code
		}
		if !found {
			t.Errorf("no gap %s: %v", code, v.Gaps)
		}
	}
}
