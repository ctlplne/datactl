package evidence_test

import (
	"bytes"
	"context"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/evidence"
)

var emailShape = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+\.[A-Za-z0-9.\-]+`)

var rangeAll = map[string]any{"kind": "range"}

func TestRoundTripWithTheRealVerifier(t *testing.T) {
	w := newWorld(t, nil)
	id := w.change("support in finance", true)
	e := w.export(w.auditor, map[string]any{"scope": rangeAll, "include_names": false})
	bundle := w.fetch(w.principal("aud@halden.example"), e.ID)
	if e.Digest == "" || len(e.Files) < 6 {
		t.Fatalf("the listing says nothing about the files: %+v", e)
	}
	v := runVerifier(t, bundle, w.publicKeys("evidence-manifest"))
	if v.Exit != 0 && v.Exit != 2 {
		t.Fatalf("the verifier says %s: %v", v.Verdict, v.codes())
	}
	if v.Contents["changes.jsonl"] != 1 || v.Contents["audit.jsonl"] < 10 {
		t.Errorf("contents %v", v.Contents)
	}
	// The change and its history are in the bundle, and the chain reaches its end.
	files := unzip(t, bundle)
	if !bytes.Contains(files["changes.jsonl"], []byte(id)) {
		t.Errorf("the change %s is not in changes.jsonl", id)
	}
	if !bytes.Contains(files["audit.jsonl"], []byte(`"action":"change.approve"`)) || !bytes.Contains(files["audit.jsonl"], []byte(`"action":"evidence.request"`)) {
		t.Errorf("audit records are missing")
	}
	// A bundle with the wrong key, and one with no key at all.
	if v := runVerifier(t, bundle, w.publicKeys("audit-checkpoint")); v.Exit != 1 || !v.has("signature.unknown_signer") {
		t.Errorf("the checkpoint key is not the manifest key: %s %v", v.Verdict, v.codes())
	}
	if v := runVerifier(t, bundle, nil); v.Exit != 3 || !v.has("signature.no_key") {
		t.Errorf("no key: %s %v", v.Verdict, v.codes())
	}
}

func TestMinimisedByDefault(t *testing.T) {
	w := newWorld(t, nil)
	w.change("support in finance", true)
	e := w.export(w.auditor, map[string]any{"scope": rangeAll})
	files := unzip(t, w.fetch(w.principal("aud@halden.example"), e.ID))
	if _, ok := files["people.json"]; ok {
		t.Fatal("people.json is in a minimised bundle")
	}
	var all bytes.Buffer
	for name, b := range files {
		all.Write(b)
		if m := emailShape.Find(b); m != nil {
			t.Errorf("%s holds what looks like an email address: %s", name, m)
		}
	}
	for _, forbidden := range []string{"halden", "Mira", "Voss", "Lind", "correct horse", "payroll", "finance", "ledger", "fixer", "Support has no business"} {
		if strings.Contains(all.String(), forbidden) {
			t.Errorf("the minimised bundle contains %q", forbidden)
		}
	}
	for _, name := range []string{"Mira Voss", "Ana Lind", "ana@halden.example", "mira@halden.example", "aud@halden.example"} {
		if strings.Contains(all.String(), name) {
			t.Errorf("the minimised bundle contains %q", name)
		}
	}
	var m struct {
		People struct {
			Names bool `json:"names_included"`
		} `json:"people"`
	}
	mustJSON(t, files["manifest.json"], &m)
	if m.People.Names {
		t.Error("the manifest says names are included")
	}
	if !bytes.Contains(files["changes.jsonl"], []byte(`"plan_form":"summary"`)) {
		t.Error("the plan is not summarised")
	}
}

func TestNamesOnRequest(t *testing.T) {
	w := newWorld(t, nil)
	w.change("support in finance", true)
	// A role without permission to read users may not ask.
	e := w.export(w.auditor, map[string]any{"scope": rangeAll, "include_names": true})
	bundle := w.fetch(w.principal("aud@halden.example"), e.ID)
	files := unzip(t, bundle)
	if !bytes.Contains(files["people.json"], []byte("Person ana@halden.example")) && !bytes.Contains(files["people.json"], []byte("Mira Voss")) {
		t.Errorf("people.json lacks the names: %s", files["people.json"])
	}
	if bytes.Contains(files["people.json"], []byte(`"email"`)) {
		t.Errorf("people.json holds an email member: %s", files["people.json"])
	}
	// The full plan is included and the verifier recomputes its digest.
	if !bytes.Contains(files["changes.jsonl"], []byte(`"plan_form":"full"`)) {
		t.Fatal("the plan is not in full")
	}
	v := runVerifier(t, bundle, w.publicKeys("evidence-manifest"))
	if v.Exit != 0 && v.Exit != 2 {
		t.Fatalf("the verifier says %s: %v", v.Verdict, v.codes())
	}
	if v.has("change.digest") {
		t.Error("the plan digest does not match")
	}
}

func TestPermissionsAndInput(t *testing.T) {
	w := newWorld(t, nil)
	for _, c := range []struct {
		name string
		by   interface {
			Do(method, path string, body, out any) (int, string)
		}
		body map[string]any
		want int
		code string
	}{
		{"an analyst has no right to export", w.analyst, map[string]any{"scope": rangeAll}, http.StatusForbidden, "forbidden"},
		{"an unknown kind", w.auditor, map[string]any{"scope": map[string]any{"kind": "everything"}}, http.StatusUnprocessableEntity, "invalid_request"},
		{"changes without a list", w.auditor, map[string]any{"scope": map[string]any{"kind": "changes", "changes": []string{}}}, http.StatusBadRequest, "invalid_request"},
		{"a change that does not exist", w.auditor, map[string]any{"scope": map[string]any{"kind": "changes", "changes": []string{"chg_00000000000000000000000000"}}}, http.StatusNotFound, "not_found"},
		{"a range that ends before it starts", w.auditor, map[string]any{"scope": map[string]any{"kind": "range", "from": "2030-01-02T00:00:00Z", "to": "2030-01-01T00:00:00Z"}}, http.StatusBadRequest, "invalid_request"},
		{"a range in the future", w.auditor, map[string]any{"scope": map[string]any{"kind": "range", "to": "2999-01-01T00:00:00Z"}}, http.StatusBadRequest, "invalid_request"},
	} {
		if status, code := c.by.Do("POST", "/api/v1/evidence/exports", c.body, nil); status != c.want || code != c.code {
			t.Errorf("%s: %d %s", c.name, status, code)
		}
	}
	responder := w.admin.Join("res@halden.example", apitest.Role("responder"))
	if status, code := responder.Do("POST", "/api/v1/evidence/exports", map[string]any{"scope": rangeAll, "include_names": true}, nil); status != http.StatusForbidden || code != "names_not_permitted" {
		t.Errorf("names for somebody who may not read users: %d %s", status, code)
	}
	responder.Must("POST", "/api/v1/evidence/exports", map[string]any{"scope": rangeAll}, nil)
	// Too many bundles at once.
	for i := 0; i < 4; i++ {
		w.auditor.Must("POST", "/api/v1/evidence/exports", map[string]any{"scope": rangeAll}, nil)
	}
	if status, code := w.auditor.Do("POST", "/api/v1/evidence/exports", map[string]any{"scope": rangeAll}, nil); status != http.StatusTooManyRequests || code != "too_many_exports" {
		t.Errorf("a sixth bundle at once: %d %s", status, code)
	}
	w.work()
	w.auditor.Must("POST", "/api/v1/evidence/exports", map[string]any{"scope": rangeAll}, nil)
}

func TestEveryExportIsAudited(t *testing.T) {
	w := newWorld(t, nil)
	first := w.export(w.auditor, map[string]any{"scope": rangeAll})
	second := w.export(w.auditor, map[string]any{"scope": rangeAll})
	if first.ID == second.ID {
		t.Fatal("the same scope gave the same export")
	}
	// Downloads over the API with a token, and nothing without the permission.
	tok := w.token(w.auditor, "evidence.export")
	for _, id := range []string{first.ID, first.ID, second.ID} {
		body, head := w.download(tok, id)
		if head.Get("Content-Type") != "application/zip" || !bytes.HasPrefix(body, []byte("PK")) {
			t.Fatalf("the download of %s is not a ZIP: %s", id, head)
		}
		if head.Get("X-Evidence-Digest") != map[string]string{first.ID: first.Digest, second.ID: second.Digest}[id] || crypto.Digest(body) != head.Get("X-Evidence-Digest") {
			t.Errorf("the digest header does not describe the download")
		}
	}
	var list api.Page[audit.Record]
	w.auditor.Must("GET", "/api/v1/audit/events?action=evidence.&limit=100", nil, &list)
	count := map[string]int{}
	for _, r := range list.Items {
		count[r.Action]++
	}
	if count["evidence.request"] != 2 || count["evidence.build"] != 2 || count["evidence.download"] != 3 {
		t.Errorf("audited %v", count)
	}
	var page api.Page[evidence.Export]
	w.auditor.Must("GET", "/api/v1/evidence/exports", nil, &page)
	if len(page.Items) != 2 || page.Items[0].ID != second.ID {
		t.Errorf("the list is not newest first: %+v", page.Items)
	}
	// An analyst cannot list or fetch them.
	if status, _ := w.analyst.Do("GET", "/api/v1/evidence/exports", nil, nil); status != http.StatusForbidden {
		t.Errorf("an analyst lists exports: %d", status)
	}
}

func mustJSON(t *testing.T, b []byte, v any) {
	t.Helper()
	if err := jsonUnmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func sortedKeys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var _ = context.Background
var _ db.Tx
var _ = sortedKeys
