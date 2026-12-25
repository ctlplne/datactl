package ai_test

import (
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/ai"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/ids"
)

// An organisation that does not run the server cannot make it look at itself.
func TestAGuestCannotDiscoverTheHost(t *testing.T) {
	w := newWorld(t)
	server := newToolServer(t, map[string]string{"a": "b"})
	d := w.source("Local", "mcp", server.URL, nil)
	w.RunsHost(t, w.NewTenant(t, "host"))
	if r := w.run(d); r.State != "refused" && r.State != "failed" {
		t.Fatalf("%+v", r)
	}
	if len(server.asked()) != 0 {
		t.Fatalf("the host was reached: %v", server.asked())
	}
}

// Reading the files of a source needs the right to manage that source, and a
// prohibition cannot be merged away.
func TestWhoMayReadFilesAndMergeAwayAProhibition(t *testing.T) {
	w := newWorld(t)
	source := ids.New()
	w.exec("INSERT INTO sources (tenant_id, id, kind, name, status, settings) VALUES ($1,$2,'files','Projects','active',$3)", w.tenant.String(), source.String(), `{"roots":"`+filepath.ToSlash(t.TempDir())+`"}`)
	other := ids.New()
	w.exec("INSERT INTO sources (tenant_id, id, kind, name, status) VALUES ($1,$2,'postgres','DB','active')", w.tenant.String(), other.String())
	for _, bad := range []ids.UUID{other, ids.New()} {
		if status, _ := w.admin.Do("POST", "/api/v1/ai/discovery", map[string]any{"name": "x", "kind": "files", "source_id": ids.Format("src", bad), "enabled": true}, nil); status < 400 {
			t.Fatalf("a source that is not a folder of files was accepted: %d", status)
		}
	}
	var a, b ai.Detail
	w.admin.Must("POST", "/api/v1/ai/assets", map[string]any{"kind": "assistant", "name": "Banned helper"}, &a)
	w.admin.Must("POST", "/api/v1/ai/assets", map[string]any{"kind": "assistant", "name": "Good helper"}, &b)
	w.admin.Must("POST", "/api/v1/ai/assets/"+a.ID+"/status", map[string]any{"status": "prohibited", "note": "no"}, nil)
	if status, code := w.admin.Do("POST", "/api/v1/ai/assets/"+a.ID+"/merge", map[string]any{"into_id": b.ID}, nil); status != http.StatusConflict || code != "wrong_state" {
		t.Fatalf("the prohibition was merged away: %d %s", status, code)
	}
	w.admin.Must("POST", "/api/v1/ai/assets/"+b.ID+"/status", map[string]any{"status": "approved", "note": ""}, nil)
	var c ai.Detail
	w.admin.Must("POST", "/api/v1/ai/assets", map[string]any{"kind": "assistant", "name": "Unknown helper"}, &c)
	analyst := w.admin.Join("an@halden.example", apitest.Role("security_analyst"))
	if status, code := analyst.Do("POST", "/api/v1/ai/assets/"+c.ID+"/merge", map[string]any{"into_id": b.ID}, nil); status != http.StatusForbidden || code != "forbidden" {
		t.Fatalf("joining to an approved entry without the right to approve: %d %s", status, code)
	}
}

// Somebody who may see only some sources is told that there is more, and not
// what.
func TestReachStaysWithinTheCallersSources(t *testing.T) {
	w := newWorld(t)
	seen, hidden, account := ids.New(), ids.New(), ids.New()
	for id, name := range map[ids.UUID]string{seen: "Open share", hidden: "Secret share"} {
		w.exec("INSERT INTO sources (tenant_id, id, kind, name, status, access_at) VALUES ($1,$2,'files',$3,'active',now())", w.tenant.String(), id.String(), name)
	}
	w.exec("INSERT INTO principals (tenant_id, id, source_id, provider_id, kind, name) VALUES ($1,$2,$3,'u','user','svc')", w.tenant.String(), account.String(), hidden.String())
	var a ai.Detail
	w.admin.Must("POST", "/api/v1/ai/assets", map[string]any{"kind": "assistant", "name": "Helper", "account_ids": []string{ids.Format("prn", account)}}, &a)
	dev := w.admin.Join("dev@halden.example", apitest.Role("ai_developer"), authn.RoleGrant{Role: "viewer", ScopeType: "source", ScopeID: ids.Format("src", seen)})
	var r ai.Reach
	dev.Must("GET", "/api/v1/ai/assets/"+a.ID+"/reach", nil, &r)
	if len(r.Accounts) != 0 || r.Complete || !strings.Contains(strings.Join(r.Unknown, " "), "outside your scope") {
		t.Fatalf("%+v", r)
	}
	if strings.Contains(strings.Join(r.Unknown, " "), "Secret share") {
		t.Fatal("the name of a hidden source is told")
	}
	nobody := w.admin.Join("dev2@halden.example", apitest.Role("ai_developer"))
	if status, code := nobody.Do("GET", "/api/v1/ai/assets/"+a.ID+"/reach", nil, nil); status != http.StatusForbidden || code != "forbidden" {
		t.Fatalf("reach without access.read: %d %s", status, code)
	}
	w.admin.Must("GET", "/api/v1/ai/assets/"+a.ID+"/reach", nil, &r)
	if len(r.Accounts) != 1 || !slices.Contains([]string{ids.Format("src", hidden)}, r.Accounts[0].Source) {
		t.Fatalf("%+v", r)
	}
}
