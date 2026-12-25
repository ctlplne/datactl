package leaving

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/crypto"
)

func TestWhoMayTakeEverythingAway(t *testing.T) {
	e := apitest.New(t, func(e *apitest.Env) []api.Extension {
		return []api.Extension{&Service{DB: e.DB, Keys: e.Keys, Instance: "ins_test"}}
	})
	admin := e.Admin(t)
	for _, role := range []string{"auditor", "security_analyst", "viewer"} {
		c := admin.Join(role+"@halden.example", apitest.Role(role))
		for _, path := range []string{"/api/v1/leaving", "/api/v1/leaving/export"} {
			if status, code := c.Do("GET", path, nil, nil); status != http.StatusForbidden || code != "forbidden" {
				t.Errorf("%s as %s: %d %s", path, role, status, code)
			}
		}
	}
	if !slices.ContainsFunc(e.API.Routes(), func(r api.Route) bool { return r.ID == "download-complete-export" && r.StepUp }) {
		t.Error("the export does not ask for the second factor")
	}
	var r Report
	admin.Must("GET", "/api/v1/leaving", nil, &r)
	if r.MadeAt.IsZero() || len(r.Keep) == 0 {
		t.Errorf("%+v", r)
	}
	status, header, body := admin.Download("/api/v1/leaving/export")
	if status != http.StatusOK || header.Get("Content-Type") != "application/zip" || !strings.HasPrefix(header.Get("Content-Disposition"), `attachment; filename="datactl-export-`) {
		t.Fatalf("%d %v", status, header)
	}
	files := open(t, body)
	if !bytes.Contains(files["tables/users.jsonl"], []byte("auditor@halden.example")) || files["LEAVING.txt"] == nil || files["manifest.sig"] == nil {
		t.Errorf("the export has %d files and not what was asked for", len(files))
	}
	var events struct {
		Items []struct {
			Action string         `json:"action"`
			Detail map[string]any `json:"detail"`
		} `json:"items"`
	}
	admin.Must("GET", "/api/v1/audit/events?limit=5", nil, &events)
	if len(events.Items) == 0 || events.Items[0].Action != "export.finish" || events.Items[0].Detail["digest"] != crypto.Digest(body) {
		t.Errorf("the trail does not hold the digest of what left: %+v", events.Items)
	}

	// Two at a time, because each one holds a snapshot of the database.
	writing <- struct{}{}
	writing <- struct{}{}
	if status, code := admin.Do("GET", "/api/v1/leaving/export", nil, nil); status != http.StatusTooManyRequests || code != "too_many_exports" {
		t.Errorf("a third export: %d %s", status, code)
	}
	<-writing
	<-writing
	if status, _, _ := admin.Download("/api/v1/leaving/export"); status != http.StatusOK {
		t.Errorf("after the others are done: %d", status)
	}
}
