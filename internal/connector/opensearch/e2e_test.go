package opensearch

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore/cloudtest"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
)

// TestFromAClusterToFindingsAndAccess runs the product around the connector: a
// scan that reads documents and a binary value through the parser, and the
// answers of the API about who can read, with PostgreSQL.
func TestFromAClusterToFindingsAndAccess(t *testing.T) {
	connector.Register(New())
	f := shop(t, false)
	openGroups(f)
	f.indices[0].docs[0].source["scan"] = base64.StdEncoding.EncodeToString([]byte("card number " + card + "\n"))
	f.doc("internalusers", "ann", m{})
	f.doc("roles", "sales", m{"index_permissions": []m{{"index_patterns": []string{"cust*"}, "allowed_actions": []string{"read"}, "dls": `{"term":{"secret-canary":1}}`}}})
	f.doc("rolesmapping", "sales", m{"users": []string{"ann"}})
	cfg := f.config(nil)
	p := cloudtest.Start(t, filepath.Dir(cfg.Settings["tls_ca"]))
	var src sources.Source
	p.Admin.Must("POST", "/api/v1/sources", map[string]any{"kind": Kind, "name": "Shop search", "description": "", "site_id": "", "environment": "production",
		"settings": cfg.Settings, "secrets": map[string]string{"password": "scan-pw"}, "scope": map[string]any{}, "budget": map[string]any{"requests_per_second": 10000},
		"read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	p.Activate(t, src.ID)
	sc := p.Scan(t, src.ID)
	var counts scan.Counts
	if err := json.Unmarshal(sc.Counts, &counts); err != nil {
		t.Fatal(err)
	}
	if sc.Status == "failed" || counts.AccessGaps != 0 || counts.FindingsAdded == 0 || counts.RowsRead != 4 {
		t.Fatalf("scan: %s %s", sc.Status, sc.Counts)
	}
	_, _, raw := p.Admin.Download("/api/v1/findings?limit=100")
	findings := string(raw)
	if !strings.Contains(findings, "index/customers/c1/scan") || !strings.Contains(findings, "payment.pan") {
		t.Errorf("the card in the binary value was not found: %s", findings)
	}
	if strings.Contains(findings, card) || strings.Contains(findings, "secret-canary") {
		t.Error("a value is in the findings")
	}
	var objects api.Page[struct {
		ID   string `json:"id"`
		Path string `json:"path"`
	}]
	p.Admin.Must("GET", "/api/v1/objects?limit=100&source="+src.ID, nil, &objects)
	for _, o := range objects.Items {
		if o.Path != "index/customers" {
			continue
		}
		_, _, raw := p.Admin.Download("/api/v1/objects/" + o.ID + "/access?action=read")
		if !strings.Contains(string(raw), "ann") || !strings.Contains(string(raw), "query of the role") || strings.Contains(string(raw), "secret-canary") {
			t.Errorf("who can read customers: %s", raw)
		}
		var gaps api.Page[access.GapInfo]
		p.Admin.Must("GET", "/api/v1/sources/"+src.ID+"/access-gaps", nil, &gaps)
		if len(gaps.Items) != 0 {
			t.Errorf("gaps: %+v", gaps.Items)
		}
		return
	}
	t.Fatalf("no index of customers in %+v", objects.Items)
}
