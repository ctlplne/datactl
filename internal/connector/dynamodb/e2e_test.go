package dynamodb

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore/cloudtest"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
)

// TestFromATableToFindingsAndAccess runs the product around the connector, with
// PostgreSQL: a scan that reads items, and the answers of the API.
func TestFromATableToFindingsAndAccess(t *testing.T) {
	connector.Register(New())
	f := shop(t)
	f.users = []principal{{name: "ann", policies: []string{policy(allow("dynamodb:GetItem", "*"))}}}
	f.tables["customers"].policy = policy(m{"Sid": "partner", "Effect": "Allow", "Principal": m{"AWS": "999999999999"}, "Action": "dynamodb:Scan", "Resource": "*"})
	cfg := f.config(nil)
	p := cloudtest.Start(t)
	var src sources.Source
	p.Admin.Must("POST", "/api/v1/sources", map[string]any{"kind": Kind, "name": "Shop tables", "description": "", "site_id": "", "environment": "production",
		"settings": cfg.Settings, "secrets": map[string]string{"secret_access_key": scanSecret}, "scope": map[string]any{}, "budget": map[string]any{"requests_per_second": 10000},
		"read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	p.Activate(t, src.ID)
	sc := p.Scan(t, src.ID)
	var counts scan.Counts
	if err := json.Unmarshal(sc.Counts, &counts); err != nil {
		t.Fatal(err)
	}
	if sc.Status != "succeeded" || counts.RowsRead != 41 || counts.FindingsAdded == 0 || counts.AccessGaps != 0 || counts.Dangling != 0 {
		t.Fatalf("scan: %s %s", sc.Status, sc.Counts)
	}
	_, _, raw := p.Admin.Download("/api/v1/findings?limit=100")
	if !strings.Contains(string(raw), "payment.pan") || strings.Contains(string(raw), card) {
		t.Errorf("findings: %s", raw)
	}
	var objects struct {
		Items []struct {
			ID   string `json:"id"`
			Path string `json:"path"`
		} `json:"items"`
	}
	p.Admin.Must("GET", "/api/v1/objects?limit=100&source="+src.ID, nil, &objects)
	for _, o := range objects.Items {
		if o.Path != region+"/customers" {
			continue
		}
		_, _, raw := p.Admin.Download("/api/v1/objects/" + o.ID + "/access?action=read")
		// ann reads through a statement about every resource, the partner
		// through the policy of the table.
		if !strings.Contains(string(raw), "ann") || !strings.Contains(string(raw), "999999999999") {
			t.Errorf("who can read: %s", raw)
		}
		return
	}
	t.Fatalf("no table in %+v", objects.Items)
}
