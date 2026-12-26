package kafka

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore/cloudtest"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
)

// TestFromATopicToFindingsAndAccess runs the product around the connector, with
// PostgreSQL: a scan that reads records, and the answers of the API.
func TestFromATopicToFindingsAndAccess(t *testing.T) {
	connector.Register(New())
	b := newBroker(t, "ann")
	b.produce("orders", []byte("o1"), []byte(`{"note":"card number `+card+`"}`))
	b.acl("User:ann", kmsg.ACLResourceTypeTopic, "orders", kmsg.ACLResourcePatternTypeLiteral, kmsg.ACLOperationRead, true)
	cfg := b.config(nil)
	p := cloudtest.Start(t, filepath.Dir(cfg.Settings["tls_ca"]))
	var src sources.Source
	p.Admin.Must("POST", "/api/v1/sources", map[string]any{"kind": Kind, "name": "Shop streams", "description": "", "site_id": "", "environment": "production",
		"settings": cfg.Settings, "secrets": map[string]string{"password": pw}, "scope": map[string]any{}, "budget": map[string]any{"requests_per_second": 10000},
		"read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	p.Activate(t, src.ID)
	sc := p.Scan(t, src.ID)
	var counts scan.Counts
	if err := json.Unmarshal(sc.Counts, &counts); err != nil {
		t.Fatal(err)
	}
	if sc.Status != "succeeded" || counts.RowsRead != 1 || counts.FindingsAdded == 0 || counts.AccessGaps != 0 || counts.Dangling != 0 {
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
		if o.Path != "topic/orders" {
			continue
		}
		_, _, raw := p.Admin.Download("/api/v1/objects/" + o.ID + "/access?action=read")
		if !strings.Contains(string(raw), "ann") || !strings.Contains(string(raw), "super users") && !strings.Contains(string(raw), "admin") {
			t.Errorf("who can read: %s", raw)
		}
		return
	}
	t.Fatalf("no topic in %+v", objects.Items)
}
