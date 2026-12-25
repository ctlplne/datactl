package detect

import (
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
)

// A value is what its shape says it is, whatever the column is called.
func TestValueShapeBeatsColumnName(t *testing.T) {
	cell := func(field, text string) classify.Input { return classify.Input{Field: field, Text: text, Kind: "cell"} }
	certain := []struct {
		field, text, class string
	}{
		{"address", "10.0.0.5", "network.private_ip"},
		{"address", "192.168.1.20", "network.private_ip"},
		{"name", "172.16.4.9", "network.private_ip"},
		{"location", "10.200.1.1", "network.private_ip"},
		{"phone", "192.168.0.1", "network.private_ip"},
		{"notes", "10.1.2.3", "network.private_ip"},
		{"address", "db01.corp", "network.internal_host"},
		{"name", "files.local", "network.internal_host"},
		{"location", "mail.intra", "network.internal_host"},
		{"host", "build.internal", "network.internal_host"},
		{"address", "fileserver.lan", "network.internal_host"},
		{"host", "dc1.ad.example.com", "network.internal_host"},
		{"host", "db01.corp.example.com", "network.internal_host"},
		{"source", "app-server-03", "network.internal_host"},
		{"host", "web-01", "network.internal_host"},
		{"hostname", "sql-prod-02", "network.internal_host"},
		{"server", "dc1", "network.internal_host"},
		{"machine", "esx12", "network.internal_host"},
		{"value", "fw_edge_1", "network.internal_host"},
	}
	for _, c := range certain {
		m, ok := best(findAll(cell(c.field, c.text)), c.class)
		if !ok || m.Confidence < 0.9 {
			t.Errorf("%s=%q: %s at %.2f, want at least 0.90", c.field, c.text, c.class, m.Confidence)
		}
	}
	notThis := []struct {
		field, text, class string
	}{
		{"address", "10.0.0.5", "personal.address"},
		{"address", "192.168.1.20", "personal.address"},
		{"address", "ann.baker@example.org", "personal.address"},
		{"address", "https://example.org/a/b", "personal.address"},
		{"address", "5551234567", "personal.address"},
		{"address", "app-server-03", "personal.address"},
		{"location", "10.0.0.5", "personal.address"},
		{"location", "db01.corp", "personal.address"},
		{"name", "ann.baker@example.org", "personal.name"},
		{"name", "10.0.0.5", "personal.name"},
		{"name", "https://example.org/x", "personal.name"},
		{"name", "12345", "personal.name"},
		{"name", "AB-1234", "personal.name"},
		{"name", "files.local", "personal.name"},
		{"customer", "ann.baker@example.org", "personal.name"},
		{"phone", "ann.baker@example.org", "personal.phone"},
		{"phone", "10.0.0.5", "personal.phone"},
		{"phone", "https://example.org/call", "personal.phone"},
	}
	for _, c := range notThis {
		for _, m := range findAll(cell(c.field, c.text)) {
			if m.Class == c.class && m.Confidence >= DefaultThreshold {
				t.Errorf("%s=%q reported as %s at %.2f", c.field, c.text, c.class, m.Confidence)
			}
		}
	}
	// What is not a machine name stays what it is.
	for _, v := range []string{"Anna Baker", "web", "version-2", "Q3-2024", "1234", "example.org"} {
		for _, m := range findAll(cell("host", v)) {
			if m.Class == "network.internal_host" && m.Confidence >= DefaultThreshold {
				t.Errorf("host=%q reported as an internal host at %.2f", v, m.Confidence)
			}
		}
	}
	// The real thing in its own column is still found.
	for _, c := range []struct{ field, text, class string }{
		{"address", "12 Maple Street, Springfield", "personal.address"},
		{"name", "Anna Baker", "personal.name"},
		{"phone", "+1 415 555 0132", "personal.phone"},
	} {
		if m, ok := best(findAll(cell(c.field, c.text)), c.class); !ok || m.Confidence < DefaultThreshold {
			t.Errorf("%s=%q: %s missing (%.2f)", c.field, c.text, c.class, m.Confidence)
		}
	}
}
