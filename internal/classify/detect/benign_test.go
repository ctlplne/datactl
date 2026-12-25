package detect

import (
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
)

// Ordinary technical and business text must not reach the default threshold
// for any class.
func TestBenignTextHasNoFindings(t *testing.T) {
	sha := randomish("0123456789abcdef", 64, 1)
	md5 := randomish("0123456789abcdef", 32, 2)
	sha1 := randomish("0123456789abcdef", 40, 3)
	b64blob := randomish(alnum62+"+/", 120, 4)
	texts := []string{
		"commit " + sha1 + " Author: build bot Date: Mon Jan 15 10:30:00 2024 +0000",
		"sha256:" + sha + " md5=" + md5,
		"blob: " + b64blob,
		"uuid 3f2504e0-4f89-41d3-9a0c-0305e82c3301 trace-id 4bf92f3577b34da6a3ce929d0e0e4736",
		"Released version 2.14.7 (build 20240115.3) on 2024-01-15T10:30:00Z, see changelog v2.14.6..v2.14.7",
		"ISBN 978-3-16-148410-0, ISSN 0378-5955, EAN 4006381333931, UPC 036000291452",
		"Tracking 1Z999AA10123456784 and 9400111899223197428490 shipped via carrier",
		"Order #1234567 invoice INV-2024-000345 PO 4500012345 ticket JIRA-4521",
		"Timestamp 1700000000 and 1700000000123 and 20240115103000",
		"Meeting at 10:30, room 4.12, floor 3, extension 4521, ext. 1234, call x4521",
		"GPS accuracy 12.5 m, temperature 21.375 C, pi is 3.14159265, e is 2.71828182",
		"Total: $1,234.56 (tax $98.76) due 2024-02-15; shipping 12.00 EUR",
		"The quick brown fox jumps over the lazy dog. Pack my box with five dozen liquor jugs.",
		"func main() { fmt.Println(\"hello\") } // prints a greeting and returns\n",
		"SELECT id, name FROM users WHERE created_at > '2024-01-01' ORDER BY id;",
		"https://example.org/docs/getting-started?ref=nav#install and /usr/local/bin/tool --flag=value",
		"The patient chart template lists fields: name, date, signature, and reviewer initials.",
		"Colour #A12B3C and #fff, font-size: 14px; margin: 0 auto; z-index: 1000;",
		"Our offices: Level 4, 100 Market Hall; open Monday to Friday 9-17.",
		"lat: 51.5, lon: -0.12 zoom 12 tile 2048/1361",
		strings.Repeat("lorem ipsum dolor sit amet, consectetur adipiscing elit. ", 10),
		"order_id,sku,qty,price\n100234,AB-1234,3,19.99\n100235,CD-5678,1,5.49\n",
	}
	for _, tx := range texts {
		for _, m := range findAll(classify.Input{Text: tx}) {
			if m.Confidence >= DefaultThreshold && m.State != classify.StateTest {
				t.Errorf("%q: %s reported at %.2f (%v | %v)", clip(tx), m.Class, m.Confidence, m.Signals, m.Contrary)
			}
		}
	}
}

func TestColumnNamesArgueAgainstNumericClasses(t *testing.T) {
	for _, f := range []string{"order_id", "zip", "count", "version", "build", "tracking_number", "sku", "timestamp", "invoice_number"} {
		for _, v := range []string{"536904399", "4539148803436467", "9434765919", "123456789012"} {
			for _, m := range findAll(classify.Input{Field: f, Text: v}) {
				if m.Confidence >= DefaultThreshold && m.State != classify.StateTest && strings.HasPrefix(m.Class, "personal.gov_id") {
					t.Errorf("field %s value of %d digits reported as %s at %.2f", f, len(v), m.Class, m.Confidence)
				}
				if m.Confidence >= DefaultThreshold && m.State != classify.StateTest && (m.Class == "payment.pan" || m.Class == "financial.us_routing" || m.Class == "health.us_npi") {
					t.Errorf("field %s value of %d digits reported as %s at %.2f", f, len(v), m.Class, m.Confidence)
				}
			}
		}
	}
}
