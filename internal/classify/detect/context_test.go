package detect

import (
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
)

func nameAt(in classify.Input) float64 {
	m, _ := best(findAll(in), "personal.name")
	return m.Confidence
}

// A bare "name" column takes its meaning from the table and the columns beside it.
func TestBareNameColumnFollowsTheTable(t *testing.T) {
	cell := func(container string, neighbors []string, v string) classify.Input {
		return classify.Input{Field: "name", Text: v, Kind: "cell", Container: container, Neighbors: neighbors}
	}
	products := []string{"id", "name", "sku", "price", "stock"}
	people := []string{"id", "name", "email", "phone", "birth_date"}
	for _, v := range []string{"Anna Baker", "Maria Gonzalez", "Lukas Meyer", "Alpine Trek Jacket", "Aurora Desk Lamp", "Ben Okafor"} {
		if c := nameAt(cell("products", products, v)); c >= DefaultThreshold {
			t.Errorf("products table: %q read as a person at %.2f", v, c)
		}
		if c := nameAt(cell("inventory_2024", products, v)); c >= DefaultThreshold {
			t.Errorf("inventory table: %q read as a person at %.2f", v, c)
		}
		if c := nameAt(cell("export", []string{"name", "sku", "price", "stock", "brand"}, v)); c >= DefaultThreshold {
			t.Errorf("columns of goods: %q read as a person at %.2f", v, c)
		}
	}
	for _, v := range []string{"Anna Baker", "Maria Gonzalez", "Lukas Meyer", "Chen Wei"} {
		if c := nameAt(cell("customers", people, v)); c < DefaultThreshold {
			t.Errorf("customers table: %q not read as a person (%.2f)", v, c)
		}
	}
	// The same column with person-like neighbours and no table name.
	if c := nameAt(cell("", people, "Anna Baker")); c < DefaultThreshold {
		t.Errorf("a name beside email and phone: %.2f", c)
	}
}

// A manager number is the same kind of value as an employee number.
func TestManagerIDIsAnEmployeeID(t *testing.T) {
	for _, f := range []string{"manager_id", "mgr_id", "supervisor_id", "reports_to_id", "line_manager_id", "employee_id"} {
		for _, v := range []string{"E-104233", "EMP240909", "MA750041"} {
			m, ok := best(findAll(classify.Input{Field: f, Text: v, Kind: "cell"}), "employment.employee_id")
			if !ok || m.Confidence < DefaultThreshold {
				t.Errorf("%s=%s: employee number at %.2f", f, v, m.Confidence)
			}
		}
	}
	for _, v := range []string{"Anna Baker", "10.0.0.5"} {
		if m, ok := best(findAll(classify.Input{Field: "manager_id", Text: v, Kind: "cell"}), "employment.employee_id"); ok && m.Confidence >= DefaultThreshold {
			t.Errorf("manager_id=%q reported as an employee number", v)
		}
	}
}

// A bundle needs its parts in one record: name, birth date and postcode, or a
// name with an identity number. A customer export of names, e-mail addresses
// and phone numbers is not one.
func TestBundleNeedsItsPartsTogether(t *testing.T) {
	for _, c := range []struct {
		name    string
		classes map[string]float64
		want    bool
	}{
		{"name, email, phone", map[string]float64{"personal.name": 0.9, "personal.email": 0.9, "personal.phone": 0.9}, false},
		{"name, address, email", map[string]float64{"personal.name": 0.9, "personal.address": 0.9, "personal.email": 0.9}, false},
		{"name, salary", map[string]float64{"personal.name": 0.9, "employment.compensation": 0.9}, false},
		{"name only", map[string]float64{"personal.name": 0.9}, false},
		{"name, dob", map[string]float64{"personal.name": 0.9, "personal.dob": 0.9}, true},
		{"name, dob, address", map[string]float64{"personal.name": 0.9, "personal.dob": 0.9, "personal.address": 0.9}, true},
		{"name, national id", map[string]float64{"personal.name": 0.9, "personal.gov_id.us_ssn": 0.95}, true},
	} {
		p, _ := BundleEvidence(c.classes)
		if (p >= DefaultThreshold) != c.want {
			t.Errorf("%s: bundle confidence %.2f, want found=%v", c.name, p, c.want)
		}
	}
}
