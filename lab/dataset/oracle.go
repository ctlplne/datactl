package dataset

import (
	"bytes"
	"encoding/json"
	"sort"

	"github.com/ctlplne/datactl/internal/taxonomy"
)

// SchemaVersion is the version of the oracle and access fact documents.
const SchemaVersion = 1

// Coverage states used by the oracle. They are the vocabulary of the
// architecture overview; "complete" is the oracle's word for a readable object.
const (
	CoverageComplete    = "complete"
	CoverageEncrypted   = "encrypted"
	CoverageUnsupported = "unsupported"
)

// ClassCount is the exact number of values of a class in an object or column.
type ClassCount struct {
	Class string `json:"class"`
	Count int    `json:"count"`
}

// Tally counts generated sensitive values by class. Every value an object or
// column holds is added as it is generated, so the oracle is exact by
// construction and never derived from product output.
type Tally map[string]int

// Add records one value of class and returns the value unchanged.
func (t Tally) Add(class, value string) string { t[class]++; return value }

// Counts returns the tally sorted by class.
func (t Tally) Counts() []ClassCount {
	out := make([]ClassCount, 0, len(t))
	for c, n := range t {
		if n > 0 {
			out = append(out, ClassCount{c, n})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Class < out[j].Class })
	return out
}

// Tier returns the most sensitive tier among the counted classes, or public.
func (t Tally) Tier() taxonomy.Tier {
	tier := taxonomy.TierPublic
	for c, n := range t {
		if n > 0 {
			tier = taxonomy.MaxTier(tier, taxonomy.TierOf(c))
		}
	}
	return tier
}

// ColumnFact is the expected answer for one database column.
type ColumnFact struct {
	Name          string        `json:"name"`
	Type          string        `json:"type"`
	Treatment     string        `json:"treatment"` // clear, masked or tokenised
	Expected      []ClassCount  `json:"expected_classes"`
	MustNotReport []string      `json:"must_not_report"`
	ExpectedTier  taxonomy.Tier `json:"expected_tier"`
	Note          string        `json:"note,omitempty"`
}

// TableFact is the expected answer for one table.
type TableFact struct {
	Schema       string        `json:"schema"`
	Name         string        `json:"table"`
	Rows         int           `json:"rows"`
	Owner        string        `json:"owner"`
	ExpectedTier taxonomy.Tier `json:"expected_tier"`
	Columns      []ColumnFact  `json:"columns"`
}

// ObjectFact is the expected answer for one object-store object.
type ObjectFact struct {
	Key             string        `json:"key"`
	SHA256          string        `json:"sha256"`
	Size            int           `json:"size"`
	Coverage        string        `json:"coverage"`
	CoverageReason  string        `json:"coverage_reason,omitempty"`
	Owner           string        `json:"owner"`
	Expected        []ClassCount  `json:"expected_classes"`
	MustNotReport   []string      `json:"must_not_report"`
	ExpectedTier    taxonomy.Tier `json:"expected_tier"`
	DuplicateGroup  string        `json:"duplicate_group,omitempty"`
	NearDuplicateOf string        `json:"near_duplicate_of,omitempty"`
	Nested          bool          `json:"nested_content,omitempty"`
	Note            string        `json:"note,omitempty"`
}

// DuplicateSet lists keys whose bytes are identical.
type DuplicateSet struct {
	Group string   `json:"group"`
	Keys  []string `json:"keys"`
}

// NearDuplicate pairs two objects that differ in a small, known way.
type NearDuplicate struct {
	A           string `json:"a"`
	B           string `json:"b"`
	Difference  string `json:"difference"`
	ChangedRows int    `json:"changed_rows"`
}

// TenantOracle is the oracle for one tenant.
type TenantOracle struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Database      string          `json:"database"`
	Tables        []TableFact     `json:"tables"`
	Objects       []ObjectFact    `json:"objects"`
	Duplicates    []DuplicateSet  `json:"duplicates"`
	NearDuplicate []NearDuplicate `json:"near_duplicates"`
	Totals        map[string]int  `json:"totals"`
}

// Oracle is the document written as oracle.json.
type Oracle struct {
	SchemaVersion int            `json:"schema_version"`
	Seed          uint64         `json:"seed"`
	Clock         string         `json:"clock"`
	Note          string         `json:"note"`
	Tenants       []TenantOracle `json:"tenants"`
}

func marshal(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		panic(err) // the oracle types contain only marshalable fields
	}
	return b.Bytes()
}

// totals sums every expected class over tables and objects.
func (t *TenantOracle) computeTotals() {
	t.Totals = map[string]int{}
	for _, tb := range t.Tables {
		for _, c := range tb.Columns {
			for _, e := range c.Expected {
				t.Totals["postgres:"+e.Class] += e.Count
			}
		}
	}
	for _, o := range t.Objects {
		for _, e := range o.Expected {
			t.Totals["objects:"+e.Class] += e.Count
		}
	}
}
