package leaving

import "testing"

// TestAnIdentifierRefersToTheTableThatHasItsRow looks at every column that holds
// identifiers of several kinds. A checker that looks for all of them in one table
// would call the others lost.
func TestAnIdentifierRefersToTheTableThatHasItsRow(t *testing.T) {
	seen := 0
	for _, x := range tables {
		for name := range x.by {
			seen++
			cols, _ := x.describe([]dbColumn{{name: name, typ: "uuid"}})
			if len(cols) != 1 || cols[0].choice == nil || cols[0].Refers != "" || cols[0].Prefix != "" {
				t.Errorf("%s.%s: %+v", x.name, name, cols)
			}
		}
	}
	if seen < 3 {
		t.Fatalf("only %d such columns", seen)
	}
	for _, x := range tables {
		if x.name == "group_members" {
			if cols, _ := x.describe([]dbColumn{{name: "user_id", typ: "uuid"}}); cols[0].Refers != "users" {
				t.Errorf("a column with one kind: %+v", cols)
			}
		}
	}
}
