package access

import (
	"testing"

	"github.com/ctlplne/datactl/internal/ids"
)

// TestApprovalCoversWhatIsInside checks how far an approval reaches.
func TestApprovalCoversWhatIsInside(t *testing.T) {
	schema, other := &Object{ID: ids.New()}, &Object{ID: ids.New()}
	table := &Object{ID: ids.New(), Within: []*Object{schema}}
	agent, somebody := ids.New(), ids.New()
	a := &Approvals{m: map[approvalKey]*ApprovalBrief{{agent, schema.ID, "read"}: {ID: "apa_1"}}}
	for _, x := range []struct {
		name   string
		who    ids.UUID
		on     *Object
		action string
		want   bool
	}{
		{"the container itself", agent, schema, "read", true},
		{"a table inside", agent, table, "read", true},
		{"another action", agent, table, "write", false},
		{"another container", agent, other, "read", false},
		{"another identity", somebody, table, "read", false},
	} {
		if got := a.Of(x.who, x.on, x.action) != nil; got != x.want {
			t.Errorf("%s: %t", x.name, got)
		}
	}
	var none *Approvals
	if none.Of(agent, table, "read") != nil {
		t.Error("no approvals approve something")
	}
}
