package gateway

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/parse"
)

func stateOf(t *testing.T, class string, in *inspection) string {
	t.Helper()
	for _, c := range in.summary.Classes {
		if c.Class == class {
			return c.State
		}
	}
	t.Fatalf("no %s in %+v", class, in.summary.Classes)
	return ""
}

// Each part of a message holds one number that nothing ties to anybody; the
// parts together, or the chunks of an answer, make a list.
func TestUntiedValuesAddUpOverAMessageAndItsChunks(t *testing.T) {
	eng := classify.NewEngine(classify.Options{Detectors: detect.Builtin(), Bundle: detect.BundleEvidence})
	lead := strings.Repeat("The programme for the season is printed below for everyone who is interested in it. ", 3)
	msg := func(i int) *part {
		return &part{where: fmt.Sprintf("message.%d", i), node: str(fmt.Sprintf("%s\n+44 161 200 %04d\n", lead, i))}
	}
	run := func(seen *untiedTally, parts ...*part) *inspection {
		return inspect(context.Background(), eng, nil, parse.Parse, parse.DefaultLimits(), parts, seen)
	}
	few := run(&untiedTally{}, msg(1), msg(2))
	if got := stateOf(t, "personal.phone", few); got != string(classify.StateUnattributed) {
		t.Errorf("two numbers: %q", got)
	}
	var all []*part
	for i := range classify.BulkUntied {
		all = append(all, msg(i))
	}
	if got := stateOf(t, "personal.phone", run(&untiedTally{}, all...)); got == string(classify.StateUnattributed) {
		t.Errorf("a list spread over the parts: %q", got)
	}
	seen, st := &untiedTally{}, &streamer{classes: map[string]*decision.ClassSummary{}}
	var last *inspection
	for _, p := range all {
		last = run(seen, p)
		st.merge(last.summary.Classes)
	}
	if st.classes["personal.phone"].State == string(classify.StateUnattributed) {
		t.Errorf("a list spread over the chunks of an answer: %+v", st.classes["personal.phone"])
	}
}
