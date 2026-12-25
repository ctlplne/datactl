package gateway

import (
	"context"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/policy"
)

func testEngine(t *testing.T) *classify.Engine {
	t.Helper()
	e, err := classifiers.BuildEngine(&classifiers.RuleSet{}, detect.Builtin(), detect.BundleEvidence)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// send runs one message through inspection and the given obligations and
// returns what would leave.
func send(t *testing.T, eng *classify.Engine, n names, text string, obs ...decision.Obligation) (string, transformation) {
	t.Helper()
	l := newLedger()
	now := time.Now()
	g := &taskGuard{ledger: l, task: "t", until: now.Add(time.Hour), now: func() time.Time { return now }}
	msg := str(text)
	c := newClaims(n)
	c.text("message", msg)
	in := inspect(context.Background(), eng, g.find, parse.Parse, parse.DefaultLimits(), c.parts)
	tr := in.apply(obs, true, g)
	return msg.text, tr
}

func minimizeTo(fields ...string) decision.Obligation {
	return decision.Obligation{Type: "minimize", AllowFields: fields}
}

const toolRecord = `{"order_id": 7, "status": "in transit", "product": {"name": "Trail tent", "description": "Two-person tent"}, "customer": {"full_name": "Nora Lindqvist", "loyalty_tier": "gold-7"}}`

// A policy speaks of business fields. The binding of a tool says which of its
// own result fields those are.
func TestFieldNamesFollowTheBinding(t *testing.T) {
	eng := testEngine(t)
	n := newNames(map[string]string{"order_id": "order.id", "status": "order.status", "product.description": "product.public_description"})
	allow := minimizeTo("order.id", "order.status", "product.name", "product.public_description")
	got, tr := send(t, eng, n, toolRecord, allow)
	for _, want := range []string{"in transit", "Trail tent", "Two-person tent", `"order_id":7`} {
		if !strings.Contains(got, want) {
			t.Errorf("lost %q: %s", want, got)
		}
	}
	for _, not := range []string{"Lindqvist", "gold-7", "customer"} {
		if strings.Contains(got, not) {
			t.Errorf("released %q: %s", not, got)
		}
	}
	if !slices.Contains(tr.removed, "customer.full_name") {
		t.Errorf("the removed fields are not named: %v", tr.removed)
	}
	// Without the binding the same policy releases nothing it cannot name.
	if got, _ := send(t, eng, nil, toolRecord, allow); strings.Contains(got, "in transit") {
		t.Errorf("an unmapped field was released: %s", got)
	}
	// Two tools that use one path for different things: the value leaves only
	// when both names are allowed.
	both := newNames(map[string]string{"status": "order.status"}, map[string]string{"status": "case.status"})
	if got, _ := send(t, eng, both, `{"status":"open since the leak"}`, allow); strings.Contains(got, "open") {
		t.Errorf("an ambiguous field was released: %s", got)
	}
}

// Prompts usually wrap a record in prose. Minimisation has to find it there.
func TestRecordsInsideProse(t *testing.T) {
	eng := testEngine(t)
	allow := minimizeTo("status", "product.name")
	in := "Use only the data below {carefully}.\n\nOrder data:\n" + toolRecord + "\n\nAnd the last two: [{\"status\":\"lost\",\"note\":\"call the warehouse\"}] Thanks [1]."
	got, _ := send(t, eng, nil, in, allow)
	for _, want := range []string{"Use only the data below {carefully}.\n\nOrder data:\n", "in transit", "lost", "Thanks [1]."} {
		if !strings.Contains(got, want) {
			t.Errorf("lost %q: %s", want, got)
		}
	}
	for _, not := range []string{"Lindqvist", "gold-7", "warehouse", "Two-person"} {
		if strings.Contains(got, not) {
			t.Errorf("released %q: %s", not, got)
		}
	}
	// A message without anything to change keeps every byte.
	same := "Totals:  { \"status\" :  \"ok\" }\tdone"
	if got, _ := send(t, eng, nil, same, allow); got != same {
		t.Errorf("an unchanged message was rewritten: %q", got)
	}
	// Hostile nesting costs a bounded amount of work.
	begin := time.Now()
	send(t, eng, nil, strings.Repeat(`{"a":[`, 40_000), allow)
	if d := time.Since(begin); d > 10*time.Second {
		t.Errorf("unclosed brackets took %s", d)
	}
}

// The prose around a record may repeat what minimisation removes from it.
func TestWithheldValueInTheSameMessage(t *testing.T) {
	got, _ := send(t, testEngine(t), nil, "Nora Lindqvist asks where her order is: "+toolRecord, minimizeTo("status"))
	if strings.Contains(got, "Lindqvist") || !strings.Contains(got, "in transit") {
		t.Errorf("got %s", got)
	}
}

// Attachments go through the parser the deployment chose, which is the
// sandboxed one in the product.
func TestAttachmentsUseTheConfiguredParser(t *testing.T) {
	called := ""
	p := func(_ context.Context, name string, _ io.Reader, _ parse.Limits, _ parse.Sink) (parse.Result, error) {
		called = name
		return parse.Result{Status: parse.StatusCorrupt}, nil
	}
	in := inspect(context.Background(), testEngine(t), nil, p, parse.DefaultLimits(), []*part{{where: "file", file: &attachment{name: "a.pdf", data: []byte("%PDF-")}}})
	if called != "a.pdf" || in.summary.Inspection != "uninspectable" {
		t.Errorf("called %q, inspection %s", called, in.summary.Inspection)
	}
}

func compiled(t *testing.T, src string) *state {
	t.Helper()
	b := &bundle.Bundle{Policy: []byte(src), Mode: "enforce"}
	s, err := compile(b, detect.Builtin(), detect.BundleEvidence)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Only rules that can apply to an answer decide how an answer is streamed.
func TestStreamPlanLooksAtAnswerRules(t *testing.T) {
	src, err := os.ReadFile("../policy/templates/support-agent-order-summary.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := compiled(t, string(src))
	if p := planStream(s, detect.Builtin(), ""); p.hold {
		t.Errorf("the template holds every answer: %s", p.why)
	} else if p.holdback < 34 {
		t.Errorf("the window of %d bytes is shorter than an IBAN", p.holdback)
	}
	tier := strings.Replace(string(src), "match: {fact: action, op: eq, value: model.response}", "match:\n      all:\n        - {fact: action, op: eq, value: model.response}\n        - {fact: content.max_tier, op: lte, value: internal}", 1)
	if tier == string(src) {
		t.Fatal("the template changed; adjust the test")
	}
	if p := planStream(compiled(t, tier), detect.Builtin(), ""); !p.hold {
		t.Error("a rule on the tier of an answer needs the whole answer")
	}
	if p := planStream(s, detect.Builtin(), "hold"); !p.hold {
		t.Error("the route asked to hold")
	}
	_ = policy.Templates
}
