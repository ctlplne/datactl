package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/decision"
)

func TestEveryFactIsDocumentedAndTyped(t *testing.T) {
	required := []string{"action", "channel", "purpose", "subject.kind", "subject.id", "subject.groups", "subject.roles", "subject.device_trust",
		"subject.account_type", "subject.assurance", "delegation.status", "delegation.purpose", "delegation.resource_match",
		"delegation.destination_match", "delegation.action_allowed", "delegation.audience", "resource.kind", "resource.source",
		"resource.classes", "resource.tier", "resource.labels", "resource.tenant_match", "resource.environment", "destination.id",
		"destination.kind", "destination.trust", "destination.provider", "destination.account_type", "destination.region",
		"destination.locality", "content.inspection", "content.classes", "content.max_tier", "content.max_confidence",
		"content.min_confidence", "content.fields", "content.records", "content.unique_subjects", "content.bytes", "content.states",
		"content.labels", "approval.status", "context.justification", "context.streaming", "context.region", "context.time_of_day", "context.weekday"}
	for _, n := range required {
		f, ok := LookupFact(n)
		if !ok {
			t.Errorf("fact %s is missing", n)
			continue
		}
		if f.Description == "" || f.Label == "" || len(f.From) == 0 || f.Type == "" || f.compute == nil {
			t.Errorf("fact %s is incomplete: %+v", n, f)
		}
		if f.Type == TypeEnum && len(f.Values) == 0 {
			t.Errorf("enum fact %s has no values", n)
		}
	}
	if len(Facts()) > 64 {
		t.Fatal("too many facts for the mask")
	}
}

func TestMissingInputsAreUnknownWithAReason(t *testing.T) {
	empty := &decision.Request{}
	fs := ResolveFacts(empty, nil)
	alwaysKnown := map[string]string{"delegation.status": "missing", "approval.status": "none"}
	boolKnown := map[string]bool{"context.justification": false, "context.streaming": false}
	for _, f := range Facts() {
		v, _ := fs.Value(f.Name)
		switch {
		case alwaysKnown[f.Name] != "":
			if !v.Known || v.S != alwaysKnown[f.Name] {
				t.Errorf("%s = %+v", f.Name, v)
			}
		case f.Name == "context.justification" || f.Name == "context.streaming":
			if !v.Known || v.B != boolVal(boolKnown[f.Name]).B {
				t.Errorf("%s = %+v", f.Name, v)
			}
		case f.Name == "content.labels" || f.Name == "content.bytes":
			if v.Known {
				t.Errorf("%s is known without content", f.Name)
			}
		default:
			if v.Known || v.Why == "" {
				t.Errorf("%s must be unknown with a reason on an empty request: %+v", f.Name, v)
			}
		}
		if !f.CanBeUnknown && !v.Known {
			t.Errorf("%s is declared as never unknown", f.Name)
		}
	}
	if len(fs.Unknown()) < 30 {
		t.Fatalf("only %d unknown facts", len(fs.Unknown()))
	}
}

func TestFactDerivations(t *testing.T) {
	r := baseReq()
	r.Delegation = &decision.Delegation{Status: "valid", Purpose: "support", Actions: []decision.Action{decision.ActionModelSubmit}, Destinations: []string{"dst_model"}, ResourceMatch: "match", Audience: "gw"}
	r.Content.Records = 7
	n := int64(3)
	r.Content.UniqueSubjects = &n
	r.Approval = &decision.Approval{ID: "a", Status: "approved", ExpiresAt: t0.Add(-1)}
	r.Context.Time = t0 // a Tuesday
	fs := ResolveFacts(r, nil)
	get := func(n string) Val { v, _ := fs.Value(n); return v }
	checks := []struct {
		fact string
		ok   func(Val) bool
	}{
		{"delegation.purpose_match", func(v Val) bool { return v.Known && v.B }},
		{"delegation.destination_match", func(v Val) bool { return v.Known && v.B }},
		{"delegation.action_allowed", func(v Val) bool { return v.Known && v.B }},
		{"content.unique_subjects", func(v Val) bool { return v.Known && v.N == 3 }},
		{"approval.status", func(v Val) bool { return v.S == "expired" }},
		{"context.weekday", func(v Val) bool { return v.S == "tue" }},
		{"context.time_of_day", func(v Val) bool { return v.N == 10*60+30 }},
		{"resource.tier", func(v Val) bool { return v.S == "internal" && !v.Partial }},
		{"content.max_tier", func(v Val) bool { return v.S == "internal" }},
		{"resource.tenant_match", func(v Val) bool { return v.Known && v.B }},
		{"content.states", func(v Val) bool { return len(v.Set) == 1 && v.Set[0] == "production" }},
	}
	for _, c := range checks {
		if v := get(c.fact); !c.ok(v) {
			t.Errorf("%s = %+v", c.fact, v)
		}
	}
	// A time zone moves the time of day and the weekday.
	loc, err := time.LoadLocation("Asia/Tokyo")
	if err != nil {
		t.Fatal(err)
	}
	fs = ResolveFacts(r, loc)
	if v, _ := fs.Value("context.time_of_day"); v.N != 19*60+30 {
		t.Errorf("tokyo time of day = %v", v.N)
	}
	// One resource without a tier makes the tier a lower bound, never a guess.
	r.Resources = append(r.Resources, decision.Resource{Ref: "y", Kind: "file"})
	fs = ResolveFacts(r, nil)
	if v, _ := fs.Value("resource.tier"); !v.Partial {
		t.Errorf("tier with a gap must be partial: %+v", v)
	}
	if v, _ := fs.Value("resource.tenant_match"); v.Known {
		t.Errorf("tenant match with a gap must be unknown: %+v", v)
	}
	// A typo in a tier is as sensitive as it can be.
	r.Resources = []decision.Resource{{Ref: "z", Kind: "file", Tier: "secretish"}}
	fs = ResolveFacts(r, nil)
	if v, _ := fs.Value("resource.tier"); v.S != "restricted" {
		t.Errorf("unknown tier = %+v", v)
	}
}

func TestPartialInspectionNeverProvesAbsence(t *testing.T) {
	p := mustCompile(t, `
schema: datactl.policy/v1
id: t
rules:
  - {id: deny-cards, effect: deny, on_unknown: skip, match: {fact: content.classes, op: has_any, value: [payment.pan]}}
  - {id: allow-clean, effect: allow, obligations: [{type: log_reason}], match: {fact: content.classes, op: has_none, value: [payment.pan]}}
`)
	r := baseReq()
	if d := p.Evaluate(r); !d.Outcome.Permits() {
		t.Fatalf("complete inspection without cards: %+v", d)
	}
	r.Content.Inspection = "partial"
	if d := p.Evaluate(r); d.Outcome.Permits() {
		t.Fatalf("partial inspection cannot show the absence of cards: %+v", d)
	}
	r.Content.Classes = append(r.Content.Classes, decision.ClassSummary{Class: "payment.pan", Tier: "restricted", Count: 1})
	if d := p.Evaluate(r); d.Outcome != decision.Deny {
		t.Fatalf("a card found in partial inspection is still found: %+v", d)
	}
	r.Content.Inspection = "uninspectable"
	if d := p.Evaluate(r); d.Outcome.Permits() {
		t.Fatalf("uninspectable: %+v", d)
	}
}

func TestOperators(t *testing.T) {
	// Each row evaluates one leaf against one request and checks the truth value.
	cases := []struct {
		fact, op string
		value    any
		mut      func(*decision.Request)
		want     Truth
	}{
		{"content.records", "between", []any{10.0, 20.0}, func(r *decision.Request) { r.Content.Records = 15 }, True},
		{"content.records", "between", []any{10.0, 20.0}, func(r *decision.Request) { r.Content.Records = 25 }, False},
		{"content.records", "in", []any{1.0, 2.0}, func(r *decision.Request) { r.Content.Records = 2 }, True},
		{"content.records", "not_in", []any{1.0, 2.0}, func(r *decision.Request) { r.Content.Records = 3 }, True},
		{"content.records", "gt", 5.0, func(r *decision.Request) { r.Content.Records = 3; r.Content.Inspection = "partial" }, Unknown},
		{"content.records", "gt", 2.0, func(r *decision.Request) { r.Content.Records = 3; r.Content.Inspection = "partial" }, True},
		{"content.records", "lt", 2.0, func(r *decision.Request) { r.Content.Records = 3; r.Content.Inspection = "partial" }, False},
		{"content.records", "eq", 2.0, func(r *decision.Request) { r.Content.Records = 3; r.Content.Inspection = "partial" }, False},
		{"content.records", "eq", 3.0, func(r *decision.Request) { r.Content.Records = 3; r.Content.Inspection = "partial" }, Unknown},
		{"context.time_of_day", "between", []any{"22:00", "06:00"}, func(r *decision.Request) {}, False},
		{"context.time_of_day", "between", []any{"22:00", "11:00"}, func(r *decision.Request) {}, True},
		{"context.time_of_day", "gte", "10:30", func(r *decision.Request) {}, True},
		{"context.weekday", "in", []any{"sat", "sun"}, func(r *decision.Request) {}, False},
		{"content.max_tier", "gte", "internal", func(r *decision.Request) {}, True},
		{"content.max_tier", "gte", "restricted", func(r *decision.Request) {}, False},
		{"content.classes", "has_any", []any{"personal.*"}, func(r *decision.Request) {}, True},
		{"content.classes", "has_none", []any{"personal.email"}, func(r *decision.Request) {}, False},
		{"content.classes", "has_all", []any{"personal.email", "personal.*"}, func(r *decision.Request) {}, True},
		{"content.classes", "has_all", []any{"personal.email", "payment.pan"}, func(r *decision.Request) {}, False},
		{"content.classes", "subset_of", []any{"personal.*"}, func(r *decision.Request) {}, True},
		{"content.classes", "subset_of", []any{"payment.*"}, func(r *decision.Request) {}, False},
		{"content.classes", "is_empty", nil, func(r *decision.Request) { r.Content.Classes = nil }, True},
		{"content.classes", "not_empty", nil, func(r *decision.Request) {}, True},
		{"content.classes", "subset_of", []any{"payment.*"}, func(r *decision.Request) { r.Content.Inspection = "partial" }, False},
		{"content.classes", "subset_of", []any{"personal.*"}, func(r *decision.Request) { r.Content.Inspection = "partial" }, Unknown},
		{"subject.groups", "is_known", nil, func(r *decision.Request) { r.Subject.Groups = nil }, False},
		{"subject.groups", "is_unknown", nil, func(r *decision.Request) { r.Subject.Groups = nil }, True},
		{"subject.groups", "has_none", []any{"x"}, func(r *decision.Request) { r.Subject.Groups = nil }, Unknown},
		{"context.justification", "eq", false, func(r *decision.Request) {}, True},
		{"context.streaming", "ne", true, func(r *decision.Request) {}, True},
		{"destination.provider", "in", []any{"a", "b", "c", "d", "e", "f", "g", "h", "i", "acme"}, func(r *decision.Request) {}, True},
		{"destination.region", "not_in", []any{"us"}, func(r *decision.Request) {}, True},
		{"destination.trust", "eq", "approved", func(r *decision.Request) { r.Destination.Trust = "unknown" }, Unknown},
	}
	for i, c := range cases {
		t.Run(fmt.Sprintf("%d-%s-%s", i, c.fact, c.op), func(t *testing.T) {
			cond := &Cond{Fact: c.fact, Op: c.op, Value: c.value}
			d := &Document{Schema: SchemaV1, ID: "t", Rules: []Rule{{ID: "a", Effect: EffectDeny, Match: cond}}}
			p := compileDoc(t, d)
			req := baseReq()
			c.mut(req)
			fs := ResolveFacts(req, nil)
			vs := *fs
			if got := p.rules[0].match.eval(&vs.vals); got != c.want {
				t.Fatalf("got %s, want %s", got, c.want)
			}
		})
	}
}

func TestCompileRejectsBadValues(t *testing.T) {
	for name, cond := range map[string]*Cond{
		"enum list for eq":      {Fact: "action", Op: "eq", Value: []any{"a", "b"}},
		"number for enum":       {Fact: "action", Op: "eq", Value: 3.0},
		"string for number":     {Fact: "content.records", Op: "gt", Value: "ten"},
		"between wrong length":  {Fact: "content.records", Op: "between", Value: []any{1.0}},
		"between reversed":      {Fact: "content.records", Op: "between", Value: []any{9.0, 1.0}},
		"bad tier":              {Fact: "content.max_tier", Op: "gte", Value: "secret"},
		"bad time":              {Fact: "context.time_of_day", Op: "gte", Value: "9:5"},
		"bool for boolean":      {Fact: "context.justification", Op: "eq", Value: "yes"},
		"value on is_empty":     {Fact: "content.classes", Op: "is_empty", Value: "x"},
		"missing value":         {Fact: "action", Op: "eq"},
		"unknown set":           {Fact: "destination.id", Op: "in", Value: []any{"$nowhere"}},
		"set on wrong fact":     {Fact: "action", Op: "in", Value: []any{"$partners"}},
		"set with scalar op":    {Fact: "destination.id", Op: "eq", Value: "$partners"},
		"set op on scalar fact": {Fact: "action", Op: "has_any", Value: []any{"x"}},
		"empty list":            {Fact: "action", Op: "in", Value: []any{}},
	} {
		d := &Document{Schema: SchemaV1, ID: "t", Rules: []Rule{{ID: "a", Effect: EffectDeny, Match: cond}}}
		if _, err := Compile(d, CompileOptions{}); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
	for name, d := range map[string]*Document{
		"duplicate ids":              {Rules: []Rule{{ID: "a", Effect: EffectDeny}, {ID: "a", Effect: EffectAllow}}},
		"bad id":                     {Rules: []Rule{{ID: "A b", Effect: EffectDeny}}},
		"unknown timezone":           {TimeZone: "Mars/Olympus", Rules: []Rule{{ID: "a", Effect: EffectDeny}}},
		"guardrail skipping unknown": {Rules: []Rule{{ID: "a", Tier: TierGuardrail, Effect: EffectDeny, OnUnknown: UnknownSkip}}},
		"allow applying on unknown":  {Rules: []Rule{{ID: "a", Effect: EffectAllow, OnUnknown: UnknownApply}}},
		"exception that restricts":   {Rules: []Rule{{ID: "a", Tier: TierException, Effect: EffectDeny}}},
		"obligation on a deny":       {Rules: []Rule{{ID: "a", Effect: EffectDeny, Obligations: []decision.Obligation{{Type: "local_only"}}}}},
		"unknown obligation":         {Rules: []Rule{{ID: "a", Effect: EffectAllow, Obligations: []decision.Obligation{{Type: "teleport"}}}}},
		"minimize without fields":    {Rules: []Rule{{ID: "a", Effect: EffectAllow, Obligations: []decision.Obligation{{Type: "minimize"}}}}},
		"unknown reason code":        {Rules: []Rule{{ID: "a", Effect: EffectDeny, Code: "made_up"}}},
		"exceptable standard rule":   {Rules: []Rule{{ID: "a", Effect: EffectDeny, Exceptable: true}}},
	} {
		d.Schema, d.ID = SchemaV1, "t"
		if _, err := Compile(d, CompileOptions{}); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
}

func TestExceptionWithoutApprovalIsInert(t *testing.T) {
	p := mustCompile(t, `
schema: datactl.policy/v1
id: t
rules:
  - {id: g, tier: guardrail, effect: deny, exceptable: true}
  - {id: e, tier: exception, effect: allow, exception: {overrides: [g]}}
`)
	if d := p.Evaluate(baseReq()); d.Outcome != decision.Deny || d.Reasons[0].RuleID != "g" {
		t.Fatalf("%+v", d)
	}
}

func TestRenderRuleAndDiff(t *testing.T) {
	d := mustParse(t, precedencePolicy)
	got := RenderRule(&d.Rules[0])
	for _, want := range []string{"Guardrail:", "Refuse the operation", "classes found in the content", "includes any of credential.*"} {
		if !strings.Contains(got, want) {
			t.Errorf("sentence %q lacks %q", got, want)
		}
	}
	if strings.Count(got, ".") != 2 { // the pattern's dot and the final stop
		t.Errorf("not one sentence: %q", got)
	}
	// Reordering and re-notation produce no change; a real edit reads in plain language.
	same := canon(t, yamlPolicy)
	if ch := Diff(mustParse(t, yamlPolicy), mustParse(t, same)); len(ch) != 0 {
		t.Fatalf("notation changed the diff: %v", ch)
	}
	edited := strings.Replace(yamlPolicy, "value: 1000", "value: 5000", 1)
	edited = strings.Replace(edited, "effect: deny", "effect: hold", 1)
	edited = strings.Replace(edited, "[dst_b, dst_a, dst_a]", "[dst_b, dst_c]", 1)
	edited += `
  - {id: new-rule, effect: deny, match: {fact: destination.trust, op: eq, value: unapproved}}
`
	ch := Diff(mustParse(t, yamlPolicy), mustParse(t, edited))
	var all []string
	for _, c := range ch {
		all = append(all, c.Text)
	}
	text := strings.Join(all, "\n")
	for _, want := range []string{`Added rule "new-rule"`, `used to read "refuse the operation"`, "adds dst_c", "removes dst_a", "condition changes"} {
		if !strings.Contains(text, want) {
			t.Errorf("diff lacks %q:\n%s", want, text)
		}
	}
	// A removed rule is described by what it used to say.
	var removed bool
	for _, c := range Diff(mustParse(t, edited), mustParse(t, yamlPolicy)) {
		removed = removed || c.Kind == "removed" && strings.Contains(c.Text, "used to read")
	}
	if !removed {
		t.Errorf("a removed rule is not described")
	}
}

type genSource struct {
	rng *rand.Rand
	n   int
	i   int
}

func (g *genSource) Next() (SimItem, error) {
	if g.i >= g.n {
		return SimItem{}, io.EOF
	}
	g.i++
	r := randomRequest(g.rng)
	r.ID = fmt.Sprintf("r%d", g.i)
	r.Subject.ID = fmt.Sprintf("u%d", g.i%100000) // many distinct subjects
	return SimItem{Request: r}, nil
}

func TestSimulate(t *testing.T) {
	cur := mustCompile(t, `
schema: datactl.policy/v1
id: t
rules:
  - {id: allow-models, effect: allow, obligations: [{type: log_reason}], match: {fact: destination.kind, op: eq, value: model}}
`)
	draft := mustCompile(t, `
schema: datactl.policy/v1
id: t
rules:
  - {id: allow-models, effect: allow, obligations: [{type: log_reason}], match: {fact: destination.kind, op: eq, value: model}}
  - {id: block-cards, effect: deny, match: {fact: content.classes, op: has_any, value: [payment.pan]}}
  - {id: allow-partners, effect: allow, obligations: [{type: log_reason}], match: {fact: destination.kind, op: eq, value: partner}}
`)
	mk := func(id, kind string, classes ...string) *decision.Request {
		r := baseReq()
		r.ID, r.Destination.Kind = id, kind
		r.Content.Classes = nil
		for _, c := range classes {
			r.Content.Classes = append(r.Content.Classes, decision.ClassSummary{Class: c, Tier: "restricted", Count: 1})
		}
		return r
	}
	reqs := []*decision.Request{
		mk("1", "model"),                // unchanged
		mk("2", "model", "payment.pan"), // newly blocked
		mk("3", "model", "payment.pan"), // newly blocked
		mk("4", "partner"),              // newly allowed
		mk("5", "storage"),              // unchanged: denied by both
		func() *decision.Request { r := mk("6", "model"); r.Content = nil; return r }(), // unknown content: draft restricts
	}
	rep, err := Simulate(context.Background(), cur, draft, SliceSource(reqs), SimOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Total != 6 || rep.Changed != 4 || rep.Unchanged != 2 || rep.NewlyBlocked != 3 || rep.NewlyAllowed != 1 || rep.NewlyBlockedLegitimate != 3 {
		t.Fatalf("%+v", rep)
	}
	if len(rep.ByRule) == 0 || rep.ByRule[0].Key != "allow-models -> block-cards" || rep.ByRule[0].Changed != 3 {
		t.Fatalf("by rule %+v", rep.ByRule)
	}
	if rep.BySubject[0].Key != "usr_ada" || rep.ByDestination[0].Key != "dst_model" {
		t.Fatalf("groups %+v %+v", rep.BySubject, rep.ByDestination)
	}
	foundPAN := false
	for _, g := range rep.ByClass {
		if g.Key == "payment.pan" && g.NewlyBlocked == 2 {
			foundPAN = true
		}
	}
	if !foundPAN {
		t.Fatalf("by class %+v", rep.ByClass)
	}
	if rep.UnknownTotal != 1 || rep.Unknown[0].RequestID != "6" || rep.UnknownFacts["content.classes"] != 1 {
		t.Fatalf("unknown: %+v %+v", rep.UnknownTotal, rep.Unknown)
	}
	// A reviewer can mark an operation as improper: blocking it is not counted as a loss.
	no := false
	src := &sliceItems{items: []SimItem{{Request: reqs[1], Legitimate: &no}, {Request: reqs[2]}}}
	rep, err = Simulate(context.Background(), cur, draft, src, SimOptions{})
	if err != nil || rep.NewlyBlocked != 2 || rep.NewlyBlockedLegitimate != 1 {
		t.Fatalf("%v %+v", err, rep)
	}
}

type sliceItems struct {
	items []SimItem
	i     int
}

func (s *sliceItems) Next() (SimItem, error) {
	if s.i >= len(s.items) {
		return SimItem{}, io.EOF
	}
	s.i++
	return s.items[s.i-1], nil
}

func TestSimulateIsBoundedAndCancellable(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	cur := compileDoc(t, randomDocument(rng, 10))
	draft := compileDoc(t, randomDocument(rng, 10))
	rep, err := Simulate(context.Background(), cur, draft, &genSource{rng: rng, n: 60000}, SimOptions{MaxGroups: 20, MaxUnknown: 5})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Total != 60000 || rep.Changed == 0 {
		t.Fatalf("%+v", rep.Total)
	}
	if len(rep.BySubject) > 21 || len(rep.ByRule) > 21 || len(rep.Unknown) > 5 {
		t.Fatalf("not bounded: %d %d %d", len(rep.BySubject), len(rep.ByRule), len(rep.Unknown))
	}
	var sum int64
	for _, g := range rep.BySubject {
		sum += g.Changed
	}
	if sum != rep.Changed {
		t.Fatalf("overflow bucket lost counts: %d != %d", sum, rep.Changed)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Simulate(ctx, cur, draft, &genSource{rng: rng, n: 10}, SimOptions{}); err == nil {
		t.Fatal("cancelled simulation returned a report")
	}
}

func TestJSONLSource(t *testing.T) {
	var buf bytes.Buffer
	for i := 0; i < 3; i++ {
		r := baseReq()
		r.ID = fmt.Sprintf("r%d", i)
		b, _ := json.Marshal(r)
		buf.Write(b)
		buf.WriteString("\n\n")
	}
	wrapped, _ := json.Marshal(map[string]any{"request": baseReq(), "legitimate": false})
	buf.Write(wrapped)
	buf.WriteString("\n")
	src := JSONLSource(&buf)
	n, nolegit := 0, 0
	for {
		it, err := src.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		n++
		if it.Legitimate != nil && !*it.Legitimate {
			nolegit++
		}
	}
	if n != 4 || nolegit != 1 {
		t.Fatalf("%d %d", n, nolegit)
	}
	_, err := JSONLSource(strings.NewReader("{\"id\": \"x\", \"secret\": }\n")).Next()
	if err == nil || strings.Contains(err.Error(), "secret") || !strings.Contains(err.Error(), "line 1") {
		t.Fatalf("error %v must name the line and not echo content", err)
	}
}

func TestReasonsNeverCarryRawContent(t *testing.T) {
	p := mustCompile(t, precedencePolicy)
	r := baseReq()
	r.Context.Justification = "SSN 078-05-1120 please"
	r.Purpose = "p\x00\x1b[31mred" + strings.Repeat("x", 500)
	r.Content.Fields = []string{"a\nb"}
	d := p.Evaluate(r)
	b, _ := json.Marshal(d)
	if strings.Contains(string(b), "078-05-1120") || strings.Contains(string(b), "\x1b") {
		t.Fatalf("decision leaks request text: %s", b)
	}
	for _, rs := range d.Reasons {
		for _, ft := range rs.Tests {
			if len(ft.Actual) > 80+len("...") {
				t.Fatalf("unbounded rendering: %d", len(ft.Actual))
			}
		}
	}
}

func BenchmarkEvaluate200Rules(b *testing.B) {
	rng := rand.New(rand.NewPCG(21, 22))
	d := &Document{Schema: SchemaV1, ID: "bench", Revision: 1}
	for i := 0; i < 200; i++ {
		d.Rules = append(d.Rules, randomRule(rng, fmt.Sprintf("r%03d", i), true))
	}
	p, fs := compileDocument(d)
	if hasError(fs) {
		b.Fatal(fs)
	}
	reqs := make([]*decision.Request, 64)
	for i := range reqs {
		reqs[i] = randomRequest(rng)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = p.Evaluate(reqs[i%len(reqs)])
	}
}

func BenchmarkEvaluateTemplate(b *testing.B) {
	doc, _ := LoadTemplate("partner-transfers-approved-destinations")
	p, err := Compile(doc, CompileOptions{})
	if err != nil {
		b.Fatal(err)
	}
	r := baseReq()
	r.Action = decision.ActionFileTransfer
	r.Destination.ID = "dst_partner_acme"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = p.Evaluate(r)
	}
}

func BenchmarkCompile200Rules(b *testing.B) {
	rng := rand.New(rand.NewPCG(21, 22))
	d := &Document{Schema: SchemaV1, ID: "bench"}
	for i := 0; i < 200; i++ {
		d.Rules = append(d.Rules, randomRule(rng, fmt.Sprintf("r%03d", i), true))
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = compileDocument(d)
	}
}

func BenchmarkLint200Rules(b *testing.B) {
	rng := rand.New(rand.NewPCG(21, 22))
	d := &Document{Schema: SchemaV1, ID: "bench"}
	for i := 0; i < 200; i++ {
		d.Rules = append(d.Rules, randomRule(rng, fmt.Sprintf("r%03d", i), true))
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Lint(d, LintOptions{})
	}
}

func FuzzParse(f *testing.F) {
	for _, tpl := range Templates() {
		f.Add(tpl.Source)
	}
	f.Add([]byte(yamlPolicy))
	f.Add([]byte(jsonPolicy))
	f.Add([]byte("{"))
	f.Add([]byte("rules: [[[[[["))
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := Parse(data)
		if err != nil {
			return
		}
		c1, err := d.Canonical()
		if err != nil {
			t.Fatalf("canonical: %v", err)
		}
		d2, err := Parse(c1)
		if err != nil {
			t.Fatalf("canonical form does not parse: %v\n%s", err, c1)
		}
		c2, _ := d2.Canonical()
		if !bytes.Equal(c1, c2) {
			t.Fatalf("canonical form is not a fixed point:\n%s\n%s", c1, c2)
		}
		if p, err := Compile(d, CompileOptions{Sum: testSum}); err == nil {
			_ = p.Evaluate(baseReq())
		}
		_ = Lint(d, LintOptions{})
	})
}

func FuzzEvaluate(f *testing.F) {
	var pols []*Policy
	for _, tpl := range Templates() {
		pols = append(pols, mustCompile(f, string(tpl.Source)))
	}
	b, _ := json.Marshal(baseReq())
	f.Add(b)
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var req decision.Request
		if err := json.Unmarshal(data, &req); err != nil {
			return
		}
		for _, p := range pols {
			d := p.Evaluate(&req)
			if len(d.Reasons) == 0 {
				t.Fatal("decision without reasons")
			}
			if d.Outcome.Restrictiveness() < 0 || d.Schema != decision.Schema {
				t.Fatalf("bad decision %+v", d)
			}
			if d.Outcome == decision.AllowWithObligations && len(d.Obligations) == 0 {
				t.Fatal("allow_with_obligations without obligations")
			}
		}
	})
}
