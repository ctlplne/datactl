package policy

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/decision"
)

func pick[T any](rng *rand.Rand, xs ...T) T { return xs[rng.IntN(len(xs))] }

func strList(xs ...string) []any {
	out := make([]any, len(xs))
	for i, x := range xs {
		out[i] = x
	}
	return out
}

func subset(rng *rand.Rand, xs ...string) []any {
	var out []string
	for _, x := range xs {
		if rng.IntN(2) == 0 {
			out = append(out, x)
		}
	}
	if len(out) == 0 {
		out = []string{xs[rng.IntN(len(xs))]}
	}
	return strList(out...)
}

func randomLeaf(rng *rand.Rand) *Cond {
	tiers := []string{"public", "internal", "confidential", "restricted"}
	classes := []string{"personal.*", "credential.*", "payment.pan", "personal.email", "health.condition"}
	switch rng.IntN(13) {
	case 0:
		return &Cond{Fact: "action", Op: "in", Value: subset(rng, "model.submit", "file.upload", "file.transfer", "export.create")}
	case 1:
		return &Cond{Fact: "destination.trust", Op: pick(rng, "eq", "ne"), Value: pick(rng, "approved", "approved_external", "unapproved")}
	case 2:
		return &Cond{Fact: "destination.kind", Op: "eq", Value: pick(rng, "model", "partner", "storage")}
	case 3:
		return &Cond{Fact: "content.max_tier", Op: pick(rng, "gte", "lte", "lt", "gt"), Value: pick(rng, tiers...)}
	case 4:
		return &Cond{Fact: "content.records", Op: pick(rng, "gt", "lte"), Value: float64(pick(rng, 10, 1000))}
	case 5:
		return &Cond{Fact: "content.classes", Op: pick(rng, "has_any", "has_none", "subset_of", "has_all"), Value: subset(rng, classes...)}
	case 6:
		return &Cond{Fact: "subject.groups", Op: pick(rng, "has_any", "has_none"), Value: subset(rng, "a", "b", "c")}
	case 7:
		return &Cond{Fact: "context.justification", Op: "eq", Value: rng.IntN(2) == 0}
	case 8:
		return &Cond{Fact: "subject.kind", Op: "eq", Value: pick(rng, "human", "agent")}
	case 9:
		return &Cond{Fact: "content.inspection", Op: "in", Value: subset(rng, "complete", "partial", "uninspectable", "not_inspected")}
	case 10:
		return &Cond{Fact: "approval.status", Op: "eq", Value: pick(rng, "approved", "pending")}
	case 11:
		return &Cond{Fact: "destination.locality", Op: pick(rng, "eq", "ne"), Value: pick(rng, "local", "external")}
	}
	return &Cond{Fact: "resource.tier", Op: pick(rng, "gte", "lt"), Value: pick(rng, tiers...)}
}

func randomCond(rng *rand.Rand, depth int) *Cond {
	if depth == 0 || rng.IntN(3) == 0 {
		return randomLeaf(rng)
	}
	n := 1 + rng.IntN(3)
	kids := make([]*Cond, n)
	for i := range kids {
		kids[i] = randomCond(rng, depth-1)
	}
	switch rng.IntN(4) {
	case 0:
		return &Cond{Any: kids}
	case 1:
		return &Cond{Not: kids[0]}
	}
	return &Cond{All: kids}
}

func randomObligations(rng *rand.Rand) []decision.Obligation {
	var out []decision.Obligation
	if rng.IntN(3) == 0 {
		out = append(out, decision.Obligation{Type: "minimize", AllowFields: []string{pick(rng, "f1", "f2"), pick(rng, "f2", "f3")}})
	}
	if rng.IntN(3) == 0 {
		out = append(out, decision.Obligation{Type: "redact", Classes: []string{pick(rng, "personal.*", "payment.pan")}, Strategy: pick(rng, "label", "mask", "remove")})
	}
	if rng.IntN(5) == 0 {
		out = append(out, decision.Obligation{Type: "local_only"})
	}
	return out
}

func randomRule(rng *rand.Rand, id string, allowSkip bool) Rule {
	r := Rule{ID: id, Line: 0}
	switch x := rng.IntN(20); {
	case x < 4:
		r.Tier = TierGuardrail
	case x < 5:
		r.Tier = TierException
	case x < 16:
		r.Tier = TierStandard
	default:
		r.Tier = TierDefault
	}
	r.Effect = pick(rng, EffectAllow, EffectAllow, EffectDeny, EffectHold, EffectQuarantine, EffectRequireJustification)
	if r.Tier == TierException {
		r.Effect = EffectAllow
		r.Exception = &Exception{ApprovalRef: "CHG-1", EndsAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}
	}
	if rng.IntN(6) != 0 {
		r.Match = randomCond(rng, 2)
	}
	if r.Effect == EffectAllow {
		r.Obligations = randomObligations(rng)
	} else if allowSkip && r.Tier != TierGuardrail && rng.IntN(5) == 0 {
		r.OnUnknown = UnknownSkip
	}
	return r
}

func randomDocument(rng *rand.Rand, n int) *Document {
	d := &Document{Schema: SchemaV1, ID: "rand", Revision: 1}
	for i := 0; i < n; i++ {
		d.Rules = append(d.Rules, randomRule(rng, fmt.Sprintf("r%02d", i), true))
	}
	return d
}

func randomRequest(rng *rand.Rand) *decision.Request {
	r := &decision.Request{Schema: decision.Schema, ID: "p", Tenant: "t"}
	r.Action = pick(rng, decision.ActionModelSubmit, decision.ActionFileUpload, decision.ActionFileTransfer, decision.ActionExport, "")
	r.Channel = pick(rng, decision.ChannelGatewayModel, decision.ChannelBrowser, decision.ChannelSDK, "")
	r.Subject = decision.Subject{Kind: pick(rng, "human", "agent", ""), ID: "u"}
	if rng.IntN(2) == 0 {
		r.Subject.Groups = []string{pick(rng, "a", "b", "c")}
	}
	r.Purpose = pick(rng, "", "support")
	for i := rng.IntN(3); i > 0; i-- {
		res := decision.Resource{Ref: "x", Kind: "table"}
		if rng.IntN(3) > 0 {
			res.Tier = pick(rng, "public", "internal", "confidential", "restricted")
		}
		if rng.IntN(2) == 0 {
			res.Classes = []string{pick(rng, "personal.email", "credential.jwt")}
		}
		r.Resources = append(r.Resources, res)
	}
	r.Destination = decision.Destination{Kind: pick(rng, "model", "partner", "storage", ""), Trust: pick(rng, "approved", "approved_external", "unapproved", ""), Locality: pick(rng, "local", "external", "")}
	if rng.IntN(5) > 0 {
		c := &decision.Content{Bytes: 10, Inspection: pick(rng, "complete", "complete", "partial", "uninspectable", "not_inspected"), Records: int64(pick(rng, 0, 5, 5000))}
		for i := rng.IntN(3); i > 0; i-- {
			cl := pick(rng, "personal.email", "credential.jwt", "payment.pan", "health.condition")
			c.Classes = append(c.Classes, decision.ClassSummary{Class: cl, Count: 1, MaxConfidence: 0.9})
		}
		r.Content = c
	}
	if rng.IntN(3) == 0 {
		r.Approval = &decision.Approval{ID: "a", Status: pick(rng, "approved", "pending")}
	}
	r.Context = decision.Context{Time: t0, Justification: pick(rng, "", "because")}
	return r
}

func compileDoc(t *testing.T, d *Document) *Policy {
	t.Helper()
	p, fs := compileDocument(d)
	if hasError(fs) {
		t.Fatalf("generated policy does not compile: %v", fs)
	}
	return p
}

func TestPropertyRuleOrderNeverChangesTheDecision(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	for i := 0; i < 300; i++ {
		d := randomDocument(rng, 2+rng.IntN(10))
		a := compileDoc(t, d)
		d2 := *d
		d2.Rules = append([]Rule(nil), d.Rules...)
		rng.Shuffle(len(d2.Rules), func(i, j int) { d2.Rules[i], d2.Rules[j] = d2.Rules[j], d2.Rules[i] })
		b := compileDoc(t, &d2)
		for j := 0; j < 20; j++ {
			req := randomRequest(rng)
			da, db := a.Evaluate(req), b.Evaluate(req)
			if !reflect.DeepEqual(da, db) {
				t.Fatalf("rule order changed the decision\n%+v\n%+v", da, db)
			}
		}
	}
}

func TestPropertyAllowRulesNeverOverrideGuardrails(t *testing.T) {
	rng := rand.New(rand.NewPCG(9, 10))
	checked := 0
	for i := 0; i < 400; i++ {
		d := randomDocument(rng, 3+rng.IntN(8))
		base := compileDoc(t, d)
		more := *d
		more.Rules = append([]Rule(nil), d.Rules...)
		for k := 0; k < 1+rng.IntN(4); k++ {
			r := randomRule(rng, fmt.Sprintf("extra%d", k), true)
			r.Effect = EffectAllow
			r.OnUnknown = ""
			r.Obligations = randomObligations(rng)
			r.Tier = pick(rng, TierStandard, TierDefault, TierException)
			r.Exception = nil
			if r.Tier == TierException {
				r.Exception = &Exception{ApprovalRef: "CHG-9", EndsAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}
			}
			more.Rules = append(more.Rules, r)
		}
		wider := compileDoc(t, &more)
		for j := 0; j < 20; j++ {
			req := randomRequest(rng)
			d0 := base.Evaluate(req)
			if d0.Reasons[0].Tier != string(TierGuardrail) || d0.Outcome.Permits() {
				continue
			}
			checked++
			if d1 := wider.Evaluate(req); d1.Outcome != d0.Outcome {
				t.Fatalf("an allow rule changed a guardrail denial from %s to %s\nrules: %+v", d0.Outcome, d1.Outcome, more.Rules)
			}
		}
	}
	if checked < 200 {
		t.Fatalf("only %d guardrail denials exercised", checked)
	}
}

// unknowners each make some input unknown without changing anything else. Changing
// the inspection state is not among them: that is itself a fact whose value changes.
var unknowners = []func(*decision.Request){
	func(r *decision.Request) { r.Destination.Trust = "" },
	func(r *decision.Request) { r.Destination.Kind = "" },
	func(r *decision.Request) { r.Destination.Locality = "" },
	func(r *decision.Request) { r.Content = nil },
	func(r *decision.Request) { r.Purpose = "" },
	func(r *decision.Request) { r.Subject.Groups = nil },
	func(r *decision.Request) { r.Subject.Kind = "" },
	func(r *decision.Request) { r.Resources = nil },
	func(r *decision.Request) { r.Action = "" },
	func(r *decision.Request) { r.Context.Time = time.Time{} },
}

func TestPropertyUnknownNeverTurnsRestrictionIntoPermission(t *testing.T) {
	rng := rand.New(rand.NewPCG(11, 12))
	checked := 0
	for i := 0; i < 400; i++ {
		d := &Document{Schema: SchemaV1, ID: "rand"}
		for k := 0; k < 3+rng.IntN(9); k++ {
			// Rules that skip unknown facts are the author's declared exception to this property.
			d.Rules = append(d.Rules, randomRule(rng, fmt.Sprintf("r%02d", k), false))
		}
		p := compileDoc(t, d)
		for j := 0; j < 20; j++ {
			req := randomRequest(rng)
			if p.Evaluate(req).Outcome.Permits() {
				continue
			}
			for mi, mut := range unknowners {
				cp := *req
				if req.Content != nil {
					c := *req.Content
					cp.Content = &c
				}
				mut(&cp)
				checked++
				if got := p.Evaluate(&cp); got.Outcome.Permits() {
					var rules []string
					for k := range d.Rules {
						rules = append(rules, d.Rules[k].ID+": "+RenderRule(&d.Rules[k]))
					}
					t.Fatalf("making an input unknown turned a refusal into %s (mutation %d)\nbefore: %+v\nafter: %+v\nrules: %s\nrequest: %+v content %+v", got.Outcome, mi, p.Evaluate(req).Reasons, got.Reasons, strings.Join(rules, "\n"), req, req.Content)
				}
			}
		}
	}
	if checked < 1000 {
		t.Fatalf("only %d mutations checked", checked)
	}
}

func TestPropertyEvaluationIsDeterministic(t *testing.T) {
	rng := rand.New(rand.NewPCG(13, 14))
	for i := 0; i < 100; i++ {
		p := compileDoc(t, randomDocument(rng, 8))
		req := randomRequest(rng)
		if a, b := p.Evaluate(req), p.Evaluate(req); !reflect.DeepEqual(a, b) {
			t.Fatalf("two evaluations differ:\n%+v\n%+v", a, b)
		}
	}
}

func TestPropertyLintClaimsAreSound(t *testing.T) {
	// A rule reported as never applying must never be the winning rule; a rule reported as
	// shadowed must never win either. Random policies and requests probe both claims.
	rng := rand.New(rand.NewPCG(15, 16))
	reported := 0
	for i := 0; i < 300; i++ {
		d := randomDocument(rng, 3+rng.IntN(6))
		p := compileDoc(t, d)
		never := map[string]bool{}
		for _, f := range Lint(d, LintOptions{}) {
			if f.Code == LintNeverApplies || f.Code == LintShadowed {
				never[f.RuleIDs[0]] = true
				reported++
			}
		}
		if len(never) == 0 {
			continue
		}
		for j := 0; j < 60; j++ {
			req := randomRequest(rng)
			dec := p.Evaluate(req)
			if dec.Reasons[0].RuleID != "" && never[dec.Reasons[0].RuleID] && dec.Reasons[0].Code != decision.CodeUnknownFact {
				t.Fatalf("rule %s was reported as dead but decided: %+v\nrules %+v", dec.Reasons[0].RuleID, dec.Reasons[0], d.Rules)
			}
			for _, r := range dec.Reasons {
				if never[r.RuleID] && r.Code != decision.CodeUnknownFact && r.RuleID == dec.Reasons[0].RuleID {
					t.Fatalf("dead rule %s decided", r.RuleID)
				}
			}
		}
	}
	t.Logf("%d dead-rule claims checked", reported)
}
