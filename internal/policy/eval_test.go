package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/decision"
)

const precedencePolicy = `
schema: datactl.policy/v1
id: test
rules:
  - id: g-deny-credentials
    tier: guardrail
    effect: deny
    exceptable: true
    match: {fact: content.classes, op: has_any, value: [credential.*]}
  - id: g-deny-unapproved
    tier: guardrail
    effect: deny
    match: {fact: destination.trust, op: eq, value: unapproved}
  - id: e-credentials
    tier: exception
    effect: allow
    exception: {approval_ref: CHG-1, ends_at: "2027-01-01T00:00:00Z", overrides: [g-deny-credentials]}
    match: {fact: subject.id, op: eq, value: usr_ada}
  - id: s-allow-model
    effect: allow
    match:
      all:
        - {fact: action, op: eq, value: model.submit}
        - {fact: destination.kind, op: eq, value: model}
  - id: s-hold-bulk
    effect: hold
    match:
      all:
        - {fact: action, op: eq, value: model.submit}
        - {fact: content.records, op: gt, value: 1000}
        - {fact: destination.kind, op: eq, value: model}
  - id: d-allow-all
    tier: default
    effect: allow
    match: {fact: channel, op: eq, value: sdk}
`

// TestTheAddressOfACompanyDoesNotRaiseTheLevel sends a letter with the address of
// a company in its footer, one with somebody's own address, and one with a
// company's address and somebody's own.
func TestTheAddressOfACompanyDoesNotRaiseTheLevel(t *testing.T) {
	p := mustCompile(t, `
schema: datactl.policy/v1
id: levels
rules:
  - {id: hold-confidential, tier: guardrail, effect: hold, match: {fact: content.max_tier, op: gte, value: confidential}}
  - {id: strip-addresses, effect: allow, obligations: [{type: redact, classes: [personal.address]}], match: {all: [{fact: action, op: eq, value: model.submit}, {fact: content.classes, op: has_any, value: [personal.address]}]}}
  - {id: rest, effect: allow, match: {fact: action, op: eq, value: model.submit}}
`)
	address := func(state string) decision.ClassSummary {
		return decision.ClassSummary{Class: "personal.address", Tier: "confidential", Count: 1, MaxConfidence: 0.9, State: state}
	}
	health := decision.ClassSummary{Class: "health.condition", Tier: "restricted", Count: 1, MaxConfidence: 0.9, State: "unknown"}
	for name, c := range map[string]struct {
		classes []decision.ClassSummary
		rule    string
	}{
		"the footer of a company": {[]decision.ClassSummary{address("unattributed")}, "strip-addresses"}, // still found, so a rule for the class works
		"somebody's address":      {[]decision.ClassSummary{address("unknown")}, "hold-confidential"},
		"called a test":           {[]decision.ClassSummary{address("test")}, "hold-confidential"}, // whoever sends it could claim that
		"a health record too":     {[]decision.ClassSummary{address("unattributed"), health}, "hold-confidential"},
	} {
		req := baseReq()
		req.Content.Classes = c.classes
		if d := p.Evaluate(req); d.Reasons[0].RuleID != c.rule {
			t.Errorf("%s: rule %q decided, want %q", name, d.Reasons[0].RuleID, c.rule)
		}
	}
}

func TestPrecedence(t *testing.T) {
	p := mustCompile(t, precedencePolicy)
	cases := []struct {
		name    string
		mut     func(*decision.Request)
		outcome decision.Outcome
		rule    string
		code    string
	}{
		{"standard allow", func(r *decision.Request) {}, decision.Allow, "s-allow-model", decision.CodeAllowedByRule},
		{"guardrail beats standard", func(r *decision.Request) { r.Destination.Trust = "unapproved" }, decision.Deny, "g-deny-unapproved", decision.CodeGuardrail},
		{"unknown trust restricts guardrail", func(r *decision.Request) { r.Destination.Trust = "" }, decision.Deny, "g-deny-unapproved", decision.CodeUnknownFact},
		{"exception lifts exceptable guardrail", func(r *decision.Request) {
			r.Content.Classes = append(r.Content.Classes, decision.ClassSummary{Class: "credential.jwt", Tier: "restricted", Count: 1, MaxConfidence: 1})
		}, decision.Allow, "e-credentials", decision.CodeException},
		{"exception does not lift others", func(r *decision.Request) {
			r.Content.Classes = append(r.Content.Classes, decision.ClassSummary{Class: "credential.jwt", Tier: "restricted", Count: 1, MaxConfidence: 1})
			r.Destination.Trust = "unapproved"
		}, decision.Deny, "g-deny-unapproved", decision.CodeGuardrail},
		{"exception needs match", func(r *decision.Request) {
			r.Content.Classes = append(r.Content.Classes, decision.ClassSummary{Class: "credential.jwt", Tier: "restricted", Count: 1, MaxConfidence: 1})
			r.Subject.ID = "usr_bob"
		}, decision.Deny, "g-deny-credentials", decision.CodeGuardrail},
		{"exception ends", func(r *decision.Request) {
			r.Content.Classes = append(r.Content.Classes, decision.ClassSummary{Class: "credential.jwt", Tier: "restricted", Count: 1, MaxConfidence: 1})
			r.Context.Time = r.Context.Time.AddDate(1, 0, 0)
		}, decision.Deny, "g-deny-credentials", decision.CodeGuardrail},
		{"more specific restrictive wins", func(r *decision.Request) { r.Content.Records = 5000 }, decision.Hold, "s-hold-bulk", decision.CodeApprovalRequired},
		{"partial inspection makes the credential guardrail apply", func(r *decision.Request) { r.Content.Inspection = "partial"; r.Subject.ID = "usr_bob" }, decision.Deny, "g-deny-credentials", decision.CodeUnknownFact},
		{"default when no standard", func(r *decision.Request) {
			r.Channel = decision.ChannelSDK
			r.Destination.Kind = "partner"
		}, decision.Allow, "d-allow-all", decision.CodeAllowedByRule},
		{"implicit deny", func(r *decision.Request) { r.Destination.Kind = "partner" }, decision.Deny, "", decision.CodeNoMatchingRule},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := baseReq()
			c.mut(r)
			d := p.Evaluate(r)
			if d.Outcome != c.outcome {
				t.Fatalf("outcome = %s, want %s; reasons %+v", d.Outcome, c.outcome, d.Reasons)
			}
			got := d.Reasons[0]
			if got.RuleID != c.rule || got.Code != c.code {
				t.Fatalf("reason = %s/%s, want %s/%s", got.RuleID, got.Code, c.rule, c.code)
			}
			if d.Policy.Set != "test" || d.Policy.Digest == "" {
				t.Fatalf("policy ref %+v", d.Policy)
			}
			if d.RequestID != "req-1" || d.Schema != decision.Schema {
				t.Fatalf("envelope %+v", d)
			}
		})
	}
}

func TestReasonsNameTestedFacts(t *testing.T) {
	p := mustCompile(t, precedencePolicy)
	r := baseReq()
	r.Destination.Trust = ""
	d := p.Evaluate(r)
	got := d.Reasons[0]
	if len(got.Tests) != 1 {
		t.Fatalf("tests %+v", got.Tests)
	}
	ft := got.Tests[0]
	if ft.Fact != "destination.trust" || ft.Result != "unknown" || ft.Actual != "unknown" || ft.Why == "" || ft.Expected != "unapproved" {
		t.Fatalf("fact test %+v", ft)
	}
	if !strings.Contains(got.Message, "unknown") {
		t.Fatalf("message %q", got.Message)
	}
}

func TestSpecificityCountsDistinctFacts(t *testing.T) {
	// Two tests on one fact constrain one fact, so the three-fact rule wins even though it is allow.
	p := mustCompile(t, `
schema: datactl.policy/v1
id: t
rules:
  - id: deny-two-leaves-one-fact
    effect: deny
    match:
      all:
        - {fact: content.records, op: gt, value: 1}
        - {fact: content.records, op: lt, value: 100}
        - {fact: content.records, op: ne, value: 50}
  - id: allow-two-facts
    effect: allow
    match:
      all:
        - {fact: content.records, op: gt, value: 1}
        - {fact: destination.kind, op: eq, value: model}
`)
	r := baseReq()
	r.Content.Records = 10
	if d := p.Evaluate(r); d.Outcome != decision.Allow {
		t.Fatalf("outcome %s", d.Outcome)
	}
}

func TestEqualSpecificityRestrictiveWins(t *testing.T) {
	p := mustCompile(t, `
schema: datactl.policy/v1
id: t
rules:
  - {id: a-allow, effect: allow, match: {fact: destination.kind, op: eq, value: model}}
  - {id: b-justify, effect: require_justification, match: {fact: purpose, op: eq, value: support}}
  - {id: c-deny, effect: deny, match: {fact: channel, op: eq, value: gateway.model}}
`)
	d := p.Evaluate(baseReq())
	if d.Outcome != decision.Deny || d.Reasons[0].RuleID != "c-deny" {
		t.Fatalf("%s %+v", d.Outcome, d.Reasons[0])
	}
}

func TestObligationsCombine(t *testing.T) {
	p := mustCompile(t, `
schema: datactl.policy/v1
id: t
rules:
  - id: g-redact
    tier: guardrail
    effect: allow
    match: {fact: destination.kind, op: eq, value: model}
    obligations:
      - {type: redact, classes: [personal.email], strategy: label}
  - id: s-min
    effect: allow
    match: {fact: action, op: eq, value: model.submit}
    obligations:
      - {type: minimize, allow_fields: [order.status, order.shipment_window]}
      - {type: redact, classes: [personal.email, personal.phone], strategy: mask}
  - id: s-min2
    effect: allow
    match: {fact: channel, op: eq, value: gateway.model}
    obligations:
      - {type: minimize, allow_fields: [order.status, product.name]}
`)
	d := p.Evaluate(baseReq())
	if d.Outcome != decision.AllowWithObligations {
		t.Fatalf("outcome %s", d.Outcome)
	}
	var min, redact *decision.Obligation
	for i := range d.Obligations {
		switch d.Obligations[i].Type {
		case "minimize":
			min = &d.Obligations[i]
		case "redact":
			redact = &d.Obligations[i]
		}
	}
	if min == nil || strings.Join(min.AllowFields, ",") != "order.status" {
		t.Fatalf("minimize %+v", d.Obligations)
	}
	// personal.email is labelled by the guardrail and masked by the rule: the stricter (mask) wins, phone is masked.
	if redact == nil || redact.Strategy != "mask" || strings.Join(redact.Classes, ",") != "personal.email,personal.phone" {
		t.Fatalf("redact %+v", d.Obligations)
	}
}

func TestObligationsLeavingNothingDeny(t *testing.T) {
	p := mustCompile(t, `
schema: datactl.policy/v1
id: t
rules:
  - {id: a, effect: allow, match: {fact: action, op: eq, value: model.submit}, obligations: [{type: minimize, allow_fields: [x]}]}
  - {id: b, effect: allow, match: {fact: channel, op: eq, value: gateway.model}, obligations: [{type: minimize, allow_fields: [y]}]}
`)
	if d := p.Evaluate(baseReq()); d.Outcome != decision.Deny {
		t.Fatalf("outcome %s", d.Outcome)
	}
}

func TestModes(t *testing.T) {
	src := func(deploy, mode string) string {
		return `
schema: datactl.policy/v1
id: t
mode: ` + deploy + `
rules:
  - {id: allow, effect: allow, match: {fact: action, op: eq, value: model.submit}}
  - {id: block, effect: deny, mode: ` + mode + `, match: {fact: destination.kind, op: eq, value: model}}
`
	}
	t.Run("observe rule is recorded not enforced", func(t *testing.T) {
		d := mustCompile(t, src("enforce", "observe")).Evaluate(baseReq())
		if d.Outcome != decision.Allow || len(d.Observed) != 1 || d.Observed[0].RuleID != "block" || d.Observed[0].Outcome != decision.Deny || d.Observed[0].Mode != decision.ModeObserve {
			t.Fatalf("%+v", d)
		}
	})
	t.Run("coach rule coaches", func(t *testing.T) {
		d := mustCompile(t, src("enforce", "coach")).Evaluate(baseReq())
		if d.Outcome != decision.AllowWithObligations || d.Obligations[0].Type != "coach" || d.Observed[0].Mode != decision.ModeCoach {
			t.Fatalf("%+v", d)
		}
	})
	t.Run("observing deployment enforces nothing", func(t *testing.T) {
		d := mustCompile(t, src("observe", "enforce")).Evaluate(baseReq())
		if d.Outcome != decision.Allow || d.Mode != decision.ModeObserve || d.Observed[0].Outcome != decision.Deny || d.Reasons[0].Code != decision.CodeObserved {
			t.Fatalf("%+v", d)
		}
	})
	t.Run("coaching deployment warns instead of blocking", func(t *testing.T) {
		d := mustCompile(t, src("coach", "enforce")).Evaluate(baseReq())
		if d.Outcome != decision.AllowWithObligations || d.Mode != decision.ModeCoach || d.Observed[0].Outcome != decision.Deny {
			t.Fatalf("%+v", d)
		}
	})
	t.Run("enforcing", func(t *testing.T) {
		d := mustCompile(t, src("enforce", "enforce")).Evaluate(baseReq())
		if d.Outcome != decision.Deny || d.Mode != decision.ModeEnforce || len(d.Observed) != 0 {
			t.Fatalf("%+v", d)
		}
	})
}

func TestValidityWindows(t *testing.T) {
	p := mustCompile(t, `
schema: datactl.policy/v1
id: t
rules:
  - {id: allow, effect: allow, valid_until: "2026-12-01", match: {fact: action, op: eq, value: model.submit}}
  - {id: block, effect: deny, valid_until: "2026-12-01", match: {fact: destination.kind, op: eq, value: model}}
`)
	if d := p.Evaluate(baseReq()); d.Outcome != decision.Deny || d.Reasons[0].Code != decision.CodeNoMatchingRule {
		t.Fatalf("expired rules must not apply: %+v", d)
	}
	r := baseReq()
	r.Context.Time = t0.AddDate(0, -2, 0)
	if d := p.Evaluate(r); d.Outcome != decision.Deny || d.Reasons[0].RuleID != "block" {
		t.Fatalf("in window: %+v", d)
	}
	// A request with no time cannot show a window open: the restriction applies, the allow does not.
	r.Context.Time = r.Context.Time.AddDate(1, 0, 0)
	r.Context.Time = r.Context.Time.Truncate(0)
	r.Context.Time = r.Context.Time.AddDate(-10, 0, 0)
	r.Context.Time = zeroTime
	if d := p.Evaluate(r); d.Outcome != decision.Deny || d.Reasons[0].RuleID != "block" {
		t.Fatalf("no time: %+v", d)
	}
}

func TestStaleAndMissingBundles(t *testing.T) {
	p := mustCompile(t, `
schema: datactl.policy/v1
id: t
bundle: {max_age: 1h, on_stale: deny_all, on_expired: public_only}
rules:
  - {id: allow, effect: allow, match: {fact: action, op: eq, value: model.submit}}
`)
	r := baseReq()
	fresh := Freshness{Sequence: 7, FetchedAt: t0.Add(-10 * time.Minute)}
	if d := p.EvaluateBundle(r, fresh); d.Outcome != decision.Allow || d.Policy.Sequence != 7 {
		t.Fatalf("fresh: %+v", d)
	}
	stale := Freshness{Sequence: 7, FetchedAt: t0.Add(-3 * time.Hour)}
	if d := p.EvaluateBundle(r, stale); d.Outcome != decision.Deny || d.Reasons[0].Code != decision.CodePolicyStale {
		t.Fatalf("stale: %+v", d)
	}
	expired := Freshness{Sequence: 7, FetchedAt: t0, NotAfter: t0.Add(-time.Minute)}
	// public_only: restricted-looking content is refused, provably public content passes.
	if d := p.EvaluateBundle(r, expired); d.Outcome != decision.Deny {
		t.Fatalf("expired, internal content: %+v", d)
	}
	r.Content.Classes = nil
	r.Resources[0].Tier = "public"
	if d := p.EvaluateBundle(r, expired); !d.Outcome.Permits() || d.Reasons[len(d.Reasons)-1].Code != decision.CodePolicyStale {
		t.Fatalf("expired, public content: %+v", d)
	}
	if d := NoPolicy(baseReq(), FailDenyAll, "t"); d.Outcome != decision.Deny || d.Reasons[0].Code != decision.CodePolicyMissing {
		t.Fatalf("missing: %+v", d)
	}
	// No time at all never counts as fresh.
	r.Context.Time = zeroTime
	if d := p.EvaluateBundle(r, fresh); d.Outcome != decision.Deny {
		t.Fatalf("no time: %+v", d)
	}
}

var zeroTime time.Time
