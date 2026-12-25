package policy

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func codesOf(fs []Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Code
	}
	return out
}

func lintSrc(t *testing.T, src string) []Finding {
	t.Helper()
	return Lint(mustParse(t, src), LintOptions{Now: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)})
}

func find(fs []Finding, code string) *Finding {
	for i := range fs {
		if fs[i].Code == code {
			return &fs[i]
		}
	}
	return nil
}

func TestLintTable(t *testing.T) {
	const head = "schema: datactl.policy/v1\nid: t\n"
	cases := []struct {
		name    string
		src     string
		want    string   // code that must be reported
		ruleIDs []string // rules the finding names, when set
		absent  string   // code that must not be reported
	}{
		{"unknown fact", head + `rules: [{id: a, effect: deny, match: {fact: destination.trustworthy, op: eq, value: x}}]`, "unknown_fact", []string{"a"}, ""},
		{"unknown operator", head + `rules: [{id: a, effect: deny, match: {fact: action, op: roughly, value: x}}]`, "unknown_operator", nil, ""},
		{"operator does not suit the fact", head + `rules: [{id: a, effect: deny, match: {fact: action, op: gt, value: x}}]`, "operator_mismatch", nil, ""},
		{"unknown class", head + `rules: [{id: a, effect: deny, match: {fact: content.classes, op: has_any, value: [personal.ssn]}}]`, "unknown_class", []string{"a"}, ""},
		{"known class prefix is fine", head + `rules: [{id: a, effect: deny, match: {fact: content.classes, op: has_any, value: ["personal.gov_id.*", custom.acme.badge]}}]`, "", nil, "unknown_class"},
		{"enum value that cannot occur", head + `rules: [{id: a, effect: deny, match: {fact: destination.trust, op: eq, value: approved_extrenal}}]`, "enum_value_impossible", []string{"a"}, ""},
		{"contradiction in an allow rule", head + `rules: [{id: a, effect: allow, match: {all: [{fact: action, op: eq, value: file.upload}, {fact: action, op: eq, value: mail.send}]}, obligations: [{type: log_reason}]}]`, "never_applies", []string{"a"}, ""},
		{"contradiction through ranges", head + `rules: [{id: a, effect: allow, obligations: [{type: log_reason}], match: {all: [{fact: content.records, op: gt, value: 10}, {fact: content.records, op: lt, value: 5}]}}]`, "never_applies", nil, ""},
		{"contradiction through exclusions", head + `rules: [{id: a, effect: allow, obligations: [{type: log_reason}], match: {all: [{fact: destination.trust, op: in, value: [approved]}, {fact: destination.trust, op: ne, value: approved}]}}]`, "never_applies", nil, ""},
		{"contradiction through class sets", head + `rules: [{id: a, effect: allow, obligations: [{type: log_reason}], match: {all: [{fact: content.classes, op: has_any, value: ["personal.gov_id.us_ssn"]}, {fact: content.classes, op: has_none, value: ["personal.gov_id.*"]}]}}]`, "never_applies", nil, ""},
		{"contradiction in a restricting rule is only an unknown", head + `rules: [{id: a, effect: deny, match: {all: [{fact: action, op: eq, value: file.upload}, {fact: action, op: eq, value: mail.send}]}}]`, "applies_only_when_unknown", []string{"a"}, "never_applies"},
		{"contradiction in a restricting rule on a fact that is always known", head + `rules: [{id: a, effect: deny, match: {all: [{fact: approval.status, op: eq, value: approved}, {fact: approval.status, op: eq, value: pending}]}}]`, "never_applies", nil, "applies_only_when_unknown"},
		{"satisfiable ranges are not flagged", head + `rules: [{id: a, effect: allow, obligations: [{type: log_reason}], match: {all: [{fact: content.records, op: gt, value: 5}, {fact: content.records, op: lt, value: 10}]}}]`, "", nil, "never_applies"},
		{"tiers have no value between neighbours", head + `rules: [{id: a, effect: allow, obligations: [{type: log_reason}], match: {all: [{fact: content.max_tier, op: gt, value: internal}, {fact: content.max_tier, op: lt, value: confidential}]}}]`, "never_applies", nil, ""},
		{"shadowed by a more specific restriction", head + `
rules:
  - {id: broad-allow, effect: allow, obligations: [{type: log_reason}], match: {fact: destination.trust, op: eq, value: approved}}
  - id: narrow-deny
    effect: deny
    match:
      all:
        - {fact: destination.trust, op: in, value: [approved, approved_external]}
        - {fact: action, op: eq, value: file.upload}
`, "", nil, "shadowed_rule"},
		{"shadowed rule", head + `
rules:
  - {id: broad-deny, effect: deny, match: {fact: destination.trust, op: in, value: [unapproved, approved_external]}}
  - {id: narrow-allow, effect: allow, obligations: [], match: {fact: destination.trust, op: eq, value: unapproved}}
`, "shadowed_rule", []string{"narrow-allow", "broad-deny"}, ""},
		{"shadowed by a guardrail", head + `
rules:
  - {id: g, tier: guardrail, effect: deny, match: {fact: destination.trust, op: ne, value: approved}}
  - {id: s, effect: allow, obligations: [{type: log_reason}], match: {fact: destination.trust, op: eq, value: unapproved}}
`, "shadowed_rule", []string{"s", "g"}, ""},
		{"exceptable guardrail does not shadow", head + `
rules:
  - {id: g, tier: guardrail, effect: deny, exceptable: true, match: {fact: destination.trust, op: ne, value: approved}}
  - {id: s, effect: allow, obligations: [{type: log_reason}], match: {fact: destination.trust, op: eq, value: unapproved}}
`, "", nil, "shadowed_rule"},
		{"overlap at equal specificity", head + `
rules:
  - {id: a, effect: allow, obligations: [{type: log_reason}], match: {fact: destination.trust, op: in, value: [approved, approved_external]}}
  - {id: b, effect: deny, match: {fact: destination.trust, op: in, value: [approved_external, unapproved]}}
`, "overlap_equal_specificity", []string{"b", "a"}, ""},
		{"disjoint rules do not overlap", head + `
rules:
  - {id: a, effect: allow, obligations: [{type: log_reason}], match: {fact: destination.trust, op: eq, value: approved}}
  - {id: b, effect: deny, match: {fact: destination.trust, op: eq, value: unapproved}}
`, "", nil, "overlap_equal_specificity"},
		{"overlap that cannot be settled says so", head + `
rules:
  - {id: a, effect: allow, obligations: [{type: log_reason}], match: {not: {fact: content.records, op: between, value: [1, 10]}}}
  - {id: b, effect: deny, match: {fact: content.records, op: gt, value: 5}}
`, "could_not_analyse", nil, "overlap_equal_specificity"},
		{"exception without approval reference", head + `
rules:
  - {id: g, tier: guardrail, effect: deny, exceptable: true}
  - {id: e, tier: exception, effect: allow, exception: {ends_at: "2027-01-01", overrides: [g]}}
`, "exception_missing_approval", []string{"e"}, ""},
		{"exception without end time", head + `
rules:
  - {id: g, tier: guardrail, effect: deny, exceptable: true}
  - {id: e, tier: exception, effect: allow, exception: {approval_ref: CHG-1, overrides: [g]}}
`, "exception_missing_end", []string{"e"}, ""},
		{"exception for a guardrail that cannot be lifted", head + `
rules:
  - {id: g, tier: guardrail, effect: deny}
  - {id: e, tier: exception, effect: allow, exception: {approval_ref: CHG-1, ends_at: "2027-01-01", overrides: [g]}}
`, "exception_target_not_exceptable", []string{"e", "g"}, ""},
		{"exception for a rule that does not exist", head + `
rules:
  - {id: e, tier: exception, effect: allow, exception: {approval_ref: CHG-1, ends_at: "2027-01-01", overrides: [nope]}}
`, "exception_unknown_target", nil, ""},
		{"allow on restricted data without obligations", head + `rules: [{id: a, effect: allow, match: {fact: action, op: eq, value: file.upload}}]`, "allow_restricted_without_obligations", []string{"a"}, ""},
		{"allow of downloads alone is fine", head + `rules: [{id: a, effect: allow, match: {fact: action, op: eq, value: file.download}}]`, "", nil, "allow_restricted_without_obligations"},
		{"allow of downloads and uploads", head + `rules: [{id: a, effect: allow, match: {fact: action, op: in, value: [file.download, file.upload]}}]`, "allow_restricted_without_obligations", []string{"a"}, ""},
		{"allow limited by tier is fine", head + `rules: [{id: a, effect: allow, match: {all: [{fact: action, op: eq, value: file.upload}, {fact: content.max_tier, op: lt, value: restricted}]}}]`, "", nil, "allow_restricted_without_obligations"},
		{"allow limited by classes is fine", head + `rules: [{id: a, effect: allow, match: {fact: content.classes, op: subset_of, value: [personal.name, personal.email]}}]`, "", nil, "allow_restricted_without_obligations"},
		{"allow with an obligation is fine", head + `rules: [{id: a, effect: allow, obligations: [{type: redact, classes: ["personal.*"]}], match: {fact: action, op: eq, value: file.upload}}]`, "", nil, "allow_restricted_without_obligations"},
		{"restricting rule that skips unknown", head + `rules: [{id: a, effect: deny, on_unknown: skip, match: {fact: destination.trust, op: eq, value: unapproved}}]`, "restricting_skips_unknown", []string{"a"}, ""},
		{"guardrail marked exceptable", head + `rules: [{id: a, tier: guardrail, effect: deny, exceptable: true}]`, "guardrail_exceptable", []string{"a"}, ""},
		{"expired rule", head + `rules: [{id: a, effect: deny, valid_until: "2026-06-30"}]`, "rule_expired", []string{"a"}, ""},
		{"expired exception", head + `
rules:
  - {id: g, tier: guardrail, effect: deny, exceptable: true}
  - {id: e, tier: exception, effect: allow, exception: {approval_ref: CHG-1, ends_at: "2026-06-30", overrides: [g]}}
`, "rule_expired", []string{"e"}, ""},
		{"observe rule in an enforcing policy", head + `rules: [{id: a, mode: observe, effect: deny}]`, "observe_in_enforcing_policy", []string{"a"}, ""},
		{"observe rule in an observing policy is expected", "schema: datactl.policy/v1\nid: t\nmode: observe\nrules: [{id: a, mode: observe, effect: deny}]", "", nil, "observe_in_enforcing_policy"},
		{"input the channel cannot supply", head + `
rules:
  - id: a
    effect: deny
    match:
      all:
        - {fact: channel, op: eq, value: browser}
        - {fact: resource.classes, op: has_any, value: ["personal.*"]}
`, "input_unavailable_on_channel", []string{"a"}, ""},
		{"input the channel supplies", head + `
rules:
  - id: a
    effect: deny
    match:
      all:
        - {fact: channel, op: eq, value: gateway.model}
        - {fact: content.classes, op: has_any, value: ["personal.*"]}
`, "", nil, "input_unavailable_on_channel"},
		{"input that a gateway does not have", head + `
rules:
  - id: a
    effect: deny
    match:
      all:
        - {fact: channel, op: eq, value: gateway.model}
        - {fact: resource.classes, op: has_any, value: ["personal.*"]}
`, "input_unavailable_on_channel", []string{"a"}, ""},
		{"a rule that stops all work on a gateway", head + `
rules:
  - id: a
    effect: deny
    match:
      all:
        - {fact: destination.locality, op: ne, value: local}
        - any:
            - {fact: content.classes, op: has_any, value: ["credential.*"]}
            - {fact: resource.classes, op: has_any, value: ["credential.*"]}
`, "input_unavailable_on_channel", []string{"a"}, ""},
		{"a rule that asks the inventory only for unseen content", head + `
rules:
  - id: a
    effect: deny
    match:
      all:
        - {fact: destination.locality, op: ne, value: local}
        - any:
            - {fact: content.classes, op: has_any, value: ["credential.*"]}
            - all:
                - {fact: content.inspection, op: ne, value: complete}
                - {fact: resource.classes, op: has_any, value: ["credential.*"]}
`, "", nil, "input_unavailable_on_channel"},
		{"a permission that no gateway ever gives", head + `rules: [{id: a, effect: allow, match: {fact: resource.tier, op: lte, value: internal}}]`, "input_unavailable_on_channel", []string{"a"}, ""},
		{"a rule that skips what is unknown", head + `rules: [{id: a, effect: deny, on_unknown: skip, match: {fact: resource.tier, op: gte, value: restricted}}]`, "", nil, "input_unavailable_on_channel"},
		{"too many branches", head + `rules: [{id: a, effect: deny, match: {all: [` + strings.Repeat(`{any: [{fact: action, op: eq, value: file.upload}, {fact: channel, op: eq, value: sdk}]},`, 8) + `{fact: purpose, op: eq, value: x}]}}]`, "could_not_analyse", []string{"a"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := lintSrc(t, c.src)
			if c.absent != "" && find(fs, c.absent) != nil {
				t.Fatalf("reported %s: %v", c.absent, fs)
			}
			if c.want == "" {
				return
			}
			f := find(fs, c.want)
			if f == nil {
				t.Fatalf("no %s in %v", c.want, codesOf(fs))
			}
			if c.ruleIDs != nil && !slices.Equal(f.RuleIDs, c.ruleIDs) {
				t.Fatalf("rule ids %v, want %v", f.RuleIDs, c.ruleIDs)
			}
			if f.Message == "" || f.Severity == "" {
				t.Fatalf("finding %+v", f)
			}
		})
	}
}

func TestOverlapNamesWinner(t *testing.T) {
	fs := lintSrc(t, `
schema: datactl.policy/v1
id: t
rules:
  - {id: a, effect: allow, obligations: [{type: log_reason}], match: {fact: destination.trust, op: in, value: [approved, approved_external]}}
  - {id: b, effect: deny, title: Block the external ones, match: {fact: destination.trust, op: in, value: [approved_external, unapproved]}}
`)
	f := find(fs, "overlap_equal_specificity")
	if f == nil || !strings.Contains(f.Message, "Block the external ones (b) (deny)") && !strings.Contains(f.Message, "wins") {
		t.Fatalf("%+v", f)
	}
}

func TestLintErrorsCarryLines(t *testing.T) {
	fs := lintSrc(t, "schema: datactl.policy/v1\nid: t\nrules:\n  - id: a\n    effect: deny\n    match:\n      fact: nope\n      op: eq\n      value: x\n")
	f := find(fs, "unknown_fact")
	if f == nil || f.Line != 7 && f.Line != 6 {
		t.Fatalf("%+v", f)
	}
	if _, err := Compile(mustParse(t, "schema: datactl.policy/v1\nid: t\nrules:\n  - {id: a, effect: deny, match: {fact: nope, op: eq, value: x}}\n"), CompileOptions{}); err == nil {
		t.Fatal("compile accepted an unknown fact")
	}
}

func TestShadowAndExceptionInteraction(t *testing.T) {
	// A rule an exception without approval would shadow is not reported: the exception is inert.
	fs := lintSrc(t, `
schema: datactl.policy/v1
id: t
rules:
  - {id: e, tier: exception, effect: allow, match: {fact: destination.trust, op: eq, value: unapproved}}
  - {id: s, effect: deny, match: {fact: destination.trust, op: eq, value: unapproved}}
`)
	if f := find(fs, "shadowed_rule"); f != nil {
		t.Fatalf("inert exception reported as shadowing: %+v", f)
	}
}
