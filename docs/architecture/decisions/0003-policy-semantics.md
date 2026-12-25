# 0003. Policy model and decision semantics

Status: accepted, 2026-12-25

## Decision

Policies are typed documents (`datactl.policy/v1`), authored in the console or as YAML and signed as canonical JSON. Rules test facts from a fixed, typed fact schema. There is no embedded general-purpose language.

**Three-valued evaluation.** Each condition is true, false or unknown. A restricting rule (deny, hold, quarantine, require justification) applies when its condition is true or unknown. An allowing rule applies only when true. An author can change the unknown handling of a restricting rule outside the guardrail tier; the linter reports it as a risk.

**Order.**

1. Guardrails. A restricting guardrail wins over everything unless it is marked as exceptable and an active approved exception matches. Allowing guardrails contribute mandatory obligations.
2. Exceptions. They need an approval reference and an end time.
3. Standard rules. The most specific applicable rule wins, where specificity is the number of distinct facts its conjunctive conditions constrain. Equal specificity resolves to the more restrictive effect.
4. Defaults, by the same method.
5. No applicable rule means deny, with the reason `no_matching_rule`.

Obligations from all applicable allowing rules at the winning level and from mandatory guardrails combine to the strictest result: field allowlists intersect, redaction sets unite.

**Modes.** `enforce`, `coach` and `observe` are properties of a rule and of a deployment. Observed outcomes are recorded separately from the enforced outcome. Nothing changes from enforce to observe without a signed revision.

**Bundles.** Enforcement points receive a signed bundle with a monotonically increasing sequence, a validity window and a staleness limit. A rollback is a new sequence with earlier content. An expired or stale bundle fails according to the declared rule and never relaxes enforcement.

**Explanations.** Every decision lists the winning rule, each tested fact with its truth value, the policy revision, the obligations and a safe alternative when the rule names one.

## Why

Operators have to predict and defend outcomes. A fixed fact schema lets us detect conflicts, shadowed rules and missing inputs before deployment, simulate history and show a diff in plain language. A general language would be more flexible and much harder to analyse.

## Consequences

- New facts are additive and versioned. Rules that use a fact an older enforcement point does not know are refused at deployment for that point.
- The evaluator is a pure function. Identical fixtures run against the server, gateway, endpoint and SDK surfaces.
