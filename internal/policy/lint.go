package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

// Lint codes. They are stable: clients may branch on them.
const (
	LintUnknownFact         = "unknown_fact"
	LintUnknownOperator     = "unknown_operator"
	LintUnknownClass        = "unknown_class"
	LintEnumImpossible      = "enum_value_impossible"
	LintNeverApplies        = "never_applies"
	LintOnlyWhenUnknown     = "applies_only_when_unknown"
	LintShadowed            = "shadowed_rule"
	LintOverlap             = "overlap_equal_specificity"
	LintExceptionNoApproval = "exception_missing_approval"
	LintExceptionNoEnd      = "exception_missing_end"
	LintExceptionNoTarget   = "exception_unknown_target"
	LintExceptionNotExcept  = "exception_target_not_exceptable"
	LintAllowRestricted     = "allow_restricted_without_obligations"
	LintRestrictingSkips    = "restricting_skips_unknown"
	LintGuardrailExceptable = "guardrail_exceptable"
	LintExpired             = "rule_expired"
	LintNotYetValid         = "rule_not_yet_valid"
	LintObserveInEnforcing  = "observe_in_enforcing_policy"
	LintInputUnavailable    = "input_unavailable_on_channel"
	LintCouldNotAnalyse     = "could_not_analyse"
	maxPairwiseRules        = 600
)

// LintOptions configure Lint.
type LintOptions struct {
	// Now is the date expiry is judged against. Zero skips expiry checks, so
	// that the result never depends on a hidden clock.
	Now time.Time
}

// Lint analyses a document and reports every problem it can prove. A claim is
// reported only when it is proven; what cannot be decided is reported as
// could_not_analyse.
func Lint(d *Document, o LintOptions) []Finding {
	p, fs := compileDocument(d)
	l := &linter{d: d, p: p, now: o.Now, out: fs}
	l.run()
	sortFindings(l.out)
	return l.out
}

func sortFindings(fs []Finding) {
	sev := map[Severity]int{SeverityError: 0, SeverityWarning: 1, SeverityInfo: 2}
	slices.SortStableFunc(fs, func(a, b Finding) int {
		if sev[a.Severity] != sev[b.Severity] {
			return sev[a.Severity] - sev[b.Severity]
		}
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		if c := strings.Compare(a.Code, b.Code); c != 0 {
			return c
		}
		return strings.Compare(strings.Join(a.RuleIDs, ","), strings.Join(b.RuleIDs, ","))
	})
}

type linter struct {
	d   *Document
	p   *Policy
	now time.Time
	out []Finding
}

func (l *linter) add(sev Severity, code string, r *Rule, ids []string, format string, args ...any) {
	f := Finding{Severity: sev, Code: code, RuleIDs: ids, Message: fmt.Sprintf(format, args...)}
	if r != nil {
		f.Line = r.Line
		if ids == nil {
			f.RuleIDs = []string{r.ID}
		}
	}
	l.out = append(l.out, f)
}

func name(r *Rule) string {
	if r.Title != "" {
		return fmt.Sprintf("%q (%s)", r.Title, r.ID)
	}
	return fmt.Sprintf("%q", r.ID)
}

func (l *linter) run() {
	enforcing := l.d.Mode == "" || l.d.Mode == decision.ModeEnforce
	ruleByID := map[string]*Rule{}
	for i := range l.d.Rules {
		ruleByID[l.d.Rules[i].ID] = &l.d.Rules[i]
	}
	l.checkSets()
	for i := range l.d.Rules {
		r := &l.d.Rules[i]
		l.checkValues(r)
		l.checkLifecycle(r, enforcing)
		l.checkExceptions(r, ruleByID)
		if r.Effect.Restricting() && r.effectiveOnUnknown() == UnknownSkip && r.Tier != TierGuardrail {
			l.add(SeverityWarning, LintRestrictingSkips, r, nil,
				"Rule %s restricts but skips unknown facts, so a request whose inputs are missing passes this rule. Unknown is never clean: consider letting it apply.", name(r))
		}
		if r.effectiveTier() == TierGuardrail && r.Exceptable {
			l.add(SeverityWarning, LintGuardrailExceptable, r, nil,
				"Guardrail %s is marked exceptable, so an approved exception can lift it. Guardrails are meant to be absolute; keep this only where the business needs the escape hatch.", name(r))
		}
	}
	shapes := map[string]*ruleShape{}
	for _, cr := range l.p.rules {
		shapes[cr.r.ID] = shapeOf(cr)
	}
	for _, cr := range l.p.rules {
		l.checkRule(cr, shapes[cr.r.ID])
	}
	l.pairwise(shapes)
}

func (l *linter) checkSets() {
	for setName, patterns := range l.d.Sets.Classes {
		for _, p := range patterns {
			if !knownClassPattern(p) {
				l.add(SeverityError, LintUnknownClass, nil, nil, "Class set %q names %q, which matches no class in the taxonomy and is not a custom class.", setName, p)
			}
		}
	}
}

func knownClassPattern(p string) bool {
	if p == "*" || strings.HasPrefix(p, taxonomy.CustomPrefix) {
		return true
	}
	for _, c := range taxonomy.Builtin() {
		if taxonomy.Within(c.ID, p) {
			return true
		}
	}
	return false
}

// walk visits every leaf of a condition tree.
func walk(c *Cond, fn func(*Cond)) {
	if c == nil {
		return
	}
	for _, k := range c.All {
		walk(k, fn)
	}
	for _, k := range c.Any {
		walk(k, fn)
	}
	walk(c.Not, fn)
	if c.Fact != "" {
		fn(c)
	}
}

// checkValues finds enum values that cannot occur and class names that do not
// exist.
func (l *linter) checkValues(r *Rule) {
	walk(r.Match, func(c *Cond) {
		f, ok := factByName[c.Fact]
		if !ok || c.Value == nil {
			return
		}
		list, isList := c.Value.([]any)
		if !isList {
			list = []any{c.Value}
		}
		for _, x := range list {
			s, ok := x.(string)
			if !ok || strings.HasPrefix(s, "$") {
				continue
			}
			if len(f.Values) > 0 && f.Type != TypeTier && !slices.Contains(f.Values, s) {
				l.out = append(l.out, Finding{Severity: SeverityError, Code: LintEnumImpossible, RuleIDs: []string{r.ID}, Line: c.Line,
					Message: fmt.Sprintf("Rule %s tests %s against %q, which can never occur. The values are: %s.", name(r), c.Fact, s, strings.Join(f.Values, ", "))})
			}
			if f.ClassSet && !knownClassPattern(s) {
				l.out = append(l.out, Finding{Severity: SeverityError, Code: LintUnknownClass, RuleIDs: []string{r.ID}, Line: c.Line,
					Message: fmt.Sprintf("Rule %s names the class %q, which matches no class in the taxonomy and is not a custom class.", name(r), s)})
			}
		}
	})
	for _, o := range r.Obligations {
		for _, c := range o.Classes {
			if !knownClassPattern(c) {
				l.add(SeverityError, LintUnknownClass, r, nil, "Rule %s names the class %q in an obligation, which matches no class in the taxonomy and is not a custom class.", name(r), c)
			}
		}
	}
}

func (l *linter) checkLifecycle(r *Rule, enforcing bool) {
	if !l.now.IsZero() {
		end := r.ValidUntil
		if r.Exception != nil && !r.Exception.EndsAt.IsZero() && (end.IsZero() || r.Exception.EndsAt.Before(end)) {
			end = r.Exception.EndsAt
		}
		if !end.IsZero() && !l.now.Before(end) {
			l.add(SeverityWarning, LintExpired, r, nil, "Rule %s expired on %s and no longer applies. Remove it or renew it with a new approval.", name(r), end.UTC().Format("2 January 2006"))
		}
		if !r.ValidFrom.IsZero() && l.now.Before(r.ValidFrom) {
			l.add(SeverityInfo, LintNotYetValid, r, nil, "Rule %s starts on %s and does not apply yet.", name(r), r.ValidFrom.UTC().Format("2 January 2006"))
		}
	}
	if enforcing && r.effectiveMode() == decision.ModeObserve {
		l.add(SeverityWarning, LintObserveInEnforcing, r, nil, "Rule %s only observes inside a policy that enforces. Its outcome is recorded and never applied, so it protects nothing yet.", name(r))
	}
}

func (l *linter) checkExceptions(r *Rule, byID map[string]*Rule) {
	if r.effectiveTier() != TierException {
		return
	}
	e := r.Exception
	if e == nil || e.ApprovalRef == "" {
		l.add(SeverityError, LintExceptionNoApproval, r, nil, "Exception %s has no approval reference, so it is inert. Record who approved it.", name(r))
	}
	if e == nil || e.EndsAt.IsZero() {
		l.add(SeverityError, LintExceptionNoEnd, r, nil, "Exception %s has no end time, so it is inert. Exceptions are temporary by definition.", name(r))
	}
	if e == nil {
		return
	}
	for _, id := range e.Overrides {
		t, ok := byID[id]
		switch {
		case !ok:
			l.add(SeverityError, LintExceptionNoTarget, r, nil, "Exception %s lifts a rule %q that does not exist.", name(r), id)
		case t.effectiveTier() != TierGuardrail || !t.Exceptable:
			l.add(SeverityError, LintExceptionNotExcept, r, []string{r.ID, id}, "Exception %s tries to lift %s, which is not an exceptable guardrail, so it has no effect on it.", name(r), name(t))
		}
	}
}

func (l *linter) checkRule(cr *crule, rs *ruleShape) {
	r := cr.r
	if !rs.ok {
		l.add(SeverityInfo, LintCouldNotAnalyse, r, nil, "The conditions of rule %s are too branched to analyse; it was not checked for contradictions, shadowing or overlap.", name(r))
		return
	}
	// Contradictions.
	if rs.satisfiable() == triNo {
		unknowable := false
		walk(r.Match, func(c *Cond) {
			if f, ok := factByName[c.Fact]; ok && f.CanBeUnknown {
				unknowable = true
			}
		})
		if r.Effect.Restricting() && cr.applyUnk && unknowable {
			l.add(SeverityWarning, LintOnlyWhenUnknown, r, nil,
				"The conditions of rule %s contradict each other, so it can only apply when one of the facts it tests is unknown. Check the conditions.", name(r))
		} else {
			l.add(SeverityWarning, LintNeverApplies, r, nil,
				"The conditions of rule %s contradict each other, so it can never apply. Check the conditions.", name(r))
		}
		return
	}
	// Allow on restricted data. What only comes in gives nothing away.
	inbound := slices.Equal(rs.valuesOf("action"), []string{string(decision.ActionFileDownload)})
	if r.Effect == EffectAllow && !inbound && r.effectiveTier() != TierGuardrail && cr.mode != decision.ModeObserve && len(cr.obs) == 0 && !rs.excludesRestricted() {
		l.add(SeverityWarning, LintAllowRestricted, r, nil,
			"Rule %s allows without obligations and nothing in it keeps restricted data out: no condition on the tier or classes limits it to less sensitive data. Add a limit or an obligation such as minimising or redacting.", name(r))
	}
	// Inputs the channel cannot supply.
	chans := rs.channelsOf()
	if len(chans) == 0 {
		l.checkOnGateways(cr)
	}
	if len(chans) > 0 {
		for _, ch := range chans {
			var missing []string
			walk(r.Match, func(c *Cond) {
				if Op(c.Op) == OpIsUnknown || Op(c.Op) == OpIsKnown {
					return
				}
				if ChannelCannotSupply(ch, c.Fact) && !slices.Contains(missing, c.Fact) {
					missing = append(missing, c.Fact)
				}
			})
			if len(missing) == 0 {
				continue
			}
			slices.Sort(missing)
			effect := "it never applies there"
			if r.Effect.Restricting() && cr.applyUnk {
				effect = "it always applies there, because the input is unknown"
			}
			l.add(SeverityWarning, LintInputUnavailable, r, nil,
				"Rule %s needs %s, which the %s channel cannot supply, so %s.", name(r), strings.Join(missing, ", "), ch, effect)
		}
	}
}

// checkOnGateways looks at a rule that names no channel the way a gateway will
// see it. A condition that rests on facts that no gateway knows never says no
// there. A restricting rule then applies to everything that its other
// conditions describe, which is how one rule can stop all work.
func (l *linter) checkOnGateways(cr *crule) {
	r := cr.r
	parts := []*Cond{r.Match}
	if r.Match != nil && len(r.Match.All) > 0 {
		parts = r.Match.All
	}
	blind := func(c *Cond) bool {
		return Op(c.Op) != OpIsUnknown && Op(c.Op) != OpIsKnown && !slices.ContainsFunc(gatewayChannels, func(ch string) bool { return !ChannelCannotSupply(ch, c.Fact) })
	}
	for _, part := range parts {
		if part == nil {
			continue
		}
		var facts []string
		walk(part, func(c *Cond) {
			if blind(c) && !slices.Contains(facts, c.Fact) {
				facts = append(facts, c.Fact)
			}
		})
		slices.Sort(facts)
		switch {
		case len(facts) == 0:
		case r.Effect.Restricting() && cr.applyUnk && !reaches(part, false, blind):
			l.add(SeverityWarning, LintInputUnavailable, r, nil,
				"On a gateway, rule %s applies to everything that its other conditions describe: no gateway knows %s, and unknown restricts. Test content.classes where the content was inspected.", name(r), strings.Join(facts, ", "))
		case !r.Effect.Restricting() && !reaches(part, true, blind):
			l.add(SeverityWarning, LintInputUnavailable, r, nil,
				"Rule %s never applies on a gateway, because no gateway knows %s.", name(r), strings.Join(facts, ", "))
		}
	}
}

// reaches reports whether a condition can come out as want when every blind
// fact stays unknown and every other one can be anything.
func reaches(c *Cond, want bool, blind func(*Cond) bool) bool {
	each := func(cs []*Cond) (all, some bool) {
		all = true
		for _, x := range cs {
			if reaches(x, want, blind) {
				some = true
			} else {
				all = false
			}
		}
		return all, some
	}
	switch {
	case c == nil:
		return true
	case len(c.All) > 0:
		all, some := each(c.All)
		return want && all || !want && some
	case len(c.Any) > 0:
		all, some := each(c.Any)
		return want && some || !want && all
	case c.Not != nil:
		return reaches(c.Not, !want, blind)
	}
	return !blind(c)
}

// covers reports whether rule a's validity window contains rule b's.
func covers(a, b *crule) bool {
	if !a.r.ValidFrom.IsZero() && (b.r.ValidFrom.IsZero() || b.r.ValidFrom.Before(a.r.ValidFrom)) {
		return false
	}
	if a.hasEnd && (!b.hasEnd || b.validEnd.After(a.validEnd)) {
		return false
	}
	return true
}

func overlapWindows(a, b *crule) bool {
	if a.hasEnd && !b.r.ValidFrom.IsZero() && !b.r.ValidFrom.Before(a.validEnd) {
		return false
	}
	if b.hasEnd && !a.r.ValidFrom.IsZero() && !a.r.ValidFrom.Before(b.validEnd) {
		return false
	}
	return true
}

// outranks reports whether, whenever both apply, a decides and b does not.
// Equal rules never outrank each other.
func outranks(a, b *crule) bool {
	if a.tier == TierException && (a.r.Exception == nil || a.r.Exception.ApprovalRef == "" || a.r.Exception.EndsAt.IsZero()) {
		return false // an exception without approval or end time is inert
	}
	if a.tierRank != b.tierRank {
		if a.tierRank < b.tierRank {
			// A guardrail that only adds obligations does not decide.
			return a.tier != TierGuardrail || a.effect.Restricting()
		}
		return false
	}
	if a.tier == TierGuardrail || a.tier == TierException {
		return a.tier == TierGuardrail && a.effect.Restricting() && b.effect.Restricting() &&
			a.effect.Outcome().Restrictiveness() > b.effect.Outcome().Restrictiveness()
	}
	if a.spec != b.spec {
		return a.spec > b.spec
	}
	return a.effect.Outcome().Restrictiveness() > b.effect.Outcome().Restrictiveness()
}

func (l *linter) pairwise(shapes map[string]*ruleShape) {
	rules := l.p.rules
	if len(rules) > maxPairwiseRules {
		l.add(SeverityInfo, LintCouldNotAnalyse, nil, nil, "This policy has %d rules; shadowing and overlap were not analysed above %d.", len(rules), maxPairwiseRules)
		return
	}
	shadowed := map[string]bool{}
	for _, b := range rules {
		sb := shapes[b.r.ID]
		if b.mode != decision.ModeEnforce || !sb.ok || sb.satisfiable() == triNo {
			continue
		}
		// B applies only when true, so a proof that A is true whenever B is true suffices.
		if b.effect.Restricting() && b.applyUnk {
			continue
		}
		for _, a := range rules {
			if a == b || a.mode != decision.ModeEnforce {
				continue
			}
			if a.r.Exceptable || a.tier == TierException && b.tier == TierException {
				continue // an exception may lift the guardrail; exceptions do not rank among themselves
			}
			if !outranks(a, b) || !covers(a, b) {
				continue
			}
			if !a.effect.Restricting() && len(b.obs) > 0 {
				continue // b still contributes its obligations
			}
			if a.effect == EffectAllow && b.effect == EffectAllow && a.tier == b.tier && len(b.obs) > 0 {
				continue
			}
			if shapes[a.r.ID].impliedBy(sb) {
				l.add(SeverityWarning, LintShadowed, b.r, []string{b.r.ID, a.r.ID},
					"Rule %s can never decide anything: whenever it applies, rule %s also applies and takes precedence over it. Remove it or change its conditions.", name(b.r), name(a.r))
				shadowed[b.r.ID] = true
				break
			}
		}
	}
	for i, a := range rules {
		for _, b := range rules[i+1:] {
			if a.tier != b.tier || (a.tier != TierStandard && a.tier != TierDefault) || a.spec != b.spec {
				continue
			}
			if a.mode != decision.ModeEnforce || b.mode != decision.ModeEnforce || a.effect == b.effect || !overlapWindows(a, b) {
				continue
			}
			if shadowed[a.r.ID] || shadowed[b.r.ID] {
				continue
			}
			winner, loser := a, b
			if b.effect.Outcome().Restrictiveness() > a.effect.Outcome().Restrictiveness() {
				winner, loser = b, a
			}
			switch jointly(shapes[a.r.ID], shapes[b.r.ID]) {
			case triYes:
				l.add(SeverityWarning, LintOverlap, winner.r, []string{winner.r.ID, loser.r.ID},
					"Rules %s and %s can apply to the same request, constrain the same number of facts (%d) and disagree. The more restrictive one wins: %s (%s) over %s (%s).",
					name(a.r), name(b.r), a.spec, name(winner.r), winner.effect, name(loser.r), loser.effect)
			case triMaybe:
				l.add(SeverityInfo, LintCouldNotAnalyse, nil, []string{a.r.ID, b.r.ID},
					"Could not analyse whether rules %s and %s can apply to the same request. They constrain the same number of facts and have different effects, so if they do overlap the more restrictive wins.", name(a.r), name(b.r))
			}
		}
	}
}
