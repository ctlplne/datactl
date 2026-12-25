package policy

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/decision"
)

// maxDetailedReasons bounds how many reasons carry their fact tests; further
// contributing rules are still named, without the tests.
const maxDetailedReasons = 8

// applied is a rule that applies to the request, with the truth of its match.
type applied struct {
	r     *crule
	truth Truth
}

// result is the winning level's verdict before it becomes a Decision.
type result struct {
	outcome  decision.Outcome
	winner   *applied
	level    string // "guardrail", "exception", "standard", "default" or "implicit"
	contrib  []*applied
	excepted []*applied // exceptable guardrails an exception lifted
}

// active reports whether the rule's validity window covers now. A request
// without a time cannot show a window to be open: a restricting rule then
// ignores its window and applies, an allowing rule does not apply.
func (cr *crule) active(now time.Time) bool {
	if cr.tier == TierException {
		e := cr.r.Exception
		if e == nil || e.ApprovalRef == "" || e.EndsAt.IsZero() {
			return false // an exception without approval and end is inert
		}
	}
	if now.IsZero() {
		return cr.effect.Restricting() && cr.tier != TierException
	}
	if cr.tier == TierException && !now.Before(cr.r.Exception.EndsAt) {
		return false
	}
	if !cr.r.ValidFrom.IsZero() && now.Before(cr.r.ValidFrom) {
		return false
	}
	if !cr.r.ValidUntil.IsZero() && !now.Before(cr.r.ValidUntil) {
		return false
	}
	return true
}

// Evaluate decides the request. The result has no ID, request digest or
// evidence: the caller fills those. It is a pure function of the policy and
// the request; the only time it uses is req.Context.Time.
func (p *Policy) Evaluate(req *decision.Request) decision.Decision {
	var fs FactSet
	fs.fill(req, p.loc, p.used)
	return p.evaluate(req, &fs)
}

func (p *Policy) evaluate(req *decision.Request, fs *FactSet) decision.Decision {
	now := req.Context.Time
	var guard, exc, std, def []applied
	var guardAllow []applied
	var observed []decision.Observed
	var coach []applied

	for _, cr := range p.rules {
		if !cr.active(now) {
			continue
		}
		t := True
		if cr.match != nil {
			t = cr.match.eval(&fs.vals)
		}
		if t == False || (t == Unknown && (!cr.effect.Restricting() || !cr.applyUnk)) {
			continue
		}
		a := applied{cr, t}
		if cr.mode != decision.ModeEnforce {
			outcome := cr.effect.Outcome()
			if cr.effect == EffectAllow && len(cr.obs) > 0 {
				outcome = decision.AllowWithObligations
			}
			observed = append(observed, decision.Observed{RuleID: cr.r.ID, Mode: cr.mode, Outcome: outcome, Code: ruleCode(&a)})
			if cr.mode == decision.ModeCoach && cr.effect.Restricting() {
				coach = append(coach, a)
			}
			continue
		}
		switch cr.tier {
		case TierGuardrail:
			if cr.effect.Restricting() {
				guard = append(guard, a)
			} else {
				guardAllow = append(guardAllow, a)
			}
		case TierException:
			if t == True {
				exc = append(exc, a)
			}
		case TierStandard:
			std = append(std, a)
		default:
			def = append(def, a)
		}
	}

	res := p.resolve(guard, guardAllow, exc, std, def)
	return p.assemble(req, fs, res, observed, coach)
}

func ruleCode(a *applied) string {
	if a.r.effect.Restricting() && a.truth == Unknown {
		return decision.CodeUnknownFact
	}
	return ownCode(a.r)
}

func ownCode(cr *crule) string {
	if cr.r.Code != "" {
		return cr.r.Code
	}
	switch {
	case cr.tier == TierException:
		return decision.CodeException
	case cr.effect == EffectAllow:
		return decision.CodeAllowedByRule
	case cr.tier == TierGuardrail:
		return decision.CodeGuardrail
	case cr.effect == EffectRequireJustification:
		return decision.CodeJustificationRequired
	case cr.effect == EffectHold:
		return decision.CodeApprovalRequired
	}
	return decision.CodeRuleDenied
}

// better orders restricting rules: more restrictive, then more specific, then
// by ID so that the choice never depends on rule order.
func better(a, b *applied) bool {
	ra, rb := a.r.effect.Outcome().Restrictiveness(), b.r.effect.Outcome().Restrictiveness()
	if ra != rb {
		return ra > rb
	}
	if a.truth != b.truth { // a rule that is plainly true explains the outcome better than one that is merely unsure
		return a.truth > b.truth
	}
	if a.r.spec != b.r.spec {
		return a.r.spec > b.r.spec
	}
	return a.r.r.ID < b.r.r.ID
}

func (p *Policy) resolve(guard, guardAllow, exc, std, def []applied) result {
	mandatory := make([]*applied, len(guardAllow))
	for i := range guardAllow {
		mandatory[i] = &guardAllow[i]
	}
	// An exception that names the guardrails it lifts takes part only when it
	// lifts one that applies; otherwise it has nothing to be an exception to.
	if len(exc) > 0 {
		exc = slices.DeleteFunc(slices.Clone(exc), func(e applied) bool {
			if len(e.r.overrides) == 0 {
				return false
			}
			return !slices.ContainsFunc(guard, func(g applied) bool { return g.r.r.Exceptable && e.r.overrides[g.r.r.ID] })
		})
	}
	// 1. Guardrails.
	if len(guard) > 0 {
		var live, lifted []applied
		for _, g := range guard {
			if g.r.r.Exceptable && liftedBy(g.r.r.ID, exc) {
				lifted = append(lifted, g)
			} else {
				live = append(live, g)
			}
		}
		if len(live) > 0 {
			w := &live[0]
			for i := range live[1:] {
				if better(&live[i+1], w) {
					w = &live[i+1]
				}
			}
			r := result{outcome: w.r.effect.Outcome(), winner: w, level: "guardrail"}
			for i := range live {
				if &live[i] != w {
					r.contrib = append(r.contrib, &live[i])
				}
			}
			return r
		}
		// Every applicable guardrail was lifted by an active approved exception.
		r := p.pickAllow(exc, "exception", mandatory)
		for i := range lifted {
			r.excepted = append(r.excepted, &lifted[i])
		}
		return r
	}
	// 2. Exceptions.
	if len(exc) > 0 {
		return p.pickAllow(exc, "exception", mandatory)
	}
	// 3 and 4. Standard rules, then defaults.
	for _, lv := range []struct {
		rules []applied
		name  string
	}{{std, "standard"}, {def, "default"}} {
		if len(lv.rules) == 0 {
			continue
		}
		top := 0
		for _, a := range lv.rules {
			top = max(top, a.r.spec)
		}
		var win *applied
		for i := range lv.rules {
			a := &lv.rules[i]
			if a.r.spec != top {
				continue
			}
			if win == nil || better(a, win) {
				win = a
			}
		}
		if win.r.effect.Restricting() {
			return result{outcome: win.r.effect.Outcome(), winner: win, level: lv.name}
		}
		return p.pickAllow(lv.rules, lv.name, mandatory)
	}
	return result{outcome: decision.Deny, level: "implicit"}
}

func liftedBy(guardrail string, exc []applied) bool {
	for _, e := range exc {
		if e.r.overrides[guardrail] {
			return true
		}
	}
	return false
}

// pickAllow builds an allow verdict from the level's applicable rules. The
// most specific allowing rule is the winner; every applicable allowing rule
// at the level and every mandatory guardrail contributes obligations.
func (p *Policy) pickAllow(rules []applied, level string, mandatory []*applied) result {
	var win *applied
	r := result{level: level}
	for i := range rules {
		a := &rules[i]
		if a.r.effect.Restricting() {
			continue
		}
		if win == nil || a.r.spec > win.r.spec || (a.r.spec == win.r.spec && a.r.r.ID < win.r.r.ID) {
			win = a
		}
	}
	for i := range rules {
		if a := &rules[i]; a != win && !a.r.effect.Restricting() {
			r.contrib = append(r.contrib, a)
		}
	}
	r.contrib = append(r.contrib, mandatory...)
	r.winner = win
	r.outcome = decision.Allow
	return r
}

func (p *Policy) assemble(req *decision.Request, fs *FactSet, res result, observed []decision.Observed, coach []applied) decision.Decision {
	d := decision.Decision{
		Schema:    decision.Schema,
		RequestID: req.ID,
		Mode:      decision.ModeEnforce,
		Policy:    decision.PolicyRef{Set: p.doc.ID, Revision: p.doc.Revision, Digest: p.digest},
		Observed:  observed,
		DecidedAt: req.Context.Time,
	}
	sortObserved(d.Observed)
	d.Outcome = res.outcome
	end := time.Time{}
	note := func(a *applied) {
		if a.r.hasEnd && (end.IsZero() || a.r.validEnd.Before(end)) {
			end = a.r.validEnd
		}
	}
	var reasons []decision.Reason
	if res.winner == nil {
		reasons = append(reasons, decision.Reason{
			Code:    decision.CodeNoMatchingRule,
			Message: "No rule in this policy allows the operation, so it is refused.",
		})
	} else {
		reasons = append(reasons, p.reason(res.winner, fs))
		if res.winner.truth == Unknown {
			// Keep the rule's own code visible: clients that branch on it still see it.
			reasons = append(reasons, decision.Reason{Code: ownCode(res.winner.r), RuleID: res.winner.r.r.ID, Tier: string(res.winner.r.tier),
				Message: "This is the code the rule carries when its conditions are plainly met."})
		}
		note(res.winner)
		if res.outcome.Restrictiveness() > 0 {
			d.Alternative = res.winner.r.r.Alternative
		}
	}
	if res.winner != nil && res.outcome == decision.Allow {
		var all []decision.Obligation
		all = append(all, res.winner.r.obs...)
		for _, c := range res.contrib {
			all = append(all, c.r.obs...)
			if len(c.r.obs) > 0 {
				if len(reasons) < maxDetailedReasons {
					reasons = append(reasons, p.reason(c, fs))
				} else {
					reasons = append(reasons, decision.Reason{Code: ruleCode(c), RuleID: c.r.r.ID, Tier: string(c.r.tier), Message: c.r.sentence})
				}
			}
			note(c)
		}
		obs, empty := combineObligations(all)
		for _, c := range coach {
			obs = append(obs, coachObligation(&c))
		}
		switch {
		case empty:
			d.Outcome = decision.Deny
			reasons = append([]decision.Reason{{
				Code:    decision.CodeRuleDenied,
				RuleID:  res.winner.r.r.ID,
				Message: "The obligations of the applicable rules leave no field that may be released, so the operation is refused.",
			}}, reasons...)
		case len(obs) > 0:
			d.Outcome = decision.AllowWithObligations
			d.Obligations = obs
		}
	} else if res.winner != nil {
		for _, c := range res.contrib {
			reasons = append(reasons, p.reason(c, fs))
			note(c)
		}
	}
	for _, x := range res.excepted {
		reasons = append(reasons, decision.Reason{
			Code: decision.CodeException, RuleID: x.r.r.ID, Tier: string(x.r.tier),
			Message: fmt.Sprintf("Guardrail %q applied but an approved exception lifts it.", x.r.r.ID),
		})
	}
	sortReasons(reasons)
	d.Reasons = reasons
	if !d.DecidedAt.IsZero() {
		d.ExpiresAt = d.DecidedAt.Add(p.ttl)
		if !end.IsZero() && end.Before(d.ExpiresAt) {
			d.ExpiresAt = end
		}
	}
	p.applyDeployment(&d, res)
	return d
}

// sortReasons keeps the primary reason first and orders the rest by rule ID,
// so that the reasons never depend on the order of the rules.
func sortReasons(rs []decision.Reason) {
	if len(rs) < 3 {
		return
	}
	rest := rs[1:]
	sort.SliceStable(rest, func(i, j int) bool { return rest[i].RuleID < rest[j].RuleID })
}

func sortObserved(o []decision.Observed) {
	sort.SliceStable(o, func(i, j int) bool { return o[i].RuleID < o[j].RuleID })
}

func coachObligation(a *applied) decision.Obligation {
	msg := a.r.r.Reason
	if msg == "" {
		msg = a.r.sentence
	}
	return decision.Obligation{Type: "coach", Params: map[string]string{"rule_id": a.r.r.ID, "message": msg}}
}

func (p *Policy) reason(a *applied, fs *FactSet) decision.Reason {
	cr := a.r
	rs := decision.Reason{Code: ruleCode(a), RuleID: cr.r.ID, Tier: string(cr.tier)}
	msg := cr.r.Reason
	if msg == "" {
		msg = cr.sentence
	}
	if a.truth == Unknown {
		msg = strings.TrimSuffix(msg, ".") + ", and it applies here because a fact it tests is unknown."
	}
	rs.Message = msg
	if cr.match != nil {
		rs.Tests = make([]decision.FactTest, 0, cr.leaves)
		cr.match.trace(&fs.vals, &rs.Tests)
	}
	return rs
}

func (p *Policy) applyDeployment(d *decision.Decision, res result) {
	switch p.deploy {
	case decision.ModeObserve:
		id, code := "implicit_deny", decision.CodeNoMatchingRule
		if res.winner != nil {
			id, code = res.winner.r.r.ID, d.Reasons[0].Code
		}
		d.Observed = append(d.Observed, decision.Observed{RuleID: id, Mode: decision.ModeObserve, Outcome: d.Outcome, Code: code})
		sortObserved(d.Observed)
		d.Outcome, d.Mode, d.Obligations, d.Alternative = decision.Allow, decision.ModeObserve, nil, ""
		d.Reasons = []decision.Reason{{
			Code:    decision.CodeObserved,
			Message: "This deployment records outcomes without enforcing them. The outcome the policy would have enforced is listed as observed.",
		}}
	case decision.ModeCoach:
		d.Mode = decision.ModeCoach
		if d.Outcome.Permits() {
			return
		}
		id, code := "implicit_deny", decision.CodeNoMatchingRule
		msg := d.Reasons[0].Message
		if res.winner != nil {
			id, code = res.winner.r.r.ID, d.Reasons[0].Code
		}
		d.Observed = append(d.Observed, decision.Observed{RuleID: id, Mode: decision.ModeCoach, Outcome: d.Outcome, Code: code})
		sortObserved(d.Observed)
		d.Obligations = append(d.Obligations, decision.Obligation{Type: "coach", Params: map[string]string{"rule_id": id, "message": msg}})
		d.Outcome = decision.AllowWithObligations
	}
}

// combineObligations merges obligations to the strictest result: allowed-field
// lists intersect, redaction and tokenization sets unite and the stricter
// strategy wins for a class named twice. empty is true when the field
// allowlists leave nothing that may be released.
func combineObligations(in []decision.Obligation) (out []decision.Obligation, empty bool) {
	if len(in) == 0 {
		return nil, false
	}
	var fields []string
	haveMin := false
	redact := map[string]string{} // class pattern -> strictest strategy
	tokenize := map[string]struct{}{}
	tokParams := map[string]string{}
	localOnly := false
	seen := map[string]decision.Obligation{}
	for _, o := range in {
		switch o.Type {
		case "minimize":
			if !haveMin {
				fields, haveMin = slices.Clone(o.AllowFields), true
			} else {
				fields = slices.DeleteFunc(fields, func(f string) bool { return !slices.Contains(o.AllowFields, f) })
			}
		case "redact":
			for _, c := range o.Classes {
				if prev, ok := redact[c]; !ok || strategyRank[o.Strategy] > strategyRank[prev] {
					redact[c] = o.Strategy
				}
			}
		case "tokenize":
			for _, c := range o.Classes {
				tokenize[c] = struct{}{}
			}
			for k, v := range o.Params {
				if v > tokParams[k] {
					tokParams[k] = v
				}
			}
		case "local_only":
			localOnly = true
		default:
			seen[fmt.Sprintf("%s|%s|%v", o.Type, o.Strategy, sortedParams(o.Params))] = o
		}
	}
	if haveMin {
		if len(fields) == 0 {
			return nil, true
		}
		fields = sortedUnique(fields)
		out = append(out, decision.Obligation{Type: "minimize", AllowFields: fields})
	}
	byStrategy := map[string][]string{}
	for c, s := range redact {
		byStrategy[s] = append(byStrategy[s], c)
	}
	for s, cs := range byStrategy {
		slices.Sort(cs)
		out = append(out, decision.Obligation{Type: "redact", Classes: cs, Strategy: s})
	}
	if len(tokenize) > 0 {
		cs := make([]string, 0, len(tokenize))
		for c := range tokenize {
			cs = append(cs, c)
		}
		slices.Sort(cs)
		t := decision.Obligation{Type: "tokenize", Classes: cs}
		if len(tokParams) > 0 {
			t.Params = tokParams
		}
		out = append(out, t)
	}
	if localOnly {
		out = append(out, decision.Obligation{Type: "local_only"})
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		out = append(out, seen[k])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Strategy < out[j].Strategy
	})
	return out, false
}

func sortedParams(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + m[k] + ";")
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Bundles that are stale, expired or missing

// Freshness describes the signed bundle a policy came in, as the enforcement
// point knows it.
type Freshness struct {
	Sequence  int64
	FetchedAt time.Time // when the enforcement point last confirmed the bundle was current
	NotBefore time.Time // validity window of the bundle; zero means open
	NotAfter  time.Time
}

// EvaluateBundle evaluates under the bundle's freshness. An expired or stale
// bundle fails as the policy declared and never relaxes enforcement: even in
// public_only mode a request is permitted only when the normal evaluation
// permits it and the content is proven public.
func (p *Policy) EvaluateBundle(req *decision.Request, fr Freshness) decision.Decision {
	now := req.Context.Time
	mode, why, code := FailMode(""), "", decision.CodePolicyStale
	switch {
	case !fr.NotAfter.IsZero() && (now.IsZero() || !now.Before(fr.NotAfter)):
		mode, why = p.onExpiry, "The policy bundle has expired."
	case !fr.NotBefore.IsZero() && (now.IsZero() || now.Before(fr.NotBefore)):
		mode, why = p.onExpiry, "The policy bundle is not yet valid."
	case p.maxAge > 0 && (now.IsZero() || fr.FetchedAt.IsZero() || now.Sub(fr.FetchedAt) > p.maxAge):
		mode, why = p.onStale, "The policy bundle has not been confirmed current within its staleness limit."
	}
	var d decision.Decision
	if mode == "" {
		d = p.Evaluate(req)
		d.Policy.Sequence = fr.Sequence
		return d
	}
	d = p.Evaluate(req)
	d.Policy.Sequence = fr.Sequence
	if mode == FailPublicOnly && d.Outcome.Permits() && d.Mode == decision.ModeEnforce && provenPublic(req, p.loc) {
		d.Reasons = append(d.Reasons, decision.Reason{Code: code, Message: why + " Only content proven public is permitted until it is refreshed."})
		return d
	}
	if d.Mode != decision.ModeEnforce { // observing deployments keep observing
		d.Reasons = append(d.Reasons, decision.Reason{Code: code, Message: why})
		return d
	}
	d.Outcome, d.Obligations, d.Alternative = decision.Deny, nil, ""
	d.Reasons = []decision.Reason{{Code: code, Message: why + " Requests are refused until it is refreshed."}}
	return d
}

// NoPolicy decides when an enforcement point holds no bundle at all. It
// refuses, except that fail mode public_only permits content proven public.
func NoPolicy(req *decision.Request, mode FailMode, set string) decision.Decision {
	d := decision.Decision{
		Schema: decision.Schema, RequestID: req.ID, Mode: decision.ModeEnforce, Outcome: decision.Deny,
		Policy: decision.PolicyRef{Set: set}, DecidedAt: req.Context.Time,
		Reasons: []decision.Reason{{Code: decision.CodePolicyMissing, Message: "No policy bundle is available, so the operation is refused."}},
	}
	if mode == FailPublicOnly && provenPublic(req, time.UTC) {
		d.Outcome = decision.Allow
		d.Reasons = []decision.Reason{{Code: decision.CodePolicyMissing, Message: "No policy bundle is available; only content proven public is permitted."}}
	}
	return d
}

func provenPublic(req *decision.Request, loc *time.Location) bool {
	var fs FactSet
	fs.fill(req, loc, 1<<uint(factByName["content.max_tier"].index)|1<<uint(factByName["resource.tier"].index))
	ct := fs.vals[factByName["content.max_tier"].index]
	if !ct.Known || ct.Partial || ct.N != 0 {
		return false
	}
	if len(req.Resources) > 0 {
		rt := fs.vals[factByName["resource.tier"].index]
		return rt.Known && !rt.Partial && rt.N == 0
	}
	return true
}
