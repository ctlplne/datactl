package policy

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

// Severity ranks a finding.
type Severity string

// Severities.
const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityInfo    Severity = "info"
)

// Finding is one problem found in a policy, by Compile or Lint.
type Finding struct {
	Severity Severity `json:"severity"`
	Code     string   `json:"code"` // stable; clients may branch on it
	RuleIDs  []string `json:"rule_ids,omitempty"`
	Message  string   `json:"message"`
	Line     int      `json:"line,omitempty"`
}

func (f Finding) String() string {
	loc := ""
	if f.Line > 0 {
		loc = fmt.Sprintf("line %d: ", f.Line)
	}
	return fmt.Sprintf("%s%s [%s]: %s", loc, f.Severity, f.Code, f.Message)
}

// CompileError reports why a document cannot be compiled.
type CompileError struct{ Findings []Finding }

func (e *CompileError) Error() string {
	parts := make([]string, 0, len(e.Findings))
	for _, f := range e.Findings {
		parts = append(parts, f.String())
	}
	return strings.Join(parts, "; ")
}

// Truth is a three-valued truth value. The numeric order is the order of
// Kleene logic: and is min, or is max, not is 2-t.
type Truth uint8

// Truth values.
const (
	False Truth = iota
	Unknown
	True
)

func (t Truth) String() string {
	switch t {
	case True:
		return "true"
	case False:
		return "false"
	}
	return "unknown"
}

type leaf struct {
	exp    string // rendered expectation, computed once
	f      *Fact
	op     Op
	strs   []string
	strSet map[string]struct{}
	nums   []float64
	b      bool
}

type nodeKind uint8

const (
	nLeaf nodeKind = iota
	nAll
	nAny
	nNot
)

type node struct {
	kind nodeKind
	kids []*node
	lf   *leaf
	line int
}

type crule struct {
	r         *Rule
	tier      Tier
	tierRank  int
	mode      decision.Mode
	effect    Effect
	match     *node
	spec      int
	specMask  uint64
	used      uint64
	applyUnk  bool
	overrides map[string]bool
	obs       []decision.Obligation
	sentence  string // RenderRule, computed once
	leaves    int    // number of tests in the match tree
	windowed  bool
	validEnd  time.Time // earliest end of the rule's authority: valid_until or exception end
	hasEnd    bool
}

var tierRankOf = map[Tier]int{TierGuardrail: 0, TierException: 1, TierStandard: 2, TierDefault: 3}

// Policy is a compiled, immutable document. It is safe for concurrent use.
type Policy struct {
	doc      *Document
	loc      *time.Location
	rules    []*crule
	byID     map[string]*crule
	used     uint64
	digest   string
	ttl      time.Duration
	deploy   decision.Mode
	maxAge   time.Duration
	onStale  FailMode
	onExpiry FailMode
}

// Document returns the source document.
func (p *Policy) Document() *Document { return p.doc }

// Digest returns the content digest, empty unless Compile was given a hash.
func (p *Policy) Digest() string { return p.digest }

// CompileOptions configure Compile.
type CompileOptions struct {
	// Sum hashes canonical bytes. Without it the policy digest is empty.
	Sum func([]byte) [32]byte
}

// Compile checks a document against the fact schema and prepares it for
// evaluation. It rejects what cannot be evaluated: unknown facts, operators
// that do not suit a fact, malformed values, undefined sets and duplicate rule
// IDs. Questions of quality are left to Lint.
func Compile(d *Document, o CompileOptions) (*Policy, error) {
	p, fs := compileDocument(d)
	if hasError(fs) {
		return nil, &CompileError{Findings: onlyErrors(fs)}
	}
	if o.Sum != nil {
		dg, err := d.Digest(o.Sum)
		if err != nil {
			return nil, err
		}
		p.digest = dg
	}
	return p, nil
}

func hasError(fs []Finding) bool {
	return slices.ContainsFunc(fs, func(f Finding) bool { return f.Severity == SeverityError })
}

func onlyErrors(fs []Finding) []Finding {
	return slices.DeleteFunc(slices.Clone(fs), func(f Finding) bool { return f.Severity != SeverityError })
}

var ruleIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

func compileDocument(d *Document) (*Policy, []Finding) {
	var fs []Finding
	p := &Policy{doc: d, byID: map[string]*crule{}, deploy: d.Mode, ttl: d.TTL, maxAge: d.MaxAge, onStale: orFail(d.OnStale), onExpiry: orFail(d.OnExpiry)}
	if p.deploy == "" {
		p.deploy = decision.ModeEnforce
	}
	if p.ttl == 0 {
		p.ttl = defaultTTL
	}
	p.loc = time.UTC
	if d.TimeZone != "" && d.TimeZone != "UTC" {
		loc, err := time.LoadLocation(d.TimeZone)
		if err != nil {
			fs = append(fs, Finding{Severity: SeverityError, Code: "bad_timezone", Message: fmt.Sprintf("time zone %q is not a known IANA zone", d.TimeZone)})
		} else {
			p.loc = loc
		}
	}
	seen := map[string]int{}
	for i := range d.Rules {
		r := &d.Rules[i]
		if r.ID != "" {
			if !ruleIDPattern.MatchString(r.ID) {
				fs = append(fs, ruleErr(r, "bad_rule_id", "rule id %q must be lower-case letters, digits, dots, dashes and underscores, at most 64 characters", r.ID))
			}
			if prev, dup := seen[r.ID]; dup {
				fs = append(fs, ruleErr(r, "duplicate_rule_id", "rule id %q is used by rules on lines %d and %d", r.ID, d.Rules[prev].Line, r.Line))
				continue
			}
			seen[r.ID] = i
		}
		cr, rfs := compileRule(d, r)
		fs = append(fs, rfs...)
		if cr != nil {
			p.rules = append(p.rules, cr)
			p.byID[r.ID] = cr
			p.used |= cr.used
		}
	}
	slices.SortFunc(p.rules, func(a, b *crule) int {
		if a.tierRank != b.tierRank {
			return a.tierRank - b.tierRank
		}
		return strings.Compare(a.r.ID, b.r.ID)
	})
	return p, fs
}

func ruleErr(r *Rule, code, format string, args ...any) Finding {
	return Finding{Severity: SeverityError, Code: code, RuleIDs: []string{r.ID}, Message: fmt.Sprintf(format, args...), Line: r.Line}
}

var obligationTypes = []string{"minimize", "redact", "tokenize", "local_only", "notify", "coach", "log_reason"}

func compileRule(d *Document, r *Rule) (*crule, []Finding) {
	var fs []Finding
	cr := &crule{r: r, tier: r.effectiveTier(), mode: r.effectiveMode(), effect: r.Effect, applyUnk: r.effectiveOnUnknown() == UnknownApply}
	cr.tierRank = tierRankOf[cr.tier]
	if r.Effect == "" {
		fs = append(fs, ruleErr(r, "missing_effect", "rule %q has no effect", r.ID))
	}
	if cr.tier == TierException && r.Effect != EffectAllow {
		fs = append(fs, ruleErr(r, "exception_not_allow", "exception rule %q must allow: an exception lifts a restriction and never adds one", r.ID))
	}
	if r.Effect == EffectAllow && cr.applyUnk {
		fs = append(fs, ruleErr(r, "allow_applies_on_unknown", "allow rule %q cannot apply when a fact is unknown", r.ID))
	}
	if cr.tier == TierGuardrail && r.Effect.Restricting() && !cr.applyUnk {
		fs = append(fs, ruleErr(r, "guardrail_skips_unknown", "guardrail %q cannot skip unknown facts: guardrails always apply when unsure", r.ID))
	}
	if r.Exceptable && (cr.tier != TierGuardrail || !r.Effect.Restricting()) {
		fs = append(fs, ruleErr(r, "exceptable_misplaced", "only a restricting guardrail can be marked exceptable"))
	}
	if r.Exception != nil && cr.tier != TierException {
		fs = append(fs, ruleErr(r, "exception_metadata_misplaced", "exception details belong on rules of the exception tier"))
	}
	if r.Code != "" && !slices.Contains(decision.Codes(), r.Code) {
		fs = append(fs, ruleErr(r, "unknown_reason_code", "reason code %q is not one of the stable codes", r.Code))
	}
	if !r.ValidFrom.IsZero() && !r.ValidUntil.IsZero() && !r.ValidUntil.After(r.ValidFrom) {
		fs = append(fs, ruleErr(r, "bad_window", "valid_until must be after valid_from"))
	}
	cr.windowed = !r.ValidFrom.IsZero() || !r.ValidUntil.IsZero()
	if !r.ValidUntil.IsZero() {
		cr.validEnd, cr.hasEnd = r.ValidUntil, true
	}
	if e := r.Exception; e != nil {
		cr.overrides = map[string]bool{}
		for _, o := range e.Overrides {
			cr.overrides[o] = true
		}
		if !e.EndsAt.IsZero() && (!cr.hasEnd || e.EndsAt.Before(cr.validEnd)) {
			cr.validEnd, cr.hasEnd = e.EndsAt, true
		}
	}
	cr.sentence = RenderRule(r)
	obs, ofs := compileObligations(r)
	fs = append(fs, ofs...)
	cr.obs = obs
	if r.Match != nil {
		n, lfs := compileCond(d, r, r.Match)
		fs = append(fs, lfs...)
		cr.match = n
		if n != nil {
			cr.used = usedMask(n)
			cr.leaves = countLeaves(n)
			cr.specMask = spine(n)
			cr.spec = popcount(cr.specMask)
		}
	}
	if hasError(fs) {
		return nil, fs
	}
	return cr, fs
}

func popcount(m uint64) int {
	n := 0
	for ; m != 0; m &= m - 1 {
		n++
	}
	return n
}

func countLeaves(n *node) int {
	if n.lf != nil {
		return 1
	}
	c := 0
	for _, k := range n.kids {
		c += countLeaves(k)
	}
	return c
}

func usedMask(n *node) uint64 {
	if n.lf != nil {
		return 1 << uint(n.lf.f.index)
	}
	var m uint64
	for _, k := range n.kids {
		m |= usedMask(k)
	}
	return m
}

// spine returns the facts a node constrains conjunctively: every fact that
// must hold a particular kind of value for the node to be true. An any node
// constrains what all its branches constrain; a negation constrains only a
// single test.
func spine(n *node) uint64 {
	switch n.kind {
	case nLeaf:
		return 1 << uint(n.lf.f.index)
	case nAll:
		var m uint64
		for _, k := range n.kids {
			m |= spine(k)
		}
		return m
	case nAny:
		m := ^uint64(0)
		for _, k := range n.kids {
			m &= spine(k)
		}
		return m
	case nNot:
		if n.kids[0].kind == nLeaf {
			return spine(n.kids[0])
		}
	}
	return 0
}

func compileObligations(r *Rule) ([]decision.Obligation, []Finding) {
	var fs []Finding
	if len(r.Obligations) > 0 && r.Effect != EffectAllow {
		fs = append(fs, ruleErr(r, "obligations_on_restriction", "only an allow rule carries obligations"))
	}
	out := make([]decision.Obligation, 0, len(r.Obligations))
	for _, o := range r.Obligations {
		if !slices.Contains(obligationTypes, o.Type) {
			fs = append(fs, ruleErr(r, "unknown_obligation", "obligation type %q is not one of %s", o.Type, strings.Join(obligationTypes, ", ")))
			continue
		}
		n := decision.Obligation{Type: o.Type, Strategy: o.Strategy, Params: o.Params}
		if o.AllowFields != nil {
			n.AllowFields = sortedUnique(o.AllowFields)
		}
		if len(o.Classes) > 0 {
			n.Classes = sortedUnique(o.Classes)
		}
		switch o.Type {
		case "minimize":
			if o.AllowFields == nil {
				fs = append(fs, ruleErr(r, "minimize_without_fields", "a minimize obligation lists allow_fields"))
			}
		case "redact", "tokenize":
			if len(o.Classes) == 0 {
				fs = append(fs, ruleErr(r, "transform_without_classes", "a %s obligation lists the classes it applies to", o.Type))
			}
			if o.Type == "redact" {
				if n.Strategy == "" {
					n.Strategy = "remove"
				}
				if _, ok := strategyRank[n.Strategy]; !ok {
					fs = append(fs, ruleErr(r, "unknown_strategy", "redact strategy %q must be remove, mask or label", n.Strategy))
				}
			}
		}
		out = append(out, n)
	}
	return out, fs
}

var strategyRank = map[string]int{"label": 0, "mask": 1, "remove": 2}

func leafErr(r *Rule, c *Cond, code, format string, args ...any) Finding {
	line := c.Line
	if line == 0 {
		line = r.Line
	}
	return Finding{Severity: SeverityError, Code: code, RuleIDs: []string{r.ID}, Message: fmt.Sprintf(format, args...), Line: line}
}

func compileCond(d *Document, r *Rule, c *Cond) (*node, []Finding) {
	var fs []Finding
	group := func(kind nodeKind, kids []*Cond) (*node, []Finding) {
		n := &node{kind: kind, line: c.Line}
		for _, k := range kids {
			kn, kfs := compileCond(d, r, k)
			fs = append(fs, kfs...)
			if kn != nil {
				n.kids = append(n.kids, kn)
			}
		}
		return n, fs
	}
	switch {
	case c.All != nil:
		return group(nAll, c.All)
	case c.Any != nil:
		return group(nAny, c.Any)
	case c.Not != nil:
		return group(nNot, []*Cond{c.Not})
	}
	lf, err := compileLeaf(d, c)
	if err != nil {
		return nil, []Finding{leafErr(r, c, err.code, "%s", err.msg)}
	}
	return &node{kind: nLeaf, lf: lf, line: c.Line}, nil
}

type leafError struct{ code, msg string }

func opsFor(t Type) []Op {
	switch t {
	case TypeEnum, TypeString:
		return []Op{OpEq, OpNe, OpIn, OpNotIn, OpIsKnown, OpIsUnknown}
	case TypeTier, TypeNumber, TypeTime:
		return []Op{OpEq, OpNe, OpIn, OpNotIn, OpLt, OpLte, OpGt, OpGte, OpBetween, OpIsKnown, OpIsUnknown}
	case TypeBoolean:
		return []Op{OpEq, OpNe, OpIsKnown, OpIsUnknown}
	case TypeSet:
		return []Op{OpHasAny, OpHasAll, OpHasNone, OpSubsetOf, OpIsEmpty, OpNotEmpty, OpIsKnown, OpIsUnknown}
	}
	return nil
}

// AllOps lists every operator.
func AllOps() []Op {
	return []Op{OpEq, OpNe, OpIn, OpNotIn, OpLt, OpLte, OpGt, OpGte, OpBetween, OpHasAny, OpHasAll, OpHasNone, OpSubsetOf, OpIsEmpty, OpNotEmpty, OpIsKnown, OpIsUnknown}
}

func parseTimeOfDay(s string) (float64, bool) {
	h, m, ok := strings.Cut(s, ":")
	if !ok || len(h) != 2 || len(m) != 2 {
		return 0, false
	}
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return 0, false
	}
	return float64(hh*60 + mm), true
}

func compileLeaf(d *Document, c *Cond) (*leaf, *leafError) {
	f, ok := factByName[c.Fact]
	if !ok {
		return nil, &leafError{"unknown_fact", fmt.Sprintf("fact %q does not exist in the fact schema", c.Fact)}
	}
	op := Op(c.Op)
	if !slices.Contains(AllOps(), op) {
		return nil, &leafError{"unknown_operator", fmt.Sprintf("operator %q does not exist", c.Op)}
	}
	if !slices.Contains(opsFor(f.Type), op) {
		return nil, &leafError{"operator_mismatch", fmt.Sprintf("operator %q cannot test %s, which is a %s", c.Op, c.Fact, f.Type)}
	}
	lf, err := compileLeafValue(d, c, f, op)
	if err == nil {
		lf.exp = lf.expected()
	}
	return lf, err
}

func compileLeafValue(d *Document, c *Cond, f *Fact, op Op) (*leaf, *leafError) {
	lf := &leaf{f: f, op: op}
	switch op {
	case OpIsEmpty, OpNotEmpty, OpIsKnown, OpIsUnknown:
		if c.Value != nil {
			return nil, &leafError{"bad_value", fmt.Sprintf("operator %q takes no value", c.Op)}
		}
		return lf, nil
	}
	if c.Value == nil {
		return nil, &leafError{"bad_value", fmt.Sprintf("operator %q needs a value", c.Op)}
	}
	list, isList := c.Value.([]any)
	if !isList {
		list = []any{c.Value}
	}
	scalarOp := op == OpEq || op == OpNe || op == OpLt || op == OpLte || op == OpGt || op == OpGte
	if scalarOp && isList {
		return nil, &leafError{"bad_value", fmt.Sprintf("operator %q takes one value, not a list", c.Op)}
	}
	if op == OpBetween && (!isList || len(list) != 2) {
		return nil, &leafError{"bad_value", "between takes a list of exactly two values: the lowest and the highest"}
	}
	if len(list) == 0 {
		return nil, &leafError{"bad_value", fmt.Sprintf("operator %q needs at least one value", c.Op)}
	}
	if len(list) > 4096 {
		return nil, &leafError{"bad_value", "a value list holds at most 4096 entries"}
	}
	switch f.Type {
	case TypeEnum, TypeString, TypeSet:
		for _, x := range list {
			s, ok := x.(string)
			if !ok {
				return nil, &leafError{"bad_value", fmt.Sprintf("%s takes words, not %v", c.Fact, x)}
			}
			if strings.HasPrefix(s, "$") {
				if scalarOp {
					return nil, &leafError{"bad_value", "a named set needs a list operator such as in"}
				}
				exp, err := expandSet(d, f, s[1:])
				if err != nil {
					return nil, err
				}
				lf.strs = append(lf.strs, exp...)
				continue
			}
			lf.strs = append(lf.strs, s)
		}
		lf.strs = sortedUnique(lf.strs)
		if len(lf.strs) == 0 && op != OpSubsetOf {
			return nil, &leafError{"bad_value", "the value list is empty"}
		}
		if len(lf.strs) > 8 {
			lf.strSet = make(map[string]struct{}, len(lf.strs))
			for _, s := range lf.strs {
				lf.strSet[s] = struct{}{}
			}
		}
	case TypeTier:
		for _, x := range list {
			s, ok := x.(string)
			if !ok || !taxonomy.Tier(s).Valid() {
				return nil, &leafError{"bad_value", fmt.Sprintf("%v is not a tier: use public, internal, confidential or restricted", x)}
			}
			lf.nums = append(lf.nums, float64(taxonomy.Tier(s).Rank()))
		}
	case TypeNumber:
		for _, x := range list {
			n, ok := x.(float64)
			if !ok {
				return nil, &leafError{"bad_value", fmt.Sprintf("%s takes numbers, not %v", c.Fact, x)}
			}
			lf.nums = append(lf.nums, n)
		}
	case TypeTime:
		for _, x := range list {
			s, ok := x.(string)
			if !ok {
				return nil, &leafError{"bad_value", fmt.Sprintf("%s takes times written HH:MM, not %v", c.Fact, x)}
			}
			m, ok := parseTimeOfDay(s)
			if !ok {
				return nil, &leafError{"bad_value", fmt.Sprintf("%q is not a time of day written HH:MM", s)}
			}
			lf.nums = append(lf.nums, m)
		}
	case TypeBoolean:
		b, ok := list[0].(bool)
		if !ok {
			return nil, &leafError{"bad_value", fmt.Sprintf("%s takes true or false", c.Fact)}
		}
		lf.b = b
	}
	if op == OpBetween && f.Type != TypeTime && lf.nums[0] > lf.nums[1] {
		return nil, &leafError{"bad_value", "between lists the lowest value first"}
	}
	return lf, nil
}

func expandSet(d *Document, f *Fact, name string) ([]string, *leafError) {
	var group map[string][]string
	var kind string
	switch {
	case f.Name == "destination.id":
		group, kind = d.Sets.Destinations, "destinations"
	case f.ClassSet:
		group, kind = d.Sets.Classes, "classes"
	case f.Name == "subject.groups":
		group, kind = d.Sets.Groups, "groups"
	default:
		return nil, &leafError{"unknown_set", fmt.Sprintf("%s cannot use named sets", f.Name)}
	}
	v, ok := group[name]
	if !ok {
		return nil, &leafError{"unknown_set", fmt.Sprintf("there is no %s set named %q", kind, name)}
	}
	return v, nil
}

// ---------------------------------------------------------------------------
// Evaluation of conditions

func (n *node) eval(vs *[64]Val) Truth {
	switch n.kind {
	case nLeaf:
		return n.lf.eval(&vs[n.lf.f.index])
	case nAll:
		res := True
		for _, k := range n.kids {
			switch k.eval(vs) {
			case False:
				return False
			case Unknown:
				res = Unknown
			}
		}
		return res
	case nAny:
		res := False
		for _, k := range n.kids {
			switch k.eval(vs) {
			case True:
				return True
			case Unknown:
				res = Unknown
			}
		}
		return res
	}
	return 2 - n.kids[0].eval(vs)
}

// trace evaluates every leaf, without short-cutting, and records each test.
func (n *node) trace(vs *[64]Val, out *[]decision.FactTest) {
	if n.kind == nLeaf {
		v := &vs[n.lf.f.index]
		t := n.lf.eval(v)
		ft := decision.FactTest{Fact: n.lf.f.Name, Op: string(n.lf.op), Expected: n.lf.exp, Actual: v.Render(n.lf.f), Result: t.String()}
		if t == Unknown {
			ft.Why = v.Why
			if v.Known {
				ft.Why = "the value is incomplete, so the test cannot be settled"
			}
		}
		*out = append(*out, ft)
		return
	}
	for _, k := range n.kids {
		k.trace(vs, out)
	}
}

func not(t Truth) Truth { return 2 - t }

func (l *leaf) expected() string {
	switch l.op {
	case OpIsEmpty, OpNotEmpty, OpIsKnown, OpIsUnknown:
		return ""
	}
	switch l.f.Type {
	case TypeBoolean:
		return strconv.FormatBool(l.b)
	case TypeNumber, TypeTier, TypeTime:
		parts := make([]string, len(l.nums))
		for i, n := range l.nums {
			switch l.f.Type {
			case TypeTier:
				parts[i] = string(taxonomy.Tiers()[int(n)])
			case TypeTime:
				parts[i] = fmt.Sprintf("%02d:%02d", int(n)/60, int(n)%60)
			default:
				parts[i] = strconv.FormatFloat(n, 'f', -1, 64)
			}
		}
		if len(parts) == 1 {
			return parts[0]
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	shown := l.strs
	more := 0
	if len(shown) > 8 {
		shown, more = shown[:8], len(shown)-8
	}
	s := strings.Join(shown, ", ")
	if more > 0 {
		s += fmt.Sprintf(", +%d more", more)
	}
	if len(l.strs) == 1 {
		return s
	}
	return "[" + s + "]"
}

func (l *leaf) member(s string) bool {
	if l.strSet != nil {
		_, ok := l.strSet[s]
		return ok
	}
	return slices.Contains(l.strs, s)
}

func b2t(b bool) Truth {
	if b {
		return True
	}
	return False
}

func (l *leaf) eval(v *Val) Truth {
	switch l.op {
	case OpIsKnown:
		return b2t(v.Known)
	case OpIsUnknown:
		return b2t(!v.Known)
	}
	if !v.Known {
		return Unknown
	}
	switch l.f.Type {
	case TypeEnum, TypeString:
		switch l.op {
		case OpEq:
			return b2t(v.S == l.strs[0])
		case OpNe:
			return b2t(v.S != l.strs[0])
		case OpIn:
			return b2t(l.member(v.S))
		case OpNotIn:
			return b2t(!l.member(v.S))
		}
	case TypeBoolean:
		if l.op == OpEq {
			return b2t(v.B == l.b)
		}
		return b2t(v.B != l.b)
	case TypeTier, TypeNumber, TypeTime:
		return l.evalOrdered(v)
	case TypeSet:
		return l.evalSet(v)
	}
	return Unknown
}

// ordered comparisons treat a partial value as a lower bound.
func gtT(v *Val, x float64) Truth {
	switch {
	case v.N > x:
		return True
	case v.Partial:
		return Unknown
	}
	return False
}

func gteT(v *Val, x float64) Truth {
	switch {
	case v.N >= x:
		return True
	case v.Partial:
		return Unknown
	}
	return False
}

func eqT(v *Val, x float64) Truth {
	switch {
	case v.N > x:
		return False
	case v.Partial:
		return Unknown
	}
	return b2t(v.N == x)
}

func (l *leaf) evalOrdered(v *Val) Truth {
	x := l.nums[0]
	switch l.op {
	case OpEq:
		return eqT(v, x)
	case OpNe:
		return not(eqT(v, x))
	case OpGt:
		return gtT(v, x)
	case OpGte:
		return gteT(v, x)
	case OpLt:
		return not(gteT(v, x))
	case OpLte:
		return not(gtT(v, x))
	case OpIn, OpNotIn:
		res := False
		for _, n := range l.nums {
			switch eqT(v, n) {
			case True:
				res = True
			case Unknown:
				if res == False {
					res = Unknown
				}
			}
		}
		if l.op == OpNotIn {
			return not(res)
		}
		return res
	case OpBetween:
		lo, hi := l.nums[0], l.nums[1]
		if lo > hi { // a window across midnight
			return max(gteT(v, lo), not(gtT(v, hi)))
		}
		return min(gteT(v, lo), not(gtT(v, hi)))
	}
	return Unknown
}

func (l *leaf) matches(elem, pat string) bool {
	if l.f.ClassSet {
		return taxonomy.Within(elem, pat)
	}
	return elem == pat
}

func (l *leaf) anyMatch(elem string) bool {
	for _, p := range l.strs {
		if l.matches(elem, p) {
			return true
		}
	}
	return false
}

func (l *leaf) evalSet(v *Val) Truth {
	switch l.op {
	case OpHasAny, OpHasNone:
		res := False
		for _, e := range v.Set {
			if l.anyMatch(e) {
				res = True
				break
			}
		}
		if res == False && v.Partial {
			res = Unknown
		}
		if l.op == OpHasNone {
			return not(res)
		}
		return res
	case OpHasAll:
		for _, p := range l.strs {
			found := false
			for _, e := range v.Set {
				if l.matches(e, p) {
					found = true
					break
				}
			}
			if !found {
				if v.Partial {
					return Unknown
				}
				return False
			}
		}
		return True
	case OpSubsetOf:
		for _, e := range v.Set {
			if !l.anyMatch(e) {
				return False // an extra element is a violation however incomplete the rest is
			}
		}
		if v.Partial {
			return Unknown
		}
		return True
	case OpIsEmpty, OpNotEmpty:
		res := False
		switch {
		case len(v.Set) > 0:
		case v.Partial:
			res = Unknown
		default:
			res = True
		}
		if l.op == OpNotEmpty {
			return not(res)
		}
		return res
	}
	return Unknown
}
