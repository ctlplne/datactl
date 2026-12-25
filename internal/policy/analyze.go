package policy

import (
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/taxonomy"
)

// The analysis here is sound by construction. Every question has three
// answers: provably no, provably yes, or maybe. Only a proof is ever reported
// as a fact about a policy; a maybe becomes "could not analyse".

type tri uint8

const (
	triNo tri = iota
	triMaybe
	triYes
)

const maxCubes = 64

// lit is a leaf test with a polarity, a literal of a cube.
type lit struct {
	lf  *leaf
	neg bool
}

// dnf expands a node into a disjunction of conjunctions of literals, pushing
// negations to the leaves. ok is false when the expansion would be too large.
func dnf(n *node, neg bool) (cubes [][]lit, ok bool) {
	switch n.kind {
	case nLeaf:
		return [][]lit{{{n.lf, neg}}}, true
	case nNot:
		return dnf(n.kids[0], !neg)
	}
	conj := (n.kind == nAll) != neg // all (positive) and any (negated) conjoin
	if !conj {
		var out [][]lit
		for _, k := range n.kids {
			kc, ok := dnf(k, neg)
			if !ok {
				return nil, false
			}
			out = append(out, kc...)
			if len(out) > maxCubes {
				return nil, false
			}
		}
		return out, true
	}
	out := [][]lit{{}}
	for _, k := range n.kids {
		kc, ok := dnf(k, neg)
		if !ok {
			return nil, false
		}
		var next [][]lit
		for _, a := range out {
			for _, b := range kc {
				next = append(next, append(slices.Clone(a), b...))
			}
		}
		if len(next) > maxCubes {
			return nil, false
		}
		out = next
	}
	return out, true
}

func ruleCubes(cr *crule) ([][]lit, bool) {
	if cr.match == nil {
		return [][]lit{{}}, true
	}
	return dnf(cr.match, false)
}

// ---------------------------------------------------------------------------
// Constraint store

type setAtom struct {
	op    Op
	vals  []string
	class bool
}

type scal struct {
	f           *Fact
	needKnown   bool
	needUnknown bool
	hasIncl     bool
	incl        map[string]struct{}
	excl        map[string]struct{}
	lo, hi      float64
	loOpen      bool
	hiOpen      bool
	hasPts      bool
	pts         map[float64]struct{}
	exN         map[float64]struct{}
}

type cons struct {
	sc     map[int]*scal
	sets   map[int][]setAtom
	opaque bool // some literal was not modelled; proofs of satisfiability are impossible
}

func newScal(f *Fact) *scal {
	return &scal{f: f, lo: math.Inf(-1), hi: math.Inf(1), excl: map[string]struct{}{}, exN: map[float64]struct{}{}}
}

func negateOp(op Op) (Op, bool) {
	switch op {
	case OpEq:
		return OpNe, true
	case OpNe:
		return OpEq, true
	case OpIn:
		return OpNotIn, true
	case OpNotIn:
		return OpIn, true
	case OpLt:
		return OpGte, true
	case OpGte:
		return OpLt, true
	case OpLte:
		return OpGt, true
	case OpGt:
		return OpLte, true
	case OpHasAny:
		return OpHasNone, true
	case OpHasNone:
		return OpHasAny, true
	case OpIsEmpty:
		return OpNotEmpty, true
	case OpNotEmpty:
		return OpIsEmpty, true
	case OpIsKnown:
		return OpIsUnknown, true
	case OpIsUnknown:
		return OpIsKnown, true
	}
	return op, false
}

func (s *scal) setLo(x float64, open bool) {
	if x > s.lo || (x == s.lo && open) {
		s.lo, s.loOpen = x, open || (x == s.lo && s.loOpen)
	}
}

func (s *scal) setHi(x float64, open bool) {
	if x < s.hi || (x == s.hi && open) {
		s.hi, s.hiOpen = x, open || (x == s.hi && s.hiOpen)
	}
}

func (s *scal) intersectIncl(vals []string) {
	next := map[string]struct{}{}
	for _, v := range vals {
		if !s.hasIncl {
			next[v] = struct{}{}
		} else if _, ok := s.incl[v]; ok {
			next[v] = struct{}{}
		}
	}
	s.hasIncl, s.incl = true, next
}

func (s *scal) intersectPts(vals []float64) {
	next := map[float64]struct{}{}
	for _, v := range vals {
		if !s.hasPts {
			next[v] = struct{}{}
		} else if _, ok := s.pts[v]; ok {
			next[v] = struct{}{}
		}
	}
	s.hasPts, s.pts = true, next
}

func buildCons(lits []lit) *cons {
	c := &cons{sc: map[int]*scal{}, sets: map[int][]setAtom{}}
	for _, l := range lits {
		c.add(l)
	}
	return c
}

func (c *cons) scalFor(f *Fact) *scal {
	s, ok := c.sc[f.index]
	if !ok {
		s = newScal(f)
		c.sc[f.index] = s
	}
	return s
}

func (c *cons) add(l lit) {
	lf := l.lf
	op := lf.op
	if l.neg {
		var ok bool
		if op, ok = negateOp(op); !ok {
			c.opaque = true
			c.scalFor(lf.f).needKnown = true // a negated test is true only when the value is known
			return
		}
	}
	f := lf.f
	s := c.scalFor(f)
	switch op {
	case OpIsKnown:
		s.needKnown = true
		return
	case OpIsUnknown:
		s.needUnknown = true
		return
	}
	s.needKnown = true
	switch f.Type {
	case TypeEnum, TypeString, TypeBoolean:
		vals := lf.strs
		if f.Type == TypeBoolean {
			vals = []string{strconv.FormatBool(lf.b)}
		}
		switch op {
		case OpEq, OpIn:
			s.intersectIncl(vals)
		case OpNe, OpNotIn:
			for _, v := range vals {
				s.excl[v] = struct{}{}
			}
		}
	case TypeTier, TypeNumber, TypeTime:
		if op == OpBetween && lf.nums[0] > lf.nums[1] {
			c.opaque = true
			return
		}
		x := lf.nums[0]
		switch op {
		case OpEq:
			s.setLo(x, false)
			s.setHi(x, false)
		case OpNe:
			s.exN[x] = struct{}{}
		case OpLt:
			s.setHi(x, true)
		case OpLte:
			s.setHi(x, false)
		case OpGt:
			s.setLo(x, true)
		case OpGte:
			s.setLo(x, false)
		case OpBetween:
			s.setLo(lf.nums[0], false)
			s.setHi(lf.nums[1], false)
		case OpIn:
			s.intersectPts(lf.nums)
		case OpNotIn:
			for _, v := range lf.nums {
				s.exN[v] = struct{}{}
			}
		}
	case TypeSet:
		c.sets[f.index] = append(c.sets[f.index], setAtom{op: op, vals: lf.strs, class: f.ClassSet})
	}
}

// ---------------------------------------------------------------------------
// Satisfiability

func universe(f *Fact) []string {
	switch f.Type {
	case TypeEnum:
		return f.Values
	case TypeBoolean:
		return []string{"true", "false"}
	}
	return nil
}

func (s *scal) satisfiable() tri {
	if s.needUnknown {
		if s.needKnown || s.hasIncl || len(s.excl) > 0 || s.hasPts || len(s.exN) > 0 || s.lo != math.Inf(-1) || s.hi != math.Inf(1) {
			return triNo
		}
		if !s.f.CanBeUnknown {
			return triNo
		}
		return triYes
	}
	switch s.f.Type {
	case TypeEnum, TypeString, TypeBoolean:
		u := universe(s.f)
		switch {
		case s.hasIncl:
			for v := range s.incl {
				if _, ex := s.excl[v]; ex {
					continue
				}
				if u != nil && !slices.Contains(u, v) {
					continue // an enum value that cannot occur
				}
				return triYes
			}
			return triNo
		case u != nil:
			for _, v := range u {
				if _, ex := s.excl[v]; !ex {
					return triYes
				}
			}
			return triNo
		}
		return triYes // an open string is never exhausted by exclusions
	}
	// Ordered: tier and time-of-day are integers in a closed range; numbers are real.
	lo, hi, integer := s.lo, s.hi, false
	switch s.f.Type {
	case TypeTier:
		lo, hi, integer = max(lo, 0), min(hi, 3), true
	case TypeTime:
		lo, hi, integer = max(lo, 0), min(hi, 1439), true
	}
	inRange := func(v float64) bool {
		if v < s.lo || v > s.hi || (v == s.lo && s.loOpen) || (v == s.hi && s.hiOpen) {
			return false
		}
		switch s.f.Type {
		case TypeTier:
			return v >= 0 && v <= 3 && v == math.Trunc(v)
		case TypeTime:
			return v >= 0 && v <= 1439 && v == math.Trunc(v)
		}
		return true
	}
	if s.hasPts {
		for v := range s.pts {
			if _, ex := s.exN[v]; !ex && inRange(v) {
				return triYes
			}
		}
		return triNo
	}
	if integer {
		for v := math.Ceil(lo); v <= hi; v++ {
			if _, ex := s.exN[v]; !ex && inRange(v) {
				return triYes
			}
		}
		return triNo
	}
	switch {
	case lo > hi:
		return triNo
	case lo < hi:
		return triYes // infinitely many reals; exclusions are finite
	}
	if s.loOpen || s.hiOpen {
		return triNo
	}
	if _, ex := s.exN[lo]; ex {
		return triNo
	}
	return triYes
}

// patWithin reports whether pattern a is covered by pattern b.
func patWithin(a, b string, class bool) bool {
	if !class {
		return a == b
	}
	return taxonomy.Within(strings.TrimSuffix(a, ".*"), b)
}

func concrete(p string) string {
	if p == "*" {
		return "witness.any"
	}
	return strings.TrimSuffix(p, ".*")
}

func anyWithin(a string, bs []string, class bool) bool {
	return slices.ContainsFunc(bs, func(b string) bool { return patWithin(a, b, class) })
}

// overlaps reports whether some element can lie within both patterns.
func overlaps(a, b string, class bool) bool { return patWithin(a, b, class) || patWithin(b, a, class) }

func setsSatisfiable(atoms []setAtom) tri {
	// Proofs of impossibility.
	for i, a := range atoms {
		if a.op == OpIsEmpty && slices.ContainsFunc(atoms, func(b setAtom) bool {
			return b.op == OpHasAny || b.op == OpHasAll || b.op == OpNotEmpty
		}) {
			return triNo
		}
		for j, b := range atoms {
			if i == j {
				continue
			}
			switch {
			case a.op == OpHasAny && b.op == OpHasNone:
				if !slices.ContainsFunc(a.vals, func(p string) bool { return !anyWithin(p, b.vals, a.class) }) {
					return triNo
				}
			case a.op == OpHasAll && b.op == OpHasNone:
				if slices.ContainsFunc(a.vals, func(p string) bool { return anyWithin(p, b.vals, a.class) }) {
					return triNo
				}
			case a.op == OpHasAny && b.op == OpSubsetOf:
				if !slices.ContainsFunc(a.vals, func(p string) bool {
					return slices.ContainsFunc(b.vals, func(s string) bool { return overlaps(p, s, a.class) })
				}) {
					return triNo
				}
			case a.op == OpHasAll && b.op == OpSubsetOf:
				if slices.ContainsFunc(a.vals, func(p string) bool {
					return !slices.ContainsFunc(b.vals, func(s string) bool { return overlaps(p, s, a.class) })
				}) {
					return triNo
				}
			}
		}
	}
	// Proof of possibility by construction of a witness.
	var w []string
	for _, a := range atoms {
		if a.op == OpHasAll {
			for _, p := range a.vals {
				w = append(w, concrete(p))
			}
		}
	}
	violates := func(cand []string) bool {
		for _, a := range atoms {
			if (a.op == OpHasNone || a.op == OpSubsetOf) && setAtomEval(a, cand) == False {
				return true
			}
		}
		return false
	}
	for _, a := range atoms {
		if a.op != OpHasAny || setAtomEval(a, w) == True {
			continue
		}
		for _, p := range a.vals {
			if cand := append(slices.Clone(w), concrete(p)); !violates(cand) {
				w = cand
				break
			}
		}
	}
	if slices.ContainsFunc(atoms, func(a setAtom) bool { return a.op == OpNotEmpty }) && len(w) == 0 {
		w = []string{"witness.element"}
	}
	slices.Sort(w)
	w = slices.Compact(w)
	for _, a := range atoms {
		if setAtomEval(a, w) != True {
			return triMaybe
		}
	}
	return triYes
}

func setAtomEval(a setAtom, set []string) Truth {
	l := &leaf{f: &Fact{Type: TypeSet, ClassSet: a.class}, op: a.op, strs: a.vals}
	return l.evalSet(&Val{Known: true, Set: set})
}

func (c *cons) satisfiable() tri {
	res := triYes
	for _, s := range c.sc {
		switch s.satisfiable() {
		case triNo:
			return triNo
		case triMaybe:
			res = triMaybe
		}
	}
	for _, atoms := range c.sets {
		switch setsSatisfiable(atoms) {
		case triNo:
			return triNo
		case triMaybe:
			res = triMaybe
		}
	}
	if c.opaque && res == triYes {
		return triMaybe
	}
	return res
}

// ---------------------------------------------------------------------------
// Implication: a proof that every state satisfying cube a satisfies cube b.

func (s *scal) allows(v string) bool {
	if s.hasIncl {
		if _, ok := s.incl[v]; !ok {
			return false
		}
	}
	_, ex := s.excl[v]
	return !ex
}

func (a *scal) implies(b *scal) bool {
	if b.needUnknown && !a.needUnknown {
		return false
	}
	if b.needKnown && !a.needKnown {
		return false
	}
	switch b.f.Type {
	case TypeEnum, TypeString, TypeBoolean:
		if !b.hasIncl && len(b.excl) == 0 {
			return true
		}
		u := universe(b.f)
		switch {
		case a.hasIncl:
			for v := range a.incl {
				if _, ex := a.excl[v]; !ex && !b.allows(v) {
					return false
				}
			}
			return true
		case u != nil:
			for _, v := range u {
				if _, ex := a.excl[v]; !ex && !b.allows(v) {
					return false
				}
			}
			return true
		}
		if b.hasIncl {
			return false
		}
		for v := range b.excl {
			if _, ok := a.excl[v]; !ok {
				return false
			}
		}
		return true
	}
	// Ordered.
	inB := func(v float64) bool {
		if v < b.lo || v > b.hi || (v == b.lo && b.loOpen) || (v == b.hi && b.hiOpen) {
			return false
		}
		if b.hasPts {
			if _, ok := b.pts[v]; !ok {
				return false
			}
		}
		_, ex := b.exN[v]
		return !ex
	}
	inA := func(v float64) bool {
		if v < a.lo || v > a.hi || (v == a.lo && a.loOpen) || (v == a.hi && a.hiOpen) {
			return false
		}
		_, ex := a.exN[v]
		return !ex
	}
	if a.hasPts {
		for v := range a.pts {
			if inA(v) && !inB(v) {
				return false
			}
		}
		return true
	}
	// Interval containment.
	if a.lo < b.lo || (a.lo == b.lo && b.loOpen && !a.loOpen) {
		return false
	}
	if a.hi > b.hi || (a.hi == b.hi && b.hiOpen && !a.hiOpen) {
		return false
	}
	if b.hasPts {
		return a.lo == a.hi && !a.loOpen && !a.hiOpen && inB(a.lo)
	}
	for v := range b.exN {
		if _, ok := a.exN[v]; !ok && v >= a.lo && v <= a.hi {
			return false
		}
	}
	return true
}

func atomImplies(a, b setAtom) bool {
	class := a.class
	if a.op == b.op && slices.Equal(sortedUnique(a.vals), sortedUnique(b.vals)) {
		return true
	}
	switch {
	case a.op == OpHasAny && b.op == OpHasAny:
		return !slices.ContainsFunc(a.vals, func(p string) bool { return !anyWithin(p, b.vals, class) })
	case a.op == OpHasAll && b.op == OpHasAll:
		return !slices.ContainsFunc(b.vals, func(q string) bool {
			return !slices.ContainsFunc(a.vals, func(p string) bool { return patWithin(p, q, class) })
		})
	case a.op == OpHasAll && b.op == OpHasAny:
		return slices.ContainsFunc(a.vals, func(p string) bool { return anyWithin(p, b.vals, class) })
	case a.op == OpHasNone && b.op == OpHasNone:
		return !slices.ContainsFunc(b.vals, func(q string) bool { return !anyWithin(q, a.vals, class) })
	case a.op == OpSubsetOf && b.op == OpSubsetOf:
		return !slices.ContainsFunc(a.vals, func(s string) bool { return !anyWithin(s, b.vals, class) })
	case (a.op == OpHasAny || a.op == OpHasAll) && b.op == OpNotEmpty:
		return true
	case a.op == OpIsEmpty && (b.op == OpSubsetOf || b.op == OpHasNone):
		return true
	}
	return false
}

// impliesCons proves a implies b. b must not contain unmodelled literals.
func impliesCons(a, b *cons) bool {
	if b.opaque {
		return false
	}
	for idx, bs := range b.sc {
		as, ok := a.sc[idx]
		if !ok {
			as = newScal(bs.f)
		}
		if !as.implies(bs) {
			return false
		}
	}
	for idx, batoms := range b.sets {
		aatoms := a.sets[idx]
		for _, bat := range batoms {
			if !slices.ContainsFunc(aatoms, func(aat setAtom) bool { return atomImplies(aat, bat) }) {
				return false
			}
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Rule level questions

type ruleShape struct {
	cr    *crule
	cubes [][]lit
	cons  []*cons
	ok    bool
}

func shapeOf(cr *crule) *ruleShape {
	cubes, ok := ruleCubes(cr)
	rs := &ruleShape{cr: cr, cubes: cubes, ok: ok}
	if ok {
		for _, c := range cubes {
			rs.cons = append(rs.cons, buildCons(c))
		}
	}
	return rs
}

// satisfiable answers whether the rule's condition can be true.
func (rs *ruleShape) satisfiable() tri {
	if !rs.ok {
		return triMaybe
	}
	res := triNo
	for _, c := range rs.cons {
		switch c.satisfiable() {
		case triYes:
			return triYes
		case triMaybe:
			res = triMaybe
		}
	}
	return res
}

// impliedBy proves that whenever b's condition is true, a's is true.
func (a *ruleShape) impliedBy(b *ruleShape) bool {
	if !a.ok || !b.ok {
		return false
	}
	for _, bc := range b.cons {
		if bc.satisfiable() == triNo {
			continue
		}
		if !slices.ContainsFunc(a.cons, func(ac *cons) bool { return impliesCons(bc, ac) }) {
			return false
		}
	}
	return true
}

// jointly answers whether both conditions can be true together.
func jointly(a, b *ruleShape) tri {
	if !a.ok || !b.ok {
		return triMaybe
	}
	res := triNo
	for i := range a.cubes {
		for j := range b.cubes {
			merged := buildCons(append(slices.Clone(a.cubes[i]), b.cubes[j]...))
			switch merged.satisfiable() {
			case triYes:
				return triYes
			case triMaybe:
				res = triMaybe
			}
		}
	}
	return res
}

// channelsOf returns the channels the rule is provably confined to, or nil.
func (rs *ruleShape) channelsOf() []string { return rs.valuesOf("channel") }

// valuesOf returns the values that a fact can have when the rule applies, or
// nil when the rule does not confine it.
func (rs *ruleShape) valuesOf(fact string) []string {
	if !rs.ok {
		return nil
	}
	idx := factByName[fact].index
	var out []string
	for _, c := range rs.cons {
		s, ok := c.sc[idx]
		if !ok || !s.hasIncl {
			return nil
		}
		for v := range s.incl {
			if _, ex := s.excl[v]; !ex {
				out = append(out, v)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// excludesRestricted proves the rule cannot apply to restricted data: every
// way it can be true caps a tier below restricted or confines the classes to
// ones that are not restricted.
func (rs *ruleShape) excludesRestricted() bool {
	if !rs.ok {
		return false
	}
	tierIdx := []int{factByName["content.max_tier"].index, factByName["resource.tier"].index}
	clsIdx := []int{factByName["content.classes"].index, factByName["resource.classes"].index}
	for _, c := range rs.cons {
		if c.satisfiable() == triNo {
			continue
		}
		capped := false
		for _, i := range tierIdx {
			if s, ok := c.sc[i]; ok && !s.needUnknown {
				hi := s.hi
				if s.hiOpen {
					hi = math.Nextafter(hi, math.Inf(-1))
				}
				if hi < 3 || (s.hasPts && maxPt(s.pts) < 3) {
					capped = true
				}
			}
		}
		for _, i := range clsIdx {
			for _, a := range c.sets[i] {
				if a.op == OpSubsetOf && !slices.ContainsFunc(a.vals, mayBeRestricted) {
					capped = true
				}
			}
		}
		if !capped {
			return false
		}
	}
	return true
}

func maxPt(m map[float64]struct{}) float64 {
	best := math.Inf(-1)
	for v := range m {
		best = max(best, v)
	}
	return best
}

// mayBeRestricted is true when the pattern covers a restricted class, or a
// class the taxonomy cannot place.
func mayBeRestricted(p string) bool {
	if p == "*" || strings.HasPrefix(p, taxonomy.CustomPrefix) {
		return true
	}
	found := false
	for _, c := range taxonomy.Builtin() {
		if taxonomy.Within(c.ID, p) {
			found = true
			if c.Tier == taxonomy.TierRestricted {
				return true
			}
		}
	}
	return !found
}
