package access

import (
	"cmp"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/ids"
)

// State is the answer to "can this identity do that".
type State string

const (
	Allowed  State = "allowed"  // yes, now
	Limited  State = "limited"  // yes, for some rows or columns
	Possible State = "possible" // after a step of its own, or under a condition the facts do not settle
	Blocked  State = "blocked"  // a right exists, and something else prevents its use
	None     State = "none"     // no right was found
)

var stateRank = map[State]int{Allowed: 4, Limited: 3, Possible: 2, Blocked: 1, None: 0}

// Path is one way from an identity to the data.
type Path struct {
	Steps  []*Edge // memberships from the identity outwards
	Broad  bool    // the right was given to everybody
	Grant  *Grant
	On     *Object // where the grant sits
	State  State
	Limits []string // conditions on the rows, such as row policies
	Open   []string // what has to be true or done first
	Why    string   // why a blocked path does not work
}

// Access is the evaluated answer for one identity.
type Access struct {
	Principal *Principal
	Action    string
	State     State
	Columns   []string // nil means all columns
	Paths     []Path   // best first
	Denied    []Path   // denials that apply, for providers that have them
	Missing   string   // what the evaluation cannot see for this provider
}

// Evaluator answers questions about one object and one action.
type Evaluator struct {
	g      *Graph
	r      *rules
	o      *Object
	action string
	grants map[ids.UUID][]*Grant // by object, for the object and its containers
}

// NewEvaluator prepares an evaluation. The grants are those on the object and
// on every container around it.
func NewEvaluator(g *Graph, o *Object, action string, grants []*Grant) *Evaluator {
	e := &Evaluator{g: g, r: rulesFor(g.SourceKind), o: o, action: action, grants: map[ids.UUID][]*Grant{}}
	for _, x := range grants {
		if x.ExpiresAt.IsZero() || x.ExpiresAt.After(g.at) {
			e.grants[x.Object] = append(e.grants[x.Object], x)
		}
	}
	return e
}

// WithoutGrants returns the evaluator as it would be after grants were removed.
func (e *Evaluator) WithoutGrants(gone ...ids.UUID) *Evaluator {
	c := *e
	c.grants = map[ids.UUID][]*Grant{}
	for k, gs := range e.grants {
		c.grants[k] = slices.DeleteFunc(slices.Clone(gs), func(g *Grant) bool { return slices.Contains(gone, g.ID) })
	}
	return &c
}

// WithGraph returns the evaluator over another membership graph.
func (e *Evaluator) WithGraph(g *Graph) *Evaluator {
	c := *e
	c.g = g
	return &c
}

// covering lists the grants that give or deny the action on the object.
func (e *Evaluator) covering(yield func(on *Object, g *Grant, open string)) {
	for _, on := range e.o.chain() {
		for _, g := range e.grants[on.ID] {
			if ok, open := e.r.covers(g, on, e.o, e.action); ok {
				yield(on, g, open)
			}
		}
	}
}

// For evaluates one identity.
func (e *Evaluator) For(p *Principal) Access {
	out := e.as(p, false)
	if e.r.become == nil || stateRank[out.State] >= stateRank[Limited] || !e.enters(p) {
		return out
	}
	// It may not have the right itself and still act as somebody who has.
	for id, via := range e.g.becomes(p.ID, e.r) {
		role := e.g.principals[id]
		b := e.as(role, true)
		for _, pa := range b.Paths {
			if stateRank[pa.State] < stateRank[Possible] {
				continue
			}
			pa.Steps = append(slices.Clip(via), pa.Steps...)
			pa.State = Possible
			pa.Open = append([]string{"has to switch to " + role.Name + " first"}, pa.Open...)
			out.Paths = append(out.Paths, pa)
		}
	}
	out.sort()
	return out
}

// enters reports whether an identity gets in at all.
func (e *Evaluator) enters(p *Principal) bool {
	if p.Enabled != nil && !*p.Enabled {
		return false
	}
	if e.r.needs == nil {
		return true
	}
	held := e.g.reach(p.ID, e.o, e.r)
	for _, gs := range e.grants {
		if slices.ContainsFunc(gs, func(g *Grant) bool { return e.bypasses(g) && g.Principal == p.ID }) {
			return true
		}
	}
	for _, n := range e.r.needs(e.o, e.action) {
		if n.entry {
			if missing, _ := e.holds(n, held); missing {
				return false
			}
		}
	}
	return true
}

// as evaluates an identity with the rights it holds without becoming somebody
// else. When it already is signed in, entry rights no longer matter.
func (e *Evaluator) as(p *Principal, signedIn bool) Access {
	out := Access{Principal: p, Action: e.action, State: None, Missing: e.r.missing}
	held := e.g.reach(p.ID, e.o, e.r)
	blocker, blockOpen := e.prerequisites(held, signedIn)
	if p.Enabled != nil && !*p.Enabled && !signedIn {
		blocker = "cannot sign in: the account is disabled, locked or expired"
	} else if p.Attributes["password_expired"] == "true" && !signedIn && blockOpen == "" {
		blockOpen = "its password has expired, so it needs another way to sign in"
	}
	counts := func(*Grant) bool { return true }
	if e.r.counts != nil {
		counts = e.r.counts(e, p, held)
	}
	e.covering(func(on *Object, g *Grant, open string) {
		h, ok := held[g.Principal]
		if !ok || e.r.applies != nil && !e.r.applies(e.g, g, p, held, e.o) || !g.Deny && !counts(g) {
			return
		}
		pa := Path{Steps: h.via, Grant: g, On: on, State: Allowed, Broad: e.g.principals[g.Principal].Broad()}
		pa.Open = append(pa.Open, h.open...)
		if open != "" {
			pa.Open = append(pa.Open, open)
		}
		if e.r.personal != nil && e.r.personal(g) && g.Principal != p.ID {
			return // the right belongs to the role itself and is not passed on
		}
		if h.step {
			pa.Open = append(pa.Open, "has to switch to "+e.g.principals[g.Principal].Name+" first")
		}
		if g.Deny {
			if len(pa.Open) > 0 {
				pa.State = Possible
			}
			out.Denied = append(out.Denied, pa)
			return
		}
		if e.r.limits != nil {
			pa.Limits = e.r.limits(e, g, p, held)
		}
		switch {
		case blocker != "" && (!e.bypasses(g) || p.Enabled != nil && !*p.Enabled):
			pa.State, pa.Why = Blocked, blocker
		case len(pa.Open) > 0:
			pa.State = Possible
		case blockOpen != "" && !e.bypasses(g):
			pa.State, pa.Open = Possible, append(pa.Open, blockOpen)
		case len(pa.Limits) > 0 || len(g.Columns) > 0:
			pa.State = Limited
		}
		out.Paths = append(out.Paths, pa)
	})
	out.sort()
	out.columns(e.o.Columns)
	if e.r.denies {
		out.deny()
	}
	return out
}

// sort puts the best path first and takes the answer from it.
func (a *Access) sort() {
	slices.SortStableFunc(a.Paths, func(x, y Path) int {
		if c := stateRank[y.State] - stateRank[x.State]; c != 0 {
			return c
		}
		if c := cmp.Compare(len(x.Limits), len(y.Limits)); c != 0 {
			return c
		}
		if c := cmp.Compare(len(x.Steps), len(y.Steps)); c != 0 {
			return c
		}
		return strings.Compare(x.Grant.ID.String(), y.Grant.ID.String())
	})
	if len(a.Paths) > 0 {
		a.State = a.Paths[0].State
	}
}

// columns settles an answer that rests on column grants. Several of them can
// add up to the whole table.
func (a *Access) columns(all []string) {
	if a.State != Limited {
		return
	}
	free, some := map[string]bool{}, map[string]bool{} // without and with row conditions
	whole := false
	for _, p := range a.Paths {
		if p.State != Limited {
			continue
		}
		whole = whole || len(p.Grant.Columns) == 0
		for _, c := range p.Grant.Columns {
			some[c] = true
			free[c] = free[c] || len(p.Limits) == 0
		}
	}
	covered := func(m map[string]bool) bool {
		return len(all) > 0 && !slices.ContainsFunc(all, func(c string) bool { return !m[c] })
	}
	switch {
	case covered(free):
		a.State = Allowed
	case whole || covered(some):
	default:
		for c := range some {
			a.Columns = append(a.Columns, c)
		}
		slices.Sort(a.Columns)
	}
}

// deny applies denials. A denial that certainly holds wins. One that depends on
// a condition leaves the answer open.
func (a *Access) deny() {
	for _, d := range a.Denied {
		if a.State == None || a.State == Blocked {
			return
		}
		if len(d.Open) > 0 {
			a.State = Possible
			for i := range a.Paths {
				if stateRank[a.Paths[i].State] > stateRank[Possible] {
					a.Paths[i].State = Possible
					a.Paths[i].Open = append(a.Paths[i].Open, "unless a denial applies: "+strings.Join(d.Open, "; "))
				}
			}
			continue
		}
		a.State = Blocked
		for i := range a.Paths {
			a.Paths[i].State, a.Paths[i].Why = Blocked, "an explicit denial wins: "+d.Grant.Native
		}
		return
	}
}

// bypasses reports a grant that also replaces every other right that is needed.
func (e *Evaluator) bypasses(g *Grant) bool {
	return g.Attributes["implicit"] == "superuser"
}

// prerequisites checks the further rights that the provider asks for. The
// first result names one that is missing, the second one that needs a step or
// depends on something open.
func (e *Evaluator) prerequisites(held map[ids.UUID]hold, signedIn bool) (missing, open string) {
	if e.r.needs == nil {
		return "", ""
	}
	for _, n := range e.r.needs(e.o, e.action) {
		if n.entry && signedIn {
			continue
		}
		lacks, later := e.holds(n, held)
		if lacks {
			return "lacks " + n.what, ""
		}
		if later {
			open = n.what + " only after a further step"
		}
	}
	return "", open
}

// holds reports whether a needed right is missing, or held only after a further
// step.
func (e *Evaluator) holds(n need, held map[ids.UUID]hold) (missing, later bool) {
	missing = true
	consider := func(g *Grant) {
		h, ok := held[g.Principal]
		if !ok || g.Deny {
			return
		}
		// A right with a condition of its own is not held for certain either.
		direct := !h.step && len(h.open) == 0 && g.Condition == ""
		if missing || direct {
			missing, later = false, !direct
		}
	}
	for _, o := range append([]*Object{n.on}, n.also...) {
		for _, g := range e.grants[o.ID] {
			if n.ok(g) {
				consider(g)
			}
		}
	}
	// Rights over everything in the database include its schemas.
	for _, c := range e.o.Within {
		for _, g := range e.grants[c.ID] {
			if g.Attributes["implicit"] == "predefined_role" && strings.HasPrefix(n.what, "USAGE") {
				consider(g)
			}
		}
	}
	return missing, later
}

// Actors lists every identity that a covering grant could reach. It is
// complete for the collected facts: whoever is not in the list has no path.
func (e *Evaluator) Actors() (list []*Principal, everybody bool) {
	seen := map[ids.UUID]bool{}
	e.covering(func(_ *Object, g *Grant, _ string) {
		if g.Deny {
			return
		}
		if h := e.g.principals[g.Principal]; h != nil && h.Broad() {
			everybody = true
		}
		e.g.below(g.Principal, seen)
	})
	for id, p := range e.g.principals {
		if (seen[id] || everybody) && p.Actor() {
			list = append(list, p)
		}
	}
	slices.SortFunc(list, func(a, b *Principal) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.ID.String(), b.ID.String())
	})
	return list, everybody
}

// All evaluates every identity that has any path.
func (e *Evaluator) All() []Access {
	list, _ := e.Actors()
	out := make([]Access, 0, len(list))
	for _, p := range list {
		if a := e.For(p); a.State != None {
			out = append(out, a)
		}
	}
	return out
}

// Difference is what a change does to one identity.
type Difference struct {
	Principal *Principal
	Before    State
	After     State
}

// Compare lists the identities whose answer differs between two evaluations.
func Compare(before, after *Evaluator) []Difference {
	was := map[ids.UUID]Access{}
	for _, a := range before.All() {
		was[a.Principal.ID] = a
	}
	var out []Difference
	for _, a := range after.All() {
		b, ok := was[a.Principal.ID]
		delete(was, a.Principal.ID)
		if !ok {
			out = append(out, Difference{a.Principal, None, a.State})
		} else if b.State != a.State || !slices.Equal(b.Columns, a.Columns) {
			out = append(out, Difference{a.Principal, b.State, a.State})
		}
	}
	for _, b := range was {
		out = append(out, Difference{b.Principal, b.State, None})
	}
	slices.SortFunc(out, func(a, b Difference) int { return strings.Compare(a.Principal.Name, b.Principal.Name) })
	return out
}
