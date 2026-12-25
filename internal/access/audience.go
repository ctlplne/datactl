package access

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/ids"
)

func init() { api.MapError(ErrNoFix, http.StatusUnprocessableEntity, "no_removal_possible") }

// Each evaluates every identity that any grant could reach, in no particular
// order. It is All without the sorting, and without looking at identities that
// no grant leads to, so that ranking a whole source stays affordable.
func (e *Evaluator) Each(yield func(Access)) {
	seen := map[ids.UUID]bool{}
	everybody := false
	e.covering(func(_ *Object, g *Grant, _ string) {
		if g.Deny {
			return
		}
		if h := e.g.principals[g.Principal]; h != nil && h.Broad() {
			everybody = true
		}
		e.g.below(g.Principal, seen)
	})
	one := func(p *Principal) {
		if p != nil && p.Actor() {
			if a := e.For(p); a.State != None {
				yield(a)
			}
		}
	}
	if everybody {
		for _, p := range e.g.principals {
			one(p)
		}
		return
	}
	for id := range seen {
		one(e.g.principals[id])
	}
}

// Signature is equal for two objects of one graph exactly when every identity
// gets the same answer for both. It covers what the rules of a provider read:
// the grants that cover the object, all grants of its own, the containers
// around it and its own attributes, protection and columns.
func (e *Evaluator) Signature() string {
	var b strings.Builder
	add := func(parts ...string) {
		for _, p := range parts {
			b.WriteString(strconv.Itoa(len(p)))
			b.WriteByte(':')
			b.WriteString(p)
		}
	}
	attrs := func(m map[string]string, skip string) {
		keys := make([]string, 0, len(m))
		for k := range m {
			if k != skip {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		add(strconv.Itoa(len(keys)))
		for _, k := range keys {
			add(k, m[k])
		}
	}
	add(e.o.Kind, strconv.FormatBool(strings.HasPrefix(e.o.Name, "system.")))
	attrs(e.o.Attributes, "provider_id")
	attrs(e.o.Protection, "")
	add(e.o.Columns...)
	for _, c := range e.o.Within {
		add("in", c.ID.String())
	}
	var own []string
	for _, g := range e.grants[e.o.ID] {
		raw, _ := json.Marshal([]any{g.Principal.String(), g.Actions, g.Native, g.Deny, g.Columns, g.Condition, g.Attributes}) // map keys are sorted
		own = append(own, string(raw))
	}
	slices.Sort(own)
	add(own...)
	e.covering(func(on *Object, g *Grant, open string) {
		if on.ID != e.o.ID {
			add("covers", g.ID.String(), open)
		}
	})
	return b.String()
}

// ErrNoFix means that datactl knows no removal it could carry out that ends an
// access.
var ErrNoFix = errors.New("access: datactl cannot end this access at the source")

// FixFor returns the best way to end the access of one account: one that
// datactl can carry out, then the one that affects the fewest others.
func (e *Evaluator) FixFor(principal ids.UUID) (Fix, error) {
	who := e.g.principals[principal]
	if who == nil {
		return Fix{}, ErrNotFound
	}
	if s := e.For(who).State; stateRank[s] < stateRank[Possible] {
		return Fix{}, fmt.Errorf("%w: the account has no such access now", ErrState)
	}
	list, _ := e.fixes(who)
	for _, f := range list { // sorted: possible first, then fewest others
		if f.Possible {
			return f, nil
		}
	}
	return Fix{}, ErrNoFix
}

// Affected returns every identity whose access a removal could change: those
// below a membership that goes and below the holder of a grant that goes. A
// grant to everybody affects everybody. Whoever is not in the answer keeps
// every access.
func (g *Graph) Affected(rm Removal, holders []ids.UUID) (who map[ids.UUID]bool, everybody bool) {
	who = map[ids.UUID]bool{}
	going := map[ids.UUID]bool{}
	for _, id := range rm.Memberships {
		going[id] = true
	}
	if len(going) > 0 {
		for _, es := range g.up {
			for _, e := range es {
				if going[e.ID] {
					g.below(e.Member, who)
				}
			}
		}
	}
	for _, h := range holders {
		if p := g.principals[h]; p != nil && p.Broad() {
			return who, true
		}
		g.below(h, who)
	}
	return who, false
}

// Holder returns the principal of a grant that covers the object.
func (e *Evaluator) Holder(grant ids.UUID) ids.UUID {
	for _, list := range e.grants {
		for _, g := range list {
			if g.ID == grant {
				return g.Principal
			}
		}
	}
	return ids.Nil
}

// Words tells a path in one sentence.
func (e *Evaluator) Words(pa Path) string { return e.words(pa) }

// Removal is what the fix takes away.
func (f Fix) Removal() Removal { return f.removal }

// StateByID is the state of one principal of the graph.
func (e *Evaluator) StateByID(principal ids.UUID) State {
	who := e.g.principals[principal]
	if who == nil {
		return None
	}
	return e.For(who).State
}
