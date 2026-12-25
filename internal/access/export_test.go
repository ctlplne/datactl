package access

import (
	"maps"
	"slices"
)

// RuleKinds names the kinds of sources that have rules of their own.
func RuleKinds() []string { return slices.Sorted(maps.Keys(ruleSets)) }

// Fixes exposes the proposals to tests that try them on a real server.
func (e *Evaluator) Fixes(who *Principal) []Fix {
	out, _ := e.fixes(who)
	return out
}

// Refs returns the change references of the steps, in order.
func (e *Evaluator) Refs(f Fix) []string {
	var out []string
	for _, id := range f.removal.Memberships {
		for _, es := range e.g.up {
			for _, x := range es {
				if x.ID == id {
					out = append(out, x.ChangeRef)
				}
			}
		}
	}
	for _, id := range f.removal.Grants {
		for _, gs := range e.grants {
			for _, x := range gs {
				if x.ID == id {
					out = append(out, x.ChangeRef)
				}
			}
		}
	}
	return out
}

// ImpactsOf is what an explanation computes for its ways to end an access.
var ImpactsOf = impactsOf
