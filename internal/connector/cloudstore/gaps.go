package cloudstore

import (
	"maps"
	"slices"

	"github.com/ctlplne/datactl/internal/connector"
)

// Gaps are what a collection of permissions could not look into. Each names a
// container or a group, so that what was known there stays and everything else
// that the collection did not see ends.
type Gaps struct {
	objects, groups map[string]string // ID to the first reason
	off             map[string]bool   // objects whose service is turned off
}

func note(m *map[string]string, id, reason string) {
	if *m == nil {
		*m = map[string]string{}
	}
	if _, ok := (*m)[id]; !ok {
		(*m)[id] = reason
	}
}

// Object records that the permissions of an object, with everything inside it,
// could not be read. The reason is safe text.
func (g *Gaps) Object(id, reason string) {
	if g.off[id] {
		delete(g.off, id)
		delete(g.objects, id)
	}
	note(&g.objects, id, reason)
}

// Off records that the provider says that the service of an object is turned
// off. A refusal of the same object wins.
func (g *Gaps) Off(id, reason string) {
	if _, refused := g.objects[id]; refused {
		return
	}
	note(&g.objects, id, reason)
	if g.off == nil {
		g.off = map[string]bool{}
	}
	g.off[id] = true
}

// Group records that the members of a group could not be read. The group has
// to be reported before the gap.
func (g *Gaps) Group(id, reason string) { note(&g.groups, id, reason) }

// Clone returns a copy to which more can be added.
func (g *Gaps) Clone() Gaps {
	return Gaps{objects: maps.Clone(g.objects), groups: maps.Clone(g.groups), off: maps.Clone(g.off)}
}

// Emit reports the gaps in a stable order.
func (g *Gaps) Emit(emit func(connector.AccessFact) error) error {
	for _, x := range []struct {
		list  map[string]string
		group bool
	}{{g.objects, false}, {g.groups, true}} {
		keys := make([]string, 0, len(x.list))
		for k := range x.list {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			gap := &connector.Gap{Object: k, Reason: x.list[k], Off: g.off[k]}
			if x.group {
				gap = &connector.Gap{Group: k, Reason: x.list[k]}
			}
			if err := emit(connector.AccessFact{Gap: gap}); err != nil {
				return err
			}
		}
	}
	return nil
}
