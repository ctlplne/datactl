package awsaccount

import (
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

// graph loads collected facts into the access evaluation of the product, the
// way the inventory stores them.
type graph struct {
	t          *testing.T
	objects    map[string]*access.Object
	principals map[string]*access.Principal
	edges      []*access.Edge
	grants     []*access.Grant
}

func build(t *testing.T, l listing, facts []connector.AccessFact) *graph {
	t.Helper()
	g := &graph{t: t, objects: map[string]*access.Object{}, principals: map[string]*access.Principal{}}
	for id, o := range l.objects {
		g.objects[id] = &access.Object{ID: ids.New(), Kind: o.Kind, Name: o.Name, Path: o.Ref.Path, Attributes: o.Attributes}
	}
	for id, o := range l.objects {
		for p := o.Parent; p != ""; p = l.objects[p].Parent {
			g.objects[id].Within = append(g.objects[id].Within, g.objects[p])
		}
	}
	for _, f := range facts {
		switch {
		case f.Principal != nil:
			p := f.Principal
			g.principals[p.Ref.ID] = &access.Principal{ID: ids.New(), ProviderID: p.Ref.ID, Kind: p.Kind, Name: p.Name, Attributes: p.Attributes}
		case f.Membership != nil:
			m := f.Membership
			member, group := g.principals[m.Member], g.principals[m.Group]
			if member == nil || group == nil {
				t.Errorf("membership %s in %s names a principal that did not come before it", m.Member, m.Group)
				continue
			}
			g.edges = append(g.edges, &access.Edge{ID: ids.New(), Member: member.ID, Group: group.ID, Inherits: m.Inherits, Condition: m.Condition})
		case f.Grant != nil:
			x := f.Grant
			p, o := g.principals[x.Principal], g.objects[x.Resource]
			if p == nil || o == nil {
				t.Errorf("grant of %s on %s is dangling", x.Principal, x.Resource)
				continue
			}
			g.grants = append(g.grants, &access.Grant{ID: ids.New(), Object: o.ID, Principal: p.ID, Actions: x.Actions, Native: x.Native,
				Deny: x.Effect == "deny", Condition: x.Condition, Attributes: x.Attributes})
		}
	}
	return g
}

// ask evaluates one principal, object and action.
func (g *graph) ask(principal, object, action string) access.Access {
	g.t.Helper()
	p, o := g.principals[principal], g.objects[object]
	if p == nil || o == nil {
		g.t.Fatalf("unknown principal %s or object %s", principal, object)
	}
	var list []*access.Principal
	for _, x := range g.principals {
		list = append(list, x)
	}
	graph := access.NewGraph(ids.New(), Kind, time.Now(), list, g.edges)
	return access.NewEvaluator(graph, o, action, g.grants).For(p)
}
