// Package access answers who can reach which data and why. It evaluates the
// permission facts that connectors collected with the rules of the provider
// they came from, explains every path, and can say what a change would do
// before anybody makes it. What the facts do not settle is reported as unknown
// or conditional, never as "no access".
package access

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

// Principal is an account, group or role of one source.
type Principal struct {
	ID         ids.UUID
	ProviderID string
	Kind       string // user, group, role, service, application, agent, link, anonymous, everyone or external
	Name       string
	Email      string
	Enabled    *bool
	Attributes map[string]string
	Identity   ids.UUID
}

// Actor reports whether the principal can act by itself. Groups and roles
// without a login only pass rights on. When nobody can say who is in one, it
// stands for its members: leaving it out would look as if nobody had access.
func (p *Principal) Actor() bool { return p.Kind != "group" && p.Kind != "role" || p.Opaque() }

// Opaque reports a group or role whose members the source does not reveal.
func (p *Principal) Opaque() bool {
	return (p.Kind == "group" || p.Kind == "role") && p.Attributes["members"] == connector.MembersUnknown
}

// Outside reports somebody who belongs to another organisation.
func (p *Principal) Outside() bool { return p.Attributes["outside"] == "true" }

// Broad reports whether the principal stands for people nobody listed.
func (p *Principal) Broad() bool { return p.Kind == "everyone" || p.Kind == "anonymous" }

// Edge makes a member of a group.
type Edge struct {
	ID         ids.UUID
	Member     ids.UUID
	Group      ids.UUID
	Inherits   bool // the member holds the group's rights without doing anything
	Condition  string
	ExpiresAt  time.Time
	ChangeRef  string
	Attributes map[string]string
	Since      time.Time
}

// Grant gives a principal rights on an object.
type Grant struct {
	ID         ids.UUID
	Object     ids.UUID
	Principal  ids.UUID
	Actions    []string
	Native     string
	Deny       bool
	Columns    []string
	Condition  string
	ExpiresAt  time.Time
	ChangeRef  string
	Attributes map[string]string
	Since      time.Time
}

// Object is the thing somebody wants to reach, with the containers around it
// from the nearest to the outermost.
type Object struct {
	ID         ids.UUID
	Kind       string
	Name       string
	Path       string
	Columns    []string // all columns of a table, when they are known
	Attributes map[string]string
	Protection map[string]string
	Within     []*Object
	// Unread is since when the permissions here or around here could not be
	// read; zero when they were.
	Unread time.Time
}

func (o *Object) chain() []*Object { return append([]*Object{o}, o.Within...) }

// Graph holds the principals and memberships of one source at one time.
type Graph struct {
	Source      ids.UUID
	SourceKind  string
	CollectedAt time.Time // when the permissions were last read completely
	Complete    bool      // the last collection finished
	principals  map[ids.UUID]*Principal
	up          map[ids.UUID][]*Edge   // by member
	down        map[ids.UUID][]*Edge   // by group
	gone        map[ids.UUID]bool      // memberships that a what-if question leaves out
	unread      map[ids.UUID]time.Time // groups whose members could not be read, since when
	broad       []ids.UUID             // principals that include everybody of the source
	at          time.Time
}

// NewGraph indexes facts as they were at the given time.
func NewGraph(source ids.UUID, kind string, at time.Time, principals []*Principal, edges []*Edge) *Graph {
	g := &Graph{Source: source, SourceKind: kind, at: at, principals: make(map[ids.UUID]*Principal, len(principals)), up: map[ids.UUID][]*Edge{}, down: map[ids.UUID][]*Edge{}}
	for _, p := range principals {
		g.principals[p.ID] = p
		if p.Broad() {
			g.broad = append(g.broad, p.ID)
		}
	}
	slices.SortFunc(g.broad, func(a, b ids.UUID) int { return strings.Compare(a.String(), b.String()) })
	for _, e := range edges {
		if g.principals[e.Member] == nil || g.principals[e.Group] == nil {
			continue
		}
		g.up[e.Member] = append(g.up[e.Member], e)
		g.down[e.Group] = append(g.down[e.Group], e)
	}
	return g
}

// Principal returns one principal or nil.
func (g *Graph) Principal(id ids.UUID) *Principal { return g.principals[id] }

// Groups returns the direct memberships of a principal.
func (g *Graph) Groups(id ids.UUID) []*Edge { return g.left(g.up[id]) }

// Members returns the direct members of a group.
func (g *Graph) Members(id ids.UUID) []*Edge { return g.left(g.down[id]) }

func (g *Graph) left(es []*Edge) []*Edge {
	if len(g.gone) == 0 || !slices.ContainsFunc(es, func(e *Edge) bool { return g.gone[e.ID] }) {
		return es
	}
	return slices.DeleteFunc(slices.Clone(es), func(e *Edge) bool { return g.gone[e.ID] })
}

// Without returns the graph as it would be after memberships ended. It shares
// everything else with the original, so asking hundreds of times is cheap.
func (g *Graph) Without(edges ...ids.UUID) *Graph {
	if len(edges) == 0 {
		return g
	}
	c := *g
	c.gone = maps.Clone(g.gone)
	if c.gone == nil {
		c.gone = map[ids.UUID]bool{}
	}
	for _, e := range edges {
		c.gone[e] = true
	}
	return &c
}

// hold says how a principal comes to hold the rights of another.
type hold struct {
	via    []*Edge  // from the principal outwards; nil for itself
	step   bool     // needs an explicit step, such as SET ROLE
	open   []string // conditions the facts do not settle
	source ids.UUID
}

func (h hold) better(o hold) bool {
	if h.step != o.step {
		return !h.step
	}
	if (len(h.open) == 0) != (len(o.open) == 0) {
		return len(h.open) == 0
	}
	return len(h.via) < len(o.via)
}

// reach returns every principal whose rights p can use on an object, each with
// its best path. Cycles end by themselves, because a principal is entered again
// only when the path to it got better.
func (g *Graph) reach(p ids.UUID, o *Object, r *rules) map[ids.UUID]hold {
	out := map[ids.UUID]hold{p: {source: p}}
	queue := []ids.UUID{p}
	self := g.principals[p]
	if r.joins != nil && self != nil {
		for _, b := range g.broad {
			if _, seen := out[b]; !seen && r.joins(g.principals[b], self) {
				out[b] = hold{source: p}
				queue = append(queue, b)
			}
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		from := out[cur]
		for _, e := range g.Groups(cur) {
			if !e.ExpiresAt.IsZero() && !e.ExpiresAt.After(g.at) {
				continue
			}
			ok, step, cond := r.edge(e, o)
			if !ok {
				continue
			}
			h := hold{via: append(slices.Clip(from.via), e), step: from.step || step, open: from.open, source: p}
			if cond != "" {
				h.open = append(slices.Clip(from.open), cond)
			}
			if old, seen := out[e.Group]; seen && !h.better(old) {
				continue
			}
			out[e.Group] = h
			queue = append(queue, e.Group)
		}
	}
	// What was given to everybody. Callers without a sign-in are not among
	// "everybody who signed in", but they are among "everybody except some".
	stranger := self != nil && self.Kind == "anonymous"
	for _, b := range g.broad {
		if r.joins != nil {
			break // handled above
		}
		if _, seen := out[b]; !seen && (!stranger || g.principals[b].Kind == "anonymous") {
			out[b] = hold{source: p}
		}
	}
	return out
}

// becomes returns the principals that p can act as, with the memberships that
// allow it.
func (g *Graph) becomes(p ids.UUID, r *rules) map[ids.UUID][]*Edge {
	out := map[ids.UUID][]*Edge{}
	if r.become == nil {
		return out
	}
	type item struct {
		id  ids.UUID
		via []*Edge
	}
	queue := []item{{id: p}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, e := range g.Groups(cur.id) {
			if !e.ExpiresAt.IsZero() && !e.ExpiresAt.After(g.at) || !r.become(e) || e.Group == p {
				continue
			}
			if _, seen := out[e.Group]; seen {
				continue
			}
			via := append(slices.Clip(cur.via), e)
			out[e.Group] = via
			queue = append(queue, item{e.Group, via})
		}
	}
	return out
}

// below returns everybody who directly or indirectly belongs to a principal,
// the principal included.
func (g *Graph) below(p ids.UUID, seen map[ids.UUID]bool) {
	if seen[p] {
		return
	}
	seen[p] = true
	stack := []ids.UUID{p}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, e := range g.Members(cur) {
			if !seen[e.Member] {
				seen[e.Member] = true
				stack = append(stack, e.Member)
			}
		}
	}
}
