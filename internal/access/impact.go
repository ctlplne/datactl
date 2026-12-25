package access

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
)

// Removal is a set of permissions that a change would take away.
type Removal struct {
	Memberships []ids.UUID
	Grants      []ids.UUID
}

// Loss is one access that a change would end or narrow.
type Loss struct {
	Principal PrincipalBrief `json:"principal"`
	Object    string         `json:"object_id"`
	Path      string         `json:"path"`
	Tier      string         `json:"tier"`
	Before    State          `json:"before"`
	After     State          `json:"after"`
}

// Impact is everything a removal would change in its source.
type Impact struct {
	Losses     []Loss `json:"losses" doc:"The first 500, most sensitive objects first"`
	Total      int    `json:"total"`
	Identities int    `json:"identities"`
	Objects    int    `json:"objects"`
	Examined   int    `json:"examined" doc:"Objects that were compared"`
	Complete   bool   `json:"complete" doc:"False when the source was too large to compare everything; the numbers are then a lower bound"`
	// Unconfirmed is set when some of the permissions compared could not be
	// read again.
	Unconfirmed bool `json:"unconfirmed,omitempty" doc:"Some of the permissions this rests on could not be read again, so more or fewer may lose access"`
}

const (
	impactObjects    = 5000
	impactIdentities = 5000
	shownLosses      = 500
	// comparedAtLeast is how many objects an explanation compares for each way
	// to end an access, however many identities there are.
	comparedAtLeast = 100
)

// explanationPairs bounds the pairs of an object and an identity that one
// explanation compares for all its ways together, because somebody waits for
// it. The review of a change compares everything up to the bounds above.
var explanationPairs = 200_000

// ImpactOf compares every object that the removed permissions lead to, for
// every identity that uses them, before and after the removal.
func ImpactOf(ctx context.Context, tx db.Tx, g *Graph, action string, rm Removal) (*Impact, error) {
	out, err := impactsOf(ctx, tx, g, action, []Removal{rm}, 0)
	if err != nil {
		return nil, err
	}
	return out[0], nil
}

// reach is what one removal can change: who may lose something, and the objects
// to compare for them.
type reach struct {
	actors []*Principal
	list   []string // objects, most sensitive first
	key    string   // what the list was made from; removals often share it
}

// loaded is a batch of objects with their grants.
type loaded struct {
	objs   []*Object
	levels []string
	grants []*Grant
}

// impactsOf is ImpactOf for several removals on one source, which mostly reach
// the same objects: each list and each batch of objects is read once. With
// pairs above zero, at most about that many pairs of an object and an identity
// are compared in all; every removal then looks at as many objects as the
// others, and an impact that left some out says that it is not complete.
func impactsOf(ctx context.Context, tx db.Tx, g *Graph, action string, removals []Removal, pairs int) ([]*Impact, error) {
	out := make([]*Impact, len(removals))
	reaches := make([]reach, len(removals))
	lists := map[string][]string{}
	identities := 0
	for i, rm := range removals {
		out[i] = &Impact{Losses: []Loss{}, Complete: true}
		var err error
		if reaches[i], err = reachOf(ctx, tx, g, rm, lists, out[i]); err != nil {
			return nil, err
		}
		if len(reaches[i].list) > 0 {
			identities += len(reaches[i].actors)
		}
	}
	most := impactObjects
	if pairs > 0 && identities > 0 {
		most = min(most, max(comparedAtLeast, pairs/identities))
	}
	batches := map[string]loaded{}
	for i, rm := range removals {
		r := reaches[i]
		if len(r.actors) == 0 || len(r.list) == 0 {
			continue
		}
		if len(r.list) > most {
			r.list, out[i].Complete = r.list[:most], false
		}
		if err := compare(ctx, tx, g, action, rm, r, batches, out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// reachOf finds the identities and objects of one removal.
func reachOf(ctx context.Context, tx db.Tx, g *Graph, rm Removal, lists map[string][]string, out *Impact) (reach, error) {
	var r reach
	who := map[ids.UUID]bool{}   // identities that may lose something
	holds := map[ids.UUID]bool{} // principals whose rights are affected
	objects := map[string]bool{} // objects with affected grants
	if len(rm.Memberships) > 0 {
		going := make(map[ids.UUID]bool, len(rm.Memberships))
		for _, id := range rm.Memberships {
			going[id] = true
		}
		for _, es := range g.up {
			for _, e := range es {
				if !going[e.ID] || g.gone[e.ID] {
					continue
				}
				g.below(e.Member, who)
				holds[e.Group] = true
				stack := []ids.UUID{e.Group}
				for len(stack) > 0 {
					cur := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					for _, up := range g.Groups(cur) {
						if !holds[up.Group] {
							holds[up.Group] = true
							stack = append(stack, up.Group)
						}
					}
				}
			}
		}
	}
	if len(rm.Grants) > 0 {
		rows, err := tx.Query(ctx, "SELECT object_id::text, principal_id::text FROM grants WHERE id = ANY($1::uuid[])", texts(rm.Grants))
		if err != nil {
			return r, err
		}
		for rows.Next() {
			var o, p string
			if err := rows.Scan(&o, &p); err != nil {
				rows.Close()
				return r, err
			}
			objects[o] = true
			u, err := ids.ParseUUID(p)
			if err != nil {
				rows.Close()
				return r, err
			}
			if h := g.principals[u]; h != nil && h.Broad() {
				for id := range g.principals {
					who[id] = true
				}
			}
			g.below(u, who)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return r, err
		}
	}
	if len(holds) > 0 {
		var list []string
		for h := range holds {
			list = append(list, h.String())
		}
		rows, err := tx.Query(ctx, "SELECT DISTINCT object_id::text FROM grants WHERE principal_id = ANY($1::uuid[]) AND ended_at IS NULL LIMIT $2", list, impactObjects+1)
		if err != nil {
			return r, err
		}
		for rows.Next() {
			var o string
			if err := rows.Scan(&o); err != nil {
				rows.Close()
				return r, err
			}
			objects[o] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return r, err
		}
	}
	for id := range who {
		if p := g.principals[id]; p != nil && p.Actor() {
			r.actors = append(r.actors, p)
		}
	}
	slices.SortFunc(r.actors, func(a, b *Principal) int { return strings.Compare(a.Name+a.ID.String(), b.Name+b.ID.String()) })
	if len(r.actors) > impactIdentities {
		r.actors, out.Complete = r.actors[:impactIdentities], false
	}
	if len(r.actors) == 0 || len(objects) == 0 {
		return r, nil
	}
	roots := slices.Sorted(maps.Keys(objects))
	r.key = strings.Join(roots, " ")
	list, ok := lists[r.key]
	if !ok {
		// A grant on a container reaches what is inside it.
		rows, err := tx.Query(ctx, `WITH RECURSIVE down AS (
				SELECT id FROM objects WHERE id = ANY($1::uuid[])
				UNION SELECT o.id FROM objects o JOIN down ON o.parent_id = down.id WHERE o.removed_at IS NULL)
			SELECT o.id::text FROM objects o JOIN down USING (id) WHERE o.kind = ANY($2) AND o.removed_at IS NULL
			ORDER BY array_position(ARRAY['restricted','confidential','internal','public',''], o.max_tier), o.path LIMIT $3`, roots, inventory.ContentKinds, impactObjects+1)
		if err != nil {
			return r, err
		}
		for rows.Next() {
			var o string
			if err := rows.Scan(&o); err != nil {
				rows.Close()
				return r, err
			}
			list = append(list, o)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return r, err
		}
		lists[r.key] = list
	}
	if len(list) > impactObjects {
		list, out.Complete = list[:impactObjects], false
	}
	r.list = list
	return r, nil
}

// compare evaluates the objects of a removal with and without it.
func compare(ctx context.Context, tx db.Tx, g *Graph, action string, rm Removal, r reach, batches map[string]loaded, out *Impact) error {
	after := g.Without(rm.Memberships...)
	losers, lost := map[ids.UUID]bool{}, map[ids.UUID]bool{}
	n := 0
	for chunk := range slices.Chunk(r.list, reachBatch) {
		key := fmt.Sprintf("%s %d %d", r.key, n, len(chunk))
		n++
		b, ok := batches[key]
		if !ok {
			var err error
			if b.objs, b.levels, err = loadObjects(ctx, tx, chunk); err != nil {
				return err
			}
			var all []ids.UUID
			seen := map[ids.UUID]bool{}
			for _, o := range b.objs {
				for _, x := range objectIDs(o) {
					if !seen[x] {
						seen[x] = true
						all = append(all, x)
					}
				}
			}
			if b.grants, err = LoadGrants(ctx, tx, all, time.Time{}); err != nil {
				return err
			}
			if err := markObjects(ctx, tx, b.objs, time.Time{}); err != nil {
				return err
			}
			batches[key] = b
		}
		for i, o := range b.objs {
			out.Examined++
			was := NewEvaluator(g, o, action, b.grants)
			if _, ok := was.Unconfirmed(); ok {
				out.Unconfirmed = true
			}
			will := was.WithoutGrants(rm.Grants...).WithGraph(after)
			for _, p := range r.actors {
				was := was.For(p)
				if stateRank[was.State] < stateRank[Possible] {
					continue
				}
				a := will.For(p)
				if a.State == was.State && slices.Equal(a.Columns, was.Columns) {
					continue
				}
				out.Total++
				losers[p.ID], lost[o.ID] = true, true
				if len(out.Losses) < shownLosses {
					out.Losses = append(out.Losses, Loss{Principal: brief(p), Object: ids.Format("obj", o.ID), Path: o.Path, Tier: b.levels[i], Before: was.State, After: a.State})
				}
			}
		}
	}
	out.Identities, out.Objects = len(losers), len(lost)
	return nil
}

func texts(list []ids.UUID) []string {
	out := make([]string, len(list))
	for i, u := range list {
		out[i] = u.String()
	}
	return out
}

// Describe names a principal for people.
func Describe(p *Principal) PrincipalBrief { return brief(p) }

// Path returns the path of the evaluated object.
func (e *Evaluator) Path() string { return e.o.Path }

// Object returns the evaluated object with its containers.
func (e *Evaluator) Object() *Object { return e.o }

// After returns the evaluator as it would be after a removal.
func (e *Evaluator) After(rm Removal) *Evaluator {
	return e.WithoutGrants(rm.Grants...).WithGraph(e.g.Without(rm.Memberships...))
}

// StateOf evaluates one principal by its ID.
func (e *Evaluator) StateOf(id ids.UUID) State {
	p := e.g.principals[id]
	if p == nil {
		return None
	}
	return e.For(p).State
}

// Way tells the best way of a principal in words, or nothing without one.
func (e *Evaluator) Way(id ids.UUID) string {
	p := e.g.principals[id]
	if p == nil {
		return ""
	}
	if a := e.For(p); len(a.Paths) > 0 {
		return e.words(a.Paths[0])
	}
	return ""
}
