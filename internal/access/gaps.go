package access

import (
	"context"
	"maps"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// A gap is permissions that the source did not let datactl read: of an object
// with everything inside it, or of the members of a group. What was known there
// is kept and evaluated, and every answer that rests on it says since when it
// could not be confirmed.

// markObjects notes on each object the oldest gap on itself or on a container
// around it, as known at a time.
func markObjects(ctx context.Context, tx db.Tx, objects []*Object, at time.Time) error {
	byID := map[string][]*Object{}
	var list []string
	for _, o := range objects {
		for _, x := range o.chain() {
			id := x.ID.String()
			if _, ok := byID[id]; !ok {
				list = append(list, id)
			}
			byID[id] = append(byID[id], o)
		}
	}
	rows, err := tx.Query(ctx, "SELECT target_id::text, first_seen_at FROM access_gaps WHERE target_type = 'object' AND target_id = ANY($1::uuid[]) AND "+valid(at, "$2"), list, timeArg(at))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var since time.Time
		if err := rows.Scan(&id, &since); err != nil {
			return err
		}
		for _, o := range byID[id] {
			if o.Unread.IsZero() || since.Before(o.Unread) {
				o.Unread = since.UTC()
			}
		}
	}
	return rows.Err()
}

// groupGaps reads the groups of a source whose members could not be read.
func groupGaps(ctx context.Context, tx db.Tx, source ids.UUID, at time.Time) (map[ids.UUID]time.Time, error) {
	rows, err := tx.Query(ctx, "SELECT target_id::text, first_seen_at FROM access_gaps WHERE source_id = $1 AND target_type = 'group' AND "+valid(at, "$2"),
		source.String(), timeArg(at))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[ids.UUID]time.Time{}
	for rows.Next() {
		var id string
		var since time.Time
		if err := rows.Scan(&id, &since); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		out[u] = since.UTC()
	}
	return out, rows.Err()
}

// withGaps returns the graph with another picture of which groups are unread.
// A graph that is kept between questions stays as it is.
func (g *Graph) withGaps(unread map[ids.UUID]time.Time) *Graph {
	if maps.EqualFunc(g.unread, unread, time.Time.Equal) {
		return g
	}
	c := *g
	c.unread = unread
	return &c
}

// UnreadSince reports since when the members of a group could not be read.
func (g *Graph) UnreadSince(group ids.UUID) (time.Time, bool) {
	t, ok := g.unread[group]
	return t, ok
}

// Unconfirmed reports since when the answer about this object and action rests
// on permissions that could not be read again: those of the object or of a
// container around it, or the members of a group that a grant here leads to.
func (e *Evaluator) Unconfirmed() (time.Time, bool) {
	since := e.o.Unread
	if len(e.g.unread) > 0 {
		seen := map[ids.UUID]bool{}
		e.covering(func(_ *Object, g *Grant, _ string) { e.g.below(g.Principal, seen) })
		for id := range seen {
			if t, ok := e.g.unread[id]; ok && (since.IsZero() || t.Before(since)) {
				since = t
			}
		}
	}
	return since, !since.IsZero()
}

// unconfirmedSentence is what an answer says about it.
func unconfirmedSentence(since time.Time) string {
	return "These permissions could not be confirmed since " + since.UTC().Format(time.RFC3339) +
		": the source did not let datactl read all of them. What is shown is what was last known, and somebody may have gained or lost access since then."
}
