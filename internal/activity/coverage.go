package activity

import (
	"context"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Coverage says for one source which part of a time window has no evidence. An
// answer without events means "nothing happened" only where this is empty.
type Coverage struct {
	Source     string      `json:"source_id"`
	SourceName string      `json:"source_name"`
	Feeds      []FeedBrief `json:"feeds"`
	Uncovered  []Stretch   `json:"uncovered" doc:"Parts of the window without evidence; empty means the feeds cover it as far as their limits go"`
}

// FeedBrief is what an answer needs to know about a feed.
type FeedBrief struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Kind         string     `json:"kind"`
	State        string     `json:"state"`
	Detail       string     `json:"detail,omitempty"`
	KnownFrom    *time.Time `json:"known_from,omitempty"`
	KnownThrough *time.Time `json:"known_through,omitempty"`
	Limits       string     `json:"limits"`
}

// Stretch is a part of a window.
type Stretch struct {
	From   time.Time `json:"from"`
	To     time.Time `json:"to"`
	Reason string    `json:"reason" doc:"no_feed, before_first_record, after_known_through, retention, or why records were lost"`
	Feed   string    `json:"feed_id,omitempty"`
}

type span struct{ from, to time.Time }

// uncovered subtracts the spans from a window.
func uncovered(window span, have []span) []span {
	slices.SortFunc(have, func(a, b span) int { return a.from.Compare(b.from) })
	var out []span
	at := window.from
	for _, s := range have {
		if s.to.Before(at) || s.from.After(window.to) {
			continue
		}
		if s.from.After(at) {
			out = append(out, span{at, s.from})
		}
		if s.to.After(at) {
			at = s.to
		}
	}
	if at.Before(window.to) {
		out = append(out, span{at, window.to})
	}
	return out
}

func coverage(ctx context.Context, tx db.Tx, source ids.UUID, from, to time.Time, cutoff time.Time) (*Coverage, error) {
	c := &Coverage{Source: ids.Format("src", source), Feeds: []FeedBrief{}, Uncovered: []Stretch{}}
	if err := tx.QueryRow(ctx, "SELECT name FROM sources WHERE id = $1", source.String()).Scan(&c.SourceName); err != nil {
		return nil, err
	}
	if from.Before(cutoff) {
		end := cutoff
		if to.Before(end) {
			end = to
		}
		c.Uncovered = append(c.Uncovered, Stretch{From: from, To: end, Reason: "retention"})
		from = end
	}
	rows, err := tx.Query(ctx, "SELECT id::text, name, kind, state, state_detail, known_from, known_through FROM activity_feeds WHERE source_id = $1 ORDER BY name", source.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var have []span
	var first, last time.Time
	evidence := 0
	for rows.Next() {
		var f FeedBrief
		var id string
		if err := rows.Scan(&id, &f.Name, &f.Kind, &f.State, &f.Detail, &f.KnownFrom, &f.KnownThrough); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		f.ID, f.Limits = ids.Format("afd", u), kinds[f.Kind].limits
		c.Feeds = append(c.Feeds, f)
		// Counters have no time of use and are no evidence about a window.
		if f.Kind == FeedStatements {
			continue
		}
		evidence++
		if f.KnownFrom != nil && f.KnownThrough != nil {
			have = append(have, span{*f.KnownFrom, *f.KnownThrough})
			if first.IsZero() || f.KnownFrom.Before(first) {
				first = *f.KnownFrom
			}
			if f.KnownThrough.After(last) {
				last = *f.KnownThrough
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, s := range uncovered(span{from, to}, have) {
		reason := "no_records"
		switch {
		case evidence == 0:
			reason = "no_feed"
		case first.IsZero() || !s.to.After(first):
			reason = "before_first_record"
		case !s.from.Before(last):
			reason = "after_known_through"
		}
		c.Uncovered = append(c.Uncovered, Stretch{From: s.from, To: s.to, Reason: reason})
	}
	gaps, err := tx.Query(ctx, `SELECT f.id::text, g.reason, g.from_at, g.to_at FROM activity_gaps g JOIN activity_feeds f ON f.id = g.feed_id
		WHERE f.source_id = $1 AND g.lost AND g.to_at >= $2 AND g.from_at <= $3 ORDER BY g.from_at, g.id LIMIT 500`, source.String(), from, to)
	if err != nil {
		return nil, err
	}
	defer gaps.Close()
	for gaps.Next() {
		var id string
		var s Stretch
		if err := gaps.Scan(&id, &s.Reason, &s.From, &s.To); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		s.Feed = ids.Format("afd", u)
		if s.From.Before(from) {
			s.From = from
		}
		if s.To.After(to) {
			s.To = to
		}
		c.Uncovered = append(c.Uncovered, s)
	}
	slices.SortStableFunc(c.Uncovered, func(a, b Stretch) int { return a.From.Compare(b.From) })
	return c, gaps.Err()
}
