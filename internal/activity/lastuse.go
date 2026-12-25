package activity

import (
	"context"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Ranking and access reviews ask when readers last used data. An answer of "not
// used" is only as good as the evidence for the whole time it speaks about, so
// it says since when the evidence has no break.

const (
	// Records that end this far in the past say nothing about the time since.
	lastUseBehind = 48 * time.Hour
	// Nobody is asked about use longer ago than this.
	lastUseReach = 366 * 24 * time.Hour
)

// useSince returns the time from which the use of a source is known without a
// break until now: the zero time when there is no feed that tells of single
// events, or the newest evidence is old. A stretch that lost records ends it.
func useSince(ctx context.Context, tx db.Tx, source ids.UUID, now time.Time) (time.Time, error) {
	set, err := loadSettings(ctx, tx)
	if err != nil {
		return time.Time{}, err
	}
	from := now.AddDate(0, 0, -set.RetentionDays)
	// Counters have no time of use and are no evidence about a window.
	rows, err := tx.Query(ctx, "SELECT known_from, known_through FROM activity_feeds WHERE source_id = $1 AND kind <> $2 AND known_from IS NOT NULL AND known_through IS NOT NULL", source.String(), FeedStatements)
	if err != nil {
		return time.Time{}, err
	}
	defer rows.Close()
	var have []span
	var last time.Time
	for rows.Next() {
		var s span
		if err := rows.Scan(&s.from, &s.to); err != nil {
			return time.Time{}, err
		}
		have = append(have, s)
		if s.to.After(last) {
			last = s.to
		}
	}
	if err := rows.Err(); err != nil {
		return time.Time{}, err
	}
	if len(have) == 0 || last.Before(now.Add(-lastUseBehind)) || !last.After(from) {
		return time.Time{}, nil
	}
	since := from
	for _, s := range uncovered(span{from, last}, have) {
		if s.to.After(since) {
			since = s.to
		}
	}
	var lost *time.Time
	if err := tx.QueryRow(ctx, "SELECT max(g.to_at) FROM activity_gaps g JOIN activity_feeds f ON f.id = g.feed_id WHERE f.source_id = $1 AND g.lost", source.String()).Scan(&lost); err != nil {
		return time.Time{}, err
	}
	if lost != nil && lost.After(since) {
		since = *lost
	}
	if !since.Before(last) {
		return time.Time{}, nil
	}
	return since, nil
}

// LastUsed tells since when the use of a source is known without a break, and
// the last use of the objects by account. A use that names no account is
// returned under the nil account of its object, and a use of an account that
// names no object under the nil object: whoever asks cannot then say that
// something was not used.
func (s *Service) LastUsed(ctx context.Context, tx db.Tx, source ids.UUID, objects []ids.UUID) (time.Time, map[ids.UUID]map[ids.UUID]time.Time, error) {
	now := s.now()
	since, err := useSince(ctx, tx, source, now)
	if err != nil {
		return time.Time{}, nil, err
	}
	list := make([]string, len(objects))
	for i, o := range objects {
		list[i] = o.String()
	}
	// A denied attempt is no use. An attempt of unknown outcome may have been.
	rows, err := tx.Query(ctx, `SELECT COALESCE(object_id::text, ''), COALESCE(principal_id::text, ''), max(at) FROM activity
		WHERE source_id = $1 AND (object_id = ANY($2::uuid[]) OR object_id IS NULL) AND outcome <> $3 AND action = ANY($4) AND at >= $5 GROUP BY 1, 2`,
		source.String(), list, OutcomeDenied, []string{ActionRead, ActionWrite, ActionDelete, ActionShare}, now.Add(-lastUseReach))
	if err != nil {
		return time.Time{}, nil, err
	}
	defer rows.Close()
	used := map[ids.UUID]map[ids.UUID]time.Time{}
	for rows.Next() {
		var object, principal string
		var at time.Time
		if err := rows.Scan(&object, &principal, &at); err != nil {
			return time.Time{}, nil, err
		}
		o, p := ids.Nil, ids.Nil
		if object != "" {
			if o, err = ids.ParseUUID(object); err != nil {
				return time.Time{}, nil, err
			}
		}
		if principal != "" {
			if p, err = ids.ParseUUID(principal); err != nil {
				return time.Time{}, nil, err
			}
		}
		if used[o] == nil {
			used[o] = map[ids.UUID]time.Time{}
		}
		used[o][p] = at
	}
	return since, used, rows.Err()
}
