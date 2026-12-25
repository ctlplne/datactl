package activity

import (
	"context"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/ids"
)

// window is a weekly time in which a service is expected to work.
type window struct {
	principal ids.UUID
	days      []int
	from, to  int // minutes of the day; to before from runs over midnight
	zone      *time.Location
}

func (w window) holds(at time.Time) bool {
	t := at.In(w.zone)
	minute, day := t.Hour()*60+t.Minute(), int(t.Weekday())
	if w.from < w.to {
		return slices.Contains(w.days, day) && minute >= w.from && minute < w.to
	}
	// A window over midnight belongs to the day on which it starts.
	return slices.Contains(w.days, day) && minute >= w.from || slices.Contains(w.days, (day+6)%7) && minute < w.to
}

func (d *detection) loadWindows(ctx context.Context) error {
	rows, err := d.tx.Query(ctx, "SELECT COALESCE(principal_id::text,''), days, from_minute, to_minute, time_zone FROM activity_windows WHERE source_id = $1", d.source.String())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var w window
		var principal, zone string
		if err := rows.Scan(&principal, &w.days, &w.from, &w.to, &zone); err != nil {
			return err
		}
		if principal != "" {
			if w.principal, err = ids.ParseUUID(principal); err != nil {
				return err
			}
		}
		if w.zone, err = time.LoadLocation(zone); err != nil {
			w.zone = time.UTC
		}
		d.windows = append(d.windows, w)
	}
	return rows.Err()
}

// outsideWindow reports whether windows apply to the service of an event and
// whether its time is outside all of them.
func (d *detection) outsideWindow(e *seenEvent) (outside, set bool) {
	for _, w := range d.windows {
		if !w.principal.IsNil() && w.principal != e.principal {
			continue
		}
		set = true
		if w.holds(e.at) {
			return false, true
		}
	}
	return set, set
}
