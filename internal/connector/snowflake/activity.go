package snowflake

import (
	"context"
	"strconv"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	// activityLate is how late a row of ACCESS_HISTORY can appear.
	activityLate   = 3 * time.Hour
	activityWindow = 7 * 24 * time.Hour
	activityRows   = 100000
)

// ReadActivity reports who read which table, counted by the hour, from
// ACCESS_HISTORY, which needs Enterprise Edition and lags by up to three hours.
// It reads at most the last seven days in one call. Writes, query text and
// client addresses are not read.
func (s *session) ReadActivity(ctx context.Context, since time.Time, emit func(connector.Activity) error) (time.Time, error) {
	through := time.Now().UTC().Add(-activityLate).Truncate(time.Hour)
	from := since
	if oldest := through.Add(-activityWindow); from.Before(oldest) {
		from = oldest
	}
	if !from.Before(through) {
		return since, nil
	}
	var out []connector.Activity
	var last time.Time
	n := 0
	err := s.all(ctx, statement{sql: qAccessHistory, args: []string{strconv.FormatInt(from.UnixMilli(), 10), strconv.FormatInt(through.UnixMilli(), 10)}}, func(r row) error {
		n++
		at := millis(r, "hour_ms")
		last = at
		kind := "table"
		switch upperWords(r.str("object_domain")) {
		case "STAGE":
			kind = "stage"
		case "TABLE", "VIEW", "MATERIALIZED_VIEW", "EXTERNAL_TABLE":
		default:
			return nil
		}
		if r.num("object_id") == 0 || r.str("user_name") == "" {
			return nil
		}
		out = append(out, connector.Activity{At: at, Principal: s.userID(r.str("user_name")), Resource: s.idn(kind, r.num("object_id")), Action: "read", Outcome: "success",
			Native: "ACCESS_HISTORY", Attributes: map[string]string{"queries": r.str("queries"), "window": "one hour"}})
		return nil
	})
	if err != nil {
		return since, err
	}
	if n >= activityRows {
		// The answer was cut in the middle of an hour: that hour is read again.
		through = last
	}
	for _, a := range out {
		if a.At.Before(through) {
			if err := emit(a); err != nil {
				return since, err
			}
		}
	}
	return through, nil
}
