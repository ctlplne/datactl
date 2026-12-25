package snowflake

import (
	"context"
	"fmt"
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

// ReadActivity reports who read which table, one event for each query and
// object, from ACCESS_HISTORY, which needs Enterprise Edition and lags by up to
// three hours. Writes, query text and client addresses are not read.
func (s *session) ReadActivity(ctx context.Context, since time.Time, emit func(connector.Activity) error) (time.Time, error) {
	from, through, more := connector.ActivitySpan(since, time.Now(), activityLate, activityWindow)
	if !from.Before(through) {
		return since, nil
	}
	var out []connector.Activity
	var last time.Time
	n := 0
	err := s.all(ctx, statement{sql: qAccessHistory, args: []string{strconv.FormatInt(from.UnixMilli(), 10), strconv.FormatInt(through.UnixMilli(), 10)}}, func(r row) error {
		n++
		at := millis(r, "at_ms")
		last = at
		kind := "table"
		switch upperWords(r.str("object_domain")) {
		case "STAGE":
			kind = "stage"
		case "TABLE", "VIEW", "MATERIALIZED_VIEW", "EXTERNAL_TABLE":
		default:
			return nil
		}
		if r.num("object_id") == 0 || r.str("user_name") == "" || r.str("query_id") == "" {
			return nil
		}
		out = append(out, connector.Activity{At: at, Principal: s.userID(r.str("user_name")), Resource: s.idn(kind, r.num("object_id")), Action: "read", Outcome: "success",
			Native: "ACCESS_HISTORY", Attributes: map[string]string{"event_id": r.str("query_id") + "/" + r.str("object_id"), "query_id": r.str("query_id")}})
		return nil
	})
	if err != nil {
		return since, err
	}
	if n >= activityRows {
		// The answer was cut: what comes after its last row is read next.
		if !last.After(from) {
			return since, fmt.Errorf("snowflake: more than %d accesses began in one millisecond", activityRows)
		}
		through, more = last, true
	}
	for _, a := range out {
		if err := emit(a); err != nil {
			return since, err
		}
	}
	if more {
		return through, fmt.Errorf("%w: further history is waiting", connector.ErrIncomplete)
	}
	return through, nil
}
