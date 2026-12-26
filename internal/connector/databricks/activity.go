package databricks

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	// activityLate is a guess with a margin: the documentation does not say how
	// late a row of a system table can appear.
	activityLate   = 3 * time.Hour
	activityWindow = 7 * 24 * time.Hour
	activityRows   = 50000
)

// Reads of tables come from lineage, which records part of what reads; reads of
// files from the audit log. No statement text is selected.
var qActivity = `SELECT unix_millis(event_time), record_id, created_by, source_table_full_name, 'table' FROM system.access.table_lineage ` +
	`WHERE event_date >= to_date(:from) AND event_time >= :from AND event_time < :to AND source_table_full_name IS NOT NULL ` +
	`UNION ALL SELECT unix_millis(event_time), event_id, user_identity.email, request_params['path'], 'file' FROM system.access.audit ` +
	`WHERE event_date >= to_date(:from) AND event_time >= :from AND event_time < :to AND service_name = 'filesystem' AND action_name = 'filesGet' ` +
	`ORDER BY 1 LIMIT ` + strconv.Itoa(activityRows)

// ReadActivity reports who read which table and file.
func (s *session) ReadActivity(ctx context.Context, since time.Time, emit func(connector.Activity) error) (time.Time, error) {
	from, through, more := connector.ActivitySpan(since, time.Now(), activityLate, activityWindow)
	if !from.Before(through) {
		return since, nil
	}
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000") }
	var out []connector.Activity
	var last time.Time
	n := 0
	_, err := s.c.run(ctx, statement{sql: qActivity, rows: activityRows, params: []param{{"from", stamp(from), "TIMESTAMP"}, {"to", stamp(through), "TIMESTAMP"}}}, func(r []*string) error {
		var v [5]string
		for i := range min(len(r), len(v)) {
			if r[i] != nil {
				v[i] = *r[i]
			}
		}
		ms, err := strconv.ParseInt(v[0], 10, 64)
		if err != nil {
			return fmt.Errorf("databricks: a row of the history has no time")
		}
		n++
		at := time.UnixMilli(ms).UTC()
		last = at
		if v[1] == "" || v[2] == "" || v[3] == "" {
			return nil
		}
		var resource string
		if v[4] == "table" {
			parts := strings.Split(v[3], ".")
			if len(parts) != 3 {
				return nil
			}
			resource = s.id("table", parts...)
		} else {
			parts := strings.Split(strings.TrimPrefix(v[3], "/Volumes/"), "/")
			if !strings.HasPrefix(v[3], "/Volumes/") || len(parts) < 4 {
				return nil
			}
			resource = s.id("file", parts...)
		}
		out = append(out, connector.Activity{At: at, Principal: s.id("principal", v[2]), Resource: resource, Action: "read", Outcome: "success",
			Native: map[string]string{"table": "table_lineage", "file": "filesGet"}[v[4]], Attributes: map[string]string{"event_id": v[1]}})
		return nil
	})
	if err != nil {
		return since, err
	}
	if n >= activityRows {
		// The answer was cut: what comes from its last row on is read next.
		if !last.After(from) {
			return since, fmt.Errorf("databricks: more than %d reads began in one millisecond", activityRows)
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
