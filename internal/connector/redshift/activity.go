package redshift

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	// The SYS views have no documented delay. A quarter of an hour is kept
	// back for queries that still run.
	activityLate   = 15 * time.Minute
	activityWindow = 24 * time.Hour
	activityRows   = 100000
	stamp          = "2006-01-02 15:04:05.000000"
)

// ReadActivity reports who scanned which table, one event for each query and
// table, from SYS_QUERY_DETAIL and SYS_QUERY_HISTORY. A user that is neither a
// superuser nor has unrestricted access sees only its own queries, which is
// not the activity of the warehouse, so it is refused. No query text is read.
func (s *session) ReadActivity(ctx context.Context, since time.Time, emit func(connector.Activity) error) (time.Time, error) {
	rt, err := s.rightsOf(ctx, s.scan)
	if err != nil {
		return since, err
	}
	if !rt.relations {
		return since, errors.New("redshift: this user sees only its own queries: ALTER USER " + quote(rt.user) + " SYSLOG ACCESS UNRESTRICTED")
	}
	from, through, more := connector.ActivitySpan(since, time.Now(), activityLate, activityWindow)
	if !from.Before(through) {
		return since, nil
	}
	ids := map[string]string{}
	schemas, err := s.schemas(ctx, connector.Scope{})
	if err != nil {
		return since, err
	}
	for _, sc := range schemas {
		if err := optional(each(ctx, s.scan, qClasses, []string{sc.name}, func(v record) { ids[key(sc.name, v["relname"])] = v["oid"] })); err != nil {
			return since, err
		}
	}
	var out []connector.Activity
	var last time.Time
	n := 0
	err = each(ctx, s.scan, qActivity, []string{from.Format(stamp), through.Format(stamp)}, func(v record) {
		n++
		at, err := time.Parse(stamp, v["started"])
		if err != nil {
			return
		}
		last = at
		// table_name is database.schema.table (the sample of SYS_QUERY_DETAIL).
		parts := strings.Split(v["table_name"], ".")
		if len(parts) != 3 || parts[0] != s.set.database || v["username"] == "" {
			return
		}
		oid, known := ids[key(parts[1], parts[2])]
		if !known {
			return
		}
		out = append(out, connector.Activity{At: at, Principal: s.principalID("user", v["username"]), Resource: s.tableID(oid, parts[1], parts[2]), Action: "read", Outcome: "success",
			// Query identifiers can be reused over time, so the start is part of
			// the identity of the event.
			Native: "SYS_QUERY_DETAIL", Attributes: map[string]string{"event_id": v["query_id"] + "/" + v["started"] + "/" + v["table_name"], "query_id": v["query_id"]}})
	})
	if err != nil {
		return since, err
	}
	if n >= activityRows {
		if !last.After(from) {
			return since, fmt.Errorf("redshift: more than %d scans began in one microsecond", activityRows)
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
