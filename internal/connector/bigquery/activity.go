package bigquery

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	// The job history has no documented delay. An hour is kept back so that
	// jobs that still run are not missed.
	activityLate   = time.Hour
	activityWindow = 7 * 24 * time.Hour
	activityRows   = 50000
)

// activityQuery counts, by user, table and hour, the finished query jobs that
// referenced a table. The creation_time filter limits the bytes read.
func activityQuery(project, region string) string {
	return "SELECT UNIX_MILLIS(TIMESTAMP_TRUNC(j.creation_time, HOUR)), j.user_email, t.project_id, t.dataset_id, t.table_id, COUNT(*) FROM " +
		quote(project) + "." + quote(region) + ".INFORMATION_SCHEMA.JOBS_BY_PROJECT AS j, UNNEST(j.referenced_tables) AS t " +
		"WHERE j.creation_time > TIMESTAMP_MILLIS(CAST(? AS INT64)) AND j.creation_time <= TIMESTAMP_MILLIS(CAST(? AS INT64)) AND j.job_type = 'QUERY' AND j.state = 'DONE' " +
		"GROUP BY 1, 2, 3, 4, 5 ORDER BY 1, 2, 3, 4, 5 LIMIT " + strconv.Itoa(activityRows)
}

var errNoActivity = errors.New("bigquery: activity is read only with activity_region set")

// ReadActivity reports who queried which table, from the job history of this
// project in one region. A query that was answered from the cache names no
// table. Queries that other projects run on these tables are in their history.
func (s *session) ReadActivity(ctx context.Context, since time.Time, emit func(connector.Activity) error) (time.Time, error) {
	if s.set.region == "" {
		return since, errNoActivity
	}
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
	err := s.query(ctx, activityQuery(s.set.project, s.set.region), s.set.region[len("region-"):], []string{strconv.FormatInt(from.UnixMilli(), 10), strconv.FormatInt(through.UnixMilli(), 10)}, false,
		func(r dataRow) (bool, error) {
			v := make([]string, 6)
			for i := range v {
				if i < len(r.F) {
					if t, ok := text(field{Type: "STRING"}, r.F[i].V); ok && t != nil {
						v[i] = *t
					}
				}
			}
			n++
			last = ms(v[0])
			if v[1] == "" || v[2] != s.set.project || v[3] == "" || v[4] == "" {
				return true, nil
			}
			out = append(out, connector.Activity{At: last, Principal: s.memberID(emailMember(v[1])), Resource: s.tableID(v[3], v[4]), Action: "read", Outcome: "success",
				Native: "JOBS_BY_PROJECT", Attributes: map[string]string{"queries": v[5], "window": "one hour"}})
			return true, nil
		})
	if err != nil {
		return since, err
	}
	if n >= activityRows {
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
