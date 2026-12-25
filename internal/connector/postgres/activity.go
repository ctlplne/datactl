package postgres

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/connector"
)

// ErrActivityUnavailable means the server offers no activity source this
// connector can prove. The text says what is missing.
var ErrActivityUnavailable = errors.New("postgres: no activity source is available")

var verbRE = regexp.MustCompile(`^[A-Za-z]{2,12}$`)

// ReadActivity reports cumulative per-role statement counters from the
// pg_stat_statements extension when it is installed and readable.
//
// What it proves: which role ran how many statements of which kind in which
// database since the statistics were last reset. What it cannot: when each
// statement ran (At is the time of this read), which table it touched, or the
// client address. Statement text is never returned because it can contain
// literal values; only the leading verb is kept. csvlog and pgaudit are not
// read: they live in files on the database server, outside the SQL interface.
func (s *session) ReadActivity(ctx context.Context, since time.Time, emit func(connector.Activity) error) (time.Time, error) {
	through := time.Now().UTC()
	sys, _, err := s.listDatabases(ctx)
	if err != nil {
		return since, err
	}
	var skipped int64
	err = s.inTx(ctx, s.primaryDB(), func(tx pgx.Tx, _ *pconn) error {
		var extSchema *string
		if err := tx.QueryRow(ctx, "SELECT (SELECT n.nspname::text FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'pg_stat_statements')").Scan(&extSchema); err != nil {
			return wrapQuery(err)
		}
		if extSchema == nil {
			return errors.Join(ErrActivityUnavailable, errors.New("the pg_stat_statements extension is not installed in database "+s.primaryDB()))
		}
		var readable bool
		if err := tx.QueryRow(ctx, "SELECT pg_catalog.pg_has_role(current_user, 'pg_read_all_stats', 'USAGE') OR (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = current_user)").Scan(&readable); err != nil {
			return wrapQuery(err)
		}
		if !readable {
			return errors.Join(ErrActivityUnavailable, errors.New("the role lacks pg_read_all_stats, so statistics of other roles are hidden"))
		}
		rows, err := tx.Query(ctx, `SELECT userid, dbid, queryid::text, calls, rows, total_exec_time,
			CASE WHEN query LIKE '<insufficient%' THEN '' ELSE upper(split_part(ltrim(query), ' ', 1)) END
			FROM `+pgx.Identifier{*extSchema, "pg_stat_statements"}.Sanitize()+` ORDER BY dbid, userid, queryid`) //nolint:gosec // identifier quoted by pgx
		if err != nil {
			// The extension may live in another schema.
			return errors.Join(ErrActivityUnavailable, wrapQuery(err))
		}
		defer rows.Close()
		for rows.Next() {
			var user, db uint32
			var qid string
			var calls, nrows int64
			var total float64
			var verb string
			if err := rows.Scan(&user, &db, &qid, &calls, &nrows, &total, &verb); err != nil {
				return err
			}
			if !verbRE.MatchString(verb) {
				verb = "OTHER"
			}
			if user == 0 {
				skipped++
				continue
			}
			a := connector.Activity{At: through, Principal: roleID(sys, user), Resource: dbID(sys, db), Action: actionOfVerb(verb), Outcome: "success",
				Native: verb, Volume: nrows,
				Attributes: map[string]string{"calls": strconv.FormatInt(calls, 10), "total_exec_ms": strconv.FormatFloat(total, 'f', 1, 64), "queryid": qid,
					"window": "cumulative since the statistics were last reset", "attribution": "database only"}}
			if err := emit(a); err != nil {
				return err
			}
		}
		return rows.Err()
	})
	if err != nil {
		return since, err
	}
	return through, nil
}

func actionOfVerb(v string) string {
	switch strings.ToUpper(v) {
	case "SELECT", "WITH", "COPY", "FETCH", "SHOW", "EXPLAIN", "TABLE", "VALUES":
		return "read"
	case "INSERT", "UPDATE", "MERGE":
		return "write"
	case "DELETE", "TRUNCATE":
		return "delete"
	}
	return "admin"
}
