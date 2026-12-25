package postgres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	defaultSampleRows = 1000
	fetchSize         = 500
	valueCap          = 1 << 20 // characters kept of one value
	sampleOvershoot   = 1.1
	minSampledPages   = 30    // below this SYSTEM sampling is too coarse for a small table
	bernoulliMaxPages = 20000 // BERNOULLI reads every page, so only tables up to about 160 MB use it
)

// column is what ReadTable needs to know about one column.
type column struct {
	name     string
	typ      string
	typeOID  uint32
	readable bool
	binary   bool // a value of this type contains bytea
	isBytea  bool
	isBool   bool // bool::text is "true", but psql prints t and f
}

// selectExpr renders a column as text the way psql prints it. Binary content
// is never returned, only its size.
func (c column) selectExpr() string {
	q := pgx.Identifier{c.name}.Sanitize()
	switch {
	case !c.readable:
		return "NULL::text"
	case c.isBytea:
		return "CASE WHEN " + q + " IS NULL THEN NULL ELSE '<bytea ' || pg_catalog.octet_length(" + q + ") || ' bytes>' END"
	case c.binary:
		return "CASE WHEN " + q + " IS NULL THEN NULL ELSE '<value containing binary data, ' || pg_catalog.octet_length(" + q + "::text) || ' characters withheld>' END"
	}
	if c.isBool {
		return "CASE " + q + " WHEN true THEN 't' WHEN false THEN 'f' END"
	}
	return "pg_catalog.left(" + q + "::text, " + strconv.Itoa(valueCap) + ")"
}

type relation struct {
	oid, nsp     uint32
	schema, name string
	kind         string
	rlsEnabled   bool
	rlsForced    bool
	rlsActive    bool
	policies     int
	tuples       float64
	pages        int64
	sizePages    int64
	canSelect    bool
	anyCol       bool
	usage        bool
	options      []string
}

// ReadTable reads rows from one relation under the plan's bounds.
func (s *session) ReadTable(ctx context.Context, ref connector.Ref, plan connector.ReadPlan, emit func(connector.Row) error) (stats connector.ReadStats, err error) {
	dbOID, relOID, ok := parseRelID(ref.ID)
	if !ok {
		return stats, fmt.Errorf("postgres: %q is not a relation ID of this connector", ref.ID)
	}
	_, dbs, err := s.listDatabases(ctx)
	if err != nil {
		return stats, err
	}
	var db *dbInfo
	for i := range dbs {
		if dbs[i].oid == dbOID {
			db = &dbs[i]
		}
	}
	if db == nil {
		return stats, fmt.Errorf("%w: the database no longer exists", connector.ErrNotFound)
	}
	if !db.canOpen || !db.allowConn {
		return stats, fmt.Errorf("%w: no CONNECT privilege on the database", connector.ErrDenied)
	}
	err = s.inTx(ctx, db.name, func(tx pgx.Tx, pc *pconn) error {
		// Sampling must not start at a synchronised position of another scan.
		if _, err := tx.Exec(ctx, "SET LOCAL synchronize_seqscans = off"); err != nil && pc.info.product == "postgresql" {
			return wrapQuery(err)
		}
		rel, cols, err := s.loadRelation(ctx, tx, pc, relOID)
		if err != nil {
			return err
		}
		stats, err = s.readRelation(ctx, tx, rel, cols, plan, emit)
		return err
	})
	return stats, wrapReadErr(err)
}

func wrapReadErr(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "42501":
			return fmt.Errorf("%w: %s", connector.ErrDenied, pe.Message)
		case "42P01":
			return fmt.Errorf("%w: %s", connector.ErrNotFound, pe.Message)
		}
	}
	return err
}

func (s *session) loadRelation(ctx context.Context, tx pgx.Tx, pc *pconn, oid uint32) (relation, []column, error) {
	var r relation
	err := tx.QueryRow(ctx, `SELECT c.oid, c.relnamespace, n.nspname::text, c.relname::text, c.relkind::text, c.relrowsecurity, c.relforcerowsecurity,
		pg_catalog.row_security_active(c.oid), (SELECT count(*) FROM pg_catalog.pg_policy p WHERE p.polrelid = c.oid)::int,
		c.reltuples::float8, c.relpages::bigint, CASE WHEN c.relkind IN ('r','m') THEN pg_catalog.pg_relation_size(c.oid) / current_setting('block_size')::bigint ELSE 0 END,
		pg_catalog.has_table_privilege(c.oid, 'SELECT'), pg_catalog.has_any_column_privilege(c.oid, 'SELECT'), pg_catalog.has_schema_privilege(c.relnamespace, 'USAGE'),
		coalesce(c.reloptions, '{}'::text[])
		FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE c.oid = $1 AND c.relkind IN ('r','p','v','m','f')`, oid).Scan(&r.oid, &r.nsp, &r.schema, &r.name, &r.kind, &r.rlsEnabled, &r.rlsForced,
		&r.rlsActive, &r.policies, &r.tuples, &r.pages, &r.sizePages, &r.canSelect, &r.anyCol, &r.usage, &r.options)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, nil, fmt.Errorf("%w: relation %d no longer exists", connector.ErrNotFound, oid)
	}
	if err != nil {
		return r, nil, wrapQuery(err)
	}
	if r.kind == "f" {
		return r, nil, errors.New("postgres: foreign tables are not read because the query would leave this server through a foreign data wrapper")
	}
	if !r.usage {
		return r, nil, fmt.Errorf("%w: no USAGE on schema %s", connector.ErrDenied, r.schema)
	}
	if !r.canSelect && !r.anyCol {
		return r, nil, fmt.Errorf("%w: no SELECT on %s.%s", connector.ErrDenied, r.schema, r.name)
	}
	multirange := ""
	if pc.info.versionNum >= 140000 && pc.info.product == "postgresql" {
		multirange = " UNION ALL SELECT r.rngsubtype FROM pg_catalog.pg_range r WHERE r.rngmultitypid = t.oid"
	}
	// One recursive term only: PostgreSQL does not allow a recursive reference
	// inside a chain of UNIONs, so the ways a type can contain another are
	// gathered in a lateral subquery.
	rows, err := tx.Query(ctx, `WITH RECURSIVE ty(root, oid) AS (
			SELECT a.atttypid, a.atttypid FROM pg_catalog.pg_attribute a WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped
			UNION
			SELECT ty.root, nxt.oid FROM ty JOIN pg_catalog.pg_type t ON t.oid = ty.oid
			CROSS JOIN LATERAL (
				SELECT t.typbasetype AS oid WHERE t.typtype = 'd'
				UNION ALL SELECT t.typelem WHERE t.typelem <> 0 AND t.typlen = -1 AND t.typtype <> 'd'
				UNION ALL SELECT r.rngsubtype FROM pg_catalog.pg_range r WHERE r.rngtypid = t.oid`+multirange+`
				UNION ALL SELECT a.atttypid FROM pg_catalog.pg_attribute a WHERE t.typtype = 'c' AND a.attrelid = t.typrelid AND a.attnum > 0 AND NOT a.attisdropped
			) nxt
		), bin AS (SELECT root, bool_or(oid = 'pg_catalog.bytea'::regtype) AS has FROM ty GROUP BY root)
		SELECT a.attname::text, pg_catalog.format_type(a.atttypid, a.atttypmod), a.atttypid, pg_catalog.has_column_privilege(a.attrelid, a.attnum, 'SELECT'), coalesce(bin.has, false),
		(a.atttypid = 'pg_catalog.bool'::regtype OR t.typbasetype = 'pg_catalog.bool'::regtype)
		FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_type t ON t.oid = a.atttypid LEFT JOIN bin ON bin.root = a.atttypid
		WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum`, oid)
	if err != nil {
		return r, nil, wrapQuery(err)
	}
	defer rows.Close()
	var cols []column
	for rows.Next() {
		var c column
		var can *bool
		if err := rows.Scan(&c.name, &c.typ, &c.typeOID, &can, &c.binary, &c.isBool); err != nil {
			return r, nil, err
		}
		c.readable = can != nil && *can
		c.isBytea = c.typeOID == 17
		cols = append(cols, c)
	}
	return r, cols, rows.Err()
}

func (s *session) readRelation(ctx context.Context, tx pgx.Tx, r relation, cols []column, plan connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	var stats connector.ReadStats
	var notes []string
	// Column selection: unrequested columns are not read, unreadable ones are
	// returned as nulls and reported.
	var chosen []column
	for _, c := range cols {
		if len(plan.Columns) > 0 && !slices.Contains(plan.Columns, c.name) {
			continue
		}
		chosen = append(chosen, c)
	}
	if len(chosen) == 0 {
		return stats, errors.New("postgres: none of the requested columns exist")
	}
	denied := 0
	exprs := make([]string, len(chosen))
	for i, c := range chosen {
		exprs[i] = c.selectExpr()
		if !c.readable {
			denied++
		}
	}
	if denied > 0 {
		notes = append(notes, fmt.Sprintf("%d of %d requested columns are not readable by this role and are returned as nulls", denied, len(chosen)))
	}
	list := strings.Join(exprs, ", ")
	from := pgx.Identifier{r.schema, r.name}.Sanitize()

	maxRows := plan.MaxRows
	sample := plan.Mode == "sample"
	if sample && maxRows <= 0 {
		maxRows = defaultSampleRows
	}
	var query string
	complete := !sample
	limit := ""
	if maxRows > 0 {
		limit = " LIMIT " + strconv.FormatInt(maxRows+1, 10) // one extra row proves there is more
	}
	switch {
	case !sample:
		query = "SELECT " + list + " FROM " + from + limit
		stats.Method = "full read, server-side cursor in heap (ctid) order"
	case r.kind == "v":
		query = "SELECT " + list + " FROM " + from + limit
		stats.Method = fmt.Sprintf("first %d rows of the view (a view cannot be sampled)", maxRows)
		notes = append(notes, "rows are the first rows the view returns, not a random sample")
		complete = false
	default:
		est := r.tuples
		assumed := false
		if est <= 0 {
			est = float64(r.sizePages) * 50
			assumed = est > 0
			if assumed {
				notes = append(notes, "the table has no row statistics; the sample size is derived from its size on disk and is approximate")
			}
		}
		pages := r.pages
		if pages <= 0 {
			pages = r.sizePages
		}
		target := float64(maxRows)
		switch {
		case est < 2*target:
			query = "SELECT " + list + " FROM " + from + limit
			stats.Method = fmt.Sprintf("full scan limited to %d rows (the table is about as small as the sample)", maxRows)
			complete = true
			if r.tuples <= 0 && !assumed {
				notes = append(notes, "the table has no row statistics and no size; it was read from the start")
			}
		default:
			method, pct := sampleMethod(est, pages, target)
			seed := plan.Seed
			if seed < 0 {
				seed = -seed
			}
			p := strconv.FormatFloat(pct, 'f', 6, 64)
			query = "SELECT " + list + " FROM " + from + " TABLESAMPLE " + method + " (" + p + ") REPEATABLE (" + strconv.FormatInt(seed%2147483647, 10) + ")" + limit
			stats.Method = fmt.Sprintf("TABLESAMPLE %s (%s) REPEATABLE (%d)", method, strings.TrimRight(strings.TrimRight(p, "0"), "."), seed%2147483647)
			complete = false
			if method == "SYSTEM" {
				notes = append(notes, "SYSTEM sampling picks whole pages, so rows that were stored together are sampled together")
			}
		}
	}
	// Row level security as this reader sees it.
	switch {
	case r.rlsActive:
		notes = append(notes, fmt.Sprintf("row level security is active for this role (%d policies exist); only rows the policies allow were visible, so the result is not the whole table", r.policies))
		complete = false
	case r.rlsEnabled:
		notes = append(notes, "row level security is enabled but does not apply to this role (owner, BYPASSRLS or superuser); other roles see fewer rows")
	}
	if r.kind == "v" {
		if !slices.Contains(r.options, "security_invoker=true") {
			notes = append(notes, "the view runs with its owner's privileges and row security, so what this role read may differ from what the owner or other roles see")
		}
	}
	if denied > 0 {
		complete = false
	}
	// A server-side cursor keeps memory bounded on both sides.
	if _, err := tx.Exec(ctx, "DECLARE datactl_read NO SCROLL CURSOR FOR "+query); err != nil { //nolint:gosec // identifiers quoted by pgx.Identifier; numbers formatted here
		return stats, wrapQuery(err)
	}
	vals := make([]*string, len(chosen))
	dest := make([]any, len(chosen))
	for i := range dest {
		dest[i] = &vals[i]
	}
	limited := false
	truncated := false
	start := time.Now()
	var bytes int64
read:
	for {
		batch := fetchSize
		if maxRows > 0 {
			batch = int(min(int64(fetchSize), maxRows-stats.Rows+1))
		}
		if err := s.throttle(ctx); err != nil {
			return stats, err
		}
		rows, err := tx.Query(ctx, "FETCH FORWARD "+strconv.Itoa(batch)+" FROM datactl_read")
		if err != nil {
			return stats, wrapQuery(err)
		}
		got := 0
		for rows.Next() {
			got++
			if maxRows > 0 && stats.Rows >= maxRows {
				limited = true
				break
			}
			vals = make([]*string, len(chosen))
			for i := range dest {
				dest[i] = &vals[i]
			}
			if err := rows.Scan(dest...); err != nil {
				rows.Close()
				return stats, err
			}
			var rb int64
			for _, v := range vals {
				if v != nil {
					rb += int64(len(*v))
					if len([]rune(*v)) >= valueCap {
						truncated = true
					}
				}
			}
			if plan.MaxBytes > 0 && stats.Bytes+rb > plan.MaxBytes && stats.Rows > 0 {
				limited = true
				break
			}
			stats.Rows++
			stats.Bytes += rb
			bytes += rb
			if err := emit(connector.Row{Number: stats.Rows, Values: vals}); err != nil {
				rows.Close()
				return stats, err
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return stats, wrapQuery(err)
		}
		if limited || got == 0 {
			break read
		}
		if bps := s.cfg.Budget.BytesPerSecond; bps > 0 {
			due := start.Add(time.Duration(float64(bytes) / float64(bps) * float64(time.Second)))
			if err := sleep(ctx, time.Until(due)); err != nil {
				return stats, err
			}
		}
	}
	if limited {
		complete = false
		if !sample {
			notes = append(notes, "stopped at the configured row or byte limit; more rows exist")
		}
	}
	if sample && stats.Rows < maxRows && strings.HasPrefix(stats.Method, "TABLESAMPLE") {
		notes = append(notes, fmt.Sprintf("the sample returned %d of the %d requested rows; the table statistics may be out of date", stats.Rows, maxRows))
	}
	if truncated {
		notes = append(notes, fmt.Sprintf("values longer than %d characters were cut", valueCap))
		complete = false
	}
	stats.Complete = complete
	stats.Note = strings.Join(notes, "; ")
	return stats, nil
}

// sampleMethod picks SYSTEM (whole pages, cheap) or BERNOULLI (rows, reads the
// whole table) and the percentage that reaches target rows with high
// probability. Large tables always use SYSTEM so that a sample never costs a
// full scan.
func sampleMethod(est float64, pages int64, target float64) (method string, pct float64) {
	base := target / est * 100
	method, expected := "BERNOULLI", target
	e := float64(pages) * base / 100
	if e >= minSampledPages || pages > bernoulliMaxPages {
		method, expected = "SYSTEM", max(e, 0.1)
	}
	// Overshoot by the sampling noise so that the sample reaches the target.
	return method, min(100, base*(sampleOvershoot+3/math.Sqrt(expected)))
}
