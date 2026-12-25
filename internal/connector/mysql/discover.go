package mysql

import (
	"context"
	"database/sql"
	"fmt"
	"hash/fnv"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// pageSize is the number of tables listed per page; tests lower it.
var pageSize = 500

const (
	// binCollate orders and compares names byte by byte. The information
	// schema's own collation can be case-insensitive (MariaDB), which would let
	// a keyset cursor skip a table whose name differs only in case.
	binCollate = "utf8mb3_bin"
)

// unsupportedEngines hold data somewhere the connector must not follow, or
// hold none: a query would leave this server or never return what a user
// stored.
var unsupportedEngines = map[string]string{
	"FEDERATED":  "reads go through to another MySQL server and are not made",
	"FEDERATEDX": "reads go through to another MySQL server and are not made",
	"CONNECT":    "reads can go through to another server or file and are not made",
	"SPIDER":     "reads go through to other servers and are not made",
	"BLACKHOLE":  "stores nothing, so there is nothing to read",
	"SEQUENCE":   "generates numbers and stores nothing",
}

// schemaInfo is one database.
type schemaInfo struct {
	name, charset, collation string
}

// listSchemas returns the in-scope databases the account can see, in binary
// name order. When databases names specific databases, the ones that are not
// visible are returned in missing.
func (s *session) listSchemas(ctx context.Context) (visible []schemaInfo, missing []string, err error) {
	var all []schemaInfo
	err = s.retry(ctx, func() error {
		all = all[:0]
		return s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
			rows, err := c.QueryContext(ctx, `SELECT SCHEMA_NAME, IFNULL(DEFAULT_CHARACTER_SET_NAME,''), IFNULL(DEFAULT_COLLATION_NAME,'')
				FROM information_schema.SCHEMATA ORDER BY SCHEMA_NAME COLLATE `+binCollate)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var d schemaInfo
				if err := rows.Scan(&d.name, &d.charset, &d.collation); err != nil {
					return err
				}
				all = append(all, d)
			}
			return rows.Err()
		})
	})
	if err != nil {
		return nil, nil, err
	}
	if s.st.all {
		for _, d := range all {
			if !isSystemSchema(d.name) {
				visible = append(visible, d)
			}
		}
		return visible, nil, nil
	}
	names := slices.Clone(s.st.databases)
	slices.Sort(names)
	for _, want := range names {
		i := slices.IndexFunc(all, func(d schemaInfo) bool { return d.name == want })
		if i < 0 {
			missing = append(missing, want)
			continue
		}
		visible = append(visible, all[i])
	}
	return visible, missing, nil
}

func (d schemaInfo) object(tables int64, denied string, note string) connector.Object {
	o := connector.Object{
		Ref:        connector.Ref{Namespace: d.name, ID: dbID(d.name), Path: d.name},
		Kind:       "database",
		Name:       d.name,
		State:      connector.StatePresent,
		Attributes: map[string]string{"charset": d.charset, "collation": d.collation, "tables": strconv.FormatInt(tables, 10)},
	}
	switch {
	case denied != "":
		o.State, o.StateNote = connector.StateDenied, denied
	case note != "":
		o.StateNote = note
	}
	return o
}

// countTables counts the tables and views of a database visible to the account.
// It reads names only, which is cheap even with tens of thousands of tables.
func (s *session) countTables(ctx context.Context, schema string) (n int64, err error) {
	err = s.retry(ctx, func() error {
		return s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
			return c.QueryRowContext(ctx, "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?", schema).Scan(&n)
		})
	})
	return n, err
}

// Discover lists databases, tables, views and partitions in a stable order.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Object) error, checkpoint func(string) error) error {
	c, err := parseCursor(cur)
	if err != nil {
		return err
	}
	schemas, missing, err := s.listSchemas(ctx)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		grants, gerr := s.ownGrants(ctx)
		if gerr == nil && grants.seesAllDatabases() {
			return fmt.Errorf("%w: database %q does not exist", connector.ErrNotFound, missing[0])
		}
		for _, name := range missing {
			if !scope.MayContain(name) {
				continue
			}
			o := schemaInfo{name: name}.object(0, "the database is not visible to this account: it does not exist, or the account holds no privilege on it (the server does not say which without the SHOW DATABASES privilege)", "")
			if err := emit(o); err != nil {
				return err
			}
		}
	}
	// Databases first, with what the account may do in them.
	var grants *ownGrantSet
	for _, d := range schemas {
		if !scope.MayContain(d.name) {
			continue
		}
		n, err := s.countTables(ctx, d.name)
		if err != nil {
			return err
		}
		var denied, note string
		if n == 0 {
			if grants == nil {
				if g, gerr := s.ownGrants(ctx); gerr == nil {
					grants = g
				}
			}
			switch {
			case grants != nil && !grants.reaches(d.name):
				denied = "the database is listed because the account holds SHOW DATABASES, but it holds no privilege on anything in it"
			default:
				note = "the account sees no tables or views in this database: it is empty, or the account holds no privilege on its tables"
			}
		}
		if err := emit(d.object(n, denied, note)); err != nil {
			return err
		}
	}
	for _, d := range schemas {
		if !scope.MayContain(d.name) || (c.Schema != "" && d.name < c.Schema) {
			continue
		}
		after := ""
		if d.name == c.Schema {
			if c.Done {
				continue
			}
			after = c.Table
		}
		if err := s.discoverSchema(ctx, d, scope, after, emit, checkpoint); err != nil {
			return err
		}
		if err := checkpoint(cursor{Schema: d.name, Done: true}.String()); err != nil {
			return err
		}
	}
	return nil
}

// tableRow is one row of information_schema.TABLES.
type tableRow struct {
	name, ttype, engine         string
	rows, data, index, avg      sql.NullInt64
	created, updated            sql.NullString
	collation, options, comment string
}

type columnRow struct {
	name, dataType, colType, extra, charset, comment, key string
	nullable, readable                                    bool
	genHash                                               string
	ordinal                                               int
}

type viewRow struct {
	definer, security, updatable, check, defHash string
}

type partRow struct {
	name, sub, method, expr, submethod string
	ordinal                            int
	rows, data                         sql.NullInt64
}

// namesSQL lists one page of table names after a name, in binary order.
func namesSQL(limit int) string {
	return `SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME COLLATE ` + binCollate +
		` > ? ORDER BY TABLE_NAME COLLATE ` + binCollate + ` LIMIT ` + strconv.Itoa(limit)
}

// discoverSchema lists one database page by page. Memory is bounded by the page
// size, not by the number of tables.
func (s *session) discoverSchema(ctx context.Context, d schemaInfo, scope connector.Scope, after string, emit func(connector.Object) error, checkpoint func(string) error) error {
	for {
		var names []string
		err := s.retry(ctx, func() error {
			names = names[:0]
			return s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
				return each(ctx, c, namesSQL(pageSize), []any{d.name, after}, func(rows *sql.Rows) error {
					var n string
					if err := rows.Scan(&n); err != nil {
						return err
					}
					names = append(names, n)
					return nil
				})
			})
		})
		if err != nil {
			return err
		}
		if len(names) == 0 {
			return nil
		}
		objs, err := s.tablePage(ctx, d, names)
		if err != nil {
			return err
		}
		for _, o := range objs {
			if ok, _ := scope.Match(d.name + "/" + o.table); !ok {
				continue
			}
			for _, obj := range o.objects {
				if err := emit(obj); err != nil {
					return err
				}
			}
		}
		after = names[len(names)-1]
		if err := checkpoint(cursor{Schema: d.name, Table: after}.String()); err != nil {
			return err
		}
		if len(names) < pageSize {
			return nil
		}
	}
}

type pagedTable struct {
	table   string
	objects []connector.Object
}

// tablePage reads the details of the tables between the first and the last
// name of a page. The statistics columns are asked for only here, in a range of
// at most one page: asking for them while ordering and limiting would make the
// server compute them for every table that follows.
func (s *session) tablePage(ctx context.Context, d schemaInfo, names []string) ([]pagedTable, error) {
	first, last := names[0], names[len(names)-1]
	inPage := make(map[string]bool, len(names))
	for _, n := range names {
		inPage[n] = true
	}
	tables := map[string]*tableRow{}
	cols := map[string][]columnRow{}
	views := map[string]viewRow{}
	parts := map[string][]partRow{}
	err := s.retry(ctx, func() error {
		clear(tables)
		clear(cols)
		clear(views)
		clear(parts)
		return s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
			rng := ` TABLE_SCHEMA = ? AND TABLE_NAME COLLATE ` + binCollate + ` BETWEEN ? AND ? `
			if err := each(ctx, c, `SELECT TABLE_NAME, IFNULL(TABLE_TYPE,''), IFNULL(ENGINE,''), TABLE_ROWS, DATA_LENGTH, INDEX_LENGTH, AVG_ROW_LENGTH,
				CAST(CREATE_TIME AS CHAR), CAST(UPDATE_TIME AS CHAR), IFNULL(TABLE_COLLATION,''), IFNULL(CREATE_OPTIONS,''), IFNULL(TABLE_COMMENT,'')
				FROM information_schema.TABLES WHERE`+rng, []any{d.name, first, last}, func(rows *sql.Rows) error {
				t := &tableRow{}
				if err := rows.Scan(&t.name, &t.ttype, &t.engine, &t.rows, &t.data, &t.index, &t.avg, &t.created, &t.updated, &t.collation, &t.options, &t.comment); err != nil {
					return err
				}
				if inPage[t.name] {
					tables[t.name] = t
				}
				return nil
			}); err != nil {
				return err
			}
			if err := each(ctx, c, `SELECT TABLE_NAME, ORDINAL_POSITION, COLUMN_NAME, DATA_TYPE, COLUMN_TYPE, IS_NULLABLE, IFNULL(COLUMN_COMMENT,''),
				IFNULL(EXTRA,''), IFNULL(PRIVILEGES,''), IFNULL(CHARACTER_SET_NAME,''), IFNULL(COLUMN_KEY,''), MD5(IFNULL(GENERATION_EXPRESSION,''))
				FROM information_schema.COLUMNS WHERE`+rng+`ORDER BY TABLE_NAME COLLATE `+binCollate+`, ORDINAL_POSITION`, []any{d.name, first, last}, func(rows *sql.Rows) error {
				var tn, nullable, privs string
				var cr columnRow
				if err := rows.Scan(&tn, &cr.ordinal, &cr.name, &cr.dataType, &cr.colType, &nullable, &cr.comment, &cr.extra, &privs, &cr.charset, &cr.key, &cr.genHash); err != nil {
					return err
				}
				cr.nullable = nullable == "YES"
				cr.readable = hasPrivilege(privs, "select")
				cols[tn] = append(cols[tn], cr)
				return nil
			}); err != nil {
				return err
			}
			hasViews, hasParts := false, false
			for _, t := range tables {
				hasViews = hasViews || t.ttype == "VIEW"
				hasParts = hasParts || strings.Contains(strings.ToLower(t.options), "partitioned")
			}
			if hasViews {
				if err := each(ctx, c, `SELECT TABLE_NAME, IFNULL(DEFINER,''), IFNULL(SECURITY_TYPE,''), IFNULL(IS_UPDATABLE,''), IFNULL(CHECK_OPTION,''), MD5(IFNULL(VIEW_DEFINITION,''))
					FROM information_schema.VIEWS WHERE`+rng, []any{d.name, first, last}, func(rows *sql.Rows) error {
					var tn string
					var v viewRow
					if err := rows.Scan(&tn, &v.definer, &v.security, &v.updatable, &v.check, &v.defHash); err != nil {
						return err
					}
					views[tn] = v
					return nil
				}); err != nil {
					return err
				}
			}
			if hasParts {
				return each(ctx, c, `SELECT TABLE_NAME, PARTITION_NAME, IFNULL(SUBPARTITION_NAME,''), IFNULL(PARTITION_ORDINAL_POSITION,0),
					IFNULL(PARTITION_METHOD,''), IFNULL(PARTITION_EXPRESSION,''), IFNULL(SUBPARTITION_METHOD,''), TABLE_ROWS, DATA_LENGTH
					FROM information_schema.PARTITIONS WHERE`+rng+`AND PARTITION_NAME IS NOT NULL
					ORDER BY TABLE_NAME COLLATE `+binCollate+`, PARTITION_ORDINAL_POSITION, SUBPARTITION_ORDINAL_POSITION`, []any{d.name, first, last}, func(rows *sql.Rows) error {
					var tn string
					var p partRow
					if err := rows.Scan(&tn, &p.name, &p.sub, &p.ordinal, &p.method, &p.expr, &p.submethod, &p.rows, &p.data); err != nil {
						return err
					}
					parts[tn] = append(parts[tn], p)
					return nil
				})
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	out := make([]pagedTable, 0, len(names))
	for _, n := range names {
		t, ok := tables[n]
		if !ok {
			continue // dropped while the page was read
		}
		out = append(out, pagedTable{table: n, objects: s.tableObjects(d, t, cols[n], views[n], parts[n])})
	}
	return out, nil
}

// hasPrivilege reports whether the PRIVILEGES column of the information schema
// ("select,insert,update,references") contains one.
func hasPrivilege(privs, want string) bool {
	for _, p := range strings.Split(privs, ",") {
		if strings.EqualFold(strings.TrimSpace(p), want) {
			return true
		}
	}
	return false
}

func parseTS(s sql.NullString) time.Time {
	if !s.Valid || s.String == "" || strings.HasPrefix(s.String, "0000") {
		return time.Time{}
	}
	for _, layout := range []string{"2006-01-02 15:04:05.999999", "2006-01-02 15:04:05"} {
		if t, err := time.ParseInLocation(layout, s.String, time.UTC); err == nil {
			return t
		}
	}
	return time.Time{}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}

// tableObjects builds the object for a table or view, and one object per
// partition of a partitioned table.
func (s *session) tableObjects(d schemaInfo, t *tableRow, cols []columnRow, v viewRow, parts []partRow) []connector.Object {
	isView := t.ttype == "VIEW"
	o := connector.Object{
		Ref:    connector.Ref{Namespace: d.name, ID: tableID(d.name, t.name), Path: d.name + "/" + t.name},
		Parent: dbID(d.name), Kind: "table", Name: t.name, State: connector.StatePresent,
		Protection: map[string]string{}, Attributes: map[string]string{"engine": t.engine, "collation": t.collation},
		Created: parseTS(t.created), Modified: parseTS(t.updated),
	}
	a := o.Attributes
	if isView {
		o.Kind = "view"
		o.Owner = v.definer
		o.Protection["sql_security"] = v.security
		a["definer"] = v.definer
		a["updatable"] = v.updatable
		if v.check != "" && v.check != "NONE" {
			a["check_option"] = v.check
		}
		if v.security == "DEFINER" {
			a["view_semantics"] = "reads run with the privileges of the definer " + v.definer + ", not those of the reader"
		} else {
			a["view_semantics"] = "reads need the reader's own privileges on the tables the view uses"
		}
		delete(a, "engine")
	} else {
		if t.rows.Valid {
			o.Rows = t.rows.Int64
		} else {
			a["rows_estimate"] = "unknown"
		}
		o.Size = t.data.Int64 + t.index.Int64
		a["rows_note"] = "TABLE_ROWS is the storage engine's estimate"
	}
	if t.ttype == "SEQUENCE" {
		a["engine"] = "SEQUENCE"
	}
	if c := strings.TrimSpace(t.comment); c != "" && (!isView || c != "VIEW") {
		a["comment"] = clip(c, 500)
	}
	if opts := strings.ToLower(t.options); strings.Contains(opts, "encryption='y'") || strings.Contains(opts, "encrypted=yes") {
		o.Protection["encryption"] = "table"
	}
	// Columns, with what this account may read.
	var gens []string
	readable := 0
	h := fnv.New64a()
	write := func(parts ...string) {
		for _, p := range parts {
			_, _ = h.Write([]byte(p))
			_, _ = h.Write([]byte{0})
		}
	}
	write(t.engine, t.collation, t.options, t.comment, v.security, v.defHash)
	for _, c := range cols {
		col := connector.Column{Name: c.name, Type: c.colType, Nullable: c.nullable, Comment: clip(c.comment, 500)}
		if !c.readable {
			col.Masked = "denied: this account has no SELECT privilege on the column"
		} else {
			readable++
		}
		if strings.Contains(strings.ToUpper(c.extra), "GENERATED") || strings.Contains(strings.ToUpper(c.extra), "PERSISTENT") || strings.Contains(strings.ToUpper(c.extra), "VIRTUAL") {
			gens = append(gens, c.name)
		}
		if strings.Contains(strings.ToUpper(c.extra), "INVISIBLE") {
			a["invisible_columns"] = strings.TrimPrefix(a["invisible_columns"]+","+c.name, ",")
		}
		o.Columns = append(o.Columns, col)
		write(c.name, c.colType, strconv.FormatBool(c.nullable), c.extra, c.comment, c.genHash)
	}
	if len(gens) > 0 {
		a["generated_columns"] = strings.Join(gens, ",")
	}
	// Partitions.
	if len(parts) > 0 {
		a["partitioned"] = "parent"
		a["partition_method"] = parts[0].method
		a["partition_key"] = clip(parts[0].expr, 300)
		if parts[0].submethod != "" {
			a["subpartition_method"] = parts[0].submethod
		}
		a["partitions"] = strconv.Itoa(len(parts))
		a["size_note"] = "the size and row estimate of a partitioned table are the sums over its partitions"
		for _, p := range parts {
			write(p.name, p.sub)
		}
	}
	// Revision: what changes when the structure or, where the engine says so, the content changes.
	rev := "s:" + strconv.FormatUint(h.Sum64(), 36)
	switch {
	case isView:
		a["revision_basis"] = "structure and view definition; a view has no storage of its own. Without SHOW VIEW the definition is not visible and a redefinition is not detected"
	case s.st.cached && s.serverInfoNow().fam == famMySQL:
		a["revision_basis"] = "structure only: statistics are cached (statistics=cached), so the update time can be a day old and is not used"
	case o.Modified.IsZero():
		a["revision_basis"] = "structure only: the engine reports no update time (InnoDB keeps it in memory and loses it at restart; MariaDB InnoDB never reports one), so changes to rows are not detected"
	default:
		rev += ";u:" + strconv.FormatInt(o.Modified.Unix(), 10)
		a["revision_basis"] = "structure and the engine's update time"
	}
	o.Ref.Revision = rev
	// Reach for this reader.
	switch {
	case t.ttype == "SEQUENCE":
		o.State, o.StateNote = connector.StateUnsupported, unsupportedEngines["SEQUENCE"]
	case !isView && unsupportedEngines[strings.ToUpper(t.engine)] != "":
		o.State, o.StateNote = connector.StateUnsupported, "engine "+t.engine+": "+unsupportedEngines[strings.ToUpper(t.engine)]
	case len(cols) == 0:
		o.State, o.StateNote = connector.StateDenied, "the account sees this object but none of its columns: it holds no SELECT privilege on it"
	case readable == 0:
		o.State, o.StateNote = connector.StateDenied, "the account holds no SELECT privilege on this table or any of its columns"
	case readable < len(cols):
		o.StateNote = fmt.Sprintf("column-level SELECT only: %d of %d visible columns are readable; columns without any privilege are not visible at all", readable, len(cols))
		a["readable_columns"] = strconv.Itoa(readable)
	}
	out := []connector.Object{o}
	if len(parts) > 1 {
		seen := map[string]bool{}
		for _, p := range parts {
			if seen[p.name] {
				continue
			}
			seen[p.name] = true
			po := connector.Object{
				Ref:    connector.Ref{Namespace: d.name, ID: partitionID(d.name, t.name, p.name), Path: d.name + "/" + t.name + "/" + p.name, Revision: rev},
				Parent: o.Ref.ID, Kind: "partition", Name: p.name, State: connector.StatePresent, Rows: p.rows.Int64, Size: p.data.Int64,
				Attributes: map[string]string{"partition_of": o.Ref.ID, "partition_method": p.method, "partition_ordinal": strconv.Itoa(p.ordinal)},
			}
			out = append(out, po)
		}
	}
	return out
}

// Estimate counts tables and bytes from the information schema without
// reading data. The count asks for names only, which is cheap whatever the
// number of tables. The bytes need table statistics, which make MySQL open
// every table the first time, so they are asked for with a short limit; when
// the server does not answer in time the bytes are reported as unknown.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	var est connector.Estimate
	schemas, _, err := s.listSchemas(ctx)
	if err != nil {
		return est, err
	}
	est.Requests++
	est.BytesKnown = true
	for _, d := range schemas {
		if !scope.MayContain(d.name) {
			continue
		}
		// Scope patterns below the database level are not applied: the
		// numbers are an upper bound for them.
		n, err := s.countTables(ctx, d.name)
		if err != nil {
			return est, err
		}
		est.Requests++
		est.Objects += n
		var bytes sql.NullInt64
		err = s.retry(ctx, func() error {
			return s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
				q := estimateBytesSQL(s.serverInfoNow().fam, estimateWait)
				if s.serverInfoNow().fam == famMySQL && !s.st.cached {
					// Cached statistics are enough for a prediction.
					if _, err := c.ExecContext(ctx, "SET SESSION information_schema_stats_expiry = DEFAULT"); err != nil {
						return err
					}
					defer func() {
						_, _ = c.ExecContext(context.WithoutCancel(ctx), "SET SESSION information_schema_stats_expiry = 0")
					}()
				}
				return c.QueryRowContext(ctx, q, d.name).Scan(&bytes)
			})
		})
		est.Requests++
		switch {
		case err == nil:
			est.Bytes += bytes.Int64
		case KindOf(err) == ErrTimeout:
			est.BytesKnown = false
		default:
			return est, err
		}
	}
	est.ObjectsKnown = true
	return est, nil
}

// estimateWait bounds the statement that sums table sizes.
const estimateWait = 20 * time.Second

func estimateBytesSQL(fam family, limit time.Duration) string {
	body := "SUM(IFNULL(DATA_LENGTH,0) + IFNULL(INDEX_LENGTH,0)) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?"
	if fam == famMariaDB {
		return "SET STATEMENT max_statement_time=" + strconv.Itoa(int(limit.Seconds())) + " FOR SELECT " + body
	}
	return "SELECT /*+ MAX_EXECUTION_TIME(" + strconv.FormatInt(limit.Milliseconds(), 10) + ") */ " + body
}
