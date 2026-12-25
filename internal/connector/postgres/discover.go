package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/connector"
)

const pageSize = 500

// dbInfo is one database of the cluster.
type dbInfo struct {
	oid       uint32
	name      string
	owner     string
	ownerOID  uint32
	canOpen   bool
	allowConn bool
	size      *int64
	encoding  string
	comment   string
}

// listDatabases reads pg_database, which is cluster-wide. In single-database
// mode it returns only the configured database.
func (s *session) listDatabases(ctx context.Context) (sys string, dbs []dbInfo, err error) {
	err = s.inTx(ctx, s.primaryDB(), func(tx pgx.Tx, _ *pconn) error {
		if sys, err = s.systemID(ctx, tx); err != nil {
			return err
		}
		q := `SELECT d.oid, d.datname, pg_catalog.pg_get_userbyid(d.datdba), d.datdba, d.datallowconn,
			pg_catalog.has_database_privilege(d.oid, 'CONNECT'),
			CASE WHEN pg_catalog.has_database_privilege(d.oid, 'CONNECT') THEN pg_catalog.pg_database_size(d.oid) END,
			pg_catalog.pg_encoding_to_char(d.encoding), coalesce(pg_catalog.shobj_description(d.oid, 'pg_database'), '')
			FROM pg_catalog.pg_database d WHERE `
		var args []any
		if s.st.all {
			q += "NOT d.datistemplate ORDER BY d.oid"
		} else {
			q += "d.datname = $1"
			args = append(args, s.st.database)
		}
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return wrapQuery(err)
		}
		defer rows.Close()
		for rows.Next() {
			var d dbInfo
			if err := rows.Scan(&d.oid, &d.name, &d.owner, &d.ownerOID, &d.allowConn, &d.canOpen, &d.size, &d.encoding, &d.comment); err != nil {
				return err
			}
			dbs = append(dbs, d)
		}
		return rows.Err()
	})
	return sys, dbs, err
}

func (d dbInfo) object(sys string) connector.Object {
	o := connector.Object{
		Ref:        connector.Ref{Account: sys, Namespace: d.name, ID: dbID(sys, d.oid), Path: d.name},
		Kind:       "database",
		Name:       d.name,
		Owner:      d.owner,
		State:      connector.StatePresent,
		Protection: map[string]string{"encoding": d.encoding},
		Attributes: map[string]string{"owner": d.owner},
	}
	if d.size != nil {
		o.Size = *d.size
	}
	if d.comment != "" {
		o.Attributes["comment"] = clip(d.comment, 500)
	}
	switch {
	case !d.allowConn:
		o.State, o.StateNote = connector.StateDenied, "the database does not accept connections (datallowconn is off)"
	case !d.canOpen:
		o.State, o.StateNote = connector.StateDenied, "the role has no CONNECT privilege on this database"
	}
	return o
}

// plainJSON encodes without HTML escaping so that expressions such as id < 10
// stay readable.
func plainJSON(v any) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return ""
	}
	return strings.TrimSpace(b.String())
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}

// Discover lists databases, schemas and relations in a stable order.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Object) error, checkpoint func(string) error) error {
	c, err := parseCursor(cur)
	if err != nil {
		return err
	}
	sys, dbs, err := s.listDatabases(ctx)
	if err != nil {
		return err
	}
	if len(dbs) == 0 {
		return fmt.Errorf("%w: database %q is not visible to this role", connector.ErrNotFound, s.st.database)
	}
	for _, d := range dbs {
		if scope.MayContain(d.name) {
			if err := emit(d.object(sys)); err != nil {
				return err
			}
		}
	}
	for _, d := range dbs {
		if d.oid < c.DB || !d.canOpen || !d.allowConn || !scope.MayContain(d.name) {
			continue
		}
		after := uint32(0)
		if d.oid == c.DB {
			after = c.Rel
		}
		if err := s.discoverDatabase(ctx, sys, d, scope, after, emit, checkpoint); err != nil {
			return err
		}
		if err := checkpoint(cursor{DB: d.oid + 1}.String()); err != nil {
			return err
		}
	}
	return nil
}

type schemaRow struct {
	oid      uint32
	name     string
	owner    string
	usage    bool
	create   bool
	comment  string
	defaults string
}

func (s *session) discoverDatabase(ctx context.Context, sys string, d dbInfo, scope connector.Scope, after uint32, emit func(connector.Object) error, checkpoint func(string) error) error {
	var trackCounts string
	schemas := map[uint32]schemaRow{}
	err := s.inTx(ctx, d.name, func(tx pgx.Tx, pc *pconn) error {
		if err := tx.QueryRow(ctx, "SELECT pg_catalog.current_setting('track_counts')").Scan(&trackCounts); err != nil {
			return wrapQuery(err)
		}
		rows, err := tx.Query(ctx, `SELECT n.oid, n.nspname, pg_catalog.pg_get_userbyid(n.nspowner),
			pg_catalog.has_schema_privilege(n.oid, 'USAGE'), pg_catalog.has_schema_privilege(n.oid, 'CREATE'),
			coalesce(pg_catalog.obj_description(n.oid, 'pg_namespace'), ''),
			coalesce((SELECT string_agg(pg_catalog.pg_get_userbyid(a.defaclrole) || ' ' || a.defaclobjtype::text || ' ' || a.defaclacl::text, '; ' ORDER BY a.oid)
				FROM pg_catalog.pg_default_acl a WHERE a.defaclnamespace IN (n.oid, 0)), '')
			FROM pg_catalog.pg_namespace n WHERE `+userSchemaFilter+` ORDER BY n.oid`)
		if err != nil {
			return wrapQuery(err)
		}
		defer rows.Close()
		for rows.Next() {
			var r schemaRow
			if err := rows.Scan(&r.oid, &r.name, &r.owner, &r.usage, &r.create, &r.comment, &r.defaults); err != nil {
				return err
			}
			schemas[r.oid] = r
			if !scope.MayContain(d.name + "/" + r.name) {
				continue
			}
			o := connector.Object{
				Ref:    connector.Ref{Account: sys, Namespace: d.name, ID: schemaID(sys, d.oid, r.oid), Path: r.name},
				Parent: dbID(sys, d.oid), Kind: "schema", Name: r.name, Owner: r.owner, State: connector.StatePresent,
				Attributes: map[string]string{"owner": r.owner, "usage": strconv.FormatBool(r.usage), "create": strconv.FormatBool(r.create)},
			}
			if r.defaults != "" {
				// Default privileges apply to objects created later by the named role.
				o.Attributes["default_privileges"] = clip(r.defaults, 1500)
			}
			if r.comment != "" {
				o.Attributes["comment"] = clip(r.comment, 500)
			}
			if !r.usage {
				o.State, o.StateNote = connector.StateDenied, "the role has no USAGE on this schema, so nothing inside it can be reached"
			}
			if err := emit(o); err != nil {
				return err
			}
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for {
		last, n, err := s.relationPage(ctx, sys, d, schemas, scope, after, trackCounts, emit)
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		after = last
		if err := checkpoint(cursor{DB: d.oid, Rel: last}.String()); err != nil {
			return err
		}
		if n < pageSize {
			return nil
		}
	}
}

const userSchemaFilter = `n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp_|toast_temp_)'`

type relRow struct {
	oid, nsp                      uint32
	name, kind, owner             string
	rls, forceRLS, isPart, hasSub bool
	tuples                        float64
	pages                         int64
	filenode                      uint32
	tablespace, persistence       string
	options                       []string
	comment                       string
	canSelect, anyCol, usage      *bool
	size                          *int64
	ins, upd, del, live           *int64
	analyzed                      *time.Time
	bound, partKey                *string
	parent                        *uint32
	structure, viewDef            *string
	statsRow                      bool
}

// relationPage reads one page of relations with their columns and policies.
// Memory is bounded by the page size, not by the number of tables.
func (s *session) relationPage(ctx context.Context, sys string, d dbInfo, schemas map[uint32]schemaRow, scope connector.Scope, after uint32, trackCounts string, emit func(connector.Object) error) (last uint32, n int, err error) {
	var rels []relRow
	cols := map[uint32][]connector.Column{}
	gens := map[uint32][]string{}
	idents := map[uint32][]string{}
	policies := map[uint32][]policy{}
	labels := map[uint32]map[int]string{}
	masked := false
	err = s.inTx(ctx, d.name, func(tx pgx.Tx, pc *pconn) error {
		rows, err := tx.Query(ctx, `SELECT c.oid, c.relnamespace, c.relname::text, c.relkind::text, pg_catalog.pg_get_userbyid(c.relowner),
			c.relrowsecurity, c.relforcerowsecurity, c.relispartition, c.relhassubclass, c.reltuples::float8, c.relpages::bigint, c.relfilenode,
			coalesce(ts.spcname::text, '(default)'), c.relpersistence::text, coalesce(c.reloptions, '{}'::text[]),
			coalesce(pg_catalog.obj_description(c.oid, 'pg_class'), ''),
			pg_catalog.has_table_privilege(c.oid, 'SELECT'), pg_catalog.has_any_column_privilege(c.oid, 'SELECT'), pg_catalog.has_schema_privilege(c.relnamespace, 'USAGE'),
			CASE WHEN c.relkind IN ('r', 'm') THEN pg_catalog.pg_total_relation_size(c.oid) END,
			st.n_tup_ins, st.n_tup_upd, st.n_tup_del, st.n_live_tup,
			greatest(st.last_analyze, st.last_autoanalyze),
			CASE WHEN c.relispartition THEN pg_catalog.pg_get_expr(c.relpartbound, c.oid) END,
			CASE WHEN c.relkind = 'p' THEN pg_catalog.pg_get_partkeydef(c.oid) END,
			(SELECT i.inhparent FROM pg_catalog.pg_inherits i WHERE i.inhrelid = c.oid AND c.relispartition),
			(SELECT pg_catalog.md5(string_agg(a.attname || ':' || a.atttypid || ':' || a.atttypmod || ':' || a.attnotnull::text || ':' || a.attgenerated::text, ',' ORDER BY a.attnum))
				FROM pg_catalog.pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped),
			CASE WHEN c.relkind IN ('v', 'm') THEN pg_catalog.md5(pg_catalog.pg_get_viewdef(c.oid)) END,
			st.relid IS NOT NULL
			FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			LEFT JOIN pg_catalog.pg_tablespace ts ON ts.oid = c.reltablespace
			LEFT JOIN pg_catalog.pg_stat_all_tables st ON st.relid = c.oid
			WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND c.oid > $1 AND `+userSchemaFilter+`
			ORDER BY c.oid LIMIT `+strconv.Itoa(pageSize), after)
		if err != nil {
			return wrapQuery(err)
		}
		for rows.Next() {
			var r relRow
			if err := rows.Scan(&r.oid, &r.nsp, &r.name, &r.kind, &r.owner, &r.rls, &r.forceRLS, &r.isPart, &r.hasSub, &r.tuples, &r.pages, &r.filenode,
				&r.tablespace, &r.persistence, &r.options, &r.comment, &r.canSelect, &r.anyCol, &r.usage, &r.size,
				&r.ins, &r.upd, &r.del, &r.live, &r.analyzed, &r.bound, &r.partKey, &r.parent, &r.structure, &r.viewDef, &r.statsRow); err != nil {
				rows.Close()
				return err
			}
			rels = append(rels, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return wrapQuery(err)
		}
		if len(rels) == 0 {
			return nil
		}
		oids := make([]uint32, len(rels))
		for i, r := range rels {
			oids[i] = r.oid
		}
		// Security labels from the anon extension describe masking rules. The
		// view exists on every server; an empty result means no masking.
		lrows, err := tx.Query(ctx, `SELECT objoid, objsubid::int, label FROM pg_catalog.pg_seclabel
			WHERE classoid = 'pg_catalog.pg_class'::regclass AND provider = 'anon' AND objoid = ANY($1::oid[])`, oids)
		if err != nil {
			return wrapQuery(err)
		}
		for lrows.Next() {
			var rel uint32
			var sub int
			var label string
			if err := lrows.Scan(&rel, &sub, &label); err != nil {
				lrows.Close()
				return err
			}
			if labels[rel] == nil {
				labels[rel] = map[int]string{}
			}
			labels[rel][sub] = label
		}
		lrows.Close()
		if err := lrows.Err(); err != nil {
			return wrapQuery(err)
		}
		if len(labels) > 0 {
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_shseclabel l JOIN pg_catalog.pg_roles r ON r.oid = l.objoid
				WHERE l.provider = 'anon' AND l.label = 'MASKED' AND r.rolname = current_user)`).Scan(&masked); err != nil {
				return wrapQuery(err)
			}
		}
		// Column list. Dropped columns are skipped; attnum order is the order
		// ReadTable returns.
		crows, err := tx.Query(ctx, `SELECT a.attrelid, a.attnum::int, a.attname::text, pg_catalog.format_type(a.atttypid, a.atttypmod), NOT a.attnotnull,
			coalesce(pg_catalog.col_description(a.attrelid, a.attnum), ''), a.attgenerated::text, a.attidentity::text,
			pg_catalog.has_column_privilege(a.attrelid, a.attnum, 'SELECT')
			FROM pg_catalog.pg_attribute a WHERE a.attrelid = ANY($1::oid[]) AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attrelid, a.attnum`, oids)
		if err != nil {
			return wrapQuery(err)
		}
		for crows.Next() {
			var rel uint32
			var num int
			var c connector.Column
			var gen, ident string
			var can *bool
			if err := crows.Scan(&rel, &num, &c.Name, &c.Type, &c.Nullable, &c.Comment, &gen, &ident, &can); err != nil {
				crows.Close()
				return err
			}
			if l, ok := labels[rel][num]; ok {
				c.Masked = "anon masking rule " + clip(l, 200) + "; applies to roles labelled MASKED, and this reader is " + map[bool]string{true: "labelled", false: "not labelled"}[masked]
			}
			if can != nil && !*can {
				c.Masked = "denied: this role has no SELECT privilege on the column"
			}
			if gen != "" {
				gens[rel] = append(gens[rel], c.Name)
			}
			if ident != "" {
				idents[rel] = append(idents[rel], c.Name)
			}
			c.Comment = clip(c.Comment, 500)
			cols[rel] = append(cols[rel], c)
		}
		crows.Close()
		if err := crows.Err(); err != nil {
			return wrapQuery(err)
		}
		prows, err := tx.Query(ctx, `SELECT p.polrelid, p.polname::text, p.polcmd::text, p.polpermissive,
			ARRAY(SELECT CASE WHEN r = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(r) END FROM unnest(p.polroles) r),
			coalesce(pg_catalog.pg_get_expr(p.polqual, p.polrelid), ''), coalesce(pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid), '')
			FROM pg_catalog.pg_policy p WHERE p.polrelid = ANY($1::oid[]) ORDER BY p.polrelid, p.polname`, oids)
		if err != nil {
			return wrapQuery(err)
		}
		for prows.Next() {
			var rel uint32
			var p policy
			var cmd string
			if err := prows.Scan(&rel, &p.Name, &cmd, &p.Permissive, &p.Roles, &p.Using, &p.WithCheck); err != nil {
				prows.Close()
				return err
			}
			p.Command = policyCommand(cmd)
			policies[rel] = append(policies[rel], p)
		}
		prows.Close()
		if err := prows.Err(); err != nil {
			return wrapQuery(err)
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	for _, r := range rels {
		last = r.oid
		sch := schemas[r.nsp]
		if ok, _ := scope.Match(d.name + "/" + sch.name + "/" + r.name); !ok {
			continue
		}
		o := s.relationObject(sys, d, sch, r, cols[r.oid], gens[r.oid], idents[r.oid], policies[r.oid], labels[r.oid], trackCounts)
		if err := emit(o); err != nil {
			return last, len(rels), err
		}
	}
	return last, len(rels), nil
}

// policy is one row security policy.
type policy struct {
	Name       string   `json:"name"`
	Command    string   `json:"command"`
	Permissive bool     `json:"permissive"`
	Roles      []string `json:"roles"`
	Using      string   `json:"using,omitempty"`
	WithCheck  string   `json:"with_check,omitempty"`
}

func policyCommand(c string) string {
	switch c {
	case "r":
		return "SELECT"
	case "a":
		return "INSERT"
	case "w":
		return "UPDATE"
	case "d":
		return "DELETE"
	}
	return "ALL"
}

func kindName(k string) string {
	switch k {
	case "v":
		return "view"
	case "m":
		return "materialized_view"
	case "f":
		return "foreign_table"
	}
	return "table"
}

func (s *session) relationObject(sys string, d dbInfo, sch schemaRow, r relRow, cols []connector.Column, gens, idents []string, pols []policy, labels map[int]string, trackCounts string) connector.Object {
	o := connector.Object{
		Ref:    connector.Ref{Account: sys, Namespace: d.name, ID: relID(sys, d.oid, r.oid), Path: sch.name + "/" + r.name},
		Parent: schemaID(sys, d.oid, r.nsp), Kind: kindName(r.kind), Name: r.name, Owner: r.owner, Columns: cols, State: connector.StatePresent,
		Protection: map[string]string{}, Attributes: map[string]string{"owner": r.owner, "relkind": r.kind, "tablespace": r.tablespace},
	}
	a := o.Attributes
	if r.tuples >= 0 {
		o.Rows = int64(r.tuples)
	} else {
		a["rows_estimate"] = "unknown: the table has never been analyzed"
	}
	if r.size != nil {
		o.Size = *r.size
	}
	if r.kind == "p" {
		a["partitioned"] = "parent"
		if r.partKey != nil {
			a["partition_key"] = *r.partKey
		}
		a["size_note"] = "a partitioned parent holds no data itself; sizes are on the partitions"
	}
	if r.isPart {
		a["partitioned"] = "partition"
		if r.bound != nil {
			a["partition_bound"] = *r.bound
		}
		if r.parent != nil {
			a["partition_of"] = relID(sys, d.oid, *r.parent)
		}
	}
	switch r.persistence {
	case "u":
		a["persistence"] = "unlogged"
	case "t":
		a["persistence"] = "temporary"
	}
	if r.comment != "" {
		a["comment"] = clip(r.comment, 500)
	}
	if len(gens) > 0 {
		a["generated_columns"] = strings.Join(gens, ",")
	}
	if len(idents) > 0 {
		a["identity_columns"] = strings.Join(idents, ",")
	}
	if r.analyzed != nil {
		a["last_analyze"] = r.analyzed.UTC().Format(time.RFC3339)
		o.Modified = time.Time{}
	} else if r.kind == "r" || r.kind == "m" || r.kind == "p" {
		a["last_analyze"] = "never"
	}
	// Row level security and view semantics.
	switch {
	case r.rls && r.forceRLS:
		o.Protection["row_level_security"] = "enabled_forced"
	case r.rls:
		o.Protection["row_level_security"] = "enabled"
	default:
		o.Protection["row_level_security"] = "disabled"
	}
	if len(pols) > 0 {
		o.Protection["rls_policies"] = clip(plainJSON(pols), 3000)
	}
	for _, opt := range r.options {
		k, v, _ := strings.Cut(opt, "=")
		switch k {
		case "security_barrier", "security_invoker":
			o.Protection[k] = v
		}
	}
	if r.kind == "v" {
		if o.Protection["security_invoker"] != "true" {
			o.Protection["security_invoker"] = "false"
			a["view_semantics"] = "reads run with the view owner's privileges and row security, not the reader's"
		}
		if o.Protection["security_barrier"] == "" {
			o.Protection["security_barrier"] = "false"
		}
	}
	if len(labels) > 0 {
		o.Protection["masking"] = "anon security labels present on " + strconv.Itoa(len(labels)) + " columns or the table; see column masking notes"
	}
	// Revision: what changes when content changes.
	var w int64
	if r.ins != nil {
		w = *r.ins + deref(r.upd) + deref(r.del)
	}
	structure := deref2(r.structure) + deref2(r.viewDef)
	switch {
	case r.kind == "v" || r.kind == "f" || r.kind == "p":
		o.Ref.Revision = "s:" + structure
		a["revision_basis"] = "structure only: this kind has no storage of its own to watch"
	case !r.statsRow || trackCounts == "off":
		o.Ref.Revision = fmt.Sprintf("rfn:%d;s:%s;stats:off", r.filenode, structure)
		a["revision_basis"] = "relfilenode and structure only: statistics are off or missing, so inserts, updates and deletes that do not rewrite the table are not detected"
	default:
		o.Ref.Revision = fmt.Sprintf("rfn:%d;w:%d;s:%s", r.filenode, w, structure)
		a["revision_basis"] = "relfilenode, structure and pg_stat write counters; counters lag the writing session by up to 10 seconds and reset after a crash or statistics reset, which also changes the revision"
		a["live_tuples_stat"] = strconv.FormatInt(deref(r.live), 10)
	}
	// Reach for this reader.
	canSel := r.canSelect != nil && *r.canSelect
	anyCol := r.anyCol != nil && *r.anyCol
	usage := r.usage != nil && *r.usage
	switch {
	case !usage:
		o.State, o.StateNote = connector.StateDenied, "the role has no USAGE on schema "+sch.name
	case !canSel && !anyCol:
		o.State, o.StateNote = connector.StateDenied, "the role has no SELECT privilege on this relation or any of its columns"
	case !canSel:
		n := 0
		for _, c := range cols {
			if c.Masked == "" {
				n++
			}
		}
		o.StateNote = fmt.Sprintf("column-level SELECT only: %d of %d columns are readable", n, len(cols))
		a["readable_columns"] = strconv.Itoa(n)
	}
	if r.kind == "f" {
		o.StateNote = strings.TrimSpace(o.StateNote + " reads go through a foreign data wrapper to another system and are not sampled")
	}
	return o
}

func deref(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

func deref2(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// Estimate counts relations and bytes from the catalog without reading data.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	var est connector.Estimate
	_, dbs, err := s.listDatabases(ctx)
	if err != nil {
		return est, err
	}
	est.Requests++
	for _, d := range dbs {
		if !d.canOpen || !d.allowConn || !scope.MayContain(d.name) {
			continue
		}
		est.Requests++
		err := s.inTx(ctx, d.name, func(tx pgx.Tx, _ *pconn) error {
			rows, err := tx.Query(ctx, `SELECT n.nspname::text, c.relname::text, c.relpages::bigint
				FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
				WHERE c.relkind IN ('r', 'p', 'v', 'm') AND `+userSchemaFilter)
			if err != nil {
				return wrapQuery(err)
			}
			defer rows.Close()
			bs := int64(8192)
			for rows.Next() {
				var sn, rn string
				var pages int64
				if err := rows.Scan(&sn, &rn, &pages); err != nil {
					return err
				}
				if ok, _ := scope.Match(d.name + "/" + sn + "/" + rn); !ok {
					continue
				}
				est.Objects++
				est.Bytes += pages * bs
			}
			return rows.Err()
		})
		if err != nil {
			return est, err
		}
	}
	est.ObjectsKnown, est.BytesKnown = true, true
	return est, nil
}
