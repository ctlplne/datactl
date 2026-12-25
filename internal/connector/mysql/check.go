package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// accessSources are the privilege tables ReadAccess reads, with the columns it
// selects. Check runs the same selections with LIMIT 0, so a missing privilege
// is reported exactly where Read would fail.
func accessSources(fam family) []struct{ name, query string } {
	dbCols := func() string {
		cols := []string{"Host", "Db", "User"}
		ps := dbPrivs
		if fam == famMariaDB {
			ps = append(slices.Clone(dbPrivs), mariaDBExtraDBPrivs...)
		}
		for _, p := range ps {
			cols = append(cols, p.column+"_priv")
		}
		return strings.Join(cols, ", ")
	}
	out := []struct{ name, query string }{
		{"mysql.db", "SELECT " + dbCols() + " FROM mysql.db"},
		{"mysql.tables_priv", "SELECT Host, Db, User, Table_name, Grantor, Table_priv FROM mysql.tables_priv"},
		{"mysql.columns_priv", "SELECT Host, Db, User, Table_name, Column_priv, Column_name FROM mysql.columns_priv"},
		{"mysql.procs_priv", "SELECT Host, Db, User, Routine_name, Routine_type, Grantor, Proc_priv FROM mysql.procs_priv"},
		{"mysql.proxies_priv", "SELECT Host, User, Proxied_host, Proxied_user, With_grant FROM mysql.proxies_priv"},
	}
	if fam == famMariaDB {
		return append(out, struct{ name, query string }{"mysql.roles_mapping", "SELECT Host, User, Role, Admin_option FROM mysql.roles_mapping"})
	}
	return append(out,
		struct{ name, query string }{"mysql.role_edges", "SELECT FROM_HOST, FROM_USER, TO_HOST, TO_USER, WITH_ADMIN_OPTION FROM mysql.role_edges"},
		struct{ name, query string }{"mysql.default_roles", "SELECT USER, HOST, DEFAULT_ROLE_USER, DEFAULT_ROLE_HOST FROM mysql.default_roles"})
}

// replStatus is what SHOW REPLICA STATUS says.
type replStatus struct {
	sourceHost string
	lag        string
	ioRunning  string
	sqlRunning string
}

// replicaStatus reads the replication state of the connected server. It
// returns nil without an error when the server is not a replica.
func replicaStatus(ctx context.Context, conn *sql.Conn) (*replStatus, error) {
	rows, err := conn.QueryContext(ctx, "SHOW REPLICA STATUS")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	if !rows.Next() {
		return nil, rows.Err()
	}
	vals := make([]sql.NullString, len(cols))
	dest := make([]any, len(cols))
	for i := range dest {
		dest[i] = &vals[i]
	}
	if err := rows.Scan(dest...); err != nil {
		return nil, err
	}
	get := func(names ...string) string {
		for i, c := range cols {
			for _, n := range names {
				if strings.EqualFold(c, n) {
					return vals[i].String
				}
			}
		}
		return ""
	}
	return &replStatus{
		sourceHost: get("Source_Host", "Master_Host"),
		lag:        get("Seconds_Behind_Source", "Seconds_Behind_Master"),
		ioRunning:  get("Replica_IO_Running", "Slave_IO_Running"),
		sqlRunning: get("Replica_SQL_Running", "Slave_SQL_Running"),
	}, nil
}

// Check proves the read path works and states what the account may do beyond it.
func (s *session) Check(ctx context.Context) (rep connector.CheckReport, err error) {
	if w := s.st.tlsWarning(); w != "" {
		rep.Warnings = append(rep.Warnings, w)
	}
	rep.Properties = map[string]string{"tls_mode": s.st.tlsMode, "replica_preference": s.st.prefer}
	var id struct {
		current, session, version, comment string
		role                               sql.NullString
		readOnly                           bool
	}
	err = s.retry(ctx, func() error {
		return s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
			var ro int
			if err := c.QueryRowContext(ctx, "SELECT CURRENT_USER(), USER(), VERSION(), @@version_comment, @@global.read_only, CURRENT_ROLE()").
				Scan(&id.current, &id.session, &id.version, &id.comment, &ro, &id.role); err != nil {
				return err
			}
			id.readOnly = ro == 1
			return nil
		})
	})
	if err != nil {
		switch {
		case errors.Is(err, connector.ErrDenied):
			rep.Reachable = true
			rep.Missing = append(rep.Missing, "login refused: "+err.Error())
		default:
			rep.Missing = append(rep.Missing, "the server could not be used: "+err.Error())
		}
		return rep, err
	}
	rep.Reachable = true
	info := s.serverInfoNow()
	rep.Identity = id.current
	if id.session != id.current {
		rep.Identity = id.current + " (connected as " + id.session + ")"
	}
	if roles := strings.TrimSpace(id.role.String); id.role.Valid && roles != "" && !strings.EqualFold(roles, "NONE") {
		rep.Identity += ", active roles " + roles
	}
	rep.Product = info.product + " " + info.version
	rep.Properties["product_family"] = string(info.fam)
	rep.Properties["version"] = info.version
	rep.Properties["version_comment"] = id.comment
	rep.Properties["connected_host"] = s.host.String()
	rep.Properties["session_read_only"] = "on (SET SESSION TRANSACTION READ ONLY at connect, and every unit of work is START TRANSACTION READ ONLY)"
	rep.Properties["server_read_only"] = strconv.FormatBool(id.readOnly)
	switch {
	case !isStandardProduct(info.product):
		rep.Warnings = append(rep.Warnings, info.product+" speaks the MySQL protocol but is not a supported server: catalog reads may be incomplete and results are not verified")
	case info.fam == famMariaDB && s.kind == KindMySQL, info.fam == famMySQL && s.kind == KindMariaDB:
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("this source is configured as %s but the server is %s; use the %s connector so that the access model is read correctly", s.kind, info.product, info.fam))
	case info.fam == famMySQL && info.versionNum < 80000:
		rep.Warnings = append(rep.Warnings, "MySQL before 8.0 is not supported")
	case info.fam == famMariaDB && info.versionNum < 100600:
		rep.Warnings = append(rep.Warnings, "MariaDB before 10.6 is not supported")
	}

	// Replica state.
	s.checkReplica(ctx, &rep, id.readOnly)

	// TLS state of this very connection.
	if err := s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
		var cipher, version sql.NullString
		rows, err := c.QueryContext(ctx, "SHOW SESSION STATUS WHERE Variable_name IN ('Ssl_cipher', 'Ssl_version')")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			var v sql.NullString
			if err := rows.Scan(&k, &v); err != nil {
				return err
			}
			if k == "Ssl_cipher" {
				cipher = v
			} else {
				version = v
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if cipher.Valid && cipher.String != "" {
			rep.Properties["tls"] = "on " + version.String + " " + cipher.String
		} else {
			rep.Properties["tls"] = "off"
			rep.Warnings = append(rep.Warnings, "this connection is not encrypted: the password exchange and every row cross the network in clear text")
		}
		return nil
	}); err != nil {
		rep.Properties["tls"] = "unknown: " + safeErr(err)
	}

	// Privileges: what the account holds beyond reading, and what is missing.
	grants, gerr := s.ownGrants(ctx)
	if gerr != nil {
		rep.Missing = append(rep.Missing, "the account's own grants could not be read (SHOW GRANTS): "+safeErr(gerr))
	} else {
		s.privilegeFindings(&rep, grants, info)
	}
	// The privilege tables Read uses.
	var unreadable []string
	for _, src := range accessSources(info.fam) {
		src := src
		if err := s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
			return probe(ctx, c, src.query+" LIMIT 0")
		}); err != nil {
			unreadable = append(unreadable, src.name)
		}
	}
	userOK := s.checkUserTable(ctx, &rep, info.fam)
	if len(unreadable) > 0 || !userOK {
		if !userOK {
			unreadable = append(unreadable, "mysql.user")
		}
		rep.Missing = append(rep.Missing, "permissions: SELECT on "+strings.Join(unreadable, ", ")+" is missing, so accounts, roles and grants cannot be read")
	}

	// Reach: databases and tables.
	var visible int64
	schemas, missing, lerr := s.listSchemas(ctx)
	if lerr != nil {
		rep.Missing = append(rep.Missing, "databases cannot be listed: "+safeErr(lerr))
	}
	rep.Properties["databases"] = strconv.Itoa(len(schemas))
	if len(missing) > 0 {
		rep.Missing = append(rep.Missing, fmt.Sprintf("%d configured databases are not visible to this account (absent, or no privilege): %s", len(missing), strings.Join(missing[:min(5, len(missing))], ", ")))
	}
	if grants != nil && s.st.all && !grants.hasGlobal("SHOW DATABASES") && !grants.hasGlobal("ALL PRIVILEGES") {
		rep.Missing = append(rep.Missing, "SHOW DATABASES: databases the account holds no privilege on are invisible and cannot be reported as denied")
	}
	var proof struct{ schema, table string }
	for _, d := range schemas {
		n, err := s.countTables(ctx, d.name)
		if err != nil {
			rep.Missing = append(rep.Missing, "tables of "+d.name+" cannot be listed: "+safeErr(err))
			continue
		}
		visible += n
		if proof.table == "" && n > 0 {
			proof.schema, proof.table = s.firstReadable(ctx, d.name)
		}
	}
	rep.Properties["tables_visible"] = strconv.FormatInt(visible, 10)
	switch {
	case len(schemas) == 0:
		rep.Properties["database_state"] = "no configured database is visible to this account"
	case visible == 0:
		rep.Properties["database_state"] = "empty: the account sees no tables or views (the databases are empty, or the account holds no privilege on their tables)"
	case proof.table == "":
		rep.Properties["database_state"] = "tables are visible but none can be read with this account"
	default:
		rep.Properties["database_state"] = "ok"
	}

	// The proof: one bounded read of the first readable table.
	if proof.table != "" {
		stmt := "SELECT 1 FROM " + qualified(proof.schema, proof.table) + " LIMIT 1" //nolint:gosec // identifiers are quoted by quoteIdent
		err := s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
			rows, err := c.QueryContext(ctx, stmt)
			if err != nil {
				return err
			}
			defer rows.Close()
			got := rows.Next()
			if err := rows.Err(); err != nil {
				return err
			}
			if got {
				rep.ReadProof = stmt + " returned a row"
			} else {
				rep.ReadProof = stmt + " returned no rows (the table is empty)"
			}
			return nil
		})
		if err != nil {
			rep.ReadProof = stmt + " failed: " + safeErr(err)
			rep.Missing = append(rep.Missing, "reading rows failed: "+safeErr(err))
		}
	} else {
		rep.ReadProof = "SELECT COUNT(*) FROM information_schema.TABLES (no readable table to read rows from)"
		if visible > 0 {
			rep.Missing = append(rep.Missing, "no table can be read with SELECT, so sampling will not work")
		}
	}
	return rep, nil
}

// checkUserTable proves the account table can be read the way ReadAccess does.
func (s *session) checkUserTable(ctx context.Context, rep *connector.CheckReport, fam family) bool {
	a := &accessCtx{s: s, fam: fam}
	ok := func(useGP bool) bool {
		q, _ := a.userQuery(useGP)
		return s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
			return probe(ctx, c, strings.Replace(q, " ORDER BY Host, User", " LIMIT 0", 1))
		}) == nil
	}
	if fam == famMariaDB {
		if ok(true) {
			rep.Properties["account_state"] = "readable (mysql.global_priv)"
			rep.Warnings = append(rep.Warnings, "this account can read mysql.global_priv, which holds password hashes; the connector extracts only account state on the server and never selects them")
			return true
		}
		if ok(false) {
			rep.Properties["account_state"] = "partial: lock state and password lifetime are not readable (grant SELECT on mysql.global_priv for them)"
			return true
		}
		return false
	}
	if ok(false) {
		rep.Properties["account_state"] = "readable (mysql.user, without authentication_string)"
		return true
	}
	return false
}

// firstReadable returns the first table or view of a database the account may
// read, looking at no more than 200 tables.
func (s *session) firstReadable(ctx context.Context, schema string) (string, string) {
	var table string
	_ = s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
		var names []string
		if err := each(ctx, c, `SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?
			AND (TABLE_TYPE = 'BASE TABLE' OR TABLE_TYPE = 'VIEW') AND TABLE_NAME COLLATE `+binCollate+` > '' ORDER BY TABLE_NAME COLLATE `+binCollate+` LIMIT 200`, []any{schema}, func(rows *sql.Rows) error {
			var n string
			if err := rows.Scan(&n); err != nil {
				return err
			}
			names = append(names, n)
			return nil
		}); err != nil || len(names) == 0 {
			return err
		}
		return each(ctx, c, `SELECT TABLE_NAME, IFNULL(PRIVILEGES,'') FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME COLLATE `+binCollate+` BETWEEN ? AND ?
			ORDER BY TABLE_NAME COLLATE `+binCollate+`, ORDINAL_POSITION`, []any{schema, names[0], names[len(names)-1]}, func(rows *sql.Rows) error {
			var n, p string
			if err := rows.Scan(&n, &p); err != nil {
				return err
			}
			if table == "" && hasPrivilege(p, "select") {
				table = n
			}
			return nil
		})
	})
	if table == "" {
		return "", ""
	}
	return schema, table
}

// checkReplica reports the replication state with what the account may see.
func (s *session) checkReplica(ctx context.Context, rep *connector.CheckReport, readOnly bool) {
	var st *replStatus
	err := s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
		var e error
		st, e = replicaStatus(ctx, c)
		return e
	})
	switch {
	case err != nil:
		rep.Properties["replica"] = "unknown: SHOW REPLICA STATUS is refused (needs REPLICATION CLIENT or REPLICA MONITOR); read_only is " + strconv.FormatBool(readOnly)
	case st == nil && readOnly:
		rep.Properties["replica"] = "read-only server, not replicating: a standby, a delayed copy or a primary in maintenance"
	case st == nil:
		rep.Properties["replica"] = "no: a writable server that replicates from no source"
	default:
		lag := st.lag
		if lag == "" {
			lag = "unknown"
		}
		rep.Properties["replica"] = fmt.Sprintf("yes: IO thread %s, SQL thread %s, %s seconds behind the source", st.ioRunning, st.sqlRunning, lag)
		if n, err := strconv.Atoi(st.lag); err == nil && n > 300 {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("this replica is %d seconds behind its source, so what is read is out of date", n))
		}
		if st.lag == "" || !strings.EqualFold(st.ioRunning, "Yes") || !strings.EqualFold(st.sqlRunning, "Yes") {
			rep.Warnings = append(rep.Warnings, "replication on this host is not running; reads may be stale")
		}
	}
	if s.st.prefer == prefReplica && st == nil && !readOnly {
		rep.Warnings = append(rep.Warnings, "replica_preference is replica but the connected host is writable")
	}
}

// privilegeFindings turns the account's own grants into Excess and Missing.
func (s *session) privilegeFindings(rep *connector.CheckReport, g *ownGrantSet, info serverInfo) {
	seen := map[string]bool{}
	add := func(text string) {
		if !seen[text] {
			seen[text] = true
			rep.Excess = append(rep.Excess, text)
		}
	}
	readable := false
	for _, st := range g.stmts {
		if st.revoke || st.level == "role" || st.level == "proxy" {
			continue
		}
		where := levelText(st)
		var beyond []string
		for _, p := range st.privs {
			switch {
			case p.name == "SELECT":
				readable = true
				if st.level == "global" {
					add("SELECT on *.*: reaches every database, including the mysql schema where password hashes are stored")
				}
			case p.name == "ALL PRIVILEGES":
				add("ALL PRIVILEGES on " + where + ": " + privExplain["ALL PRIVILEGES"] + ", including reading, changing and administering everything there")
			case manifestPrivs[p.name]:
			case st.level == "global" && privExplain[p.name] != "":
				add(p.name + " on *.*: " + privExplain[p.name])
			default:
				beyond = append(beyond, p.name+columnsText(p))
			}
		}
		if len(beyond) > 0 {
			add(strings.Join(beyond, ", ") + " on " + where + ": " + explainGroup(beyond))
		}
		if st.withGrant {
			add("WITH GRANT OPTION on " + where + ": " + privExplain["GRANT OPTION"])
		}
	}
	if len(g.roles) > 0 {
		rep.Properties["active_roles"] = strings.Join(g.roles, ",")
	}
	if !readable && !g.hasGlobal("ALL PRIVILEGES") {
		rep.Missing = append(rep.Missing, "SELECT: the account holds no SELECT privilege, so no table can be sampled or read")
	}
	if len(rep.Excess) > 12 {
		more := len(rep.Excess) - 12
		rep.Excess = append(rep.Excess[:12], fmt.Sprintf("and %d more privileges beyond the manifest", more))
	}
	_ = info
}

func columnsText(p privSpec) string {
	if len(p.columns) == 0 {
		return ""
	}
	return " (" + strings.Join(p.columns, ", ") + ")"
}

func levelText(st grantStmt) string {
	switch st.level {
	case "global":
		return "*.*"
	case "db":
		return quoteIdent(st.db) + ".*"
	case "routine":
		return "routine " + qualified(st.db, st.table)
	}
	return qualified(st.db, st.table)
}

// explainGroup describes what a set of privileges allows.
func explainGroup(names []string) string {
	var parts []string
	for _, n := range names {
		base, _, _ := strings.Cut(n, " (")
		if e, ok := privExplain[base]; ok {
			parts = append(parts, e)
		}
	}
	slices.Sort(parts)
	parts = slices.Compact(parts)
	if len(parts) == 0 {
		return "beyond what reading needs"
	}
	if len(parts) > 2 {
		parts = parts[:2]
	}
	return strings.Join(parts, "; ")
}

// safeErr keeps an error short and free of row data.
func safeErr(err error) string {
	return clip(strings.Join(strings.Fields(err.Error()), " "), 300)
}

// accessGrantStatements are the grants that let an account read the access
// model, with acct the quoted account. The documentation page lists the same
// statements and a test keeps them equal. The account never needs the column
// that holds the password hash.
func accessGrantStatements(fam family, acct string) []string {
	var out []string
	if fam == famMariaDB {
		for _, t := range []string{"db", "tables_priv", "columns_priv", "procs_priv", "proxies_priv", "roles_mapping", "global_priv"} {
			out = append(out, "GRANT SELECT ON mysql."+t+" TO "+acct)
		}
		return append(out, "GRANT SHOW CREATE ROUTINE ON *.* TO "+acct)
	}
	for _, t := range []string{"db", "tables_priv", "columns_priv", "procs_priv", "proxies_priv", "role_edges", "default_roles"} {
		out = append(out, "GRANT SELECT ON mysql."+t+" TO "+acct)
	}
	a := &accessCtx{fam: fam}
	q, _ := a.userQuery(false)
	cols := []string{"Host", "User", "plugin", "password_expired", "password_last_changed", "password_lifetime", "account_locked", "User_attributes"}
	for _, p := range globalPrivs {
		cols = append(cols, p.column+"_priv")
	}
	_ = q
	out = append(out, "GRANT SELECT ("+strings.Join(cols, ", ")+") ON mysql.user TO "+acct, "GRANT SHOW_ROUTINE ON *.* TO "+acct)
	return out
}
