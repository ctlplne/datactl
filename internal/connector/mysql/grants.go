package mysql

import (
	"context"
	"database/sql"
	"strings"
)

// A grant statement of SHOW GRANTS, reduced to what the connector needs. The
// text of the statement is never kept: MariaDB prints the password hash of the
// account in it.
type grantStmt struct {
	revoke    bool
	privs     []privSpec
	level     string // global, db, table, routine, proxy, role
	db, table string // db may be a pattern
	withGrant bool
}

type privSpec struct {
	name    string   // upper case, for example SELECT
	columns []string // column-level grants
}

// ownGrantSet is what the connector's own account may do.
type ownGrantSet struct {
	stmts []grantStmt
	roles []string
	// wildcards and foldCase say how database patterns match.
	wildcards, foldCase bool
}

// ownGrants returns the grants of the connection's account with its active
// roles, read once per session.
func (s *session) ownGrants(ctx context.Context) (*ownGrantSet, error) {
	s.mu.Lock()
	g := s.grants
	s.mu.Unlock()
	if g != nil {
		return g, nil
	}
	set := &ownGrantSet{wildcards: true}
	var lines []string
	err := s.retry(ctx, func() error {
		set.roles, lines = nil, nil
		return s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
			info := s.serverInfoNow()
			show := func(q string) error {
				return each(ctx, c, q, nil, func(rows *sql.Rows) error {
					var l string
					if err := rows.Scan(&l); err != nil {
						return err
					}
					lines = append(lines, l)
					return nil
				})
			}
			var lctn int
			if err := c.QueryRowContext(ctx, "SELECT @@global.lower_case_table_names").Scan(&lctn); err != nil {
				return err
			}
			set.foldCase = lctn != 0
			if info.fam == famMariaDB {
				var cur sql.NullString
				if err := c.QueryRowContext(ctx, "SELECT CURRENT_ROLE()").Scan(&cur); err != nil {
					return err
				}
				if cur.Valid && cur.String != "" {
					set.roles = []string{cur.String}
				}
				if err := show("SHOW GRANTS"); err != nil {
					return err
				}
				// Enabled roles include the roles granted to roles.
				var enabled []string
				if err := each(ctx, c, "SELECT ROLE_NAME FROM information_schema.ENABLED_ROLES", nil, func(rows *sql.Rows) error {
					var r sql.NullString
					if err := rows.Scan(&r); err != nil {
						return err
					}
					if r.Valid && r.String != "" {
						enabled = append(enabled, r.String)
					}
					return nil
				}); err != nil {
					return err
				}
				for _, r := range enabled {
					if err := show("SHOW GRANTS FOR " + quoteIdent(r)); err != nil {
						// The grants of a role may be hidden; the account's own are still known.
						if KindOf(classify(err)) != ErrPermission {
							return err
						}
					}
				}
				return nil
			}
			var pr int
			if err := c.QueryRowContext(ctx, "SELECT @@global.partial_revokes").Scan(&pr); err != nil {
				return err
			}
			set.wildcards = pr == 0
			var cur string
			if err := c.QueryRowContext(ctx, "SELECT CURRENT_ROLE()").Scan(&cur); err != nil {
				return err
			}
			set.roles = splitAccounts(cur)
			q := "SHOW GRANTS FOR CURRENT_USER()"
			if len(set.roles) > 0 {
				q += " USING " + strings.Join(set.roles, ", ")
			}
			return show(q)
		})
	})
	if err != nil {
		return nil, err
	}
	for _, l := range lines {
		if st, ok := parseGrant(l); ok {
			set.stmts = append(set.stmts, st)
		}
	}
	s.mu.Lock()
	s.grants = set
	s.mu.Unlock()
	return set, nil
}

// splitAccounts splits "`r1`@`%`,`r2`@`%`" or "NONE" into a list.
func splitAccounts(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "NONE") {
		return nil
	}
	var out []string
	depth := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '`':
			depth = !depth
		case ',':
			if !depth {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	return append(out, strings.TrimSpace(s[start:]))
}

// parseGrant reads one line of SHOW GRANTS.
func parseGrant(line string) (grantStmt, bool) {
	var g grantStmt
	switch {
	case strings.HasPrefix(line, "GRANT "):
		line = line[len("GRANT "):]
	case strings.HasPrefix(line, "REVOKE "):
		g.revoke = true
		line = line[len("REVOKE "):]
	default:
		return g, false
	}
	// The statement is "<privileges> ON <level> TO|FROM <account> ..." or a
	// role grant "<roles> TO <account>".
	privEnd := indexOutside(line, " ON ")
	if privEnd < 0 {
		g.level = "role"
		return g, true
	}
	privText := line[:privEnd]
	rest := line[privEnd+len(" ON "):]
	endKw := " TO "
	if g.revoke {
		endKw = " FROM "
	}
	lvlEnd := indexOutside(rest, endKw)
	if lvlEnd < 0 {
		return g, false
	}
	level := strings.TrimSpace(rest[:lvlEnd])
	tail := rest[lvlEnd:]
	g.withGrant = strings.HasSuffix(strings.TrimSpace(stripPassword(tail)), "WITH GRANT OPTION")
	for _, part := range splitOutside(privText, ',') {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var p privSpec
		if i := strings.Index(part, " ("); i > 0 && strings.HasSuffix(part, ")") {
			p.name = part[:i]
			for _, col := range splitOutside(part[i+2:len(part)-1], ',') {
				p.columns = append(p.columns, unquoteIdent(strings.TrimSpace(col)))
			}
		} else {
			p.name = part
		}
		g.privs = append(g.privs, p)
	}
	switch {
	case strings.HasPrefix(level, "PROCEDURE "), strings.HasPrefix(level, "FUNCTION "), strings.HasPrefix(level, "PACKAGE "), strings.HasPrefix(level, "PACKAGE BODY "):
		g.level = "routine"
		_, obj, _ := strings.Cut(level, " ")
		g.db, g.table = splitLevel(strings.TrimPrefix(obj, "BODY "))
	case strings.HasPrefix(level, "PROXY") || strings.Contains(level, "@"):
		g.level = "proxy"
	default:
		g.db, g.table = splitLevel(level)
		switch {
		case g.db == "*" && g.table == "*":
			g.level = "global"
		case g.table == "*":
			g.level = "db"
		default:
			g.level = "table"
		}
	}
	return g, true
}

// stripPassword removes MariaDB's IDENTIFIED BY PASSWORD '<hash>' so the hash
// is not even held while the statement is parsed.
func stripPassword(s string) string {
	if i := strings.Index(s, " IDENTIFIED BY"); i >= 0 {
		j := strings.Index(s[i:], " WITH ")
		if j < 0 {
			return s[:i]
		}
		return s[:i] + s[i+j:]
	}
	return s
}

// splitLevel splits `db`.`table` or `db`.* or *.* into its parts, unquoted.
func splitLevel(level string) (db, table string) {
	parts := splitOutside(level, '.')
	if len(parts) != 2 {
		return unquoteIdent(level), ""
	}
	return unquoteIdent(parts[0]), unquoteIdent(parts[1])
}

func unquoteIdent(s string) string {
	if len(s) >= 2 && s[0] == '`' && s[len(s)-1] == '`' {
		return strings.ReplaceAll(s[1:len(s)-1], "``", "`")
	}
	return s
}

// indexOutside finds sep outside backticks, quotes and parentheses.
func indexOutside(s, sep string) int {
	var quote byte
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '`' || c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
		case depth == 0 && strings.HasPrefix(s[i:], sep):
			return i
		}
	}
	return -1
}

// splitOutside splits at sep outside backticks, quotes and parentheses.
func splitOutside(s string, sep byte) []string {
	var out []string
	var quote byte
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '`' || c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == sep && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// reaches reports whether the account holds any privilege that makes a
// database visible: a global one, a database one that matches, or one on a
// table, column or routine inside it.
func (g *ownGrantSet) reaches(db string) bool {
	for _, st := range g.stmts {
		if st.revoke || !hasObjectPrivilege(st) {
			continue
		}
		switch st.level {
		case "global":
			return true
		case "db":
			if matchDB(st.db, db, g.wildcards, g.foldCase) {
				return true
			}
		case "table", "routine":
			if matchDB(st.db, db, g.wildcards, g.foldCase) {
				return true
			}
		}
	}
	return false
}

// seesAllDatabases reports whether SHOW DATABASES lists every database: the
// account holds SHOW DATABASES, or any global privilege, which MySQL counts as
// a privilege on every database.
func (g *ownGrantSet) seesAllDatabases() bool {
	for _, st := range g.stmts {
		if st.level == "global" && !st.revoke && hasRealPrivilege(st) {
			return true
		}
	}
	return false
}

// objectPrivileges are the privileges that apply to the objects of a database.
// SHOW DATABASES, PROCESS, FILE and the like are global and give no reach into
// any database, though MySQL counts them as a privilege for listing.
var objectPrivileges = map[string]bool{
	"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true, "CREATE": true, "DROP": true, "REFERENCES": true, "INDEX": true, "ALTER": true,
	"CREATE TEMPORARY TABLES": true, "LOCK TABLES": true, "EXECUTE": true, "CREATE VIEW": true, "SHOW VIEW": true, "CREATE ROUTINE": true,
	"ALTER ROUTINE": true, "EVENT": true, "TRIGGER": true, "ALL PRIVILEGES": true, "ALL": true, "DELETE HISTORY": true, "SHOW CREATE ROUTINE": true,
	"GRANT OPTION": true,
}

func hasObjectPrivilege(st grantStmt) bool {
	for _, p := range st.privs {
		if objectPrivileges[p.name] {
			return true
		}
	}
	return false
}

func hasRealPrivilege(st grantStmt) bool {
	for _, p := range st.privs {
		if p.name != "USAGE" {
			return true
		}
	}
	return false
}

// has reports whether the account holds a privilege at the global level.
func (g *ownGrantSet) hasGlobal(priv string) bool {
	for _, st := range g.stmts {
		if st.level != "global" || st.revoke {
			continue
		}
		for _, p := range st.privs {
			if p.name == priv || p.name == "ALL PRIVILEGES" {
				return true
			}
		}
	}
	return false
}
