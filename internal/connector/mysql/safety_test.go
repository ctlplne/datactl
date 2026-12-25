//go:build connectors

package mysql

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	gomysql "github.com/go-sql-driver/mysql"

	"github.com/ctlplne/datactl/internal/connector"
)

// writeCounters are server counters that move only when something is written
// or changed. Com_* counters move when a statement is received, even one that
// is refused, so they are used for the connector's own traffic and the
// storage engine's row counters for the proof that nothing was written.
var writeCounters = []string{
	"Innodb_rows_inserted", "Innodb_rows_updated", "Innodb_rows_deleted",
	"Com_insert", "Com_insert_select", "Com_update", "Com_update_multi", "Com_delete", "Com_delete_multi", "Com_replace", "Com_replace_select",
	"Com_load", "Com_truncate", "Com_create_table", "Com_create_db", "Com_create_user", "Com_create_view", "Com_create_procedure", "Com_create_function",
	"Com_create_index", "Com_create_trigger", "Com_create_event", "Com_alter_table", "Com_alter_db", "Com_alter_user", "Com_drop_table", "Com_drop_db",
	"Com_drop_user", "Com_drop_view", "Com_drop_index", "Com_rename_table", "Com_grant", "Com_revoke", "Com_call_procedure", "Com_flush", "Com_kill",
	"Com_lock_tables", "Com_commit", "Com_savepoint", "Com_xa_commit",
}

func TestWhatTheConnectorDoesNeverChangesTheServer(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("ro")
		e.exec("CREATE TABLE " + db + ".people (id INT PRIMARY KEY, name VARCHAR(40), n INT)")
		e.exec("INSERT INTO " + db + ".people SELECT seq, CONCAT('n', seq), seq FROM (SELECT 1 AS seq UNION SELECT 2 UNION SELECT 3) q")
		e.exec("CREATE TABLE " + db + ".part (id INT NOT NULL, d DATE NOT NULL, PRIMARY KEY (id, d)) PARTITION BY RANGE COLUMNS (d) (PARTITION p0 VALUES LESS THAN ('2020-01-01'), PARTITION p1 VALUES LESS THAN (MAXVALUE))")
		e.exec("CREATE VIEW " + db + ".v AS SELECT id, name FROM " + db + ".people")
		// The worst case: an account that may do anything to this database and
		// more, so that only the connector's own conduct keeps it from writing.
		u, pw := e.user("power", "GRANT ALL PRIVILEGES ON "+quoteIdent(db)+".* TO %u WITH GRANT OPTION", "GRANT FILE, PROCESS, RELOAD, CREATE USER, CREATE TEMPORARY TABLES ON *.* TO %u", "GRANT SELECT ON mysql.* TO %u")
		e.grantAccessReads(u)

		before := e.status(writeCounters...)
		rowsBefore := e.query1("SELECT CONCAT(COUNT(*), ':', SUM(n)) FROM " + db + ".people")
		binBefore := binlogPosition(e)

		s := e.open(u, pw, "databases", db)
		ctx := context.Background()
		if _, err := s.Check(ctx); err != nil {
			t.Fatal(err)
		}
		objs := e.discover(s, connector.Scope{})
		if _, err := s.Estimate(ctx, connector.Scope{}); err != nil {
			t.Fatal(err)
		}
		accessAll(t, s, connector.Scope{})
		for _, o := range objs {
			if o.Kind == "table" || o.Kind == "view" {
				for _, mode := range []string{"sample", "full"} {
					if _, _, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: mode, MaxRows: 50}); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		after := e.status(writeCounters...)
		for _, k := range writeCounters {
			if after[k] != before[k] {
				t.Errorf("the connector's own work moved %s from %d to %d", k, before[k], after[k])
			}
		}
		if got := e.query1("SELECT CONCAT(COUNT(*), ':', SUM(n)) FROM " + db + ".people"); got != rowsBefore {
			t.Errorf("table content changed: %s -> %s", rowsBefore, got)
		}
		if binlogPosition(e) != binBefore {
			t.Errorf("the binary log moved: %s -> %s", binBefore, binlogPosition(e))
		}
	})
}

func binlogPosition(e *env) string {
	q := "SHOW BINARY LOG STATUS"
	if e.maria() {
		q = "SHOW MASTER STATUS"
	}
	rows, err := e.f.root.QueryContext(context.Background(), q)
	if err != nil {
		return "unavailable"
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return "unavailable"
		}
		return "off"
	}
	cols, _ := rows.Columns()
	vals := make([]sql.NullString, len(cols))
	dest := make([]any, len(cols))
	for i := range dest {
		dest[i] = &vals[i]
	}
	_ = rows.Scan(dest...)
	return vals[0].String + ":" + vals[1].String
}

// Attempts made through the connector's own sessions fail, whatever the account may do.
func TestWritesThroughASessionAreRefusedByTheServer(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("attempt")
		e.exec("CREATE TABLE " + db + ".w (id INT PRIMARY KEY, v INT)")
		e.exec("INSERT INTO " + db + ".w VALUES (1, 10), (2, 20)")
		e.exec("CREATE PROCEDURE " + db + ".bump() MODIFIES SQL DATA UPDATE " + db + ".w SET v = v + 1")
		u, pw := e.user("power", "GRANT ALL PRIVILEGES ON "+quoteIdent(db)+".* TO %u WITH GRANT OPTION", "GRANT CREATE USER, FILE, SUPER ON *.* TO %u")
		s := e.open(u, pw, "databases", db)
		before := e.status(writeCounters...)
		beforeRows := e.query1("SELECT GROUP_CONCAT(CONCAT(id, '=', v) ORDER BY id) FROM " + db + ".w")
		d := quoteIdent(db)
		attempts := []string{
			"INSERT INTO " + d + ".w VALUES (3, 30)",
			"UPDATE " + d + ".w SET v = 0",
			"DELETE FROM " + d + ".w",
			"REPLACE INTO " + d + ".w VALUES (1, 99)",
			"TRUNCATE TABLE " + d + ".w",
			"CREATE TABLE " + d + ".x (a INT)",
			"CREATE TEMPORARY TABLE " + d + ".tmp (a INT)",
			"ALTER TABLE " + d + ".w ADD COLUMN extra INT",
			"DROP TABLE " + d + ".w",
			"CREATE INDEX i ON " + d + ".w (v)",
			"CREATE VIEW " + d + ".vv AS SELECT 1",
			"CALL " + d + ".bump()",
			"CREATE USER 'sneaky'@'%'",
			"GRANT ALL PRIVILEGES ON *.* TO '" + u + "'@'%'",
			"DROP DATABASE " + d,
		}
		pool, err := s.ensurePool(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		// Inside a unit of work, as the connector runs everything.
		err = s.unit(context.Background(), false, func(ctx context.Context, c *sql.Conn) error {
			for _, q := range attempts {
				if _, err := c.ExecContext(ctx, q); err == nil {
					t.Errorf("in a unit of work, the server accepted: %s", q)
				} else if !isReadOnlyError(err) && !strings.Contains(q, "CREATE USER") && !strings.Contains(q, "GRANT ALL") {
					t.Errorf("%s: refused for another reason than read-only: %v", q, err)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		// Outside a transaction, on a pooled connection with only the session setting.
		c, err := pool.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for _, q := range attempts[:12] {
			if _, err := c.ExecContext(context.Background(), q); err == nil {
				t.Errorf("outside a transaction, the server accepted: %s", q)
			} else if !isReadOnlyError(err) {
				t.Errorf("%s: refused for another reason than read-only: %v", q, err)
			}
		}
		if got := e.query1("SELECT GROUP_CONCAT(CONCAT(id, '=', v) ORDER BY id) FROM " + db + ".w"); got != beforeRows {
			t.Errorf("rows changed: %s -> %s", beforeRows, got)
		}
		after := e.status("Innodb_rows_inserted", "Innodb_rows_updated", "Innodb_rows_deleted")
		for _, k := range []string{"Innodb_rows_inserted", "Innodb_rows_updated", "Innodb_rows_deleted"} {
			if after[k] != before[k] {
				t.Errorf("%s moved from %d to %d although every statement was refused", k, before[k], after[k])
			}
		}
		if e.query1("SELECT COUNT(*) FROM mysql.user WHERE User = 'sneaky'") != "0" {
			t.Error("an account was created")
		}
	})
}

func isReadOnlyError(err error) bool {
	var me *gomysql.MySQLError
	return errors.As(err, &me) && (me.Number == errReadOnlyTx || me.Number == errReadOnlyServer || me.Number == errReadOnlyMaria)
}

// The driver must refuse a server's request for a local file, even when the
// server allows LOAD DATA LOCAL INFILE and the account is allowed to run it.
func TestTheDriverNeverSendsALocalFile(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("infile")
		e.exec("CREATE TABLE " + db + ".t (line VARCHAR(100))")
		e.exec("SET GLOBAL local_infile = 1")
		t.Cleanup(func() { _ = e.tryExec("SET GLOBAL local_infile = 0") })
		secret := filepath.Join(t.TempDir(), "secret.txt")
		if err := os.WriteFile(secret, []byte("top secret line\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		u, pw := e.user("loader", "GRANT ALL PRIVILEGES ON "+quoteIdent(db)+".* TO %u")
		s := e.open(u, pw, "databases", db)
		pool, err := s.ensurePool(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		c, err := pool.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		// Take the read-only protection away on this connection, as an attacker
		// with SQL access might, so that the server really asks for the file.
		if _, err := c.ExecContext(context.Background(), "SET SESSION TRANSACTION READ WRITE"); err != nil {
			t.Fatal(err)
		}
		_, err = c.ExecContext(context.Background(), "LOAD DATA LOCAL INFILE '"+secret+"' INTO TABLE "+quoteIdent(db)+".t")
		if err == nil {
			t.Fatal("the load went through")
		}
		if strings.Contains(err.Error(), "top secret") {
			t.Errorf("the file content is in the error: %v", err)
		}
		if n := e.query1("SELECT COUNT(*) FROM " + quoteIdent(db) + ".t"); n != "0" {
			t.Errorf("%s rows were loaded from the file", n)
		}
		var me *gomysql.MySQLError
		if errors.As(err, &me) && me.Number != 0 && strings.Contains(strings.ToLower(me.Message), "top secret") {
			t.Error("the server saw the file")
		}
	})
}

var writeWords = regexp.MustCompile(`(?i)\b(insert|update|delete|replace|truncate|create|alter|drop|grant|revoke|load|rename|call|do|handler|lock|unlock|flush|reset|purge|kill|install|uninstall|set\s+(global|persist|password)|optimize|analyze|repair|checksum|xa)\b`)

// Every statement the connector sends is a read, a session setting or transaction control.
func TestEveryStatementTheConnectorSendsIsARead(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("logged")
		e.exec("CREATE TABLE " + db + ".people (id INT PRIMARY KEY, name VARCHAR(40), secret BLOB)")
		e.exec("INSERT INTO " + db + ".people SELECT seq, CONCAT('n', seq), 'x' FROM (SELECT 1 AS seq UNION SELECT 2 UNION SELECT 3) q")
		e.exec("CREATE TABLE " + db + ".nokey (a INT, b INT)")
		e.exec("CREATE VIEW " + db + ".v AS SELECT id, name FROM " + db + ".people")
		e.exec("CREATE DEFINER = CURRENT_USER SQL SECURITY DEFINER VIEW " + db + ".dv AS SELECT id FROM " + db + ".people")
		e.exec("CREATE PROCEDURE " + db + ".p() SQL SECURITY DEFINER SELECT 1")
		u, pw := e.user("logged", "GRANT SELECT, SHOW VIEW ON "+quoteIdent(db)+".* TO %u", "GRANT SHOW DATABASES, PROCESS ON *.* TO %u")
		e.grantAccessReads(u)
		e.exec("TRUNCATE mysql.general_log")
		e.exec("SET GLOBAL log_output = 'TABLE'")
		e.exec("SET GLOBAL general_log = 1")
		t.Cleanup(func() {
			_ = e.tryExec("SET GLOBAL general_log = 0")
			_ = e.tryExec("TRUNCATE mysql.general_log")
		})
		s := e.open(u, pw, "databases", db)
		ctx := context.Background()
		if _, err := s.Check(ctx); err != nil {
			t.Fatal(err)
		}
		objs := e.discover(s, connector.Scope{})
		if _, err := s.Estimate(ctx, connector.Scope{}); err != nil {
			t.Fatal(err)
		}
		accessAll(t, s, connector.Scope{})
		for _, o := range objs {
			if o.Kind == "table" || o.Kind == "view" {
				for _, mode := range []string{"sample", "full"} {
					if _, _, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: mode, MaxRows: 2}); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		e.exec("SET GLOBAL general_log = 0")
		rows, err := e.f.root.QueryContext(ctx, "SELECT CAST(argument AS CHAR), command_type FROM mysql.general_log WHERE user_host LIKE ? AND command_type IN ('Query', 'Execute', 'Prepare')", u+"[%")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var stmts []string
		for rows.Next() {
			var q, typ string
			if err := rows.Scan(&q, &typ); err != nil {
				t.Fatal(err)
			}
			stmts = append(stmts, q)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if len(stmts) < 40 {
			t.Fatalf("only %d statements were logged; the log is not capturing the connector", len(stmts))
		}
		allowed := regexp.MustCompile(`(?is)^(select|show|set (session|names)|set statement max_statement_time=[0-9.]+ for select|start transaction read only|rollback)\b`)
		var seenRO, seenRB bool
		for _, q := range stmts {
			q = strings.TrimSpace(q)
			if !allowed.MatchString(q) {
				t.Errorf("a statement that is not a read or a session setting: %.200s", q)
				continue
			}
			up := strings.ToUpper(q)
			seenRO = seenRO || strings.HasPrefix(up, "START TRANSACTION READ ONLY")
			seenRB = seenRB || strings.HasPrefix(up, "ROLLBACK")
			// Words inside quoted identifiers and string literals are not statements.
			bare := regexp.MustCompile("`[^`]*`|'[^']*'").ReplaceAllString(q, "''")
			if m := writeWords.FindString(bare); m != "" && !strings.HasPrefix(strings.ToLower(q), "show") && !strings.HasPrefix(strings.ToLower(q), "set session") && !strings.HasPrefix(strings.ToLower(q), "set statement") && !strings.HasPrefix(strings.ToLower(q), "set names") {
				// the information schema columns CREATE_TIME, UPDATE_TIME and CREATE_OPTIONS are not statements either
				if !regexp.MustCompile(`(?i)^select\b`).MatchString(q) || regexp.MustCompile(`(?i)\b(into\s+(outfile|dumpfile)|for\s+update|lock\s+in\s+share\s+mode)\b`).MatchString(bare) {
					t.Errorf("forbidden construct %q in: %.200s", m, q)
				}
			}
			for _, secret := range []string{"authentication_string", "additional_password", "mysql.user\n"} {
				if strings.Contains(strings.ToLower(q), secret) {
					t.Errorf("a statement names %s: %.200s", secret, q)
				}
			}
			if regexp.MustCompile(`(?i)\bPassword\b`).MatchString(bare) && !strings.Contains(q, "password_") {
				t.Errorf("a statement may select a password column: %.200s", q)
			}
			if regexp.MustCompile(`(?i)\bselect\b.*\b(sleep|benchmark|get_lock|release_lock|load_file|sys_exec)\s*\(`).MatchString(bare) {
				t.Errorf("a function with side effects: %.200s", q)
			}
		}
		if !seenRO || !seenRB {
			t.Error("units of work were not seen as START TRANSACTION READ ONLY ... ROLLBACK")
		}
		// The account state is read without the hash: MariaDB's global_priv JSON is queried by key.
		if e.maria() {
			found := false
			for _, q := range stmts {
				if strings.Contains(q, "JSON_VALUE(Priv") {
					found = true
					if strings.Contains(q, "authentication_string") || strings.Contains(q, "SELECT Priv") {
						t.Errorf("the global_priv query selects the hash: %.200s", q)
					}
				}
			}
			if !found {
				t.Error("the account query was not seen")
			}
		}
	})
}
