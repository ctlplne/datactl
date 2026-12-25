package mysql

import (
	"slices"
	"strings"
)

// priv is one privilege column of the privilege tables.
type priv struct {
	column string // column name without _priv
	name   string // privilege as GRANT spells it
}

// globalPrivs are the static privilege columns of mysql.user.
var globalPrivs = []priv{
	{"Select", "SELECT"}, {"Insert", "INSERT"}, {"Update", "UPDATE"}, {"Delete", "DELETE"}, {"Create", "CREATE"}, {"Drop", "DROP"},
	{"Reload", "RELOAD"}, {"Shutdown", "SHUTDOWN"}, {"Process", "PROCESS"}, {"File", "FILE"}, {"Grant", "GRANT OPTION"},
	{"References", "REFERENCES"}, {"Index", "INDEX"}, {"Alter", "ALTER"}, {"Show_db", "SHOW DATABASES"}, {"Super", "SUPER"},
	{"Create_tmp_table", "CREATE TEMPORARY TABLES"}, {"Lock_tables", "LOCK TABLES"}, {"Execute", "EXECUTE"},
	{"Repl_slave", "REPLICATION SLAVE"}, {"Repl_client", "REPLICATION CLIENT"}, {"Create_view", "CREATE VIEW"}, {"Show_view", "SHOW VIEW"},
	{"Create_routine", "CREATE ROUTINE"}, {"Alter_routine", "ALTER ROUTINE"}, {"Create_user", "CREATE USER"}, {"Event", "EVENT"},
	{"Trigger", "TRIGGER"}, {"Create_tablespace", "CREATE TABLESPACE"}, {"Create_role", "CREATE ROLE"}, {"Drop_role", "DROP ROLE"},
}

// dbPrivs are the privilege columns of mysql.db.
var dbPrivs = []priv{
	{"Select", "SELECT"}, {"Insert", "INSERT"}, {"Update", "UPDATE"}, {"Delete", "DELETE"}, {"Create", "CREATE"}, {"Drop", "DROP"},
	{"Grant", "GRANT OPTION"}, {"References", "REFERENCES"}, {"Index", "INDEX"}, {"Alter", "ALTER"}, {"Create_tmp_table", "CREATE TEMPORARY TABLES"},
	{"Lock_tables", "LOCK TABLES"}, {"Create_view", "CREATE VIEW"}, {"Show_view", "SHOW VIEW"}, {"Create_routine", "CREATE ROUTINE"},
	{"Alter_routine", "ALTER ROUTINE"}, {"Execute", "EXECUTE"}, {"Event", "EVENT"}, {"Trigger", "TRIGGER"},
}

// mariaDBExtraDBPrivs exist in MariaDB's mysql.db only.
var mariaDBExtraDBPrivs = []priv{{"Delete_history", "DELETE HISTORY"}, {"Show_create_routine", "SHOW CREATE ROUTINE"}}

// mariaDBAccessBits decodes the "access" bit mask MariaDB keeps for global
// privileges in mysql.global_priv. The first thirty bits are the columns of
// mysql.user; the later ones are privileges that have no column there.
var mariaDBAccessBits = []string{
	"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "RELOAD", "SHUTDOWN", "PROCESS", "FILE", "GRANT OPTION", "REFERENCES", "INDEX",
	"ALTER", "SHOW DATABASES", "SUPER", "CREATE TEMPORARY TABLES", "LOCK TABLES", "EXECUTE", "REPLICATION SLAVE", "BINLOG MONITOR",
	"CREATE VIEW", "SHOW VIEW", "CREATE ROUTINE", "ALTER ROUTINE", "CREATE USER", "EVENT", "TRIGGER", "CREATE TABLESPACE", "DELETE HISTORY",
	"SET USER", "FEDERATED ADMIN", "CONNECTION ADMIN", "READ_ONLY ADMIN", "REPLICATION SLAVE ADMIN", "REPLICATION MASTER ADMIN", "BINLOG ADMIN",
	"BINLOG REPLAY", "REPLICA MONITOR",
}

// setPrivName maps a member of the SET columns of tables_priv and procs_priv to
// the privilege name.
func setPrivName(member string) string {
	switch strings.ToLower(strings.TrimSpace(member)) {
	case "select":
		return "SELECT"
	case "insert":
		return "INSERT"
	case "update":
		return "UPDATE"
	case "delete":
		return "DELETE"
	case "create":
		return "CREATE"
	case "drop":
		return "DROP"
	case "grant":
		return "GRANT OPTION"
	case "references":
		return "REFERENCES"
	case "index":
		return "INDEX"
	case "alter":
		return "ALTER"
	case "create view":
		return "CREATE VIEW"
	case "show view":
		return "SHOW VIEW"
	case "trigger":
		return "TRIGGER"
	case "delete versioning rows":
		return "DELETE HISTORY"
	case "execute":
		return "EXECUTE"
	case "alter routine":
		return "ALTER ROUTINE"
	case "show create routine":
		return "SHOW CREATE ROUTINE"
	}
	return strings.ToUpper(strings.TrimSpace(member))
}

func splitSet(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// actionFor maps a privilege onto the normalised vocabulary.
func actionFor(p string) string {
	switch p {
	case "SELECT":
		return "read"
	case "INSERT", "UPDATE":
		return "write"
	case "DELETE", "DELETE HISTORY":
		return "delete"
	case "USAGE", "SHOW DATABASES", "SHOW VIEW", "EXECUTE", "SHOW CREATE ROUTINE", "SHOW_ROUTINE":
		return "list"
	}
	return "admin" // CREATE, DROP, ALTER, INDEX, REFERENCES, TRIGGER, EVENT, FILE, SUPER, GRANT OPTION and the rest
}

// actionGroups groups privileges by action, in a stable order.
func actionGroups(privs []string) map[string][]string {
	out := map[string][]string{}
	for _, p := range privs {
		a := actionFor(p)
		out[a] = append(out[a], p)
	}
	for a := range out {
		slices.Sort(out[a])
	}
	return out
}

var actionOrder = []string{"read", "write", "delete", "list", "admin"}

// privExplain says what a privilege beyond reading allows, for the Check report.
var privExplain = map[string]string{
	"SUPER":                   "the account can change server settings, kill other sessions and bypass read-only mode",
	"FILE":                    "the account can read and write files on the database host",
	"PROCESS":                 "the account can see the text of every session's statements, which can contain values",
	"RELOAD":                  "the account can flush privileges, logs and caches",
	"SHUTDOWN":                "the account can stop the server",
	"CREATE USER":             "the account can create, change and drop accounts",
	"CREATE ROLE":             "the account can create roles",
	"DROP ROLE":               "the account can drop roles",
	"GRANT OPTION":            "the account can hand its privileges to other accounts",
	"REPLICATION SLAVE":       "the account can stream the binary log, which holds every change",
	"CREATE TEMPORARY TABLES": "the account can create temporary tables, which a read-only transaction does not prevent",
	"LOCK TABLES":             "the account can lock tables and block writers",
	"EXECUTE":                 "the account can run stored routines, which can change data",
	"INSERT":                  "the account can add rows",
	"UPDATE":                  "the account can change rows",
	"DELETE":                  "the account can remove rows",
	"CREATE":                  "the account can create objects",
	"DROP":                    "the account can drop objects",
	"ALTER":                   "the account can change table structure",
	"INDEX":                   "the account can create and drop indexes",
	"REFERENCES":              "the account can create foreign keys that point at the table",
	"TRIGGER":                 "the account can create triggers, which run with other accounts' actions",
	"EVENT":                   "the account can create scheduled events",
	"CREATE VIEW":             "the account can create views",
	"CREATE ROUTINE":          "the account can create stored routines",
	"ALTER ROUTINE":           "the account can change stored routines",
	"CREATE TABLESPACE":       "the account can create tablespaces",
	"DELETE HISTORY":          "the account can delete system-versioned history",
	"ALL PRIVILEGES":          "the account holds every privilege at this level",
}

// manifestPrivs are privileges the connector's manifest allows, with the
// reason they are not reported as excess.
var manifestPrivs = map[string]bool{
	"USAGE": true, "SELECT": true, "SHOW VIEW": true, "SHOW DATABASES": true, "SHOW_ROUTINE": true,
	"REPLICATION CLIENT": true, "REPLICA MONITOR": true, "BINLOG MONITOR": true, "SLAVE MONITOR": true, "SHOW CREATE ROUTINE": true,
}
