// Package mysql reads MySQL 8.0 and later and MariaDB 10.5 and later without
// changing them. One implementation serves two connector kinds, "mysql" and
// "mariadb", because the wire protocol, the information schema and most of the
// privilege model are shared; the places where the products differ are
// explicit in the code and in the descriptors.
//
// Every connection is made read-only before anything else is sent
// (SET SESSION TRANSACTION READ ONLY) and every unit of work runs in a
// START TRANSACTION READ ONLY, so that a defect here cannot write even when the
// configured account could. The account should still be least-privileged;
// Check reports every privilege beyond what the connector needs.
package mysql

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Connector kinds.
const (
	KindMySQL   = "mysql"
	KindMariaDB = "mariadb"
)

// Register makes both connectors available to connector.Lookup.
func Register() {
	connector.Register(New(KindMySQL))
	connector.Register(New(KindMariaDB))
}

// New returns the connector for a kind without registering it. It panics for
// a kind this package does not implement, which is a build mistake.
func New(kind string) connector.Connector {
	switch kind {
	case KindMySQL:
		return source{fam: famMySQL, desc: mysqlDescriptor}
	case KindMariaDB:
		return source{fam: famMariaDB, desc: mariadbDescriptor}
	}
	panic("mysql: unknown connector kind " + kind)
}

type source struct {
	fam  family
	desc connector.Descriptor
}

func (d source) Descriptor() connector.Descriptor { return d.desc }

// family is the product whose dialect a session speaks.
type family string

const (
	famMySQL   family = "mysql"
	famMariaDB family = "mariadb"
)

// systemSchemas are never listed, read or described as data.
var systemSchemas = []string{"mysql", "information_schema", "performance_schema", "sys"}

func isSystemSchema(name string) bool {
	return slices.Contains(systemSchemas, strings.ToLower(name))
}

func commonSettings(defaultPort string) []connector.Setting {
	return []connector.Setting{
		{Key: "hosts", Binds: true, Title: "Host or hosts", Required: true, Example: "db1.internal.example,db2.internal.example:3307",
			Help: "Comma separated host names or addresses, each with an optional :port. Unix sockets are not supported because every connection passes the egress policy."},
		{Key: "port", Binds: true, Title: "Default port", Default: defaultPort},
		{Key: "databases", Title: "Databases", Required: true, Example: "appdb,billing",
			Help: "Comma separated database names, or * for every database the account can see. The system schemas mysql, information_schema, performance_schema and sys are never read."},
		{Key: "user", Title: "User", Required: true, Example: "datactl_scan"},
		{Key: "password", Title: "Password", Secret: true, Required: true},
		{Key: "tls_mode", Binds: true, Title: "TLS mode", Default: "verify-full", Options: []string{"verify-full", "verify-ca", "require", "disable"},
			Help: "verify-full checks the certificate chain and the host name, verify-ca the chain only, require encrypts without verifying the server, disable sends credentials and rows in clear text. Nothing falls back to a weaker mode silently. Anything but verify-full is reported as a warning by every check."},
		{Key: "tls_ca", Binds: true, Host: connector.HostFile, Title: "CA certificate file", Example: "/etc/datactl/secrets/mysql-ca.pem", Help: "PEM file on the server with the authority that signed the server certificate, in a directory set aside for such files. Empty uses the system roots."},
		{Key: "tls_cert", Host: connector.HostFile, Title: "Client certificate file", Help: "PEM client certificate, for accounts created with REQUIRE X509 or REQUIRE SUBJECT. Needs tls_key."},
		{Key: "tls_key", Host: connector.HostCredential, Title: "Client key file", Help: "PEM private key of the client certificate."},
		{Key: "statistics", Title: "Table statistics", Default: "fresh", Options: []string{"fresh", "cached"},
			Help: "fresh asks the server for current row counts, sizes and update times, which makes MySQL open every table it lists (about 8 ms each); cached uses the server's cached statistics (information_schema_stats_expiry, a day by default), which is far cheaper for tens of thousands of tables but can be a day out of date and then hides recent changes from the revision. MariaDB always computes them."},
		{Key: "replica_preference", Title: "Preferred server", Default: "any", Options: []string{"any", "prefer-replica", "replica", "primary"},
			Help: "Which of the hosts to read from. replica needs a host that is read-only or replicating and fails when there is none; prefer-replica falls back to any reachable host; primary needs a writable host."},
	}
}

var mysqlDescriptor = connector.Descriptor{
	Kind:     KindMySQL,
	Title:    "MySQL",
	Family:   "relational",
	Summary:  "Reads databases, tables, views, partitions, columns, accounts, roles and grants from MySQL 8.0 and later (Percona Server and managed MySQL services included), and samples or pages rows with read-only transactions.",
	Settings: commonSettings("3306"),
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "CREATE USER 'datactl_scan'@'<worker address>' IDENTIFIED BY '<secret>' REQUIRE SSL WITH MAX_USER_CONNECTIONS 4; GRANT SHOW DATABASES ON *.* TO 'datactl_scan'@'<worker address>';",
			Why: "MySQL shows an account only the objects it holds a privilege on. SHOW DATABASES lets the connector see, and report as denied, databases the account cannot read.", Revoke: "DROP USER 'datactl_scan'@'<worker address>';"},
		{Operation: "sample", Grant: "GRANT SELECT, SHOW VIEW ON <db>.* TO 'datactl_scan'@'<worker address>';",
			Why: "Sampling and full reads use SELECT; SHOW VIEW lets view definitions be fingerprinted.", Revoke: "REVOKE SELECT, SHOW VIEW ON <db>.* FROM 'datactl_scan'@'<worker address>';"},
		{Operation: "permissions", Grant: "GRANT SELECT ON mysql.db, mysql.tables_priv, mysql.columns_priv, mysql.procs_priv, mysql.proxies_priv, mysql.role_edges, mysql.default_roles, mysql.global_grants TO 'datactl_scan'@'<worker address>'; GRANT SELECT (Host, User, <privilege columns>, plugin, password_expired, password_last_changed, password_lifetime, account_locked, User_attributes) ON mysql.user TO 'datactl_scan'@'<worker address>'; GRANT SHOW_ROUTINE ON *.* TO 'datactl_scan'@'<worker address>';",
			Why: "Accounts, roles and grants are stored in the mysql schema. The account never selects authentication_string, and User_attributes is read only through $.Restrictions; see the page for the exact column list.", Revoke: "REVOKE SELECT ON mysql.db FROM 'datactl_scan'@'<worker address>'; (and the same for the other tables)"},
		{Operation: "replica state", Grant: "GRANT REPLICATION CLIENT ON *.* TO 'datactl_scan'@'<worker address>';", Why: "Lets Check report replication lag and whether a host is a replica.", Optional: true, Revoke: "REVOKE REPLICATION CLIENT ON *.* FROM 'datactl_scan'@'<worker address>';"},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Routines, triggers, events and indexes are not inventoried. An account sees only objects it holds a privilege on."},
		{Name: "sample", Support: "yes", Limits: "Key-range blocks over the primary or a unique key; partitions are covered evenly. Tables without a usable key and views are read from the start and the method is reported."},
		{Name: "full_read", Support: "yes", Limits: "Keyset paging in short read-only transactions, resumable. Tables without a usable key are streamed once and cannot resume."},
		{Name: "permissions", Support: "yes", Limits: "Effective access follows global, database (wildcards), table, column and routine grants, roles with default and mandatory activation, partial revokes, proxies and DEFINER views and routines."},
		{Name: "activity", Support: "no", Limits: "Not read through the database connection. An activity feed reads audit log files from a folder of the host."},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "no"},
	},
	Notes: []string{
		"MySQL hides objects the account holds no privilege on, so an absent table and a table without any privilege look the same unless the account holds SHOW DATABASES.",
		"Read-only transactions do not stop an account that holds CREATE TEMPORARY TABLES from creating temporary tables; the connector never does, and Check reports the privilege.",
		"TiDB, Doris, OceanBase and other MySQL-protocol databases are detected and reported but not verified.",
	},
}

var mariadbDescriptor = connector.Descriptor{
	Kind:     KindMariaDB,
	Title:    "MariaDB",
	Family:   "relational",
	Summary:  "Reads databases, tables, views, partitions, columns, accounts, roles (PUBLIC included) and grants from MariaDB 10.5 and later, and samples or pages rows with read-only transactions.",
	Settings: commonSettings("3306"),
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "CREATE USER 'datactl_scan'@'<worker address>' IDENTIFIED BY '<secret>' REQUIRE SSL WITH MAX_USER_CONNECTIONS 4; GRANT SHOW DATABASES ON *.* TO 'datactl_scan'@'<worker address>';",
			Why: "MariaDB shows an account only the objects it holds a privilege on. SHOW DATABASES lets the connector see, and report as denied, databases the account cannot read.", Revoke: "DROP USER 'datactl_scan'@'<worker address>';"},
		{Operation: "sample", Grant: "GRANT SELECT, SHOW VIEW ON <db>.* TO 'datactl_scan'@'<worker address>';",
			Why: "Sampling and full reads use SELECT; SHOW VIEW lets view definitions be fingerprinted.", Revoke: "REVOKE SELECT, SHOW VIEW ON <db>.* FROM 'datactl_scan'@'<worker address>';"},
		{Operation: "permissions", Grant: "GRANT SELECT ON mysql.db, mysql.tables_priv, mysql.columns_priv, mysql.procs_priv, mysql.proxies_priv, mysql.roles_mapping TO 'datactl_scan'@'<worker address>'; GRANT SELECT ON mysql.global_priv TO 'datactl_scan'@'<worker address>'; (or, without account lock and expiry state) GRANT SELECT (Host, User, <privilege columns>, is_role, default_role) ON mysql.user TO 'datactl_scan'@'<worker address>';",
			Why: "Accounts, roles and grants are stored in the mysql schema. MariaDB keeps password hashes in the same JSON column as the account state (mysql.global_priv.Priv), so reading lock and expiry state exposes the hashes to this account; the connector extracts only the state on the server and never selects the hash. The column grant on mysql.user avoids that and loses the state.", Revoke: "REVOKE SELECT ON mysql.db FROM 'datactl_scan'@'<worker address>'; (and the same for the other tables)"},
		{Operation: "replica state", Grant: "GRANT REPLICA MONITOR ON *.* TO 'datactl_scan'@'<worker address>'; (or REPLICATION CLIENT before 10.5.9)", Why: "Lets Check report replication lag and whether a host is a replica.", Optional: true, Revoke: "REVOKE REPLICA MONITOR ON *.* FROM 'datactl_scan'@'<worker address>';"},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Routines, triggers, events, sequences and indexes are not inventoried. An account sees only objects it holds a privilege on."},
		{Name: "sample", Support: "yes", Limits: "Key-range blocks over the primary or a unique key; partitions are covered evenly. Tables without a usable key and views are read from the start and the method is reported."},
		{Name: "full_read", Support: "yes", Limits: "Keyset paging in short read-only transactions, resumable. Tables without a usable key are streamed once and cannot resume."},
		{Name: "permissions", Support: "yes", Limits: "Effective access follows global, database (wildcards), table, column and routine grants, roles with default activation, the PUBLIC role, proxies and DEFINER views and routines. Partial revokes do not exist in MariaDB."},
		{Name: "activity", Support: "no", Limits: "Not read through the database connection. An activity feed reads audit log files from a folder of the host."},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "no"},
	},
	Notes: []string{
		"MariaDB hides objects the account holds no privilege on, so an absent table and a table without any privilege look the same unless the account holds SHOW DATABASES.",
		"Read-only transactions do not stop an account that holds CREATE TEMPORARY TABLES from creating temporary tables; the connector never does, and Check reports the privilege.",
		"MariaDB sequences and tables of the SEQUENCE engine are listed as unsupported and never read.",
	},
}

// hostPort is one configured server address.
type hostPort struct {
	host string
	port int
}

func (h hostPort) String() string { return net.JoinHostPort(h.host, strconv.Itoa(h.port)) }

// TLS modes.
const (
	tlsVerifyFull = "verify-full"
	tlsVerifyCA   = "verify-ca"
	tlsRequire    = "require"
	tlsDisable    = "disable"
)

// replica preferences.
const (
	prefAny           = "any"
	prefPreferReplica = "prefer-replica"
	prefReplica       = "replica"
	prefPrimary       = "primary"
)

// settings is the validated configuration.
type settings struct {
	hosts     []hostPort
	databases []string // empty when every database is read
	all       bool
	user      string
	tlsMode   string
	caFile    string
	certFile  string
	keyFile   string
	prefer    string
	cached    bool // use the server's cached table statistics
}

func parseSettings(d connector.Descriptor, cfg connector.Config) (settings, error) {
	get := func(k string) string { return cfg.Setting(d, k) }
	var st settings
	port := 3306
	if p := get("port"); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return st, fmt.Errorf("port %q is not a valid port number", p)
		}
		port = n
	}
	for _, raw := range strings.Split(get("hosts"), ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		hp, err := parseHost(raw, port)
		if err != nil {
			return st, err
		}
		if !slices.Contains(st.hosts, hp) {
			st.hosts = append(st.hosts, hp)
		}
	}
	if len(st.hosts) == 0 {
		return st, fmt.Errorf("hosts is required")
	}
	if len(st.hosts) > 8 {
		return st, fmt.Errorf("at most 8 hosts are supported")
	}
	dbs := get("databases")
	if dbs == "" {
		return st, fmt.Errorf("databases is required; use * to read every database")
	}
	for _, name := range strings.Split(dbs, ",") {
		name = strings.TrimSpace(name)
		switch {
		case name == "":
			continue
		case name == "*":
			st.all = true
		case isSystemSchema(name):
			return st, fmt.Errorf("databases: %s is a system schema and is never read", name)
		case strings.ContainsAny(name, "\x00\n\r"):
			return st, fmt.Errorf("databases: %q contains characters that are not allowed", name)
		default:
			st.databases = append(st.databases, name)
		}
	}
	if st.all {
		st.databases = nil
	}
	if !st.all && len(st.databases) == 0 {
		return st, fmt.Errorf("databases is required; use * to read every database")
	}
	if st.user = get("user"); st.user == "" {
		return st, fmt.Errorf("user is required")
	}
	st.tlsMode = get("tls_mode")
	switch st.tlsMode {
	case tlsVerifyFull, tlsVerifyCA, tlsRequire, tlsDisable:
	default:
		return st, fmt.Errorf("tls_mode %q is not one of verify-full, verify-ca, require, disable", st.tlsMode)
	}
	st.caFile, st.certFile, st.keyFile = get("tls_ca"), get("tls_cert"), get("tls_key")
	if (st.certFile == "") != (st.keyFile == "") {
		return st, fmt.Errorf("tls_cert and tls_key must be set together")
	}
	if st.tlsMode == tlsDisable && (st.caFile != "" || st.certFile != "") {
		return st, fmt.Errorf("tls_ca, tls_cert and tls_key have no effect with tls_mode disable; remove them or choose another mode")
	}
	switch v := get("statistics"); v {
	case "fresh":
	case "cached":
		st.cached = true
	default:
		return st, fmt.Errorf("statistics %q is not one of fresh, cached", v)
	}
	st.prefer = get("replica_preference")
	switch st.prefer {
	case prefAny, prefPreferReplica, prefReplica, prefPrimary:
	default:
		return st, fmt.Errorf("replica_preference %q is not one of any, prefer-replica, replica, primary", st.prefer)
	}
	return st, nil
}

func parseHost(raw string, defPort int) (hostPort, error) {
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "unix:") {
		return hostPort{}, fmt.Errorf("unix socket %q is not supported; connections must pass the egress policy", raw)
	}
	if strings.ContainsAny(raw, " \t@/?#=") {
		return hostPort{}, fmt.Errorf("host %q contains characters that are not allowed", raw)
	}
	host, port := raw, defPort
	if strings.HasPrefix(raw, "[") || strings.Count(raw, ":") == 1 {
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return hostPort{}, fmt.Errorf("host %q: %w", raw, err)
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return hostPort{}, fmt.Errorf("host %q has an invalid port", raw)
		}
		host, port = h, n
	}
	return hostPort{host: strings.Trim(host, "[]"), port: port}, nil
}

// Endpoints returns exactly the configured hosts and ports.
func (d source) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	st, err := parseSettings(d.desc, cfg)
	if err != nil {
		return nil, err
	}
	rules := make([]netx.Rule, 0, len(st.hosts))
	for _, h := range st.hosts {
		rules = append(rules, netx.Rule{Host: h.host, Port: h.port, Purpose: d.desc.Kind + " " + h.String()})
	}
	return rules, nil
}

// tlsWarning explains what a weaker TLS mode leaves open, or "" for verify-full.
func (st settings) tlsWarning() string {
	switch st.tlsMode {
	case tlsVerifyFull:
		return ""
	case tlsVerifyCA:
		return "tls_mode=verify-ca checks the certificate chain but not the host name, so another server with a certificate from the same authority is accepted"
	case tlsRequire:
		return "tls_mode=require encrypts the connection but does not verify the server certificate, so an active attacker can impersonate the server"
	default:
		return "tls_mode=disable sends the password exchange and every row in clear text, and lets an active attacker substitute the server's key during the password exchange"
	}
}
