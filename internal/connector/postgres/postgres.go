// Package postgres reads PostgreSQL 13 to 18 and compatible services without
// changing them.
//
// Every session runs with default_transaction_read_only on and every unit of
// work in a read-only transaction, so that a defect here cannot write even
// when the configured role could. The role should still be least-privileged;
// Check reports every privilege beyond what the connector needs.
package postgres

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind used in source settings.
const Kind = "postgres"

// Register makes the connector available to connector.Lookup.
func Register() { connector.Register(New()) }

// New returns the connector without registering it.
func New() connector.Connector { return driver{} }

type driver struct{}

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "PostgreSQL",
	Family:  "relational",
	Summary: "Reads schemas, tables, views, row level security, grants and role memberships from PostgreSQL 13 to 18 and compatible services, and samples rows with read-only transactions.",
	Settings: []connector.Setting{
		{Key: "hosts", Binds: true, Title: "Host or hosts", Required: true, Example: "db.internal.example,db2.internal.example:5433",
			Help: "Comma separated host names or addresses, each with an optional :port. Unix sockets are not supported because every connection passes the egress policy."},
		{Key: "port", Binds: true, Title: "Default port", Default: "5432"},
		{Key: "database", Title: "Database", Required: true, Example: "appdb",
			Help: "A database name, or * to read every database the role may connect to."},
		{Key: "maintenance_database", Title: "Database used to list databases", Default: "postgres", Help: "Used only when database is *."},
		{Key: "user", Title: "User", Required: true, Example: "datactl_scan"},
		{Key: "password", Title: "Password", Secret: true, Required: true},
		{Key: "sslmode", Binds: true, Title: "TLS mode", Default: "verify-full", Options: []string{"verify-full", "verify-ca", "require", "prefer", "allow", "disable"},
			Help: "Anything but verify-full is reported as a warning because the server identity is not proven."},
		{Key: "sslrootcert", Binds: true, Host: connector.HostFile, Title: "CA certificate file", Example: "/etc/datactl/secrets/pg-ca.pem", Help: "PEM file on the server with the authority that signed the server certificate, in a directory set aside for such files. Empty uses the system roots."},
		{Key: "application_name", Title: "Application name", Default: "datactl", Help: "Shown in pg_stat_activity and server logs."},
		{Key: "target_session_attrs", Title: "Preferred server", Default: "any", Options: []string{"any", "read-write", "read-only", "primary", "standby", "prefer-standby"}},
		{Key: "change_user", Title: "Account for changes", Group: "changes", Example: "datactl_change",
			Help: "A second account that makes approved changes. Leave it empty to keep this source read-only. It must not be the account that scans."},
		{Key: "change_password", Title: "Password of the account for changes", Group: "changes", Secret: true},
	},
	Changes: []connector.ChangeKind{
		{ID: "remove_membership", Title: "Remove a role from a group role", Grant: "The helper script, with a row in datactl_change.allowed for each group role that datactl may change", Script: changeHelper,
			Why: "PostgreSQL 16 lets only the grantor or a superuser end a membership. The helper does it for listed roles, so the account itself needs no rights beyond calling it. It can put back only what it removed."},
		{ID: "remove_grant", Title: "Remove a privilege on a table, column or schema", Grant: "The helper script, with a row in datactl_change.allowed for each schema that datactl may change", Script: changeHelper,
			Why: "Only the owner can take a grant back. The helper does it for listed schemas without giving the account the owner's other rights."},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "CREATE ROLE datactl_scan LOGIN PASSWORD '<secret>' NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS; GRANT CONNECT ON DATABASE <db> TO datactl_scan; GRANT USAGE ON SCHEMA <schema> TO datactl_scan;",
			Why: "Catalog metadata is readable by every role; CONNECT and schema USAGE let the role see which objects it can reach.", Revoke: "REVOKE USAGE ON SCHEMA <schema> FROM datactl_scan; REVOKE CONNECT ON DATABASE <db> FROM datactl_scan; DROP ROLE datactl_scan;"},
		{Operation: "sample", Grant: "GRANT SELECT ON ALL TABLES IN SCHEMA <schema> TO datactl_scan; or GRANT pg_read_all_data TO datactl_scan; (PostgreSQL 14+)",
			Why: "Sampling reads rows with SELECT.", Revoke: "REVOKE SELECT ON ALL TABLES IN SCHEMA <schema> FROM datactl_scan; REVOKE pg_read_all_data FROM datactl_scan;"},
		{Operation: "permissions", Grant: "(none beyond discover)", Why: "Roles, memberships and ACLs come from pg_roles, pg_auth_members and the ACL columns of the catalogs, which every role may read."},
		{Operation: "activity", Grant: "GRANT pg_read_all_stats TO datactl_scan; with the pg_stat_statements extension installed", Why: "Aggregated statement statistics for other roles are hidden without it.", Optional: true, Revoke: "REVOKE pg_read_all_stats FROM datactl_scan;"},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Sequences, indexes, functions and types are not inventoried."},
		{Name: "sample", Support: "yes", Limits: "Uses TABLESAMPLE for tables; views and tiny tables are read from the start with a limit and the method is reported."},
		{Name: "full_read", Support: "yes", Limits: "Streams through a server-side cursor inside one read-only transaction."},
		{Name: "permissions", Support: "yes", Limits: "Effective access follows the ACLs, role inheritance and predefined roles. Row level security is reported as a condition."},
		{Name: "activity", Support: "partial", Limits: "Statement counters from pg_stat_statements, and pgaudit entries of csvlog or jsonlog files read from a folder of the host. See the activity feeds."},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "no"},
	},
	Notes: []string{
		"Cockroach, Yugabyte and other wire-compatible databases may lack catalogs this connector reads; they are detected and reported but not verified.",
		"Connection poolers in transaction mode must allow the startup parameters statement_timeout, lock_timeout, idle_in_transaction_session_timeout, default_transaction_read_only, row_security and search_path.",
	},
}

func (driver) Descriptor() connector.Descriptor { return descriptor }

// hostPort is one configured server address.
type hostPort struct {
	host string
	port int
}

func (h hostPort) String() string { return net.JoinHostPort(h.host, strconv.Itoa(h.port)) }

// settings is the validated configuration.
type settings struct {
	hosts       []hostPort
	database    string // empty when every database is read
	all         bool
	maintenance string
	user        string
	sslmode     string
	rootCert    string
	appName     string
	attrs       string
}

func parseSettings(cfg connector.Config) (settings, error) {
	get := func(k string) string { return cfg.Setting(descriptor, k) }
	var st settings
	port := 5432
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
		st.hosts = append(st.hosts, hp)
	}
	if len(st.hosts) == 0 {
		return st, fmt.Errorf("hosts is required")
	}
	if len(st.hosts) > 8 {
		return st, fmt.Errorf("at most 8 hosts are supported")
	}
	switch db := get("database"); db {
	case "":
		return st, fmt.Errorf("database is required; use * to read every database")
	case "*", "all":
		st.all = true
	default:
		st.database = db
	}
	st.maintenance = get("maintenance_database")
	if st.user = get("user"); st.user == "" {
		return st, fmt.Errorf("user is required")
	}
	st.sslmode = get("sslmode")
	switch st.sslmode {
	case "verify-full", "verify-ca", "require", "prefer", "allow", "disable":
	default:
		return st, fmt.Errorf("sslmode %q is not one of verify-full, verify-ca, require, prefer, allow, disable", st.sslmode)
	}
	st.rootCert = get("sslrootcert")
	st.appName = get("application_name")
	st.attrs = get("target_session_attrs")
	switch st.attrs {
	case "any", "read-write", "read-only", "primary", "standby", "prefer-standby":
	default:
		return st, fmt.Errorf("target_session_attrs %q is not supported", st.attrs)
	}
	return st, nil
}

func parseHost(raw string, defPort int) (hostPort, error) {
	if strings.HasPrefix(raw, "/") {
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
func (driver) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	st, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	rules := make([]netx.Rule, 0, len(st.hosts))
	for _, h := range st.hosts {
		rules = append(rules, netx.Rule{Host: h.host, Port: h.port, Purpose: "postgres " + h.String()})
	}
	return rules, nil
}

// sslWarning explains what a weaker TLS mode leaves open, or "" for verify-full.
func (st settings) sslWarning() string {
	switch st.sslmode {
	case "verify-full":
		return ""
	case "verify-ca":
		return "sslmode=verify-ca checks the certificate chain but not the host name, so another server with a certificate from the same authority is accepted"
	case "require":
		return "sslmode=require encrypts the connection but does not verify the server certificate, so an active attacker can impersonate the server"
	case "prefer":
		return "sslmode=prefer falls back to an unencrypted connection and never verifies the server; credentials and rows may cross the network in clear text"
	case "allow":
		return "sslmode=allow tries an unencrypted connection first; credentials and rows may cross the network in clear text"
	default:
		return "sslmode=disable sends credentials and rows in clear text"
	}
}
