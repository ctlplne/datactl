// Package mongodb reads MongoDB 6.0 and later without changing it: standalone
// servers, replica sets (secondaries included) and sharded clusters through
// mongos, with names given directly or through a DNS seed list.
//
// The connector never writes. Every command it sends passes one function that
// accepts only a fixed list of read commands and refuses aggregation stages
// that write (see guard.go); a test records every command on the wire and
// compares it with that list. The account should still be least-privileged;
// Check reports every privilege beyond what the connector needs.
//
// Documents are flattened into field paths such as customer.addresses[].street.
// A collection is a table whose columns are the paths seen in a sample of its
// documents; see flatten.go for the exact rules.
package mongodb

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "mongodb"

// Register makes the connector available to connector.Lookup.
func Register() { connector.Register(New()) }

// New returns the connector without registering it.
func New() connector.Connector { return source{} }

type source struct{}

// systemDatabases are never listed, read or described as data.
var systemDatabases = []string{"admin", "local", "config"}

func isSystemDatabase(name string) bool { return slices.Contains(systemDatabases, name) }

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "MongoDB",
	Family:  "document",
	Summary: "Reads databases, collections, views and time series collections from MongoDB 6.0 and later (standalone, replica set, sharded cluster, Atlas and compatible servers), flattens documents into field paths, and reports users, roles, inherited roles and privileges.",
	Settings: []connector.Setting{
		{Key: "hosts", Binds: true, Title: "Host or hosts", Example: "mongo1.internal.example:27017,mongo2.internal.example:27017",
			Help: "Comma separated host names or addresses, each with an optional :port. For a replica set list every member that may be read from: the connector dials only the addresses named here (or by the DNS seed list), so a member that is not listed is never contacted even when the set announces it. Give either hosts or srv."},
		{Key: "srv", Binds: true, Title: "DNS seed list name", Example: "cluster0.example.net",
			Help: "A name whose _mongodb._tcp SRV records list the members, as in a mongodb+srv address. The connector resolves it itself, accepts only targets inside the same parent domain, and allows exactly those targets through the egress policy. DNS queries go through the worker's resolver, not through the egress policy."},
		{Key: "port", Binds: true, Title: "Default port", Default: "27017"},
		{Key: "replica_set", Title: "Replica set name", Help: "Required to connect to a replica set by a single member; the connection is refused when the servers report another name."},
		{Key: "databases", Title: "Databases", Required: true, Example: "app,billing",
			Help: "Comma separated database names, or * for every database the account can see. The databases admin, local and config are never read."},
		{Key: "user", Title: "User", Example: "datactl_scan", Help: "Empty connects without authentication, which only works against a server that does not enforce access control; Check reports that."},
		{Key: "password", Title: "Password", Secret: true},
		{Key: "auth_source", Title: "Authentication database", Default: "admin", Help: "The database that holds the user. Use $external for MONGODB-X509 and PLAIN (LDAP)."},
		{Key: "auth_mechanism", Binds: true, Title: "Authentication mechanism", Default: "SCRAM-SHA-256", Options: []string{"SCRAM-SHA-256", "SCRAM-SHA-1", "MONGODB-X509", "PLAIN"}},
		{Key: "tls_mode", Binds: true, Title: "TLS mode", Default: "verify-full", Options: []string{"verify-full", "verify-ca", "require", "disable"},
			Help: "verify-full checks the certificate chain and the host name, verify-ca the chain only, require encrypts without verifying the server, disable sends credentials and documents in clear text. Nothing falls back to a weaker mode silently. Anything but verify-full is reported as a warning by every check."},
		{Key: "tls_ca", Binds: true, Host: connector.HostFile, Title: "CA certificate file", Example: "/etc/datactl/secrets/mongo-ca.pem", Help: "PEM file on the server with the authority that signed the server certificate, in a directory set aside for such files. Empty uses the system roots."},
		{Key: "tls_cert", Host: connector.HostFile, Title: "Client certificate file", Help: "PEM client certificate, for MONGODB-X509 or servers that require one. Needs tls_key."},
		{Key: "tls_key", Host: connector.HostCredential, Title: "Client key file", Help: "PEM private key of the client certificate."},
		{Key: "read_preference", Title: "Preferred member", Default: "secondary-preferred", Options: []string{"primary", "primary-preferred", "secondary", "secondary-preferred", "nearest"},
			Help: "Which member serves reads. secondary-preferred keeps the load off the primary and falls back to it when no secondary is available. Reads from a secondary can be a few seconds behind; the read is reported as it was."},
		{Key: "read_concern", Title: "Read concern", Default: "local", Options: []string{"local", "available", "majority"},
			Help: "majority reads only data that a majority of the set has written and cannot be rolled back, and needs a replica set or a standalone with majority reads enabled. available is the fastest on sharded clusters but may return orphaned documents."},
		{Key: "schema_documents", Title: "Documents inspected per collection for the field list", Default: "500",
			Help: "Number of random documents, plus the newest 50 by _id, from which the columns of a collection are inferred. A collection with no more documents is read completely. 0 to 5000."},
		{Key: "statistics", Title: "Collection statistics", Default: "full", Options: []string{"full", "counts"},
			Help: "full asks every collection for its document count and sizes; counts asks only for the count, which is cheaper for tens of thousands of collections and leaves sizes unknown."},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: `db.getSiblingDB("admin").createRole({role: "datactlScan", privileges: [{resource: {db: "", collection: ""}, actions: ["find", "listCollections", "collStats"]}, {resource: {cluster: true}, actions: ["listDatabases"]}], roles: []})`,
			Why: "find, listCollections and collStats on every database let the connector list collections, count documents, sample them and read them. listDatabases shows, and lets the connector report as denied, databases the account cannot read. Use {db: \"<db>\", collection: \"\"} per database to limit the scan.", Revoke: `db.getSiblingDB("admin").dropRole("datactlScan")`},
		{Operation: "permissions", Grant: `db.getSiblingDB("admin").grantPrivilegesToRole("datactlScan", [{resource: {db: "", collection: ""}, actions: ["viewRole"]}, {resource: {cluster: true}, actions: ["viewUser"]}])`,
			Why: "usersInfo lists every user in one command only with the cluster privilege viewUser, and rolesInfo needs viewRole on the database that holds a role. Neither returns password hashes to this account.", Revoke: `db.getSiblingDB("admin").revokePrivilegesFromRole("datactlScan", [{resource: {db: "", collection: ""}, actions: ["viewRole"]}, {resource: {cluster: true}, actions: ["viewUser"]}])`},
		{Operation: "change marker", Grant: `db.getSiblingDB("admin").grantPrivilegesToRole("datactlScan", [{resource: {cluster: true}, actions: ["serverStatus"]}])`,
			Why: "Lets the revision of a collection include the server start time, so that counters that restart from zero cannot make a changed collection look unchanged.", Optional: true, Revoke: `db.getSiblingDB("admin").revokePrivilegesFromRole("datactlScan", [{resource: {cluster: true}, actions: ["serverStatus"]}])`},
		{Operation: "account", Grant: `db.getSiblingDB("admin").createUser({user: "datactl_scan", pwd: passwordPrompt(), roles: ["datactlScan"], authenticationRestrictions: [{clientSource: ["<worker address>"]}]})`,
			Why: "A dedicated account that holds only that role and may sign in only from the worker.", Revoke: `db.getSiblingDB("admin").dropUser("datactl_scan")`},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Collections, views and time series collections. Indexes, search indexes, GridFS buckets as such, and system collections are not inventoried; system collections are listed as unsupported. An account sees only what it holds a privilege on."},
		{Name: "sample", Support: "yes", Limits: "A random sample ($sample, not repeatable with a seed) of the requested size; a collection that is not larger is read completely."},
		{Name: "full_read", Support: "yes", Limits: "Paging by _id with the index, resumable. Views, capped collections without an _id index and time series collections are streamed once and cannot resume. Documents inserted behind the read position are missed."},
		{Name: "permissions", Support: "yes", Limits: "Users, roles, inherited roles and privileges on databases and collections, and servers that do not enforce authentication. There is no document-level or field-level security in MongoDB itself; views that expose part of a collection are reported with what they expose."},
		{Name: "activity", Support: "no"},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "no"},
	},
	Notes: []string{
		"A document database has no schema. The fields of a collection are those found in a sample of its documents; documents with other fields are counted and reported, and make a full read incomplete rather than silently clean.",
		"Binary values and values encrypted by client-side field level encryption or Queryable Encryption are never read as text. Their columns are typed binary or encrypted and the read reports how many values were skipped.",
		"Read-only access is enforced by the connector (a fixed list of commands), not by the server: MongoDB has no read-only session. Give the account a read-only role.",
		"A secondary can lag the primary, and a collection read from it is the state of that member.",
	},
}

func (source) Descriptor() connector.Descriptor { return descriptor }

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

// settings is the validated configuration.
type settings struct {
	hosts       []hostPort
	srv         string
	replicaSet  string
	databases   []string // empty when every database is read
	all         bool
	user        string
	authSource  string
	mechanism   string
	tlsMode     string
	caFile      string
	certFile    string
	keyFile     string
	readPref    string
	readConcern string
	schemaDocs  int
	countsOnly  bool
}

func parseSettings(cfg connector.Config) (settings, error) {
	get := func(k string) string { return cfg.Setting(descriptor, k) }
	var st settings
	port := 27017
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
	st.srv = strings.TrimSuffix(strings.ToLower(get("srv")), ".")
	switch {
	case len(st.hosts) > 0 && st.srv != "":
		return st, fmt.Errorf("give either hosts or srv, not both")
	case len(st.hosts) == 0 && st.srv == "":
		return st, fmt.Errorf("hosts or srv is required")
	case len(st.hosts) > 16:
		return st, fmt.Errorf("at most 16 hosts are supported")
	}
	if st.srv != "" {
		if strings.ContainsAny(st.srv, " \t:/@?#=,") || strings.Count(st.srv, ".") < 2 {
			return st, fmt.Errorf("srv %q must be a DNS name with at least three labels, such as cluster0.example.net, and no port", st.srv)
		}
	}
	st.replicaSet = get("replica_set")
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
		case isSystemDatabase(name):
			return st, fmt.Errorf("databases: %s is a system database and is never read", name)
		case strings.ContainsAny(name, "\x00/\\. \"$"):
			return st, fmt.Errorf("databases: %q contains characters that MongoDB does not allow in a database name", name)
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
	st.user = get("user")
	st.authSource = get("auth_source")
	st.mechanism = get("auth_mechanism")
	switch st.mechanism {
	case "SCRAM-SHA-256", "SCRAM-SHA-1", "MONGODB-X509", "PLAIN":
	default:
		return st, fmt.Errorf("auth_mechanism %q is not one of SCRAM-SHA-256, SCRAM-SHA-1, MONGODB-X509, PLAIN", st.mechanism)
	}
	if st.mechanism == "MONGODB-X509" || st.mechanism == "PLAIN" {
		if st.authSource != "$external" && cfg.Settings["auth_source"] != "" {
			return st, fmt.Errorf("auth_source must be $external for %s", st.mechanism)
		}
		st.authSource = "$external"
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
	if st.mechanism == "MONGODB-X509" && st.certFile == "" {
		return st, fmt.Errorf("MONGODB-X509 needs tls_cert and tls_key")
	}
	st.readPref = get("read_preference")
	if !slices.Contains(optionsOf("read_preference"), st.readPref) {
		return st, fmt.Errorf("read_preference %q is not one of primary, primary-preferred, secondary, secondary-preferred, nearest", st.readPref)
	}
	st.readConcern = get("read_concern")
	if !slices.Contains(optionsOf("read_concern"), st.readConcern) {
		return st, fmt.Errorf("read_concern %q is not one of local, available, majority", st.readConcern)
	}
	n, err := strconv.Atoi(get("schema_documents"))
	if err != nil || n < 0 || n > 5000 {
		return st, fmt.Errorf("schema_documents must be a number from 0 to 5000")
	}
	st.schemaDocs = n
	switch v := get("statistics"); v {
	case "full":
	case "counts":
		st.countsOnly = true
	default:
		return st, fmt.Errorf("statistics %q is not one of full, counts", v)
	}
	return st, nil
}

func parseHost(raw string, defPort int) (hostPort, error) {
	if strings.HasPrefix(raw, "/") || strings.HasSuffix(raw, ".sock") || strings.HasPrefix(raw, "unix:") {
		return hostPort{}, fmt.Errorf("unix socket %q is not supported; connections must pass the egress policy", raw)
	}
	if strings.Contains(raw, "://") {
		return hostPort{}, fmt.Errorf("host %q looks like a connection string; give host names only", raw)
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

// Endpoints returns exactly the configured hosts, or the targets of the seed
// list. It is the only place where the allow list is built, and Open resolves
// the seed list again: a target that appeared since is refused by the policy.
func (source) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	st, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	hosts := st.hosts
	if st.srv != "" {
		ctx, cancel := context.WithTimeout(context.Background(), seedListTimeout)
		defer cancel()
		sr, err := resolveSeedList(ctx, st.srv)
		if err != nil {
			return nil, err
		}
		hosts = sr.hosts
	}
	rules := make([]netx.Rule, 0, len(hosts))
	for _, h := range hosts {
		rules = append(rules, netx.Rule{Host: h.host, Port: h.port, Purpose: Kind + " " + h.String()})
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
		return "tls_mode=disable sends the password exchange and every document in clear text, and lets an attacker on the path read or alter them"
	}
}

func optionsOf(key string) []string {
	for _, s := range descriptor.Settings {
		if s.Key == key {
			return s.Options
		}
	}
	return nil
}
