package opensearch

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "opensearch"

// Register makes the connector available to connector.Lookup.
func Register() { connector.Register(New()) }

// New returns the connector without registering it.
func New() connector.Connector { return &conn{} }

type conn struct{}

// The change kinds. Each product supports one of them.
const (
	changeMapping = "remove_membership"
	changeGrant   = "remove_grant"
)

// The real-node test installs the exact grants shown during setup.
const scanRole = `{"cluster_permissions":["cluster:monitor/main","cluster:monitor/state","cluster:monitor/health","cluster:admin/repository/get"],"index_permissions":[{"index_patterns":["*"],"allowed_actions":["indices:data/read*","indices:admin/mappings/get","indices:admin/aliases/get","indices:admin/data_stream/get","indices:monitor/settings/get","indices:monitor/stats"]}]}`

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "OpenSearch and Elasticsearch",
	Family:  "document",
	Summary: "Reads indices, data streams, aliases, field mappings and documents of OpenSearch and Elasticsearch, lists snapshot repositories, and reports users, roles, role mappings, API keys and anonymous access.",
	Settings: []connector.Setting{
		{Key: "hosts", Binds: true, Title: "Host or hosts", Required: true, Example: "search1.internal.example:9200",
			Help: "Comma separated host names or addresses, each with an optional :port. Only these are contacted: the cluster is never asked for its nodes."},
		{Key: "tls", Binds: true, Title: "TLS", Default: "verify", Options: []string{"verify", "disable"},
			Help: "verify checks the certificate chain and the host name. disable uses http and sends the credential and documents in clear text."},
		{Key: "tls_ca", Binds: true, Host: connector.HostFile, Title: "CA certificate file", Help: "PEM file on the server with the authority that signed the server certificate. Empty uses the system roots."},
		{Key: "auth", Binds: true, Title: "Sign-in", Default: "basic", Options: []string{"basic", "api_key", "aws_sigv4", "none"},
			Help: "aws_sigv4 signs requests for Amazon OpenSearch Service. none sends no credential and only works on a cluster that does not ask for one."},
		{Key: "user", Title: "User", Example: "datactl_scan"},
		{Key: "password", Title: "Password", Secret: true},
		{Key: "api_key", Title: "API key", Secret: true, Help: "The encoded form that Elasticsearch returns when the key is made."},
		{Key: "aws_region", Binds: true, Title: "AWS region", Example: "eu-west-1"},
		{Key: "access_key_id", Title: "Access key ID"},
		{Key: "secret_access_key", Title: "Secret access key", Secret: true},
		{Key: "session_token", Title: "Session token", Secret: true},
		{Key: "indices", Title: "Indices", Default: "*", Example: "orders-*,customers",
			Help: "Comma separated names or patterns with * of the indices and data streams to read. Names that start with a dot are never read."},
		{Key: "audit_index", Title: "Audit log index", Example: "security-auditlog-*",
			Help: "An index that holds the audit log. Empty reads no activity."},
		{Key: "change_user", Group: "changes", Title: "User for changes"},
		{Key: "change_password", Group: "changes", Title: "Password of the user for changes", Secret: true},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: `OpenSearch: role ` + scanRole + `. Elasticsearch: role with cluster ["monitor","monitor_snapshot"] and indices [{"names":["*"],"privileges":["read","view_index_metadata","monitor"]}].`,
			Why: "Lists indices, data streams, aliases, mappings, sizes and snapshot repositories and reads documents.", Revoke: "Delete the role."},
		{Operation: "permissions", Grant: `OpenSearch: put the role in plugins.security.restapi.roles_enabled and deny it PUT, PATCH, POST and DELETE with restapi.endpoints_disabled. Elasticsearch: cluster ["read_security"].`,
			Why: "Reads users, roles, role mappings, action groups and API keys. OpenSearch has no documented read-only grant for its security API, so block the writing methods.", Revoke: "Remove the role from roles_enabled, or the privilege."},
		{Operation: "account", Grant: "A dedicated internal or native user that holds only that role.", Why: "datactl signs in as this user.", Revoke: "Delete the user."},
		{Operation: "change." + changeMapping, Grant: "OpenSearch: a second user with cluster:monitor/main to identify the cluster and GET and PATCH on the rolesmapping endpoint only.", Why: "Takes one user or backend role out of one role mapping after approval.", Optional: true},
		{Operation: "change." + changeGrant, Grant: `Elasticsearch: a second user with cluster ["manage_security"].`, Why: "Takes one index privilege out of one role after approval. manage_security is the smallest privilege that writes a role and is as strong as an administrator.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Indices, data streams, aliases and snapshot repositories. Names that start with a dot are not read. Closed indices are listed as unreadable."},
		{Name: "sample", Support: "yes", Limits: "A random sample with a fixed seed. Fields that the mapping does not name are read into one column, up to 4 KiB a document."},
		{Name: "full_read", Support: "yes", Limits: "A point in time and search_after. A read that stops cannot resume."},
		{Name: "permissions", Support: "partial", Limits: "Users and groups of LDAP, SAML and other outside realms are not listed; the roles that they map to say that their members are unknown. Field and document rules are conditions."},
		{Name: "activity", Support: "partial", Limits: "Only from an audit log that is kept in an index."},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "no"},
		{Name: "change." + changeMapping, Support: "partial", Limits: "OpenSearch only."},
		{Name: "change." + changeGrant, Support: "partial", Limits: "Elasticsearch roles of the native realm only."},
	},
	Changes: []connector.ChangeKind{
		{ID: changeMapping, Title: "Take a user or backend role out of a role mapping", Grant: "GET and PATCH on the rolesmapping endpoint of the OpenSearch security API", Why: "Ends what the role gives to that user or backend role."},
		{ID: changeGrant, Title: "Take an index privilege out of a role", Grant: "Elasticsearch cluster privilege manage_security", Why: "Ends one privilege of everybody who holds the role on those indices."},
	},
	Notes: []string{
		"Read-only access comes from the role and from a fixed list of requests in the connector; neither product has a read-only session.",
		"Neither product gives a security document a version. A change is checked against the document read just before the write.",
		"Snapshot repositories are listed by name and address. What the snapshots in them hold is not read.",
	},
}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

type settings struct {
	hosts      []string // host:port
	tls        bool
	caFile     string
	auth       string
	user       string
	region     string
	keyID      string
	indices    []string
	auditIndex string
	changeUser string
}

var (
	hostPattern  = regexp.MustCompile(`^[A-Za-z0-9._:\[\]-]+$`)
	indexPattern = regexp.MustCompile(`^[^ "\\/?#<>|,:]+$`)
)

func parseSettings(cfg connector.Config) (settings, error) {
	get := func(k string) string { return cfg.Setting(descriptor, k) }
	s := settings{tls: get("tls") != "disable", caFile: get("tls_ca"), auth: get("auth"), user: get("user"), region: get("aws_region"),
		keyID: get("access_key_id"), auditIndex: get("audit_index"), changeUser: get("change_user")}
	for _, h := range list(get("hosts")) {
		if !hostPattern.MatchString(h) {
			return s, fmt.Errorf("host %q is not a host name or address with an optional port", h)
		}
		if _, _, err := net.SplitHostPort(h); err != nil {
			h = net.JoinHostPort(strings.Trim(h, "[]"), "9200")
		}
		if _, p, _ := net.SplitHostPort(h); !validPort(p) {
			return s, fmt.Errorf("host %q has an invalid port", h)
		}
		s.hosts = append(s.hosts, h)
	}
	switch {
	case len(s.hosts) == 0:
		return s, fmt.Errorf("hosts is required")
	case len(s.hosts) > 16:
		return s, fmt.Errorf("at most 16 hosts are supported")
	case get("tls") != "verify" && get("tls") != "disable":
		return s, fmt.Errorf("tls is verify or disable")
	case !slices.Contains([]string{"basic", "api_key", "aws_sigv4", "none"}, s.auth):
		return s, fmt.Errorf("auth is basic, api_key, aws_sigv4 or none")
	case s.auth == "basic" && s.user == "":
		return s, fmt.Errorf("user is required with auth basic")
	case s.auth == "aws_sigv4" && (s.region == "" || s.keyID == ""):
		return s, fmt.Errorf("aws_region and access_key_id are required with auth aws_sigv4")
	}
	s.indices = list(get("indices"))
	for _, p := range append(slices.Clone(s.indices), list(s.auditIndex)...) {
		if !indexPattern.MatchString(p) {
			return s, fmt.Errorf("%q is not an index name or pattern", p)
		}
	}
	return s, nil
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536
}

func list(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// Endpoints returns exactly the configured hosts.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	out := make([]netx.Rule, 0, len(s.hosts))
	for _, h := range s.hosts {
		host, p, err := net.SplitHostPort(h)
		if err != nil {
			return nil, err
		}
		port, _ := strconv.Atoi(p)
		out = append(out, netx.Rule{Host: host, Port: port, Purpose: Kind + " " + h})
	}
	return out, nil
}

// Open prepares a session and asks the cluster what it is.
func (*conn) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	c, err := newClient(ctx, cfg, set, set.user, "password", readRequests)
	if err != nil {
		return nil, err
	}
	s := &session{set: set, cfg: cfg, c: c}
	if err := s.root(ctx); err != nil {
		c.close()
		return nil, err
	}
	return s, nil
}

// Leaving names what was set up for datactl.
func (*conn) Leaving(cfg connector.Config, identity string) []connector.LeavingStep {
	user := cfg.Setting(descriptor, "user")
	if user == "" {
		user = "datactl_scan"
	}
	step := func(title, script, note string) connector.LeavingStep {
		return connector.LeavingStep{Title: title, Where: "as a cluster administrator", Script: script, Note: note}
	}
	// A name that would change the request is not put into one.
	safe := regexp.MustCompile(`^[A-Za-z0-9._@-]+$`)
	name := func(v string) string {
		if safe.MatchString(v) {
			return v
		}
		return "<the user>"
	}
	var out []connector.LeavingStep
	switch cfg.Setting(descriptor, "auth") {
	case "aws_sigv4":
		out = append(out, step("Remove the role mapping of the IAM identity of datactl and delete its access key in AWS", "", ""))
	case "none":
		out = append(out, step("Nothing to remove", "", "datactl signed in without a credential."))
		return out
	case "api_key":
		out = append(out, step("Invalidate the API key of datactl", "DELETE /_security/api_key\n{\"name\": \"<name of the key>\"}", ""))
	default:
		out = append(out,
			step("Delete the user of datactl", "OpenSearch:    DELETE _plugins/_security/api/internalusers/"+name(user)+"\nElasticsearch: DELETE /_security/user/"+name(user), ""),
			step("Delete the role of datactl", "OpenSearch:    DELETE _plugins/_security/api/roles/<role>\n               DELETE _plugins/_security/api/rolesmapping/<role>\nElasticsearch: DELETE /_security/role/<role>", "Also take the role out of plugins.security.restapi.roles_enabled in opensearch.yml."))
	}
	if ch := cfg.Setting(descriptor, "change_user"); ch != "" {
		out = append(out, step("Delete the user for changes and its role", "OpenSearch:    DELETE _plugins/_security/api/internalusers/"+name(ch)+"\nElasticsearch: DELETE /_security/user/"+name(ch), ""))
	}
	return out
}
