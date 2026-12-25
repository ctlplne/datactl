package ldap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kinds registered by Register.
const (
	KindLDAP = "ldap"
	KindAD   = "active_directory"
)

// preset holds the product-specific defaults. Every value can be overridden
// by a setting.
type preset struct {
	name         string
	userFilter   string
	groupFilter  string
	extraFilters []string // further principal classes, for example foreign security principals
	idAttr       string
	loginAttr    string
	memberAttrs  []string
	ad           bool
}

var presets = map[string]preset{
	"openldap": {
		name:        "openldap",
		userFilter:  "(|(objectClass=inetOrgPerson)(objectClass=posixAccount)(objectClass=person)(objectClass=account)(objectClass=simpleSecurityObject))",
		groupFilter: "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup)(objectClass=groupOfURLs)(objectClass=groupOfMembers))",
		idAttr:      "entryUUID", loginAttr: "uid",
		memberAttrs: []string{"member", "uniqueMember", "memberUid"},
	},
	"389ds": {
		name:        "389ds",
		userFilter:  "(|(objectClass=inetOrgPerson)(objectClass=posixAccount)(objectClass=nsPerson)(objectClass=nsAccount)(objectClass=person)(objectClass=simpleSecurityObject))",
		groupFilter: "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup)(objectClass=groupOfURLs)(objectClass=groupOfMembers))",
		idAttr:      "nsUniqueId", loginAttr: "uid",
		memberAttrs: []string{"member", "uniqueMember", "memberUid"},
	},
	"ad": {
		name:         "ad",
		userFilter:   "(&(objectClass=user)(!(objectClass=group)))",
		groupFilter:  "(objectClass=group)",
		extraFilters: []string{"(objectClass=foreignSecurityPrincipal)"},
		idAttr:       "objectGUID", loginAttr: "sAMAccountName",
		memberAttrs: []string{"member"},
		ad:          true,
	},
}

func descriptorFor(kind string) connector.Descriptor {
	ad := kind == KindAD
	title, family := "LDAP directory", "identity"
	summary := "Reads people, groups, service accounts and group memberships from OpenLDAP, 389 Directory Server and other LDAPv3 directories with a bind account that can only search."
	presetDefault := "openldap"
	presetOptions := []string{"openldap", "389ds"}
	bindHelp := "DN of the account that searches the directory. Empty binds anonymously, which is reported as a warning."
	bindExample := "cn=datactl,ou=service,dc=example,dc=org"
	serverExample := "ldaps://ldap1.example.org,ldaps://ldap2.example.org"
	baseExample := "dc=example,dc=org"
	if ad {
		title = "Active Directory"
		summary = "Reads users, computers, managed service accounts, groups, foreign security principals and group memberships, including the primary group and groups of any size, from Active Directory or Samba AD with an account that can only search."
		presetDefault, presetOptions = "ad", []string{"ad"}
		bindHelp = "User principal name or DN of the account that searches the directory."
		bindExample = "svc-datactl@corp.example.org"
		serverExample = "ldaps://dc1.corp.example.org,ldaps://dc2.corp.example.org"
		baseExample = "DC=corp,DC=example,DC=org"
	}
	d := connector.Descriptor{
		Kind:    kind,
		Title:   title,
		Family:  family,
		Summary: summary,
		Settings: []connector.Setting{
			{Key: "servers", Binds: true, Title: "Servers", Required: true, Example: serverExample,
				Help: "Comma or line separated ldaps://host[:port] or ldap://host[:port] URLs, up to 8, tried in order. A bare host name uses LDAPS on 636. Every connection, including a followed referral, goes through the egress policy; a referral to a host that is not listed is not followed."},
			{Key: "base_dns", Title: "Search bases", Required: true, Example: baseExample,
				Help: "One or more base DNs separated by semicolons or lines. Principals and groups are read below each. Commas belong to the DN, so they do not separate bases."},
			{Key: "bind_dn", Title: "Bind account", Example: bindExample, Help: bindHelp},
			{Key: "password", Title: "Bind password", Secret: true,
				Help: "Required whenever a bind account is set. Resolved at the moment of use, never stored in settings."},
			{Key: "tls_mode", Binds: true, Title: "TLS mode", Options: []string{"ldaps", "starttls", "none"},
				Help: "Default is derived from the server URLs: ldaps:// and bare hosts use LDAPS, ldap:// uses StartTLS. The certificate chain and host name are always verified. none sends everything in clear text and needs allow_cleartext."},
			{Key: "allow_cleartext", Binds: true, Title: "Allow clear text", Default: "false", Options: []string{"false", "true"},
				Help: "Must be true to use tls_mode none. A password is never sent over a clear text connection without it."},
			{Key: "ca_file", Binds: true, Host: connector.HostFile, Title: "CA certificate file", Example: "/etc/datactl/secrets/ldap-ca.pem", Help: "PEM file on the server with the authority that signed the server certificates, in a directory set aside for such files. Empty uses the system roots."},
			{Key: "ca_pem", Binds: true, Title: "CA certificate", Help: "The same as ca_file, with the PEM text in the setting. A public certificate, not a secret."},
			{Key: "tls_server_name", Binds: true, Title: "Server name in certificate", Help: "The name the certificate is checked against when it differs from the host in servers."},
			{Key: "preset", Title: "Attribute preset", Default: presetDefault, Options: presetOptions, Help: "Defaults for filters, identifier and membership attributes. Each can be overridden."},
			{Key: "user_filter", Title: "User filter", Help: "LDAP filter for people, service accounts and (Active Directory) computers. Empty uses the preset."},
			{Key: "group_filter", Title: "Group filter", Help: "LDAP filter for groups. Empty uses the preset."},
			{Key: "id_attribute", Title: "Identifier attribute", Help: "Immutable unique attribute: objectGUID, entryUUID or nsUniqueId. When it is missing the DN is used and every rename looks like a delete and a create; the check warns."},
			{Key: "login_attribute", Title: "Login name attribute", Help: "uid or sAMAccountName by preset. Also resolves memberUid in posixGroup."},
			{Key: "name_attribute", Title: "Display name attribute", Help: "Defaults to displayName, then cn."},
			{Key: "member_attributes", Title: "Membership attributes", Help: "Comma separated attributes on a group that list members. Defaults by preset."},
			{Key: "page_size", Title: "Page size", Default: "500", Help: "Entries per page of a paged search, 10 to 5000. Active Directory refuses more than 1000 by default and the connector then lowers it."},
			{Key: "request_timeout_seconds", Title: "Request timeout", Default: "120", Help: "Seconds to wait for one page before the connection is dropped and the read retried on the next server."},
			{Key: "max_principals", Title: "Principal limit", Default: "2000000", Help: "Upper bound on users, computers and groups held in memory to resolve memberships (measured: about 800 bytes each for the whole read). A larger directory is reported as incomplete."},
		},
		Permissions: []connector.Permission{
			{Operation: "discover", Grant: "A bind account with read access to the search bases. No write access of any kind.",
				Why: "The connector only binds, searches and reads the root DSE. It sends no add, modify, delete, rename, compare or password operation.", Revoke: "Delete the bind account or remove its access to the bases."},
			{Operation: "permissions", Grant: "Read of the identifier, name, state and membership attributes of users, computers and groups under the bases.",
				Why: "Memberships come from the member, uniqueMember and memberUid attributes and the primary group attribute. An attribute the account cannot read is reported as missing, and a group whose members it cannot read is reported as partial.", Revoke: "Remove the read right."},
			{Operation: "delta", Grant: "Read of uSNChanged and the Deleted Objects container (Active Directory), or of modifyTimestamp and entryCSN (others)",
				Why: "Incremental reads. Without read access to deleted objects, deletions are found by a full comparison of identifiers.", Optional: true, Revoke: "Remove the read right."},
		},
		Operations: []connector.Operation{
			{Name: "discover", Support: "no", Limits: "A directory holds identities, not data objects. Nothing is listed; principals and memberships come from the permissions read."},
			{Name: "sample", Support: "no"},
			{Name: "full_read", Support: "no"},
			{Name: "permissions", Support: "yes", Limits: "Principals and direct group memberships. Nesting is not flattened; the platform resolves it. Directory ACLs and access control instructions are not read."},
			{Name: "activity", Support: "no"},
			{Name: "labels", Support: "no"},
			{Name: "delta", Support: "partial", Limits: "ReadAccessDelta is available on the session; the scan pipeline does not call it yet."},
		},
		Notes: []string{
			"Group membership is read exactly as the server stores it. A group that cannot be read completely is flagged members_complete=false with a reason and the scan ends as partial; nothing is concluded from missing edges.",
			"lastLogonTimestamp is replicated lazily and can be up to 14 days behind the real last logon (msDS-LogonTimeSyncInterval). It is reported as such and is not a precise activity signal.",
			"Static roles and class-of-service of 389 Directory Server, and LDAP dynamic membership through memberURL on servers that do not resolve it, are not expanded. Such groups are reported as partial.",
		},
	}
	if ad {
		d.Notes = append(d.Notes, "Samba AD behaves like Active Directory for the attributes read here but this connector was not run against Samba in this repository's tests; see the documentation page.")
	}
	return d
}

// serverAddr is one configured directory server.
type serverAddr struct {
	host string
	port int
	mode string // ldaps, starttls or none
}

func (s serverAddr) String() string { return net.JoinHostPort(s.host, strconv.Itoa(s.port)) }

// settings is the validated configuration.
type settings struct {
	kind        string
	servers     []serverAddr
	bases       []string
	bindDN      string
	preset      preset
	userFilter  string
	groupFilter string
	idAttr      string
	loginAttr   string
	nameAttr    string
	memberAttrs []string
	pageSize    int
	timeout     time.Duration
	maxPrinc    int
	cleartext   bool
	caPEM       []byte
	caFile      string
	serverName  string
}

func splitList(s string, seps string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(seps, r) })
}

func parseSettings(d connector.Descriptor, cfg connector.Config) (settings, error) {
	get := func(k string) string { return cfg.Setting(d, k) }
	st := settings{kind: d.Kind}
	pname := get("preset")
	p, ok := presets[pname]
	if !ok {
		return st, fmt.Errorf("preset %q is not one of the supported presets", pname)
	}
	if (d.Kind == KindAD) != p.ad {
		return st, fmt.Errorf("preset %q does not belong to this connector kind", pname)
	}
	st.preset = p

	mode := get("tls_mode")
	switch mode {
	case "", "ldaps", "starttls", "none":
	default:
		return st, fmt.Errorf("tls_mode %q is not one of ldaps, starttls, none", mode)
	}
	switch get("allow_cleartext") {
	case "", "false":
	case "true":
		st.cleartext = true
	default:
		return st, fmt.Errorf("allow_cleartext must be true or false")
	}
	if mode == "none" && !st.cleartext {
		return st, fmt.Errorf("tls_mode none sends data in clear text; set allow_cleartext to true to accept that")
	}
	for _, raw := range splitList(get("servers"), ", \t\r\n") {
		sa, err := parseServer(raw, mode)
		if err != nil {
			return st, err
		}
		if sa.mode == "none" && !st.cleartext {
			return st, fmt.Errorf("server %s would use clear text; set tls_mode to ldaps or starttls, or set allow_cleartext to true", sa.host)
		}
		st.servers = append(st.servers, sa)
	}
	if len(st.servers) == 0 {
		return st, fmt.Errorf("servers is required")
	}
	if len(st.servers) > 8 {
		return st, fmt.Errorf("at most 8 servers are supported")
	}
	for _, b := range splitList(get("base_dns"), ";\r\n") {
		b = strings.TrimSpace(b)
		if b == "" {
			continue
		}
		if _, err := goldap.ParseDN(b); err != nil {
			return st, fmt.Errorf("base DN %q is not a valid distinguished name", b)
		}
		st.bases = append(st.bases, b)
	}
	if len(st.bases) == 0 {
		return st, fmt.Errorf("base_dns is required")
	}
	if len(st.bases) > 16 {
		return st, fmt.Errorf("at most 16 base DNs are supported")
	}
	st.bindDN = strings.TrimSpace(get("bind_dn"))
	st.serverName = get("tls_server_name")

	st.userFilter, st.groupFilter = get("user_filter"), get("group_filter")
	if st.userFilter == "" {
		st.userFilter = p.userFilter
	}
	if st.groupFilter == "" {
		st.groupFilter = p.groupFilter
	}
	for name, f := range map[string]string{"user_filter": st.userFilter, "group_filter": st.groupFilter} {
		if err := validFilter(f); err != nil {
			return st, fmt.Errorf("%s: %w", name, err)
		}
	}
	if st.idAttr = get("id_attribute"); st.idAttr == "" {
		st.idAttr = p.idAttr
	}
	if st.loginAttr = get("login_attribute"); st.loginAttr == "" {
		st.loginAttr = p.loginAttr
	}
	st.nameAttr = get("name_attribute")
	for _, a := range []struct{ k, v string }{{"id_attribute", st.idAttr}, {"login_attribute", st.loginAttr}, {"name_attribute", st.nameAttr}} {
		if a.v != "" && !validAttrName(a.v) {
			return st, fmt.Errorf("%s %q is not an attribute name", a.k, a.v)
		}
	}
	if m := get("member_attributes"); m != "" {
		for _, a := range splitList(m, ", \t") {
			if !validAttrName(a) {
				return st, fmt.Errorf("member_attributes: %q is not an attribute name", a)
			}
			st.memberAttrs = append(st.memberAttrs, a)
		}
	} else {
		st.memberAttrs = p.memberAttrs
	}
	var err error
	if st.pageSize, err = intSetting(get("page_size"), 10, 5000, "page_size"); err != nil {
		return st, err
	}
	secs, err := intSetting(get("request_timeout_seconds"), 5, 3600, "request_timeout_seconds")
	if err != nil {
		return st, err
	}
	st.timeout = time.Duration(secs) * time.Second
	if st.maxPrinc, err = intSetting(get("max_principals"), 1000, 50_000_000, "max_principals"); err != nil {
		return st, err
	}

	st.caFile = get("ca_file")
	if pem := []byte(get("ca_pem")); len(pem) > 0 {
		if !x509.NewCertPool().AppendCertsFromPEM(pem) {
			return st, fmt.Errorf("the CA certificate contains no PEM certificate")
		}
		st.caPEM = pem
	}
	return st, nil
}

// readAuthority adds the certificates of ca_file to those that were given as
// text.
func (st *settings) readAuthority(ctx context.Context, cfg connector.Config) error {
	if st.caFile == "" {
		return nil
	}
	pem, err := cfg.File(ctx, st.caFile)
	if err != nil {
		return fmt.Errorf("ca_file %s: %w", st.caFile, err)
	}
	if !x509.NewCertPool().AppendCertsFromPEM(pem) {
		return fmt.Errorf("ca_file %s contains no PEM certificate", st.caFile)
	}
	st.caPEM = append(append(st.caPEM, '\n'), pem...)
	return nil
}

func intSetting(v string, lo, hi int, name string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%s must be a number from %d to %d", name, lo, hi)
	}
	return n, nil
}

func parseServer(raw, mode string) (serverAddr, error) {
	var sa serverAddr
	scheme := ""
	rest := raw
	if i := strings.Index(raw, "://"); i >= 0 {
		scheme, rest = strings.ToLower(raw[:i]), raw[i+3:]
		if scheme != "ldap" && scheme != "ldaps" {
			return sa, fmt.Errorf("server %q: only ldap:// and ldaps:// are supported", raw)
		}
	}
	if strings.ContainsAny(rest, "/?#@ ") {
		return sa, fmt.Errorf("server %q must be host or host:port, optionally with ldap:// or ldaps://", raw)
	}
	switch {
	case scheme == "ldaps" && (mode == "starttls" || mode == "none"):
		return sa, fmt.Errorf("server %q uses ldaps:// but tls_mode is %s", raw, mode)
	case scheme == "ldap" && mode == "ldaps":
		return sa, fmt.Errorf("server %q uses ldap:// but tls_mode is ldaps", raw)
	}
	switch {
	case mode != "":
		sa.mode = mode
	case scheme == "ldap":
		sa.mode = "starttls"
	default:
		sa.mode = "ldaps"
	}
	port := 389
	if sa.mode == "ldaps" {
		port = 636
	}
	host := rest
	if strings.HasPrefix(rest, "[") || strings.Count(rest, ":") == 1 {
		h, p, err := net.SplitHostPort(rest)
		if err != nil {
			return sa, fmt.Errorf("server %q: %w", raw, err)
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return sa, fmt.Errorf("server %q has an invalid port", raw)
		}
		host, port = h, n
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return sa, fmt.Errorf("server %q has no host", raw)
	}
	sa.host, sa.port = host, port
	return sa, nil
}

// validFilter accepts only a filter that compiles. The text is later placed
// inside a conjunction, so a filter that closes early (for example
// "(a=b))(c=d") must be rejected here; CompileFilter requires the whole text
// to be exactly one filter.
func validFilter(f string) error {
	f = strings.TrimSpace(f)
	if f == "" {
		return fmt.Errorf("the filter is empty")
	}
	if len(f) > 4000 {
		return fmt.Errorf("the filter is longer than 4000 characters")
	}
	if _, err := goldap.CompileFilter(f); err != nil {
		return fmt.Errorf("the filter is not a valid LDAP filter")
	}
	return nil
}

func validAttrName(a string) bool {
	if a == "" || len(a) > 128 {
		return false
	}
	for _, r := range a {
		letter, digit := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z', r >= '0' && r <= '9'
		if !letter && !digit && r != '-' && r != '.' && r != ';' && r != '=' {
			return false
		}
	}
	return true
}

func (c driver) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	st, err := parseSettings(c.d, cfg)
	if err != nil {
		return nil, err
	}
	if st.bindDN != "" && cfg.Secrets == nil {
		return nil, fmt.Errorf("a bind account needs a password")
	}
	rules := make([]netx.Rule, 0, len(st.servers))
	for _, s := range st.servers {
		rules = append(rules, netx.Rule{Host: s.host, Port: s.port, Purpose: "directory " + s.String()})
	}
	return rules, nil
}

// tlsConfig verifies the chain and the host name. There is no setting that
// turns verification off.
func (st settings) tlsConfig(host string) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if st.serverName != "" {
		cfg.ServerName = st.serverName
	}
	if len(st.caPEM) > 0 {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(st.caPEM)
		cfg.RootCAs = pool
	}
	return cfg
}
