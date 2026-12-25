package redshift

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "redshift"

// The two ways in, and the ways to sign in to the AWS API.
const (
	TransportDataAPI = "data_api"
	TransportWire    = "wire"

	ModeStatic       = "static_keys"
	ModeAssumeRole   = "assume_role"
	ModeInstanceRole = "instance_role"
)

const defaultTimeout = 120

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector. Tests construct it directly.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Amazon Redshift",
	Family:  "analytics",
	Summary: "One database of a Redshift warehouse: schemas, tables, views, external tables and datashares, who can read them through users, groups and roles, and samples of rows.",
	Settings: []connector.Setting{
		{Key: "transport", Binds: true, Title: "Way in", Required: true, Options: []string{TransportDataAPI, TransportWire}, Default: TransportDataAPI},
		{Key: "database", Title: "Database", Required: true, Example: "dev"},
		{Key: "region", Binds: true, Title: "AWS region", Example: "eu-central-1", Help: "For data_api."},
		{Key: "cluster_identifier", Binds: true, Title: "Cluster identifier", Help: "For data_api and a provisioned cluster."},
		{Key: "workgroup", Binds: true, Title: "Serverless workgroup", Help: "For data_api and Redshift Serverless."},
		{Key: "credential_mode", Title: "AWS credential mode", Options: []string{ModeStatic, ModeAssumeRole, ModeInstanceRole}, HostOptions: []string{ModeInstanceRole}},
		{Key: "access_key_id", Title: "Access key ID"},
		{Key: "secret_access_key", Title: "Secret access key", Secret: true},
		{Key: "session_token", Title: "Session token", Secret: true},
		{Key: "role_arn", Title: "Role ARN", Help: "For assume_role."},
		{Key: "external_id", Title: "External ID"},
		{Key: "endpoint", Binds: true, Title: "Data API endpoint", Help: "An https host below amazonaws.com, for a VPC endpoint."},
		{Key: "sts_endpoint", Binds: true, Title: "STS endpoint", Help: "An https host below amazonaws.com."},
		{Key: "secret_arn", Title: "Secret ARN", Help: "For data_api: a Secrets Manager secret with the database user."},
		{Key: "host", Binds: true, Title: "Host", Help: "For wire: the endpoint of the warehouse."},
		{Key: "port", Binds: true, Title: "Port", Default: "5439"},
		{Key: "user", Title: "Database user", Help: "For wire. For data_api and a cluster: the user to take temporary credentials for."},
		{Key: "password", Title: "Password", Secret: true, Help: "For wire."},
		{Key: "ca_file", Binds: true, Host: connector.HostFile, Title: "CA bundle file", Help: "For wire, when the certificate is signed by an authority of your own."},
		{Key: "grant_reader", Title: "Read grants and policies with a second user", Options: []string{"true", "false"}, Default: "false",
			Help: "For a user with sys:secadmin that only reads grants, row-level security and masking policies."},
		{Key: "grant_reader_user", Binds: true, Title: "User that reads grants"},
		{Key: "grant_reader_secret_arn", Binds: true, Title: "Secret ARN of the user that reads grants"},
		{Key: "grant_reader_password", Binds: true, Secret: true, Title: "Password of the user that reads grants"},
		{Key: "schemas", Title: "Schemas", Help: "Comma separated. Empty reads every schema."},
		{Key: "statement_timeout_seconds", Title: "Statement timeout in seconds", Default: strconv.Itoa(defaultTimeout)},
		{Key: "sample_external", Title: "Sample external tables", Options: []string{"true", "false"}, Default: "false", Help: "Redshift Spectrum bills each query by the data it scans."},
		{Key: "change_user", Binds: true, Group: "changes", Title: "User for changes", Help: "A database user other than the ones that scan."},
		{Key: "change_secret_arn", Binds: true, Group: "changes", Title: "Secret ARN of the user for changes"},
		{Key: "change_password", Binds: true, Group: "changes", Secret: true, Title: "Password of the user for changes"},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "GRANT USAGE ON SCHEMA <schema> TO ROLE datactl_scan", Why: "See the objects of a schema in the catalogue views.", Revoke: "DROP ROLE datactl_scan FORCE"},
		{Operation: "permissions", Grant: "GRANT ACCESS SYSTEM TABLE TO ROLE datactl_scan; ALTER USER datactl_scan SYSLOG ACCESS UNRESTRICTED", Why: "See the grants of others. Without them they are reported as gaps.", Optional: true, Revoke: "REVOKE ACCESS SYSTEM TABLE FROM ROLE datactl_scan"},
		{Operation: "sample", Grant: "GRANT SELECT ON ALL TABLES IN SCHEMA <schema> TO ROLE datactl_scan", Why: "Read sampled rows.", Optional: true, Revoke: "REVOKE SELECT ON ALL TABLES IN SCHEMA <schema> FROM ROLE datactl_scan"},
		{Operation: "activity", Grant: "ALTER USER datactl_scan SYSLOG ACCESS UNRESTRICTED", Why: "See the queries of other users.", Optional: true, Revoke: "ALTER USER datactl_scan SYSLOG ACCESS RESTRICTED"},
		{Operation: "change.remove_grant", Grant: "a superuser, or the user that granted", Why: "Redshift lets nobody else revoke a grant.", Optional: true, Revoke: "DROP USER datactl_change"},
		{Operation: "change.remove_membership", Grant: "a superuser, or a user with the admin option of the role", Why: "Revoke a role.", Optional: true, Revoke: "DROP USER datactl_change"},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "partial", Limits: "One database. What the catalogue views show the user. Datashares are seen by superusers, their owners and users with a privilege on them."},
		{Name: "sample", Support: "partial", Limits: "The first rows. Masked columns are not read. External tables only with sample_external."},
		{Name: "full_read", Support: "partial", Limits: "Bounded by the plan."},
		{Name: "permissions", Support: "partial", Limits: "What the user may see; the rest is a gap. Row-level security and masking are unknown without sys:secadmin."},
		{Name: "activity", Support: "partial", Limits: "SYS_QUERY_DETAIL, whose retention the documentation does not state."},
		{Name: "delta", Support: "no", Limits: "The catalogue keeps no time of change."},
		{Name: "labels", Support: "no"},
		{Name: "change.remove_grant", Support: "yes", Limits: "One privilege on a schema, table, view or column."},
		{Name: "change.remove_membership", Support: "yes", Limits: "One role from a user or role. Group membership is not changed."},
	},
	Changes: []connector.ChangeKind{
		{ID: "remove_grant", Title: "Revoke one privilege from a grantee", Grant: "superuser, or the grantor", Why: "Only they may revoke.", Script: changeScript},
		{ID: "remove_membership", Title: "Revoke one role from a user or role", Grant: "superuser, or the admin option of the role", Why: "Only they may revoke.", Script: changeScript},
	},
	Notes: []string{"Every query runs on the warehouse and is billed with it. Redshift Serverless bills by the seconds it works."},
}

const changeScript = `-- as a superuser
CREATE USER datactl_change PASSWORD DISABLE;
ALTER USER datactl_change SYSLOG ACCESS UNRESTRICTED;
CREATE ROLE datactl_change_role;
GRANT ACCESS SYSTEM TABLE TO ROLE datactl_change_role;
GRANT ROLE datactl_change_role TO datactl_change;
-- Redshift lets a user revoke only what it granted. To revoke what others granted:
-- ALTER USER datactl_change CREATEUSER;`

// testAPI replaces the URLs of the AWS APIs in tests, and testPlain allows the
// wire protocol without TLS against a local server. Both are unset in the
// product.
var (
	testAPI   *url.URL
	testPlain bool
)

var (
	regionRE  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d$`)
	clusterRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	groupRE   = regexp.MustCompile(`^[a-z0-9-]{3,64}$`)
	hostRE    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)
)

// identity is one database user that datactl acts as.
type identity struct {
	user, secretARN, passwordKey string
}

type settings struct {
	transport, database, region, cluster, workgroup string
	mode, accessKey, roleARN, externalID            string
	api, sts                                        *url.URL
	host                                            string
	port                                            int
	caFile                                          string
	scan, reader, change                            identity
	grantReader, sampleExternal                     bool
	schemas                                         []string
	timeout                                         int
	target                                          string // for object IDs
}

func parseSettings(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := &settings{transport: g("transport"), database: g("database"), region: g("region"), cluster: g("cluster_identifier"), workgroup: g("workgroup"),
		mode: g("credential_mode"), accessKey: g("access_key_id"), roleARN: g("role_arn"), externalID: g("external_id"), host: g("host"), caFile: g("ca_file"),
		grantReader: g("grant_reader") == "true", sampleExternal: g("sample_external") == "true",
		scan:   identity{g("user"), g("secret_arn"), "password"},
		reader: identity{g("grant_reader_user"), g("grant_reader_secret_arn"), "grant_reader_password"},
		change: identity{g("change_user"), g("change_secret_arn"), "change_password"}}
	if s.database == "" || len(s.database) > 127 || strings.ContainsAny(s.database, "\x00\r\n\"") {
		return nil, errors.New("database is required")
	}
	switch s.transport {
	case TransportDataAPI:
		if !regionRE.MatchString(s.region) {
			return nil, errors.New("region is required for data_api")
		}
		switch {
		case s.cluster != "" && s.workgroup == "" && clusterRE.MatchString(s.cluster):
			s.target = s.cluster
		case s.workgroup != "" && s.cluster == "" && groupRE.MatchString(s.workgroup):
			s.target = s.workgroup
		default:
			return nil, errors.New("name either cluster_identifier or workgroup")
		}
		aws := func(key, def string) (*url.URL, error) {
			v := g(key)
			if v == "" {
				v = def
			}
			u, err := url.Parse(v)
			if err != nil || !connector.ProviderURL(v, "amazonaws.com", "amazonaws.com.cn") || u.Path != "" && u.Path != "/" || u.RawQuery != "" {
				return nil, fmt.Errorf("%s must be an https host below amazonaws.com", key)
			}
			if testAPI != nil {
				return testAPI, nil
			}
			return u, nil
		}
		var err error
		if s.api, err = aws("endpoint", "https://redshift-data."+s.region+".amazonaws.com"); err != nil {
			return nil, err
		}
		switch s.mode {
		case ModeStatic:
		case ModeAssumeRole:
			if !strings.HasPrefix(s.roleARN, "arn:") {
				return nil, errors.New("role_arn is required for assume_role")
			}
			if s.sts, err = aws("sts_endpoint", "https://sts."+s.region+".amazonaws.com"); err != nil {
				return nil, err
			}
		case ModeInstanceRole:
			if s.api != testAPI && g("endpoint") != "" && !connector.ProviderURL(g("endpoint"), "amazonaws.com") {
				return nil, errors.New("the identity of the server goes to hosts of AWS only")
			}
		default:
			return nil, errors.New("credential_mode is required for data_api")
		}
		if s.workgroup != "" && (s.scan.user != "" || s.reader.user != "" && s.reader.secretARN == "" || s.change.user != "" && s.change.secretARN == "") {
			return nil, errors.New("a serverless workgroup takes a database user from a secret or from the IAM identity, not from user")
		}
		if s.grantReader && s.reader.user == "" && s.reader.secretARN == "" {
			return nil, errors.New("grant_reader needs grant_reader_user or grant_reader_secret_arn")
		}
		if s.change.user != "" && s.change.secretARN == "" && s.cluster == "" {
			return nil, errors.New("change_secret_arn is required for changes on a workgroup")
		}
	case TransportWire:
		if !hostRE.MatchString(s.host) {
			return nil, errors.New("host is required for wire")
		}
		n, err := strconv.Atoi(g("port"))
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("port is not a port number")
		}
		s.port, s.target = n, strings.ToLower(s.host)
		if s.scan.user == "" || s.grantReader && s.reader.user == "" {
			return nil, errors.New("user is required for wire, and grant_reader_user with grant_reader")
		}
	default:
		return nil, errors.New("transport must be data_api or wire")
	}
	if s.change.user != "" {
		if strings.EqualFold(s.change.user, s.scan.user) || s.grantReader && strings.EqualFold(s.change.user, s.reader.user) ||
			s.change.secretARN != "" && (s.change.secretARN == s.scan.secretARN || s.change.secretARN == s.reader.secretARN) {
			return nil, errors.New("changes need a database user of their own")
		}
	}
	for _, x := range strings.Split(g("schemas"), ",") {
		if x = strings.TrimSpace(x); x != "" {
			s.schemas = append(s.schemas, x)
		}
	}
	n, err := strconv.Atoi(g("statement_timeout_seconds"))
	if err != nil || n < 1 || n > 3600 {
		return nil, errors.New("statement_timeout_seconds must be a number from 1 to 3600")
	}
	s.timeout = n
	if t := int(cfg.Budget.StatementTimeout.Seconds()); t > 0 && t < n {
		s.timeout = t
	}
	s.target = strings.ToLower(s.target)
	return s, nil
}

func (s *settings) wanted(scope connector.Scope, schema string) bool {
	return (len(s.schemas) == 0 || slices.Contains(s.schemas, schema)) && scope.MayContain(objectPath(s.database, schema))
}

// Endpoints lists exactly the destinations the configuration needs.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if s.transport == TransportWire {
		return []netx.Rule{{Host: s.host, Port: s.port, Purpose: "source redshift"}}, nil
	}
	var out []netx.Rule
	for _, u := range []*url.URL{s.api, s.sts} {
		if u == nil {
			continue
		}
		port := 443
		if p := u.Port(); p != "" {
			port, _ = strconv.Atoi(p)
		}
		r := netx.Rule{Host: u.Hostname(), Port: port, Purpose: "source redshift"}
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	if s.mode == ModeInstanceRole {
		out = append(out, netx.Rule{Host: "169.254.169.254", Port: 80, Purpose: "source redshift instance role"})
	}
	return out, nil
}

// Open builds a session. It makes no request.
func (*conn) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("redshift: no network policy; refusing to connect")
	}
	s := &session{cfg: cfg, set: set}
	if s.scan, err = open(ctx, cfg, set, set.scan); err != nil {
		return nil, err
	}
	s.reader = s.scan
	if set.grantReader {
		if s.reader, err = open(ctx, cfg, set, set.reader); err != nil {
			return nil, err
		}
	}
	return s, nil
}
