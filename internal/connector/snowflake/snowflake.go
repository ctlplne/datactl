package snowflake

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
const Kind = "snowflake"

// Ways to sign in. A password is not offered: a user of TYPE = SERVICE is meant
// to sign in without one.
const (
	ModeKeyPair = "key_pair"
	ModeOAuth   = "oauth_refresh_token"
)

const (
	defaultConcurrency = 4
	defaultRPS         = 10
	defaultTimeout     = 120 // seconds for one statement
	maxTimeout         = 3600
)

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector. Tests construct it directly.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Snowflake",
	Family:  "analytics",
	Summary: "Databases, schemas, tables, views, stages, shares and streams of a Snowflake account, their columns, tags and policies, who can read them through which role, and samples of rows.",
	Settings: []connector.Setting{
		{Key: "account", Binds: true, Title: "Account identifier", Required: true, Example: "myorg-myaccount",
			Help: "orgname-account_name, or an account locator with its region such as xy12345.eu-central-1. The host is this name below snowflakecomputing.com."},
		{Key: "host", Binds: true, Title: "Account host", Example: "myorg-myaccount.privatelink.snowflakecomputing.com",
			Help: "Only when the host differs from the account identifier, for example with private connectivity. It has to be below snowflakecomputing.com or snowflakecomputing.cn."},
		{Key: "user", Title: "User", Required: true, Example: "DATACTL_SCAN", Help: "The name exactly as SHOW USERS prints it."},
		{Key: "role", Title: "Role", Required: true, Example: "DATACTL_SCAN", Help: "The name exactly as SHOW ROLES prints it. Every statement runs with this role."},
		{Key: "warehouse", Title: "Warehouse", Required: true, Example: "DATACTL_WH", Help: "A small warehouse of its own, so that its cost is visible."},
		{Key: "auth_mode", Title: "Sign in with", Required: true, Options: []string{ModeKeyPair, ModeOAuth}},
		{Key: "private_key", Title: "Private key", Secret: true, Help: "For key_pair: the unencrypted RSA private key in PEM form."},
		{Key: "oauth_client_id", Title: "OAuth client ID", Help: "For oauth_refresh_token."},
		{Key: "oauth_client_secret", Title: "OAuth client secret", Secret: true},
		{Key: "oauth_refresh_token", Title: "OAuth refresh token", Secret: true, Help: "It ends after the refresh token validity of the integration."},
		{Key: "databases", Title: "Databases", Help: "Comma separated names exactly as stored. Empty reads every database."},
		{Key: "statement_timeout_seconds", Title: "Statement timeout in seconds", Default: strconv.Itoa(defaultTimeout)},
		{Key: "stage_files", Title: "List the files of stages", Options: []string{"true", "false"}, Default: "false",
			Help: "Runs LIST on every named stage. Needs USAGE on external stages and READ on internal stages."},
		{Key: "future_grants", Title: "Show future grants", Options: []string{"true", "false"}, Default: "true",
			Help: "Runs SHOW FUTURE GRANTS for every database and schema, to show who will read new tables."},
		{Key: "streams", Title: "List streams", Options: []string{"true", "false"}, Default: "true",
			Help: "Runs SHOW STREAMS IN ACCOUNT, which shows only the streams that the role has a privilege on."},
		{Key: "change_user", Binds: true, Group: "changes", Title: "User for changes", Help: "Another user than the one that scans."},
		{Key: "change_role", Group: "changes", Title: "Role for changes"},
		{Key: "change_private_key", Binds: true, Group: "changes", Secret: true, Title: "Private key of the user for changes"},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "GRANT DATABASE ROLE SNOWFLAKE.OBJECT_VIEWER TO ROLE DATACTL_SCAN; GRANT USAGE ON WAREHOUSE DATACTL_WH TO ROLE DATACTL_SCAN",
			Why: "Read the catalogue views of the account and run the statements that do it.", Revoke: "DROP ROLE DATACTL_SCAN"},
		{Operation: "permissions", Grant: "GRANT DATABASE ROLE SNOWFLAKE.SECURITY_VIEWER TO ROLE DATACTL_SCAN; GRANT DATABASE ROLE SNOWFLAKE.GOVERNANCE_VIEWER TO ROLE DATACTL_SCAN",
			Why: "Read users, roles, grants, shares, policies and tags.", Revoke: "DROP ROLE DATACTL_SCAN"},
		{Operation: "sample", Grant: "GRANT USAGE ON DATABASE <db>, USAGE ON its schemas and SELECT ON its tables and views TO ROLE DATACTL_SCAN, now and FUTURE",
			Why: "Read sampled rows.", Optional: true, Revoke: "DROP ROLE DATACTL_SCAN"},
		{Operation: "activity", Grant: "GRANT DATABASE ROLE SNOWFLAKE.GOVERNANCE_VIEWER TO ROLE DATACTL_SCAN (ACCESS_HISTORY needs Enterprise Edition)",
			Why: "Read who read which table.", Optional: true, Revoke: "DROP ROLE DATACTL_SCAN"},
		{Operation: "change.remove_grant", Grant: "GRANT MANAGE GRANTS ON ACCOUNT TO ROLE DATACTL_CHANGE", Why: "Revoke one privilege after review.", Optional: true, Revoke: "DROP ROLE DATACTL_CHANGE"},
		{Operation: "change.remove_membership", Grant: "GRANT MANAGE GRANTS ON ACCOUNT TO ROLE DATACTL_CHANGE", Why: "Revoke one role after review.", Optional: true, Revoke: "DROP ROLE DATACTL_CHANGE"},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "partial", Limits: "From ACCOUNT_USAGE, which lags by up to 3 hours. Objects inside databases created from shares and applications are not listed. Stage files and streams only as far as the role has privileges."},
		{Name: "sample", Support: "yes", Limits: "Tables and views. Columns under a masking policy and binary columns are not read. Files in stages are not read."},
		{Name: "full_read", Support: "partial", Limits: "Bounded by the plan and by the size of one result."},
		{Name: "permissions", Support: "partial", Limits: "Grants as ACCOUNT_USAGE shows them, up to 3 hours late. Policy logic, secure views, procedures with owner's rights, network policies and session policies are not evaluated. Future grants are shown on the database or schema, as far as the role can see them."},
		{Name: "activity", Support: "partial", Limits: "ACCESS_HISTORY: Enterprise Edition, up to 3 hours late."},
		{Name: "delta", Support: "yes", Limits: "By LAST_ALTERED and DELETED of the catalogue."},
		{Name: "labels", Support: "no"},
		{Name: "change.remove_grant", Support: "yes", Limits: "One privilege on a database, schema, table, view or stage from a role or database role."},
		{Name: "change.remove_membership", Support: "yes", Limits: "One role from a user or role, one database role from a role or database role."},
	},
	Changes: []connector.ChangeKind{
		{ID: "remove_grant", Title: "Revoke one privilege from a role", Grant: "MANAGE GRANTS ON ACCOUNT",
			Why: "Snowflake has no narrower privilege that revokes what others granted. It also allows granting, so keep the key of this user apart.", Script: changeScript},
		{ID: "remove_membership", Title: "Revoke one role from a user or a role", Grant: "MANAGE GRANTS ON ACCOUNT",
			Why: "Snowflake has no narrower privilege that revokes what others granted.", Script: changeScript},
	},
	Notes: []string{
		"Every statement runs on the configured warehouse with the query tag datactl:<source>. A warehouse bills at least a minute each time it resumes.",
		"A change shows in ACCOUNT_USAGE up to 2 hours late, so datactl looks at its effect that much later.",
	},
}

const changeScript = `-- as SECURITYADMIN
CREATE ROLE DATACTL_CHANGE;
GRANT MANAGE GRANTS ON ACCOUNT TO ROLE DATACTL_CHANGE;
CREATE USER DATACTL_CHANGE TYPE = SERVICE RSA_PUBLIC_KEY = '<public key without the header and footer lines>'
  DEFAULT_ROLE = DATACTL_CHANGE DEFAULT_SECONDARY_ROLES = ();
GRANT ROLE DATACTL_CHANGE TO USER DATACTL_CHANGE;`

// accountDomains hold every account host.
var accountDomains = []string{"snowflakecomputing.com", "snowflakecomputing.cn"}

// testBase replaces the account URL in tests. It is nil in the product.
var testBase *url.URL

var (
	accountName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,200}(\.[A-Za-z0-9-]{1,40}){0,3}$`)
	hostName    = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)
)

type identity struct {
	user, role string
	keySetting string
}

type settings struct {
	account      string // as used in the JWT
	host         string
	base         *url.URL
	scan         identity
	change       identity
	warehouse    string
	mode         string
	clientID     string
	databases    []string
	timeout      int
	stageFiles   bool
	streams      bool
	futureGrants bool
	accountID    string // lower-cased, for object IDs
}

func parseSettings(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := &settings{scan: identity{g("user"), g("role"), "private_key"}, change: identity{g("change_user"), g("change_role"), "change_private_key"},
		warehouse: g("warehouse"), mode: g("auth_mode"), clientID: g("oauth_client_id"), stageFiles: g("stage_files") == "true", streams: g("streams") == "true", futureGrants: g("future_grants") == "true"}
	acc := g("account")
	if !accountName.MatchString(acc) {
		return nil, errors.New("account must be an account identifier such as myorg-myaccount or xy12345.eu-central-1, not a URL")
	}
	s.accountID = strings.ToLower(acc)
	// The account locator goes into the token without its region, and an
	// organisation name with a period takes a hyphen (authenticating).
	s.account = strings.ToUpper(acc)
	if i := strings.IndexByte(s.account, '.'); i >= 0 {
		s.account = s.account[:i]
	}
	s.host = strings.ToLower(g("host"))
	if s.host == "" {
		s.host = s.accountID + ".snowflakecomputing.com"
		// Underscores are not allowed in host names. Snowflake accepts hyphens
		// in their place (admin-account-identifier).
		if !strings.Contains(s.accountID, ".") {
			s.host = strings.ReplaceAll(s.accountID, "_", "-") + ".snowflakecomputing.com"
		}
	}
	if !hostName.MatchString(s.host) || !connector.ProviderURL("https://"+s.host, accountDomains...) || slices.Contains(accountDomains, s.host) {
		return nil, errors.New("host must be an account host below snowflakecomputing.com or snowflakecomputing.cn")
	}
	s.base = &url.URL{Scheme: "https", Host: s.host}
	if testBase != nil {
		s.base = testBase
	}
	for _, x := range []struct{ key, v string }{{"user", s.scan.user}, {"role", s.scan.role}, {"warehouse", s.warehouse}} {
		if x.v == "" || len(x.v) > 255 || strings.ContainsAny(x.v, "\x00\r\n") {
			return nil, fmt.Errorf("%s is required", x.key)
		}
	}
	switch s.mode {
	case ModeKeyPair:
	case ModeOAuth:
		if s.clientID == "" {
			return nil, errors.New("oauth_client_id is required for oauth_refresh_token")
		}
	default:
		return nil, errors.New("auth_mode must be key_pair or oauth_refresh_token")
	}
	if s.change.user != "" {
		if s.change.role == "" {
			return nil, errors.New("change_role is required with change_user")
		}
		if strings.EqualFold(s.change.user, s.scan.user) || strings.EqualFold(s.change.role, s.scan.role) {
			return nil, errors.New("changes need a user and a role of their own, not the ones that scan")
		}
	}
	for _, d := range strings.Split(g("databases"), ",") {
		if d = strings.TrimSpace(d); d != "" {
			s.databases = append(s.databases, d)
		}
	}
	n, err := strconv.Atoi(g("statement_timeout_seconds"))
	if err != nil || n < 1 || n > maxTimeout {
		return nil, fmt.Errorf("statement_timeout_seconds must be a number from 1 to %d", maxTimeout)
	}
	if t := int(cfg.Budget.StatementTimeout.Seconds()); t > 0 && t < n {
		n = t
	}
	s.timeout = n
	return s, nil
}

// Endpoints lists the one host that the configuration needs.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	port := 443
	if p := s.base.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	}
	return []netx.Rule{{Host: s.base.Hostname(), Port: port, Purpose: "source snowflake SQL API"}}, nil
}

// Open builds a session with the account that scans. It makes no request.
func (c *conn) Open(_ context.Context, cfg connector.Config) (connector.Session, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("snowflake: no network policy; refusing to connect")
	}
	return newSession(cfg, set, set.scan, set.mode), nil
}
