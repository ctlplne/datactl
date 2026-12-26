package databricks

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
const Kind = "databricks"

// The ways to sign in.
const (
	ModeOAuth = "oauth"
	ModeToken = "personal_access_token"
)

const defaultScopes = "unity-catalog sql files scim sharing"

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector. Tests construct it directly.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Databricks Unity Catalog",
	Family:  "analytics",
	Summary: "One Unity Catalog metastore through one workspace: catalogs, schemas, tables, views, volumes and files, external locations and Delta Sharing, who can reach them, and samples of rows and files.",
	Settings: []connector.Setting{
		{Key: "workspace_url", Binds: true, Title: "Workspace URL", Required: true, Example: "https://dbc-a1b2345c-d6e7.cloud.databricks.com", Help: "An https host of an AWS, Azure or Google Cloud workspace."},
		{Key: "auth_mode", Title: "Sign in with", Required: true, Options: []string{ModeOAuth, ModeToken}, Default: ModeOAuth},
		{Key: "client_id", Binds: true, Title: "Application ID of the service principal"},
		{Key: "client_secret", Secret: true, Title: "OAuth secret"},
		{Key: "oauth_scopes", Title: "OAuth scopes", Default: defaultScopes, Help: "all-apis lets the token do whatever the service principal may."},
		{Key: "token", Secret: true, Title: "Personal access token", Help: "The lesser way: it acts as a person and lives long."},
		{Key: "warehouse_id", Title: "SQL warehouse ID", Required: true, Help: "Samples and activity run on it and are billed with it."},
		{Key: "catalogs", Title: "Catalogs", Help: "Comma separated. Empty reads every catalog."},
		{Key: "statement_timeout_seconds", Title: "Statement timeout in seconds", Default: "300"},
		{Key: "change_client_id", Binds: true, Group: "changes", Title: "Application ID for changes", Help: "A service principal other than the one that scans."},
		{Key: "change_client_secret", Binds: true, Group: "changes", Secret: true, Title: "OAuth secret for changes"},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "GRANT READ METADATA ON METASTORE TO `<application id>`", Why: "See every object, its grants, row filters, column masks and policies, and no data.", Revoke: "REVOKE READ METADATA ON METASTORE FROM `<application id>`"},
		{Operation: "permissions", Grant: "GRANT USE SHARE, USE RECIPIENT ON METASTORE TO `<application id>`", Why: "See what is shared outside.", Optional: true, Revoke: "REVOKE USE SHARE, USE RECIPIENT ON METASTORE FROM `<application id>`"},
		{Operation: "sample", Grant: "GRANT USE CATALOG, USE SCHEMA, SELECT, READ VOLUME ON CATALOG <catalog> TO `<application id>`, and CAN USE on the warehouse", Why: "Read sampled rows and files.", Revoke: "REVOKE USE CATALOG, USE SCHEMA, SELECT, READ VOLUME ON CATALOG <catalog> FROM `<application id>`"},
		{Operation: "activity", Grant: "GRANT USE CATALOG ON CATALOG system TO `<application id>`; GRANT USE SCHEMA, SELECT ON SCHEMA system.access TO `<application id>`", Why: "Read who used tables and volumes.", Optional: true, Revoke: "REVOKE SELECT ON SCHEMA system.access FROM `<application id>`"},
		{Operation: "change.remove_grant", Grant: "MANAGE on the object, or ownership; for a share, ownership of it", Why: "Only they may revoke.", Optional: true, Revoke: "REVOKE MANAGE ON CATALOG <catalog> FROM `<application id of changes>`"},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "partial", Limits: "One metastore, as this workspace shows it. The legacy Hive metastore and the system catalog are not listed."},
		{Name: "sample", Support: "partial", Limits: "The first rows. Masked columns are not read. Foreign catalogs are not read."},
		{Name: "full_read", Support: "partial", Limits: "Bounded by the plan, and by 25 MiB for one statement."},
		{Name: "permissions", Support: "partial", Limits: "Unity Catalog grants and ownership. Path access to storage, cloud IAM and the logic of policies are not evaluated."},
		{Name: "activity", Support: "partial", Limits: "Table lineage and volume downloads. Lineage records only part of what reads."},
		{Name: "delta", Support: "no"},
		{Name: "labels", Support: "no"},
		{Name: "change.remove_grant", Support: "yes", Limits: "One privilege of one principal on one object, or one recipient of one share."},
	},
	Changes: []connector.ChangeKind{
		{ID: "remove_grant", Title: "Revoke one privilege, or remove one recipient from a share", Grant: "MANAGE or ownership", Why: "Only they may revoke.",
			Script: "-- a service principal for changes, apart from the one that scans\nGRANT MANAGE ON CATALOG <catalog> TO `<application id of changes>`;\nGRANT USE CATALOG, USE SCHEMA ON CATALOG <catalog> TO `<application id of changes>`;\n-- for shares: ALTER SHARE <share> OWNER TO `<application id of changes>`;"},
	},
	Notes: []string{
		"Samples and activity run on the SQL warehouse and are billed with it, and start it when it is stopped.",
		"Only account groups can hold Unity Catalog grants. Whether a workspace sees all their members is not stated by Databricks, so every group is shown with its listed members and as having members that are unknown.",
	},
}

// testAPI replaces the workspace URL in tests.
var testAPI *url.URL

var (
	clientRE    = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,128}$`)
	warehouseRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	scopesRE    = regexp.MustCompile(`^[a-z][a-z .:-]{0,255}$`)
)

type settings struct {
	base                    *url.URL
	host                    string // of the workspace, the account of every ID
	mode, clientID, scopes  string
	warehouse, changeClient string
	catalogs                []string
	timeout                 int
}

func parseSettings(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := &settings{mode: g("auth_mode"), clientID: g("client_id"), scopes: g("oauth_scopes"), warehouse: g("warehouse_id"), changeClient: g("change_client_id")}
	raw := strings.TrimSuffix(g("workspace_url"), "/")
	u, err := url.Parse(raw)
	if err != nil || !connector.ProviderURL(raw, "cloud.databricks.com", "azuredatabricks.net", "gcp.databricks.com") || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return nil, errors.New("workspace_url must be the https address of a Databricks workspace")
	}
	s.base, s.host = u, strings.ToLower(u.Hostname())
	if testAPI != nil {
		s.base = testAPI
	}
	switch s.mode {
	case ModeOAuth:
		if !clientRE.MatchString(s.clientID) || !scopesRE.MatchString(s.scopes) {
			return nil, errors.New("client_id and oauth_scopes are required for oauth")
		}
	case ModeToken:
	default:
		return nil, errors.New("auth_mode must be oauth or personal_access_token")
	}
	if !warehouseRE.MatchString(s.warehouse) {
		return nil, errors.New("warehouse_id is required")
	}
	if s.changeClient != "" && (!clientRE.MatchString(s.changeClient) || strings.EqualFold(s.changeClient, s.clientID)) {
		return nil, errors.New("changes need a service principal of their own")
	}
	for _, x := range strings.Split(g("catalogs"), ",") {
		if x = strings.ToLower(strings.TrimSpace(x)); x != "" {
			s.catalogs = append(s.catalogs, x)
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
	return s, nil
}

func (s *settings) wanted(scope connector.Scope, catalog string) bool {
	return (len(s.catalogs) == 0 || slices.Contains(s.catalogs, strings.ToLower(catalog))) && scope.MayContain(objectPath(catalog))
}

// Endpoints lists the workspace, the only destination.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	port := 443
	if p := s.base.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	}
	return []netx.Rule{{Host: s.base.Hostname(), Port: port, Purpose: "source databricks"}}, nil
}

// Open builds a session. It makes no request.
func (*conn) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("databricks: no network policy; refusing to connect")
	}
	secret := "client_secret"
	if set.mode == ModeToken {
		secret = "token"
	}
	c, err := newClient(ctx, cfg, set, set.clientID, secret)
	if err != nil {
		return nil, fmt.Errorf("databricks: %w", err)
	}
	return &session{set: set, c: c}, nil
}

type session struct {
	set *settings
	c   *client
}

// Close drops idle connections.
func (s *session) Close() error {
	s.c.http.Close()
	return nil
}
