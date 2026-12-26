package okta

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "okta"

var now = time.Now

// plainAllowed lets a test reach a stand-in on this machine without TLS.
var plainAllowed = func(*url.URL) bool { return false }

const scopes = "okta.users.read okta.groups.read okta.apps.read okta.apiTokens.read okta.roles.read"

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Okta",
	Family:  "directory",
	Summary: "People with their states, groups, applications and who can reach them, with reviewed removal of one assignment or group membership.",
	Settings: []connector.Setting{
		{Key: "url", Title: "Address of the organisation", Required: true, Help: "https://NAME.okta.com (or your custom domain)."},
		{Key: "client_id", Title: "Client ID of the service application", Help: "Recommended: Applications, Create App Integration, API Services, with public/private key authentication."},
		{Key: "private_key", Title: "Private key of the application", Secret: true, Help: "The PEM form of the key whose public part the application has."},
		{Key: "key_id", Title: "Key ID", Help: "The kid of that key."},
		{Key: "token", Title: "API token", Secret: true, Help: "Only without a service application. It acts as the administrator who made it."},
		{Key: "factors", Title: "Read enrolled factors", Options: []string{"true", "false"}, Default: "false", Help: "Which kinds of factor each person has, never their secrets. One request per person."},
		{Key: "activity", Title: "Read the system log", Options: []string{"true", "false"}, Default: "false"},
		{Key: "change_user", Group: "changes", Binds: true, Title: "Account for changes", Help: "The client ID of a second service application, or the user ID whose API token is used. It must not be the one that scans."},
		{Key: "change_private_key", Group: "changes", Title: "Private key for changes", Secret: true},
		{Key: "change_key_id", Group: "changes", Title: "Key ID for changes"},
		{Key: "change_token", Group: "changes", Title: "API token for changes", Secret: true},
	},
	Permissions: []connector.Permission{
		{Operation: "permissions", Grant: "okta.users.read", Why: "List people and their states.", Revoke: "Deactivate the application."},
		{Operation: "permissions", Grant: "okta.groups.read", Why: "List groups, their members and rules."},
		{Operation: "discover", Grant: "okta.apps.read", Why: "List applications and their assignments."},
		{Operation: "permissions", Grant: "okta.apiTokens.read", Why: "List API tokens.", Optional: true},
		{Operation: "permissions", Grant: "okta.roles.read", Why: "See who administers.", Optional: true},
		{Operation: "activity", Grant: "okta.logs.read", Why: "Read the system log.", Optional: true},
		{Operation: "change.remove_grant", Grant: "okta.apps.manage", Why: "Remove an application assignment, with the account for changes.", Optional: true},
		{Operation: "change.remove_membership", Grant: "okta.groups.manage", Why: "Remove a group membership, with the account for changes.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Applications, as metadata."},
		{Name: "sample", Support: "no"},
		{Name: "full_read", Support: "no"},
		{Name: "permissions", Support: "partial", Limits: "Who is assigned to each application, directly or through groups. Sign-on policies, which can still refuse somebody, are not evaluated."},
		{Name: "activity", Support: "partial", Limits: "The system log."},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "no", Limits: "Every scan is complete."},
		{Name: "change.remove_grant", Support: "partial", Limits: "A direct assignment of a person to an application. It cannot be given back."},
		{Name: "change.remove_membership", Support: "partial", Limits: "A membership of an Okta group that no rule fills."},
	},
	Changes: []connector.ChangeKind{
		{ID: "remove_grant", Title: "Remove an application assignment", Grant: "okta.apps.manage", Why: "DELETE /api/v1/apps/{appId}/users/{userId}."},
		{ID: "remove_membership", Title: "Remove somebody from a group", Grant: "okta.groups.manage", Why: "DELETE /api/v1/groups/{groupId}/users/{userId}."},
	},
}

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

type settings struct {
	base, clientID, keyID, changeUser, changeKeyID string
	factors, activity                              bool
}

func parse(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return strings.TrimSpace(cfg.Setting(descriptor, k)) }
	u, err := url.Parse(strings.TrimSuffix(g("url"), "/"))
	if err != nil || u.Host == "" || u.Path != "" || u.User != nil || u.RawQuery != "" || u.Scheme != "https" && !plainAllowed(u) {
		return nil, errors.New("url must be the https address of the organisation, without a path")
	}
	s := &settings{base: u.String(), clientID: g("client_id"), keyID: g("key_id"), changeUser: g("change_user"), changeKeyID: g("change_key_id"),
		factors: g("factors") == "true", activity: g("activity") == "true"}
	return s, nil
}

// Endpoints lists the one host of the organisation.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parse(cfg)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(s.base)
	if err != nil {
		return nil, fmt.Errorf("okta: %w", err)
	}
	port := 443
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	}
	return []netx.Rule{{Host: u.Hostname(), Port: port, Purpose: "source okta api"}}, nil
}

// Open builds a session. It makes no request; Check proves the credential.
func (*conn) Open(_ context.Context, cfg connector.Config) (connector.Session, error) {
	s, err := parse(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("okta: no network policy; refusing to connect")
	}
	return newSession(cfg, s, reading(s)), nil
}

// Leaving lists how to take away what was set up for datactl, from the settings
// alone.
func (*conn) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	get := func(k string) string { return cfg.Setting(descriptor, k) }
	var out []connector.LeavingStep
	if get("change_user") != "" {
		out = append(out, connector.LeavingStep{Title: "Deactivate the application for changes, or revoke its API token", Where: "Okta Admin Console, Applications or Security, API",
			Note: "Do this first: it can remove people from groups and applications."})
	}
	what := "Deactivate and delete the service application that datactl used"
	if get("client_id") == "" {
		what = "Revoke the API token that datactl used"
	}
	return append(out, connector.LeavingStep{Title: what, Where: "Okta Admin Console", Note: "Remove the administrator role that was given to it."})
}
