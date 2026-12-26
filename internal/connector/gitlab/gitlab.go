package gitlab

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/codehost"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "gitlab"

const (
	defaultMaxFile = 10 << 20
	maxBlob        = 100 << 20
)

var now = time.Now

// plainAllowed lets a test reach a stand-in on this machine without TLS.
var plainAllowed = func(*url.URL) bool { return false }

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "GitLab",
	Family:  "collaboration",
	Summary: "Projects of a GitLab group, their code, history and texts, and who reaches them, with reviewed removal of access.",
	Settings: []connector.Setting{
		{Key: "url", Title: "GitLab address", Default: "https://gitlab.com", Help: "https://gitlab.com, or the address of your Dedicated or self-managed instance."},
		{Key: "group", Title: "Group", Required: true, Help: "The full path of the group to read, with its subgroups."},
		{Key: "token", Title: "Token", Secret: true, Required: true, Help: "A group access token or the token of a group service account, with the scopes read_api and read_repository and the role Maintainer (Owner for audit events)."},
		{Key: "branches", Title: "Further branches", Help: "Branch names to read besides each default branch, separated by commas."},
		{Key: "history_days", Title: "Days of history", Default: "30", Help: "Lines added by commits of the last days are read. 0 reads no history."},
		{Key: "history_commits", Title: "Most commits per project", Default: "200"},
		{Key: "max_file_bytes", Title: "Largest file that is read", Default: strconv.Itoa(defaultMaxFile)},
		{Key: "activity", Title: "Read audit events", Options: []string{"true", "false"}, Default: "false", Help: "Premium and Ultimate only."},
		{Key: "change_user", Group: "changes", Binds: true, Title: "User ID for changes", Help: "The numeric ID of the user or bot whose token makes changes. It must not be the one that scans."},
		{Key: "change_token", Group: "changes", Title: "Token for changes", Secret: true, Help: "A token with the api scope and the Owner role."},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "read_api", Why: "List groups, projects, texts and members.", Revoke: "Revoke the token."},
		{Operation: "sample", Grant: "read_repository", Why: "Read repository files."},
		{Operation: "permissions", Grant: "role:Maintainer", Why: "List deploy keys, deploy tokens, access tokens and uploads."},
		{Operation: "activity", Grant: "role:Owner", Why: "Read every audit event of the group.", Optional: true},
		{Operation: "change.remove_grant", Grant: "api", Why: "End a membership or share, make a project private, revoke a key or token, with the account for changes.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "What the token may see. Uploads, packages and job artifacts are names and sizes."},
		{Name: "sample", Support: "yes", Limits: "Files, added lines of recent commits, issues, merge requests, notes, snippets and wiki pages."},
		{Name: "full_read", Support: "yes", Limits: "Bounded by max_file_bytes and the history settings."},
		{Name: "permissions", Support: "partial", Limits: "Visibility, feature access levels, memberships with inheritance and expiry, group shares, deploy keys and tokens. Custom roles, external users and protected branches are not evaluated."},
		{Name: "activity", Support: "partial", Limits: "Audit events, Premium and Ultimate."},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "partial", Limits: "Projects with activity since the last scan. Changes of access wait for a full scan."},
		{Name: "change.remove_grant", Support: "partial", Limits: "One membership, one group share, a project's visibility, one deploy key or token."},
	},
	Changes: []connector.ChangeKind{
		{ID: "remove_grant", Title: "Remove access to a project or group", Grant: "api scope and the Owner role for the account for changes", Why: "The members, share, project, deploy key and deploy token endpoints."},
	},
}

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

type settings struct {
	api, host, group, changeUser string
	branches                     []string
	history                      codehost.History
	maxFile                      int64
	activity                     bool
}

func parse(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return strings.TrimSpace(cfg.Setting(descriptor, k)) }
	u, err := url.Parse(strings.TrimSuffix(g("url"), "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Scheme != "https" && !plainAllowed(u) {
		return nil, errors.New("url must be the https address of GitLab")
	}
	s := &settings{api: u.String() + "/api/v4", host: u.Host, group: strings.Trim(g("group"), "/"), changeUser: g("change_user"), activity: g("activity") == "true"}
	if s.group == "" || len(s.group) > 500 || strings.ContainsAny(s.group, "?#% ") || strings.Contains(s.group, "..") {
		return nil, errors.New("group must be the full path of a group")
	}
	if s.changeUser != "" && strings.Trim(s.changeUser, "0123456789") != "" {
		return nil, errors.New("change_user must be a numeric user ID")
	}
	for _, b := range strings.Split(g("branches"), ",") {
		if b = strings.TrimSpace(b); b != "" && len(s.branches) < 20 {
			s.branches = append(s.branches, b)
		}
	}
	number := func(k string, lo, hi int) (int, error) {
		n, err := strconv.Atoi(g(k))
		if err != nil || n < lo || n > hi {
			return 0, fmt.Errorf("%s must be a number from %d to %d", k, lo, hi)
		}
		return n, nil
	}
	if s.history.Days, err = number("history_days", 0, 3650); err != nil {
		return nil, err
	}
	if s.history.Commits, err = number("history_commits", 1, 10000); err != nil {
		return nil, err
	}
	n, err := number("max_file_bytes", 1, maxBlob)
	s.maxFile = int64(n)
	return s, err
}

// Endpoints lists the one host of the configured GitLab.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parse(cfg)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(s.api)
	if err != nil {
		return nil, err
	}
	port := 443
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	}
	return []netx.Rule{{Host: u.Hostname(), Port: port, Purpose: "source gitlab api"}}, nil
}

// Open builds a session. It makes no request; Check proves the token.
func (*conn) Open(_ context.Context, cfg connector.Config) (connector.Session, error) {
	s, err := parse(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("gitlab: no network policy; refusing to connect")
	}
	return newSession(cfg, s, "token"), nil
}
