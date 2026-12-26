package github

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
const Kind = "github"

const (
	defaultHistoryDays    = 30
	defaultHistoryCommits = 200
	defaultMaxFile        = 10 << 20
	maxBlob               = 100 << 20 // the blob API's limit
)

var now = time.Now

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "GitHub",
	Family:  "collaboration",
	Summary: "Repositories, files, recent history, issues and releases of a GitHub organisation and who can read them, with reviewed removal of access.",
	Settings: []connector.Setting{
		{Key: "url", Title: "GitHub address", Default: "https://github.com", Help: "https://github.com, https://NAME.ghe.com for GitHub Enterprise Cloud with data residency, or the address of your Enterprise Server."},
		{Key: "organization", Title: "Organisation", Required: true, Help: "The login of the organisation."},
		{Key: "app_id", Title: "GitHub App client ID or app ID", Help: "Recommended: an app of your organisation (Settings, Developer settings, GitHub Apps) with read permissions, installed on the organisation."},
		{Key: "installation_id", Title: "Installation ID", Help: "The number at the end of the address of the app's installation page."},
		{Key: "private_key", Title: "Private key of the app", Secret: true, Help: "The .pem file that GitHub lets you download when you generate a key."},
		{Key: "token", Title: "Fine-grained token", Secret: true, Help: "Only without an app: a fine-grained personal access token of an organisation owner."},
		{Key: "branches", Title: "Further branches", Help: "Branch names to read besides each default branch, separated by commas."},
		{Key: "history_days", Title: "Days of history", Default: strconv.Itoa(defaultHistoryDays), Help: "Lines added by commits of the last days are read, because a secret that was removed is still in the history. 0 reads no history."},
		{Key: "history_commits", Title: "Most commits per branch", Default: strconv.Itoa(defaultHistoryCommits)},
		{Key: "issues", Title: "Read issues and pull requests", Options: []string{"true", "false"}, Default: "true"},
		{Key: "releases", Title: "Read releases", Options: []string{"true", "false"}, Default: "true"},
		{Key: "max_file_bytes", Title: "Largest file that is read", Default: strconv.Itoa(defaultMaxFile)},
		{Key: "activity", Title: "Read the audit log", Options: []string{"true", "false"}, Default: "false", Help: "GitHub Enterprise Cloud only."},
		{Key: "audit_token", Title: "Audit log token", Secret: true, Help: "A token of an organisation owner with read:audit_log."},
		{Key: "change_user", Group: "changes", Binds: true, Title: "Account for changes", Help: "The app ID of a second app, or the login whose token is used. It must not be the one that scans."},
		{Key: "change_installation_id", Group: "changes", Title: "Installation ID of the app for changes"},
		{Key: "change_private_key", Group: "changes", Title: "Private key of the app for changes", Secret: true},
		{Key: "change_token", Group: "changes", Title: "Token for changes", Secret: true, Help: "Instead of an app: a fine-grained token with Administration write."},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "metadata:read", Why: "List repositories.", Revoke: "Uninstall the app."},
		{Operation: "sample", Grant: "contents:read", Why: "Read files, history and releases."},
		{Operation: "sample", Grant: "issues:read", Why: "Read issues and their comments.", Optional: true},
		{Operation: "sample", Grant: "pull_requests:read", Why: "Read pull request comments.", Optional: true},
		{Operation: "permissions", Grant: "members:read", Why: "List members, teams and team members."},
		{Operation: "permissions", Grant: "administration:read", Why: "List the teams, collaborators, invitations and deploy keys of repositories."},
		{Operation: "permissions", Grant: "organization_administration:read", Why: "Read the base permission and the installed apps.", Optional: true},
		{Operation: "change.remove_grant", Grant: "administration:write", Why: "Remove a collaborator, a team or a deploy key, or make a repository private, with the account for changes.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "The repositories that the app is installed on or the token may see. Wikis are listed as not read."},
		{Name: "sample", Support: "yes", Limits: "Files up to max_file_bytes, added lines of recent commits, issues, releases. Git LFS content is not read."},
		{Name: "full_read", Support: "yes", Limits: "Bounded by max_file_bytes and the history settings."},
		{Name: "permissions", Support: "partial", Limits: "Organisation owners and members, teams, collaborators, deploy keys, installed apps, public and internal visibility. Single sign-on and IP allow lists are not evaluated."},
		{Name: "activity", Support: "partial", Limits: "The audit log of GitHub Enterprise Cloud; git events are kept for seven days."},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "partial", Limits: "Repositories pushed to since the last scan. Changes of access wait for a full scan."},
		{Name: "change.remove_grant", Support: "partial", Limits: "Outside collaborator, team, deploy key, or public visibility."},
	},
	Changes: []connector.ChangeKind{
		{ID: "remove_grant", Title: "Remove access to a repository", Grant: "Administration write for the account for changes", Why: "The collaborator, team, repository and deploy key endpoints."},
	},
}

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

type settings struct {
	api, web, host, org               string
	appID, installation               string
	changeAccount, changeInstallation string
	branches                          []string
	historyDays, historyCommits       int
	maxFile                           int64
	issues, releases, activity        bool
}

// downloadHosts serve the assets of releases of github.com, after a redirect.
var downloadHosts = []string{"https://release-assets.githubusercontent.com", "https://objects.githubusercontent.com"}

func parse(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return strings.TrimSpace(cfg.Setting(descriptor, k)) }
	s := &settings{org: g("organization"), appID: g("app_id"), installation: g("installation_id"), changeAccount: g("change_user"),
		changeInstallation: g("change_installation_id"), issues: g("issues") == "true", releases: g("releases") == "true", activity: g("activity") == "true"}
	u, err := url.Parse(strings.TrimSuffix(g("url"), "/"))
	if err != nil || u.Host == "" || u.Path != "" || u.User != nil || u.RawQuery != "" || u.Scheme != "https" && !plainAllowed(u) {
		return nil, errors.New("url must be the https address of GitHub, without a path")
	}
	s.web, s.host = u.String(), u.Host
	switch {
	case u.Host == "github.com":
		s.api = "https://api.github.com"
	case strings.HasSuffix(u.Hostname(), ".ghe.com"):
		s.api = u.Scheme + "://api." + u.Host
	default:
		s.api = u.String() + "/api/v3"
	}
	if s.org == "" || len(s.org) > 100 || strings.ContainsAny(s.org, "/?#% ") {
		return nil, errors.New("organization must be a login")
	}
	if s.appID != "" && !digits(s.installation) {
		return nil, errors.New("installation_id must be the number of the app's installation")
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
	if s.historyDays, err = number("history_days", 0, 3650); err != nil {
		return nil, err
	}
	if s.historyCommits, err = number("history_commits", 1, 10000); err != nil {
		return nil, err
	}
	n, err := number("max_file_bytes", 1, maxBlob)
	s.maxFile = int64(n)
	return s, err
}

// plainAllowed lets a test reach a stand-in on this machine without TLS.
var plainAllowed = func(*url.URL) bool { return false }

func digits(v string) bool { return v != "" && len(v) < 20 && strings.Trim(v, "0123456789") == "" }

func rule(raw, purpose string) (netx.Rule, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return netx.Rule{}, err
	}
	port := 443
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	} else if u.Scheme == "http" {
		port = 80
	}
	return netx.Rule{Host: u.Hostname(), Port: port, Purpose: "source github " + purpose}, nil
}

// Endpoints lists the API host of the configured GitHub and, for github.com and
// ghe.com, the hosts that release assets are downloaded from.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parse(cfg)
	if err != nil {
		return nil, err
	}
	first, err := rule(s.api, "api")
	if err != nil {
		return nil, err
	}
	out := []netx.Rule{first}
	if s.releases && (s.host == "github.com" || strings.HasSuffix(s.host, ".ghe.com")) {
		for _, h := range downloadHosts {
			r, err := rule(h, "release downloads")
			if err != nil {
				return nil, err
			}
			out = append(out, r)
		}
	}
	return out, nil
}

// Open builds a session. It makes no request; Check proves the credential.
func (*conn) Open(_ context.Context, cfg connector.Config) (connector.Session, error) {
	s, err := parse(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("github: no network policy; refusing to connect")
	}
	return newSession(cfg, s, credential{app: s.appID, installation: s.installation, key: "private_key", token: "token"}), nil
}
