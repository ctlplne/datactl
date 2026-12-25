package slack

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "slack"

const (
	defaultHistoryDays = 365
	defaultEditDays    = 7
	defaultMaxFile     = 100 << 20
	defaultMaxObjects  = 2_000_000
)

// hosts of Slack. Tests replace them.
type hostSet struct{ api, files, audit string }

var hosts = hostSet{api: "https://slack.com", files: "https://files.slack.com", audit: "https://api.slack.com"}

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Slack",
	Family:  "collaboration",
	Summary: "Channels, threads, files and who can read them, in one workspace or an Enterprise Grid organisation, with reviewed removal of a public file link or of one guest from a channel.",
	Settings: []connector.Setting{
		{Key: "token", Title: "Token", Secret: true, Required: true, Help: "From an app that you create in your own organisation (api.slack.com/apps, Create New App, then OAuth & Permissions, Install). A user token (starts with xoxp-) reads every public channel and the private channels its owner is in. A bot token (xoxb-) reads messages only in channels the app was added to."},
		{Key: "enterprise", Title: "Enterprise Grid organisation", Options: []string{"true", "false"}, Default: "false", Help: "true reads every workspace of the organisation and lists private channels that the token cannot read. Needs a user token of an organisation admin, installed on the organisation."},
		{Key: "messages", Title: "Read messages", Options: []string{"true", "false"}, Default: "true"},
		{Key: "history_days", Title: "Days of history", Default: strconv.Itoa(defaultHistoryDays), Help: "Messages older than this are not read."},
		{Key: "edit_days", Title: "Days checked again", Default: strconv.Itoa(defaultEditDays), Help: "A scan of changes reads this many days again, to notice edited and deleted messages."},
		{Key: "direct_messages", Title: "Read direct and group messages", Options: []string{"true", "false"}, Default: "false", Help: "Only the conversations that the token's owner takes part in can be read. Decide whether that is allowed where you are before switching it on."},
		{Key: "files", Title: "Read files", Options: []string{"true", "false"}, Default: "true"},
		{Key: "max_file_bytes", Title: "Largest file that is read", Default: strconv.Itoa(defaultMaxFile)},
		{Key: "activity", Title: "Read the audit log", Options: []string{"true", "false"}, Default: "false", Help: "Enterprise Grid only: who downloaded, previewed or shared what."},
		{Key: "audit_token", Title: "Audit token", Secret: true, Help: "A user token of an Organisation Owner with auditlogs:read."},
		{Key: "change_user", Group: "changes", Binds: true, Title: "Member ID for changes", Help: "The member ID (U…) of a second account that may remove guests and public links. It must not be the account of the scanning token."},
		{Key: "change_token", Group: "changes", Title: "Token for changes", Secret: true, Help: "A user token of that account with files:write, groups:write and channels:write."},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "channels:read", Why: "List public channels and their members.", Revoke: "Remove the app from the workspace."},
		{Operation: "discover", Grant: "groups:read", Why: "List the private channels the token's owner is in."},
		{Operation: "sample", Grant: "channels:history", Why: "Read messages of public channels.", Optional: true},
		{Operation: "sample", Grant: "groups:history", Why: "Read messages of private channels.", Optional: true},
		{Operation: "discover", Grant: "im:read", Why: "List direct messages, only with direct_messages.", Optional: true},
		{Operation: "discover", Grant: "mpim:read", Why: "List group messages, only with direct_messages.", Optional: true},
		{Operation: "sample", Grant: "im:history", Why: "Read direct messages, only with direct_messages.", Optional: true},
		{Operation: "sample", Grant: "mpim:history", Why: "Read group messages, only with direct_messages.", Optional: true},
		{Operation: "permissions", Grant: "users:read", Why: "Tell members from guests and people of other organisations."},
		{Operation: "permissions", Grant: "users:read.email", Why: "Show e-mail addresses, to match accounts with people.", Optional: true},
		{Operation: "permissions", Grant: "usergroups:read", Why: "List user groups.", Optional: true},
		{Operation: "sample", Grant: "files:read", Why: "List and download files.", Optional: true},
		{Operation: "discover", Grant: "team:read", Why: "Name the workspace."},
		{Operation: "discover", Grant: "admin.teams:read", Why: "List the workspaces of a Grid organisation.", Optional: true},
		{Operation: "discover", Grant: "admin.conversations:read", Why: "List every channel of a Grid organisation, private ones included.", Optional: true},
		{Operation: "permissions", Grant: "admin.apps:read", Why: "List the approved apps of a Grid organisation with their scopes.", Optional: true},
		{Operation: "activity", Grant: "auditlogs:read", Why: "Read the audit log of a Grid organisation.", Optional: true},
		{Operation: "change.remove_grant", Grant: "files:write", Why: "Revoke a public file link, with the account for changes.", Optional: true},
		{Operation: "change.remove_membership", Grant: "groups:write", Why: "Remove a guest from a channel, with the account for changes.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Channels, messages grouped by day, files. Without Enterprise Grid, private channels that the token's owner is not in are not seen at all."},
		{Name: "sample", Support: "yes", Limits: "Messages of a day with their thread replies, and files stored in Slack."},
		{Name: "full_read", Support: "yes", Limits: "Bounded by history_days and max_file_bytes."},
		{Name: "permissions", Support: "partial", Limits: "Channel members, public channels for full members, file shares and public links. Shares of a file into private conversations that the token's owner is not in are not reported by Slack."},
		{Name: "activity", Support: "partial", Limits: "Audit Logs API, Enterprise Grid only."},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "partial", Limits: "New messages and files, and edits and deletions within edit_days. Changes of sharing on older files wait for a full scan."},
		{Name: "change.remove_grant", Support: "partial", Limits: "Revoke a public file link. It cannot be given back."},
		{Name: "change.remove_membership", Support: "partial", Limits: "Remove one guest from one channel. Full members are refused. datactl does not add anybody back."},
	},
	Changes: []connector.ChangeKind{
		{ID: "remove_grant", Title: "Revoke a public file link", Grant: "files:write on a user token of the account for changes", Why: "files.revokePublicURL."},
		{ID: "remove_membership", Title: "Remove a guest from a channel", Grant: "channels:write and groups:write on a user token of the account for changes, which is in the channel", Why: "conversations.kick."},
	},
	Notes: []string{
		"Create the app inside your own organisation. Slack limits apps that are installed outside their own organisation and not in the Marketplace to one history request a minute.",
		"Slack does not say which private conversations a file was shared into unless the reader is in them.",
	},
}

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

type settings struct {
	enterprise, messages, direct, files, activity bool
	historyDays, editDays                         int
	maxFile                                       int64
	changeUser                                    string
}

func parseSettings(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := &settings{enterprise: g("enterprise") == "true", messages: g("messages") == "true", direct: g("direct_messages") == "true",
		files: g("files") == "true", activity: g("activity") == "true", changeUser: g("change_user")}
	number := func(k string, lo, hi int) (int, error) {
		n, err := strconv.Atoi(g(k))
		if err != nil || n < lo || n > hi {
			return 0, fmt.Errorf("%s must be a number from %d to %d", k, lo, hi)
		}
		return n, nil
	}
	var err error
	if s.historyDays, err = number("history_days", 1, 3650); err != nil {
		return nil, err
	}
	if s.editDays, err = number("edit_days", 0, 90); err != nil {
		return nil, err
	}
	largest, err := number("max_file_bytes", 1, 1<<31-1)
	if err != nil {
		return nil, err
	}
	s.maxFile = int64(largest)
	if s.changeUser != "" && !memberID(s.changeUser) {
		return nil, errors.New("change_user must be a member ID, which starts with U or W")
	}
	return s, nil
}

func memberID(v string) bool {
	return len(v) >= 3 && len(v) <= 32 && (v[0] == 'U' || v[0] == 'W') && strings.Trim(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == ""
}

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
	return netx.Rule{Host: u.Hostname(), Port: port, Purpose: "source slack " + purpose}, nil
}

// Endpoints lists the Web API host, the file host and, for the audit log, its
// host.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	targets := []struct{ address, purpose string }{{hosts.api, "web api"}}
	if s.files {
		targets = append(targets, struct{ address, purpose string }{hosts.files, "file downloads"})
	}
	if s.activity {
		targets = append(targets, struct{ address, purpose string }{hosts.audit, "audit log"})
	}
	var out []netx.Rule
	seen := map[string]bool{}
	for _, t := range targets {
		r, err := rule(t.address, t.purpose)
		if err != nil {
			return nil, err
		}
		if k := r.Host + ":" + strconv.Itoa(r.Port); !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out, nil
}

// Open builds a session. It makes no request; Check proves the token.
func (*conn) Open(_ context.Context, cfg connector.Config) (connector.Session, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("slack: no network policy; refusing to connect")
	}
	return newSession(cfg, s, "token"), nil
}
