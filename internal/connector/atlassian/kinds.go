package atlassian

import (
	"context"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

var confluenceDescriptor = connector.Descriptor{
	Kind:    Confluence,
	Title:   "Confluence Cloud",
	Family:  "collaboration",
	Summary: "Spaces, pages, comments and attachments and who can read them, with reviewed removal of one page restriction exception or space permission.",
	Settings: shared(
		connector.Setting{Key: "change_user", Group: "changes", Binds: true, Title: "Account ID for changes", Help: "The account ID of a second account that administers the spaces to change. It must not be the account that scans."},
		connector.Setting{Key: "change_token", Group: "changes", Title: "Token for changes", Secret: true, Help: "An API token of that account with scopes to write content restrictions and space permissions."},
		connector.Setting{Key: "change_email", Group: "changes", Title: "E-mail of the account for changes", Help: "Only when the token for changes is a personal account's."},
	),
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "read:space:confluence", Why: "List spaces.", Revoke: "Revoke the token in Atlassian Administration."},
		{Operation: "discover", Grant: "read:page:confluence", Why: "List and read pages and blog posts."},
		{Operation: "discover", Grant: "read:content-details:confluence", Why: "Read page restrictions, search for changes and name the account."},
		{Operation: "sample", Grant: "read:comment:confluence", Why: "Read comments.", Optional: true},
		{Operation: "sample", Grant: "read:attachment:confluence", Why: "List and download attachments.", Optional: true},
		{Operation: "permissions", Grant: "read:space:confluence", Why: "Read who holds permissions on spaces."},
		{Operation: "permissions", Grant: "read:group:confluence", Why: "List groups and their members."},
		{Operation: "permissions", Grant: "read:user:confluence", Why: "Name the members."},
		{Operation: "change.remove_grant", Grant: "write:content.restriction:confluence", Why: "Remove a user from a page restriction, with the account for changes.", Optional: true},
		{Operation: "change.remove_grant", Grant: "write:confluence-content", Why: "Remove a group from a page restriction: Atlassian names only this classic scope for it.", Optional: true},
		{Operation: "change.remove_grant", Grant: "write:space.permission:confluence", Why: "Remove a space permission, with the account for changes.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Only pages that the account may view: a restricted page that excludes it is not seen at all."},
		{Name: "sample", Support: "yes", Limits: "Page text, comments and attachments."},
		{Name: "full_read", Support: "yes", Limits: "Bounded by max_file_bytes."},
		{Name: "permissions", Support: "partial", Limits: "Space permissions, page view restrictions with inheritance, groups and anonymous access. Public access links, product access and folder restrictions are not read."},
		{Name: "delta", Support: "partial", Limits: "Pages modified since the last scan. Deletions and changes of permissions wait for a full scan."},
		{Name: "activity", Support: "no"},
		{Name: "labels", Support: "no"},
		{Name: "change.remove_grant", Support: "partial", Limits: "One restriction exception, which can be given back, or one space permission, which cannot."},
	},
	Changes: []connector.ChangeKind{
		{ID: "remove_grant", Title: "Remove a page restriction exception or a space permission", Grant: "Space administrator rights for the account for changes", Why: "The content restriction and space permission endpoints."},
	},
}

var jiraDescriptor = connector.Descriptor{
	Kind:     Jira,
	Title:    "Jira Cloud",
	Family:   "collaboration",
	Summary:  "Projects, issues with their custom fields, comments and attachments, and who can browse them. Read only.",
	Settings: shared(),
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "read:jira-work", Why: "List projects, search and read issues, comments and attachments, read permission schemes and project roles.", Revoke: "Revoke the token in Atlassian Administration."},
		{Operation: "discover", Grant: "read:jira-user", Why: "Name the account that signs in."},
		{Operation: "permissions", Grant: "manage:jira-configuration", Why: "Read group members, issue security levels and product access. Atlassian names this scope for those reads although it also allows changes, which datactl never sends. The account also needs Administer Jira."},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "What the account may browse; an issue in a security level that excludes it is not seen."},
		{Name: "sample", Support: "yes", Limits: "Issue fields, custom ones included, comments and attachments."},
		{Name: "full_read", Support: "yes", Limits: "Bounded by max_file_bytes."},
		{Name: "permissions", Support: "partial", Limits: "Browse permission of the permission scheme, project roles, groups and issue security levels. Product licences, filters and boards are not evaluated; comments restricted to a role are shown as readable with their issue."},
		{Name: "delta", Support: "partial", Limits: "Issues updated since the last scan. Deletions and changes of permissions wait for a full scan."},
		{Name: "activity", Support: "no"},
		{Name: "labels", Support: "no"},
	},
}

type confluenceKind struct{}

// NewConfluence returns the Confluence Cloud connector.
func NewConfluence() connector.Connector { return &confluenceKind{} }

func (*confluenceKind) Descriptor() connector.Descriptor { return confluenceDescriptor }

func (*confluenceKind) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parse(confluenceDescriptor, cfg)
	if err != nil {
		return nil, err
	}
	return endpoints(s, Confluence)
}

func (*confluenceKind) Open(_ context.Context, cfg connector.Config) (connector.Session, error) {
	b, err := open(cfg, confluenceDescriptor)
	if err != nil {
		return nil, err
	}
	return &confluence{base: b}, nil
}

type jiraKind struct{}

// NewJira returns the Jira Cloud connector.
func NewJira() connector.Connector { return &jiraKind{} }

func (*jiraKind) Descriptor() connector.Descriptor { return jiraDescriptor }

func (*jiraKind) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parse(jiraDescriptor, cfg)
	if err != nil {
		return nil, err
	}
	return endpoints(s, Jira)
}

func (*jiraKind) Open(_ context.Context, cfg connector.Config) (connector.Session, error) {
	b, err := open(cfg, jiraDescriptor)
	if err != nil {
		return nil, err
	}
	return &jira{base: b}, nil
}

// Leaving lists how to take away what was set up for datactl, from the settings
// alone.
func (*confluenceKind) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	var out []connector.LeavingStep
	if cfg.Setting(confluenceDescriptor, "change_user") != "" {
		out = append(out, connector.LeavingStep{Title: "Revoke the token for changes and take the account's space administration away",
			Where: "Atlassian Administration, and the permissions of each space", Note: "Do this first: the account can change who reads pages."})
	}
	return append(out, leaving("Confluence")...)
}

// Leaving lists how to take away what was set up for datactl.
func (*jiraKind) Leaving(connector.Config, string) []connector.LeavingStep { return leaving("Jira") }

func leaving(product string) []connector.LeavingStep {
	return []connector.LeavingStep{{Title: "Revoke the " + product + " token or OAuth credential that datactl used", Where: "Atlassian Administration, Directory, Service accounts (or the account's API tokens)",
		Note: "If the service account exists only for datactl, delete it, and remove the groups and permissions that were given to it."}}
}
