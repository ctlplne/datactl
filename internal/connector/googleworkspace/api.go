package googleworkspace

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// The resources below carry the fields that are asked for. Numbers that the
// APIs send as strings are read as strings.

type dirUser struct {
	ID           string `json:"id"`
	PrimaryEmail string `json:"primaryEmail"`
	Suspended    bool   `json:"suspended"`
	Archived     bool   `json:"archived"`
	OrgUnitPath  string `json:"orgUnitPath"`
	IsAdmin      bool   `json:"isAdmin"`
	Name         struct {
		FullName string `json:"fullName"`
	} `json:"name"`
}

type dirGroup struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

type dirMember struct {
	ID     string `json:"id"`
	Email  string `json:"email"`
	Type   string `json:"type"` // USER, GROUP, CUSTOMER or EXTERNAL
	Role   string `json:"role"`
	Status string `json:"status"`
}

type dirDomain struct {
	Name    string `json:"domainName"`
	Primary bool   `json:"isPrimary"`
	Aliases []struct {
		Name string `json:"domainAliasName"`
	} `json:"domainAliases"`
}

type people struct {
	users   []dirUser
	byEmail map[string]dirUser
}

type permission struct {
	ID                 string `json:"id"`
	Type               string `json:"type"` // user, group, domain or anyone
	Role               string `json:"role"`
	EmailAddress       string `json:"emailAddress"`
	Domain             string `json:"domain"`
	AllowFileDiscovery bool   `json:"allowFileDiscovery"`
	ExpirationTime     string `json:"expirationTime"`
	Deleted            bool   `json:"deleted"`
	PendingOwner       bool   `json:"pendingOwner"`
	View               string `json:"view"`
	Details            []struct {
		Type          string `json:"permissionType"`
		InheritedFrom string `json:"inheritedFrom"`
		Role          string `json:"role"`
		Inherited     bool   `json:"inherited"`
	} `json:"permissionDetails"`
}

// direct reports whether the permission is set on the item itself, so that it
// can be removed there.
func (p permission) direct() bool {
	if len(p.Details) == 0 {
		return true // My Drive items list only what applies to them
	}
	return slices.ContainsFunc(p.Details, func(d struct {
		Type          string `json:"permissionType"`
		InheritedFrom string `json:"inheritedFrom"`
		Role          string `json:"role"`
		Inherited     bool   `json:"inherited"`
	}) bool {
		return !d.Inherited
	})
}

func (p permission) inheritedFrom() string {
	for _, d := range p.Details {
		if d.Inherited && d.InheritedFrom != "" {
			return d.InheritedFrom
		}
	}
	return ""
}

type file struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	MimeType     string   `json:"mimeType"`
	Parents      []string `json:"parents"`
	Size         string   `json:"size"`
	MD5          string   `json:"md5Checksum"`
	HeadRevision string   `json:"headRevisionId"`
	Version      string   `json:"version"`
	Created      string   `json:"createdTime"`
	Modified     string   `json:"modifiedTime"`
	Trashed      bool     `json:"trashed"`
	DriveID      string   `json:"driveId"`
	Owners       []struct {
		Email string `json:"emailAddress"`
	} `json:"owners"`
	Shortcut *struct {
		TargetID   string `json:"targetId"`
		TargetType string `json:"targetMimeType"`
	} `json:"shortcutDetails"`
	Capabilities *struct {
		CanDownload *bool `json:"canDownload"`
	} `json:"capabilities"`
	Permissions []permission `json:"permissions"`
	Labels      *struct {
		Labels []struct {
			ID string `json:"id"`
		} `json:"labels"`
	} `json:"labelInfo"`
}

const fileFields = "id,name,mimeType,parents,size,md5Checksum,headRevisionId,version,createdTime,modifiedTime,trashed,driveId,owners(emailAddress),shortcutDetails,capabilities/canDownload"

const permissionFields = "id,type,role,emailAddress,domain,allowFileDiscovery,expirationTime,deleted,pendingOwner,view,permissionDetails"

type sharedDrive struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Created string `json:"createdTime"`
}

const (
	mimeFolder   = "application/vnd.google-apps.folder"
	mimeShortcut = "application/vnd.google-apps.shortcut"
	mimeNative   = "application/vnd.google-apps."
)

// exportAs is the format each Google format is read as.
var exportAs = map[string]string{
	"application/vnd.google-apps.document":     "text/plain",
	"application/vnd.google-apps.spreadsheet":  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	"application/vnd.google-apps.presentation": "text/plain",
	"application/vnd.google-apps.drawing":      "application/pdf",
	"application/vnd.google-apps.script":       "application/vnd.google-apps.script+json",
}

func (s *session) adminCall(base, path, scope string, q url.Values) call {
	return call{base: base, path: path, query: q, subject: s.set.admin, scope: scope, why: forAdmin}
}

// driveScope is the scope for reading Drive metadata, as narrow as the
// configuration allows.
func (s *session) driveScope() string {
	if s.set.content {
		return scopeDriveRead
	}
	return scopeDriveMeta
}

// pages runs a paged listing. next returns the token of the following page.
func pages(ctx context.Context, op string, q url.Values, next func(url.Values) (string, error)) error {
	tok := ""
	for n := 0; n < 1_000_000; n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if tok != "" {
			q.Set("pageToken", tok)
		}
		following, err := next(q)
		if err != nil {
			return err
		}
		if following == "" {
			return nil
		}
		if following == tok {
			return fmt.Errorf("googleworkspace %s: the service repeated its page token", op)
		}
		tok = following
	}
	return fmt.Errorf("googleworkspace %s: too many pages", op)
}

// directoryUsers reads every user of the customer once per session.
func (s *session) directoryUsers(ctx context.Context) (*people, error) {
	s.mu.Lock()
	if p := s.people; p != nil {
		s.mu.Unlock()
		return p, nil
	}
	s.mu.Unlock()
	p := &people{byEmail: map[string]dirUser{}}
	q := url.Values{"customer": {s.set.customer}, "maxResults": {"500"}, "fields": {"nextPageToken,users(id,primaryEmail,suspended,archived,orgUnitPath,isAdmin,name/fullName)"}}
	err := pages(ctx, "ListUsers", q, func(q url.Values) (string, error) {
		var out struct {
			Users []dirUser `json:"users"`
			Next  string    `json:"nextPageToken"`
		}
		if err := s.getJSON(ctx, "ListUsers", s.adminCall(apiBases.admin, "/admin/directory/v1/users", scopeUsers, q), &out); err != nil {
			return "", err
		}
		for _, u := range out.Users {
			u.PrimaryEmail = strings.ToLower(u.PrimaryEmail)
			p.users = append(p.users, u)
			p.byEmail[u.PrimaryEmail] = u
		}
		return out.Next, nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(p.users, func(a, b dirUser) int { return strings.Compare(a.PrimaryEmail, b.PrimaryEmail) })
	s.mu.Lock()
	s.people = p
	s.mu.Unlock()
	return p, nil
}

// inScope decides whether datactl may act for a person. With users=* it needs
// the directory to have been read and refuses until then.
func (s *session) inScope(email string) bool {
	if slices.Contains(s.set.excluded, email) {
		return false
	}
	s.mu.Lock()
	p := s.people
	s.mu.Unlock()
	if !s.set.allUsers {
		if !slices.Contains(s.set.users, email) {
			return false
		}
		if p == nil {
			return true // the token service refuses whom it does not know
		}
		u, ok := p.byEmail[email]
		return ok && !u.Suspended && !u.Archived
	}
	if p == nil {
		return false
	}
	u, ok := p.byEmail[email]
	if !ok || u.Suspended || u.Archived {
		return false // a suspended account cannot be acted for
	}
	return s.inUnits(u)
}

func (s *session) inUnits(u dirUser) bool {
	return len(s.set.orgUnits) == 0 || slices.ContainsFunc(s.set.orgUnits, func(o string) bool {
		return o == "" || u.OrgUnitPath == o || strings.HasPrefix(u.OrgUnitPath, o+"/")
	})
}

// unreadable lists the people the scope names whom datactl cannot act for,
// with the reason. They are reported as denied: what they own is not gone.
func (s *session) unreadable(p *people) map[string]string {
	out := map[string]string{}
	add := func(email string) {
		u, ok := p.byEmail[email]
		switch {
		case slices.Contains(s.set.excluded, email):
		case !ok:
			out[email] = "not a user of the directory, so nothing is read as this person"
		case u.Suspended || u.Archived:
			out[email] = "the account is suspended or archived, so nothing is read as this person"
		}
	}
	if !s.set.allUsers {
		for _, e := range s.set.users {
			add(e)
		}
		return out
	}
	for _, u := range p.users {
		if s.inUnits(u) {
			add(u.PrimaryEmail)
		}
	}
	return out
}

// scopeUsersList returns the people to act for, in address order.
func (s *session) scopeUsersList(ctx context.Context) ([]string, error) {
	var out []string
	if !s.set.allUsers {
		if _, err := s.directoryUsers(ctx); err != nil && !errors.Is(err, ErrDelegation) && !errors.Is(err, connector.ErrDenied) {
			return nil, err
		}
		for _, u := range s.set.users {
			if s.inScope(u) {
				out = append(out, u)
			}
		}
		return out, nil
	}
	p, err := s.directoryUsers(ctx)
	if err != nil {
		return nil, err
	}
	for _, u := range p.users {
		if s.inScope(u.PrimaryEmail) {
			out = append(out, u.PrimaryEmail)
		}
	}
	return out, nil
}

func (s *session) sharedDriveList(ctx context.Context) ([]sharedDrive, error) {
	var out []sharedDrive
	q := url.Values{"pageSize": {"100"}, "useDomainAdminAccess": {"true"}, "fields": {"nextPageToken,drives(id,name,createdTime)"}}
	err := pages(ctx, "ListDrives", q, func(q url.Values) (string, error) {
		var page struct {
			Drives []sharedDrive `json:"drives"`
			Next   string        `json:"nextPageToken"`
		}
		if err := s.getJSON(ctx, "ListDrives", s.adminCall(apiBases.drive, "/drive/v3/drives", scopeDriveRead, q), &page); err != nil {
			return "", err
		}
		out = append(out, page.Drives...)
		return page.Next, nil
	})
	slices.SortFunc(out, func(a, b sharedDrive) int { return strings.Compare(a.ID, b.ID) })
	return out, err
}

// drivePermissions reads the permissions of an item. For shared drives and
// their members the administrator asks; for a file a person does.
func (s *session) drivePermissions(ctx context.Context, fileID, subject string, asAdmin bool) ([]permission, error) {
	var out []permission
	q := url.Values{"supportsAllDrives": {"true"}, "pageSize": {"100"}, "fields": {"nextPageToken,permissions(" + permissionFields + ")"}}
	if asAdmin {
		q.Set("useDomainAdminAccess", "true")
	}
	err := pages(ctx, "ListPermissions", q, func(q url.Values) (string, error) {
		var page struct {
			Permissions []permission `json:"permissions"`
			Next        string       `json:"nextPageToken"`
		}
		c := call{base: apiBases.drive, path: "/drive/v3/files/" + url.PathEscape(fileID) + "/permissions", query: q, subject: subject, scope: s.driveScope(), why: forPerson}
		if asAdmin {
			c.why = forAdmin
		}
		if err := s.getJSON(ctx, "ListPermissions", c, &page); err != nil {
			return "", err
		}
		out = append(out, page.Permissions...)
		return page.Next, nil
	})
	return out, err
}

func (s *session) groupMembers(ctx context.Context, group string) ([]dirMember, error) {
	var out []dirMember
	q := url.Values{"maxResults": {"200"}}
	err := pages(ctx, "ListMembers", q, func(q url.Values) (string, error) {
		var page struct {
			Members []dirMember `json:"members"`
			Next    string      `json:"nextPageToken"`
		}
		if err := s.getJSON(ctx, "ListMembers", s.adminCall(apiBases.admin, "/admin/directory/v1/groups/"+url.PathEscape(group)+"/members", scopeMembers, q), &page); err != nil {
			return "", err
		}
		out = append(out, page.Members...)
		return page.Next, nil
	})
	return out, err
}

// reader picks a person in scope who is a member of a shared drive, directly
// or through groups, to list its files as. "" means that nobody in scope is.
func (s *session) reader(ctx context.Context, members []permission) (string, error) {
	var direct, groups []string
	for _, p := range members {
		switch {
		case p.Deleted:
		case p.Type == "user":
			direct = append(direct, strings.ToLower(p.EmailAddress))
		case p.Type == "group":
			groups = append(groups, strings.ToLower(p.EmailAddress))
		}
	}
	slices.Sort(direct)
	for _, u := range direct {
		if s.inScope(u) {
			return u, nil
		}
	}
	seen := map[string]bool{}
	for len(groups) > 0 && len(seen) < 100 {
		g := groups[0]
		groups = groups[1:]
		if seen[g] {
			continue
		}
		seen[g] = true
		ms, err := s.groupMembers(ctx, g)
		if errors.Is(err, connector.ErrNotFound) || errors.Is(err, connector.ErrDenied) {
			continue
		}
		if err != nil {
			return "", err
		}
		for _, m := range ms {
			email := strings.ToLower(m.Email)
			if m.Type == "GROUP" {
				groups = append(groups, email)
			} else if s.inScope(email) {
				return email, nil
			}
		}
	}
	return "", nil
}

func size(v string) int64 {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
