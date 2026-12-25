package microsoft365

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
)

// tokenRoles reads the application permissions named in an access token. The
// documentation asks clients to treat tokens as opaque, so nothing is decided
// on it: what works is proven by reading, and the roles only say what is more
// than needed.
func tokenRoles(tok string) (roles []string, object string, ok bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, "", false
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, "", false
	}
	var c struct {
		Roles []string `json:"roles"`
		OID   string   `json:"oid"`
	}
	if json.Unmarshal(b, &c) != nil || len(c.Roles) > 500 {
		return nil, "", false
	}
	for _, r := range c.Roles {
		if cloudhttp.SafeToken(r) != "" {
			roles = append(roles, r)
		}
	}
	slices.Sort(roles)
	return roles, cloudhttp.SafeToken(c.OID), true
}

type set map[string]bool

func (s set) add(v ...string) {
	for _, x := range v {
		s[x] = true
	}
}

// needed are the application permissions that the settings ask for.
func (s *session) needed() set {
	n := set{"User.Read.All": true, "GroupMember.Read.All": true}
	if len(s.set.sites) > 0 && !s.set.onedrive {
		n.add("Sites.Selected")
	} else if s.set.sharepoint {
		n.add("Sites.Read.All", "Files.Read.All")
	}
	if s.set.onedrive {
		n.add("Files.Read.All")
	}
	if s.set.teams {
		n.add("Team.ReadBasic.All", "Channel.ReadBasic.All", "ChannelMember.Read.All", "Files.Read.All")
	}
	if s.set.messages {
		n.add("ChannelMessage.Read.All")
	}
	if s.set.mail {
		n.add("Mail.Read")
	}
	return n
}

type probe struct {
	report *connector.CheckReport
	proofs []string
}

// try runs one harmless read. A refusal names the permission that is missing
// for the operation.
func (p *probe) try(operation, permission string, err error) (bool, error) {
	switch {
	case err == nil:
		p.proofs = append(p.proofs, operation)
		return true, nil
	case errors.Is(err, connector.ErrDenied):
		p.report.Missing = append(p.report.Missing, fmt.Sprintf("%s: refused. It needs the application permission %s, with admin consent.", operation, permission))
	case errors.Is(err, connector.ErrNotFound):
		p.report.Warnings = append(p.report.Warnings, operation+": not found, so it could not be proven")
	default:
		return false, err
	}
	return false, nil
}

var top1 = url.Values{"$top": {"1"}}

// Check proves each right that the settings need with a read that changes
// nothing, and reports the permissions that are missing and those beyond need.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	r := connector.CheckReport{Product: "Microsoft 365 through Microsoft Graph v1.0", Region: s.set.cloud, Properties: map[string]string{"tenant": s.set.tenant}}
	tok, err := s.tok.Token(ctx)
	if err != nil {
		var refused *cloudhttp.ErrTokenRefused
		if errors.As(err, &refused) {
			return r, fmt.Errorf("%w: %w", ErrCredential, err)
		}
		return r, err
	}
	r.Reachable = true
	r.Identity = "application " + s.cred.clientID
	roles, object, known := tokenRoles(tok)
	if object != "" {
		r.Identity += " (object " + object + ")"
	}
	p := &probe{report: &r}
	if err := s.checkSites(ctx, p); err != nil {
		return r, err
	}
	_, err = p.try("list users", "User.Read.All", s.get(ctx, "list users", s.url(top1, "users"), nil))
	if err != nil {
		return r, err
	}
	_, err = p.try("list groups", "GroupMember.Read.All", s.get(ctx, "list groups", s.url(top1, "groups"), nil))
	if err != nil {
		return r, err
	}
	if s.set.teams {
		if err := s.checkTeams(ctx, p); err != nil {
			return r, err
		}
	}
	if s.set.siteGroups && s.set.sharepoint {
		if err := s.checkSiteGroups(ctx, p); err != nil {
			return r, err
		}
	}
	if s.set.mail {
		if err := s.checkMail(ctx, p); err != nil {
			return r, err
		}
	}
	if known {
		need := s.needed()
		r.Properties["application_permissions"] = strings.Join(roles, " ")
		for _, role := range roles {
			if !need[role] {
				r.Excess = append(r.Excess, "application permission "+role+" is more than the settings need")
			}
		}
	} else {
		r.Warnings = append(r.Warnings, "the token does not name its permissions, so rights beyond the need could not be looked for")
	}
	r.Warnings = append(r.Warnings, "Graph documents that a caller who is not the owner of an item may be given only the sharing permissions that apply to it. Whether an application sees all of them cannot be proven from here.")
	if err := s.checkChanger(ctx, p); err != nil {
		return r, err
	}
	r.ReadProof = "read: " + strings.Join(p.proofs, ", ")
	return r, nil
}

func (s *session) checkSites(ctx context.Context, p *probe) error {
	if !s.set.sharepoint {
		return nil
	}
	var first string
	if len(s.set.sites) == 0 {
		var pg page[site]
		ok, err := p.try("list all sites", "Sites.Read.All", s.get(ctx, "getAllSites", s.url(top1, "sites", "getAllSites"), &pg))
		if err != nil || !ok {
			return err
		}
		for _, x := range pg.Value {
			first = x.ID
		}
	} else {
		sites, err := s.siteList(ctx)
		if err != nil {
			return err
		}
		for _, x := range sites {
			if x.state != "" {
				p.report.Missing = append(p.report.Missing, "read the site "+x.Name+": it needs Sites.Read.All, or Sites.Selected with a read grant on the site")
			} else {
				first = x.ID
			}
		}
	}
	if first == "" {
		p.report.Warnings = append(p.report.Warnings, "there is no site to prove reading files with")
		return nil
	}
	var drives page[drive]
	ok, err := p.try("list libraries", "Files.Read.All or Sites.Read.All", s.get(ctx, "list drives", s.url(nil, "sites", first, "drives"), &drives))
	if err != nil || !ok || len(drives.Value) == 0 {
		return err
	}
	var items page[driveItem]
	ok, err = p.try("list files", "Files.Read.All", s.get(ctx, "delta", s.url(url.Values{"$top": {"50"}, "$select": {itemSelect}}, "drives", drives.Value[0].ID, "root", "delta"), &items))
	if err != nil || !ok {
		return err
	}
	if len(items.Value) == 0 {
		return nil
	}
	if _, err := p.try("read permissions", "Files.Read.All", s.get(ctx, "list permissions", s.url(nil, "drives", drives.Value[0].ID, "items", items.Value[0].ID, "permissions"), nil)); err != nil {
		return err
	}
	i := slices.IndexFunc(items.Value, func(it driveItem) bool { return it.File != nil && it.Size > 0 })
	if i < 0 {
		return nil
	}
	_, err = p.try("download the first byte of a file", "Files.Read.All", s.firstByte(ctx, drives.Value[0].ID, items.Value[i].ID))
	return err
}

func (s *session) firstByte(ctx context.Context, driveID, itemID string) error {
	var it driveItem
	if err := s.get(ctx, "get item", s.url(nil, "drives", driveID, "items", itemID), &it); err != nil {
		return err
	}
	resp, err := s.download(ctx, it.Download, 1, it.Size) //nolint:bodyclose // closed by Drain
	if err != nil {
		return err
	}
	cloudhttp.Drain(resp)
	return nil
}

// checkSiteGroups proves the reads of SharePoint's REST interface, which has
// permissions of its own.
func (s *session) checkSiteGroups(ctx context.Context, p *probe) error {
	sites, err := s.siteList(ctx)
	if err != nil {
		if errors.Is(err, connector.ErrDenied) {
			return nil // reported with the list of sites
		}
		return err
	}
	i := slices.IndexFunc(sites, func(x siteEntry) bool { return x.state == "" })
	if i < 0 {
		p.report.Warnings = append(p.report.Warnings, "there is no site to prove reading site groups with")
		return nil
	}
	_, err = s.spUsers(ctx, sites[i].WebURL, url.Values{"$filter": {"IsSiteAdmin eq true"}}, "web", "siteusers")
	if _, err := p.try("read site groups and administrators", "Sites.FullControl.All of the SharePoint API (not of Graph), with admin consent and a certificate", err); err != nil {
		return err
	}
	if tok, err := s.sharePoint.Token(ctx); err == nil {
		if roles, _, ok := tokenRoles(tok); ok && len(roles) > 0 {
			p.report.Properties["sharepoint_api_permissions"] = strings.Join(roles, " ")
			if slices.Contains(roles, "Sites.FullControl.All") {
				p.report.Warnings = append(p.report.Warnings, "for site groups the application holds Sites.FullControl.All on the SharePoint API, which could also change and delete every site; datactl only reads with it")
			}
		}
	}
	return nil
}

func (s *session) checkTeams(ctx context.Context, p *probe) error {
	var teams page[team]
	ok, err := p.try("list teams", "Team.ReadBasic.All", s.get(ctx, "list teams", s.url(nil, "teams"), &teams))
	if err != nil || !ok || len(teams.Value) == 0 {
		return err
	}
	t := teams.Value[0]
	var channels page[channel]
	ok, err = p.try("list channels", "Channel.ReadBasic.All", s.get(ctx, "list channels", s.url(nil, "teams", t.ID, "allChannels"), &channels))
	if err != nil || !ok || len(channels.Value) == 0 {
		return err
	}
	c := channels.Value[0]
	if _, err := p.try("list channel members", "ChannelMember.Read.All", s.get(ctx, "list channel members", s.url(nil, "teams", t.ID, "channels", c.ID, "allMembers"), nil)); err != nil {
		return err
	}
	if _, err := p.try("find the files of a channel", "Files.Read.All", s.get(ctx, "channel files folder", s.url(nil, "teams", t.ID, "channels", c.ID, "filesFolder"), nil)); err != nil {
		return err
	}
	if !s.set.messages {
		return nil
	}
	_, err = p.try("read channel messages", "ChannelMessage.Read.All (a protected API: Microsoft may require the application to be approved for it first)",
		s.get(ctx, "channel messages", s.url(top1, "teams", t.ID, "channels", c.ID, "messages"), nil))
	return err
}

func (s *session) checkMail(ctx context.Context, p *probe) error {
	people, err := s.people(ctx)
	if errors.Is(err, connector.ErrDenied) {
		return nil // reported with list users
	}
	if err != nil {
		return err
	}
	const need = "Mail.Read, and an assignment in Exchange Online RBAC for Applications that includes the mailbox"
	for i, u := range people {
		if i == 5 {
			break
		}
		var pg page[mailMessage]
		err := s.call(ctx, "list messages", request{method: http.MethodGet, header: immutableIDs, url: s.url(url.Values{"$top": {"1"}, "$select": {"id"}}, "users", u.ID, "messages")}, &pg)
		if errors.Is(err, connector.ErrNotFound) {
			continue // no mailbox
		}
		ok, err := p.try("list mail of one mailbox", need, err)
		if err != nil || !ok || len(pg.Value) == 0 {
			return err
		}
		// Attachments need Mail.Read; a listing alone also works with less.
		err = s.call(ctx, "list attachments", request{method: http.MethodGet, header: immutableIDs, url: s.url(url.Values{"$select": {"id"}}, "users", u.ID, "messages", pg.Value[0].ID, "attachments")}, nil)
		_, err = p.try("read attachments of one message", need, err)
		return err
	}
	p.report.Warnings = append(p.report.Warnings, "no mailbox was found to prove reading mail with")
	return nil
}

// checkChanger looks at the second application, if one is configured. It only
// signs in.
func (s *session) checkChanger(ctx context.Context, p *probe) error {
	if s.cfg.Setting(descriptor, "change_user") == "" {
		return nil
	}
	c := newSession(s.cfg, s.set, changeCredential(ctx, s.cfg))
	defer func() { _ = c.Close() }()
	tok, err := c.tok.Token(ctx)
	if err != nil {
		p.report.Missing = append(p.report.Missing, "change.remove_membership: the application for changes cannot sign in")
		return nil
	}
	roles, _, known := tokenRoles(tok)
	if !known {
		return nil
	}
	if !slices.Contains(roles, "Files.ReadWrite.All") && !slices.Contains(roles, "Sites.ReadWrite.All") {
		p.report.Missing = append(p.report.Missing, "change.remove_membership: the application for changes needs Files.ReadWrite.All")
	}
	for _, r := range roles {
		if r != "Files.ReadWrite.All" {
			p.report.Excess = append(p.report.Excess, "application for changes: "+r+" is more than a change needs")
		}
	}
	return nil
}
