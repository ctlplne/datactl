package microsoft365

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
)

// Microsoft Graph does not list the members of SharePoint site groups or the
// administrators of a site collection. SharePoint's own REST interface does, to
// an application that signs in with a certificate:
//   - https://learn.microsoft.com/en-us/sharepoint/dev/solution-guidance/security-apponly-azuread
//     (certificate only; the token is for https://<tenant>.sharepoint.com/.default)
//   - https://learn.microsoft.com/en-us/sharepoint/dev/sp-add-ins/sharepoint-net-server-csom-jsom-and-rest-api-index
//     (_api/web/sitegroups(<id>)/users and _api/web/siteusers)
//   - https://learn.microsoft.com/en-us/previous-versions/office/sharepoint-visio/jj246835(v=office.15)
//     (the user resource and IsSiteAdmin)
//
// Read on 2026-12-25. These pages do not say which application permission the
// two reads need, what the login names of claims look like, or what the answer
// looks like beyond the usual OData verbose form. A real tenant has to confirm
// all three. Whatever is not recognised stays somebody with unknown members.

type spUser struct {
	ID        int    `json:"Id"`
	LoginName string `json:"LoginName"`
	Title     string `json:"Title"`
}

// siteAddress checks that the web address of a site is on the SharePoint host
// of the tenant, the only one that the token may go to.
func (s *session) siteAddress(web string) (*url.URL, error) {
	u, err := url.Parse(web)
	host := s.set.downloads[0]
	if err != nil || u.Scheme != host.Scheme || u.Host != host.Host || u.User != nil || u.RawQuery != "" {
		return nil, errors.New("microsoft365: the site is not on the SharePoint host of the tenant")
	}
	u.Path, u.RawPath = strings.TrimRight(u.Path, "/"), ""
	return u, nil
}

// spUsers reads one collection of users of a site.
func (s *session) spUsers(ctx context.Context, web string, query url.Values, segments ...string) ([]spUser, error) {
	base, err := s.siteAddress(web)
	if err != nil {
		return nil, err
	}
	root := base.String() + "/_api/"
	address := root + strings.Join(segments, "/")
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	var out []spUser
	for pages := 0; pages <= 1000; pages++ {
		tok, err := s.sharePoint.Token(ctx)
		if err != nil {
			var refused *cloudhttp.ErrTokenRefused
			if errors.As(err, &refused) {
				return nil, fmt.Errorf("%w: %w", ErrCredential, err)
			}
			return nil, fmt.Errorf("microsoft365: token: %w", err)
		}
		resp, err := s.hc.Do(ctx, func() (*http.Request, error) { //nolint:bodyclose // closed by ReadLimited
			req, err := http.NewRequest(http.MethodGet, address, nil)
			if err != nil {
				return nil, errors.New("microsoft365: the request address could not be built")
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			req.Header.Set("Accept", "application/json;odata=verbose")
			req.Header.Set("User-Agent", userAgent())
			return req, nil
		})
		if err != nil {
			return nil, fmt.Errorf("microsoft365 site users: %w", err)
		}
		b, err := cloudhttp.ReadLimited(resp, maxJSON)
		if err != nil {
			return nil, fmt.Errorf("microsoft365 site users: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			// SharePoint answers 401 also when the application lacks the right.
			if resp.StatusCode == http.StatusUnauthorized {
				return nil, fmt.Errorf("microsoft365 site users: %w (http 401)", connector.ErrDenied)
			}
			return nil, parseError(resp.StatusCode, b).wrap("site users")
		}
		var page struct {
			D struct {
				Results []spUser `json:"results"`
				Next    string   `json:"__next"`
			} `json:"d"`
		}
		if json.Unmarshal(b, &page) != nil || page.D.Results == nil {
			return nil, errors.New("microsoft365 site users: the answer could not be parsed")
		}
		if out = append(out, page.D.Results...); len(out) > 100_000 {
			return nil, errors.New("microsoft365 site users: more users than this connector holds")
		}
		if page.D.Next == "" {
			return out, nil
		}
		if !strings.HasPrefix(page.D.Next, root) {
			return nil, errors.New("microsoft365: SharePoint named a next page on another address; refused")
		}
		address = page.D.Next
	}
	return nil, errors.New("microsoft365 site users: too many pages")
}

var claimGroup = regexp.MustCompile(`^c:0(t\.c\|tenant|o\.c\|federateddirectoryclaimprovider)\|([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(_o)?$`)

// spPrincipal turns a user of a site into a principal that has been emitted,
// with what stands behind it.
func (c *collector) spPrincipal(siteID string, u spUser) (string, error) {
	login := u.LoginName
	switch kind := claim(login); kind {
	case "internal", "organization":
		return c.person(grantee{kind: kind})
	}
	if m := claimGroup.FindStringSubmatch(login); m != nil {
		if m[3] == "_o" {
			return c.owners(m[2], u.Title)
		}
		return c.group(m[2], u.Title)
	}
	if upn, ok := strings.CutPrefix(login, "i:0#.f|membership|"); ok {
		upn = strings.ToLower(upn)
		if id, found := c.dir.byUPN[upn]; found {
			_, err := c.known(id)
			return id, err
		}
		id := "m365:spuser:" + siteID + ":" + strconv.Itoa(u.ID)
		attrs := map[string]string{"directory": "unknown"}
		if strings.Contains(upn, "#ext#") || strings.Contains(upn, "urn%3aspo%3aguest") {
			attrs["outside"] = "true"
		}
		return id, c.principal(connector.Principal{Ref: ref(id), Kind: "external", Name: u.Title, Attributes: attrs})
	}
	id := "m365:spclaim:" + siteID + ":" + strconv.Itoa(u.ID)
	return id, c.principal(connector.Principal{Ref: ref(id), Kind: "group", Name: u.Title, Attributes: map[string]string{"members": connector.MembersUnknown}})
}

// owners are the owners of a Microsoft 365 group, which a site group can hold
// on their own.
func (c *collector) owners(groupID, name string) (string, error) {
	pid := "m365:groupowners:" + groupID
	if c.seen[pid] {
		return pid, nil
	}
	p := connector.Principal{Ref: ref(pid), Kind: "group", Name: name, Attributes: map[string]string{}}
	owners, err := all[member](c.ctx, c.s, "list group owners", c.s.url(nil, "groups", groupID, "owners"))
	unread := false
	if err != nil {
		if _, _, err := refused(err); err != nil {
			return "", err
		}
		p.Attributes["members"], unread = connector.MembersUnknown, true
	}
	if err := c.principal(p); err != nil {
		return "", err
	}
	if unread {
		return pid, c.unlisted(pid, "the owners of the group could not be read")
	}
	for _, m := range owners {
		id, err := c.person(grantee{kind: "user", id: m.ID, name: m.Name})
		if err != nil {
			return "", err
		}
		if err := c.membership(connector.Membership{Member: id, Group: pid}); err != nil {
			return "", err
		}
	}
	return pid, nil
}

// filled emits a group of a site with the users that SharePoint lists for it.
func (c *collector) filled(p connector.Principal, siteID string, query url.Values, segments ...string) error {
	users, err := c.s.spUsers(c.ctx, c.webs[siteID], query, segments...)
	unread := false
	if err != nil {
		if _, _, err := refused(err); err != nil {
			return err
		}
		p.Attributes["members"], unread = connector.MembersUnknown, true
	}
	if err := c.principal(p); err != nil {
		return err
	}
	if unread {
		return c.unlisted(p.Ref.ID, "SharePoint did not list the members of the group")
	}
	for _, u := range users {
		id, err := c.spPrincipal(siteID, u)
		if err != nil {
			return err
		}
		if err := c.membership(connector.Membership{Member: id, Group: p.Ref.ID}); err != nil {
			return err
		}
	}
	return nil
}

// siteGroup is the grantee "site group" of a permission. Without site_groups,
// or where the site is not known, nobody can say who is in it.
func (c *collector) siteGroup(g grantee) (string, error) {
	id := "m365:sitegroup:" + g.id
	if c.seen[id] {
		return id, nil
	}
	p := connector.Principal{Ref: ref(id), Kind: "group", Name: g.name, Attributes: map[string]string{}}
	siteID, group, _ := strings.Cut(g.id, ":")
	if n, err := strconv.Atoi(group); c.s.set.siteGroups && err == nil && c.webs[siteID] != "" {
		return id, c.filled(p, siteID, nil, "web", "sitegroups("+strconv.Itoa(n)+")", "users")
	}
	p.Attributes["members"] = connector.MembersUnknown
	p.Attributes["source"] = "SharePoint group or claim of the site; its members are not read"
	return id, c.principal(p)
}

// admins grants the administrators of a site collection everything in it,
// whatever the permissions of single items say.
func (c *collector) admins(x siteEntry, object string) error {
	id := "m365:siteadmins:" + x.ID
	p := connector.Principal{Ref: ref(id), Kind: "group", Name: "Site collection administrators of " + x.DisplayName, Attributes: map[string]string{}}
	if err := c.filled(p, x.ID, url.Values{"$filter": {"IsSiteAdmin eq true"}}, "web", "siteusers"); err != nil {
		return err
	}
	return c.grant(connector.Grant{Resource: object, Principal: id, Actions: []string{"admin", "delete", "list", "read", "share", "write"},
		Native: "site collection administrator", Attributes: map[string]string{"scope": "tree"}})
}
