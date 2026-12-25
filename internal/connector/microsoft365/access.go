package microsoft365

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// changeRef names one permission at the place that holds it. A link is named
// by its ID. A direct grant is named by whom it is for and what it gives, so
// that the grant that datactl gives back, which gets a new ID, is the same
// permission to the change that observes it.
type changeRef struct {
	Version int      `json:"v"`
	Drive   string   `json:"d"`
	Item    string   `json:"i"`
	Link    string   `json:"l,omitempty"`
	To      []string `json:"to,omitempty"`
	Roles   []string `json:"r,omitempty"`
}

func newChangeRef(driveID, itemID string, p *permission) changeRef {
	r := changeRef{Version: 1, Drive: driveID, Item: itemID}
	if p.Link != nil {
		r.Link = p.ID
		return r
	}
	who, _ := p.grantees("")
	for _, g := range who {
		r.To = append(r.To, g.key())
	}
	r.Roles = slices.Sorted(slices.Values(p.Roles))
	return r
}

// names reports the permission that a reference is about.
func (r changeRef) names(p *permission) bool {
	if r.Link != "" {
		return p.ID == r.Link
	}
	other := newChangeRef(r.Drive, r.Item, p)
	return p.Link == nil && slices.Equal(other.To, r.To) && slices.Equal(other.Roles, r.Roles)
}

const maxGroups = 100_000

type collector struct {
	s          *session
	ctx        context.Context
	emit       func(connector.AccessFact) error
	seen       map[string]bool // principals, memberships and permissions already emitted
	members    map[string]bool // lower-case mail addresses of members, not guests
	gaps       map[string]int  // why something could not be read, and how often
	permReads  int
	groupCount int
}

func (c *collector) gap(why string) { c.gaps[why]++ }

// ReadAccess emits who can reach drives, files, sites, lists, channels and
// mailboxes, and why.
//
// Every permission is one group, with its holders in a second group that is its
// only member. The one membership between the two is what a change removes, so
// that the plan shows everybody who loses access through it, on the item and on
// everything that inherits from it.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	c := &collector{s: s, ctx: ctx, emit: emit, seen: map[string]bool{}, members: map[string]bool{}, gaps: map[string]int{}}
	if err := c.directory(); err != nil {
		return err
	}
	if s.set.sharepoint {
		sites, err := s.siteList(ctx)
		if err != nil {
			return err
		}
		for _, x := range sites {
			if err := c.site(x, scope); err != nil {
				return err
			}
		}
	}
	if s.set.onedrive {
		people, err := s.people(ctx)
		if err != nil {
			return err
		}
		for _, u := range people {
			drives, err := all[drive](ctx, s, "list drives", s.url(nil, "users", u.ID, "drives"))
			if errors.Is(err, connector.ErrNotFound) {
				continue
			}
			if err != nil {
				if _, _, err := refused(err); err != nil {
					return err
				}
				c.gap("the OneDrive of a user could not be read")
				continue
			}
			for _, d := range drives {
				path := "onedrive/" + label(u.UPN)
				if len(drives) > 1 {
					path += "/" + label(d.Name)
				}
				if err := c.drive(d.ID, "user-"+u.ID, path, scope); err != nil {
					return err
				}
			}
		}
	}
	if s.set.teams {
		if err := c.teams(scope); err != nil {
			return err
		}
	}
	if s.set.mail {
		if err := c.mailboxes(scope); err != nil {
			return err
		}
	}
	if len(c.gaps) > 0 {
		var why []string
		for _, k := range slices.Sorted(maps.Keys(c.gaps)) {
			why = append(why, fmt.Sprintf("%s (%d)", k, c.gaps[k]))
		}
		return fmt.Errorf("%w: %s", connector.ErrIncomplete, strings.Join(why, "; "))
	}
	return nil
}

func (c *collector) principal(p connector.Principal) error {
	if c.seen[p.Ref.ID] {
		return nil
	}
	c.seen[p.Ref.ID] = true
	p.Ref.Account = c.s.set.tenant
	return c.emit(connector.AccessFact{Principal: &p})
}

func (c *collector) membership(m connector.Membership) error {
	key := "m|" + m.Member + "|" + m.Group
	if c.seen[key] {
		return nil
	}
	c.seen[key] = true
	m.Inherits = true
	return c.emit(connector.AccessFact{Membership: &m})
}

func (c *collector) grant(g connector.Grant) error {
	g.Effect = "allow"
	return c.emit(connector.AccessFact{Grant: &g})
}

func ref(id string) connector.Ref { return connector.Ref{ID: id} }

// directory emits the people of the tenant and the three audiences.
func (c *collector) directory() error {
	for _, p := range []connector.Principal{
		{Ref: ref(whoAnonymous), Kind: "anonymous", Name: "Anyone with the link", Attributes: map[string]string{"outside": "true"}},
		{Ref: ref(whoOrganization), Kind: "everyone", Name: "Everyone in the organisation, guests included"},
		{Ref: ref(whoInternal), Kind: "everyone", Name: "Everyone except external users", Attributes: map[string]string{"excludes_outside": "true"}},
	} {
		if err := c.principal(p); err != nil {
			return err
		}
	}
	_, err := each(c.ctx, c.s, "list users", c.s.url(url.Values{"$select": {userSelect}, "$top": {"999"}}, "users"), nil, func(u user) error {
		attrs := map[string]string{"upn": u.UPN}
		if u.Type == "Guest" {
			attrs["outside"] = "true"
		} else {
			for _, m := range []string{u.Mail, u.UPN} {
				c.members[strings.ToLower(m)] = true
			}
		}
		return c.principal(connector.Principal{Ref: ref("m365:user:" + u.ID), Kind: "user", Name: u.Name, Email: u.Mail, Enabled: u.Enabled, Attributes: attrs})
	})
	if err != nil {
		if _, _, err := refused(err); err != nil {
			return err
		}
		c.gap("the users of the directory could not be listed, so guests are not told from members")
	}
	return nil
}

// person returns the principal of a grantee, emitting it and, for a group,
// everybody in it.
func (c *collector) person(g grantee) (string, error) {
	switch g.kind {
	case "anonymous":
		return whoAnonymous, nil
	case "organization":
		return whoOrganization, nil
	case "internal":
		return whoInternal, nil
	case "user":
		id := "m365:user:" + g.id
		return id, c.principal(connector.Principal{Ref: ref(id), Kind: "user", Name: g.name, Attributes: map[string]string{"directory": "unknown"}})
	case "group":
		return c.group(g.id, g.name)
	case "application":
		id := "m365:application:" + g.id
		return id, c.principal(connector.Principal{Ref: ref(id), Kind: "application", Name: g.name})
	case "invite":
		id := "m365:invite:" + g.id
		attrs := map[string]string{"invitation": "pending"}
		if !c.members[g.id] {
			attrs["outside"] = "true"
		}
		return id, c.principal(connector.Principal{Ref: ref(id), Kind: "external", Name: g.name, Email: g.id, Attributes: attrs})
	case "sitegroup":
		id := "m365:sitegroup:" + g.id
		return id, c.principal(connector.Principal{Ref: ref(id), Kind: "group", Name: g.name,
			Attributes: map[string]string{"members": connector.MembersUnknown, "source": "SharePoint group or claim of the site; Microsoft Graph does not list its members"}})
	}
	id := "m365:unnamed:" + g.id
	return id, c.principal(connector.Principal{Ref: ref(id), Kind: "group", Name: g.name, Attributes: map[string]string{"members": connector.MembersUnknown}})
}

type groupInfo struct {
	ID         string   `json:"id"`
	Name       string   `json:"displayName"`
	Mail       string   `json:"mail"`
	Visibility string   `json:"visibility"`
	Types      []string `json:"groupTypes"`
}

type member struct {
	Type     string `json:"@odata.type"`
	ID       string `json:"id"`
	Name     string `json:"displayName"`
	UserType string `json:"userType"`
}

// group emits a group and its direct members, nested groups included. A group
// that cannot be read has unknown members.
func (c *collector) group(id, name string) (string, error) {
	pid := "m365:group:" + id
	if c.seen[pid] {
		return pid, nil
	}
	if c.groupCount++; c.groupCount > maxGroups {
		return "", errors.New("microsoft365: more groups than this connector reads")
	}
	p := connector.Principal{Ref: ref(pid), Kind: "group", Name: name, Attributes: map[string]string{}}
	var info groupInfo
	var members []member
	err := c.s.get(c.ctx, "get group", c.s.url(url.Values{"$select": {"id,displayName,mail,visibility,groupTypes"}}, "groups", id), &info)
	if err == nil {
		p.Name, p.Email = info.Name, info.Mail
		if slices.Contains(info.Types, "DynamicMembership") {
			p.Attributes["membership"] = "dynamic"
		}
		members, err = all[member](c.ctx, c.s, "list group members", c.s.url(url.Values{"$top": {"999"}}, "groups", id, "members"))
	}
	switch {
	case err != nil:
		if _, _, err := refused(err); err != nil {
			return "", err
		}
		p.Attributes["members"] = connector.MembersUnknown
		c.gap("the members of a group could not be read")
	case info.Visibility == "HiddenMembership" && len(members) == 0:
		// Without Member.Read.Hidden the list of such a group is not to be
		// trusted to be empty.
		p.Attributes["members"] = connector.MembersUnknown
		c.gap("the members of a group with hidden membership are not shown")
	}
	if err := c.principal(p); err != nil {
		return "", err
	}
	for _, m := range members {
		var mid string
		var err error
		switch m.Type {
		case "#microsoft.graph.group":
			mid, err = c.group(m.ID, m.Name)
		case "#microsoft.graph.user":
			attrs := map[string]string{}
			if m.UserType == "Guest" {
				attrs["outside"] = "true"
			}
			mid = "m365:user:" + m.ID
			err = c.principal(connector.Principal{Ref: ref(mid), Kind: "user", Name: m.Name, Attributes: attrs})
		default:
			mid = "m365:member:" + m.ID
			err = c.principal(connector.Principal{Ref: ref(mid), Kind: "external", Name: m.Name, Attributes: map[string]string{"type": m.Type}})
		}
		if err != nil {
			return "", err
		}
		if err := c.membership(connector.Membership{Member: mid, Group: pid}); err != nil {
			return "", err
		}
	}
	return pid, nil
}

// unknown says that nobody knows who can read an object.
func (c *collector) unknown(resource, key, name string) error {
	id := "m365:unknown:" + key
	if err := c.principal(connector.Principal{Ref: ref(id), Kind: "group", Name: name, Attributes: map[string]string{"members": connector.MembersUnknown}}); err != nil {
		return err
	}
	return c.grant(connector.Grant{Resource: resource, Principal: id, Actions: []string{"list", "read"}, Native: "not known"})
}

func (c *collector) site(x siteEntry, scope connector.Scope) error {
	s := c.s
	p := s.sitePath(x.site)
	if !scope.MayContain(p) {
		return nil
	}
	name := "People with access to the site " + x.DisplayName
	if err := c.unknown(s.id("site", x.ID), "site:"+x.ID, name); err != nil {
		return err
	}
	if x.state != "" {
		c.gap("a site could not be read")
		return nil
	}
	drives, err := all[drive](c.ctx, s, "list drives", s.url(nil, "sites", x.ID, "drives"))
	if err != nil {
		if _, _, err := refused(err); err != nil {
			return err
		}
		c.gap("the libraries of a site could not be listed")
	}
	for _, d := range drives {
		if err := c.drive(d.ID, x.ID, p+"/"+label(d.Name), scope); err != nil {
			return err
		}
	}
	if !s.set.lists {
		return nil
	}
	lists, err := all[list](c.ctx, s, "list lists", s.url(url.Values{"$select": {"id,displayName,list"}}, "sites", x.ID, "lists"))
	if err != nil {
		if _, _, err := refused(err); err != nil {
			return err
		}
		c.gap("the lists of a site could not be listed")
	}
	for _, l := range lists {
		if ok, _ := scope.Match(p + "/lists/" + label(l.DisplayName)); ok && !l.List.Hidden && l.List.Template != "documentLibrary" {
			// Graph v1.0 has no permissions of lists.
			if err := c.unknown(s.id("list", x.ID, l.ID), "site:"+x.ID, name); err != nil {
				return err
			}
		}
	}
	return nil
}

type node struct {
	id, parent, path string
	folder, root     bool
}

// held is what a folder passes on: its permissions by signature, and the item
// that holds each.
type held map[string]node

func (h held) same(perms []permission) bool {
	if len(h) != len(perms) {
		return false
	}
	for i := range perms {
		if _, ok := h[perms[i].signature()]; !ok {
			return false
		}
	}
	return true
}

// drive reads the permissions of every item of a drive.
//
// SharePoint does not return inheritedFrom. An item whose permissions are
// those of its folder in every way is taken to inherit them: its grants point
// at the folder's groups, and a removal there ends them here too. An item that
// differs has permissions of its own. A permission that such an item shares
// with its folder is shown with its origin and is not offered for removal
// there: whether the item follows the folder cannot be read.
func (c *collector) drive(driveID, siteID, root string, scope connector.Scope) error {
	s := c.s
	if !scope.MayContain(root) {
		return nil
	}
	tree := newTree(s, driveID, siteID, root)
	nodes := map[string]node{}
	address := s.url(url.Values{"$select": {"id,name,folder,root,deleted,parentReference"}}, "drives", driveID, "root", "delta")
	for pages := 0; ; pages++ {
		if pages > maxPages {
			return errors.New("microsoft365 delta: too many pages")
		}
		var pg page[driveItem]
		if err := s.call(c.ctx, "delta", request{method: http.MethodGet, url: address}, &pg); err != nil {
			if _, _, err := refused(err); err != nil {
				return err
			}
			c.gap("a drive could not be read")
			return c.unknown(s.id("drive", siteID, driveID), "drive:"+driveID, "Readers of a drive that could not be read")
		}
		items, err := tree.order(c.ctx, pg.Value)
		if err != nil {
			return err
		}
		for _, it := range items {
			if it.item.Deleted != nil {
				delete(nodes, it.item.ID)
				continue
			}
			n := node{id: it.item.ID, path: it.path, folder: it.item.Folder != nil, root: it.item.Root != nil}
			if it.item.Parent != nil {
				n.parent = it.item.Parent.ID
			}
			nodes[n.id] = n
			if len(nodes) > s.set.maxItems {
				return fmt.Errorf("microsoft365: a drive holds more than max_items_per_drive (%d) items", s.set.maxItems)
			}
		}
		if pg.Next == "" {
			break
		}
		if address, err = s.link(pg.Next); err != nil {
			return err
		}
	}
	children := map[string][]node{}
	var queue []node
	for _, id := range slices.Sorted(maps.Keys(nodes)) {
		n := nodes[id]
		if _, ok := nodes[n.parent]; ok && !n.root {
			children[n.parent] = append(children[n.parent], n)
		} else {
			queue = append(queue, n)
		}
	}
	passes := map[string]held{}
	for len(queue) > 0 {
		n := queue[0]
		queue = append(queue[1:], children[n.id]...)
		object := s.id("item", siteID, driveID, n.id)
		if n.root {
			object = s.id("drive", siteID, driveID)
		}
		// The same choice as the listing makes, so that no grant names an
		// object that is not in the inventory.
		if ok, _ := scope.Match(n.path); !ok && !n.root && (!n.folder || !scope.MayContain(n.path)) {
			continue
		}
		if c.permReads >= s.set.maxPerm {
			c.gap("max_permission_reads was reached before all items were read")
			if err := c.unknown(object, "unread", "Readers that were not read"); err != nil {
				return err
			}
			continue
		}
		c.permReads++
		perms, err := all[permission](c.ctx, s, "list permissions", s.url(nil, "drives", driveID, "items", n.id, "permissions"))
		if errors.Is(err, connector.ErrNotFound) {
			continue // deleted while the read ran
		}
		if err != nil {
			if _, _, err := refused(err); err != nil {
				return err
			}
		}
		if err != nil || len(perms) == 0 {
			// Every item has at least the permissions of its site.
			c.gap("the permissions of an item could not be read")
			if err := c.unknown(object, "item", "Readers that could not be read"); err != nil {
				return err
			}
			continue
		}
		up := passes[n.parent]
		if n.root {
			up = nil
		}
		inherits := up.same(perms)
		mine := held{}
		for i := range perms {
			perm := &perms[i]
			sig := perm.signature()
			holder := n
			origin, shared := up[sig]
			if inherits {
				holder = origin
			}
			if in := perm.Inherited; in != nil && in.ID != "" && in.ID != n.id {
				// Where the provider does say, it is believed.
				origin, shared = node{id: in.ID, path: "a folder above"}, true
				holder = origin
			}
			mine[sig] = holder
			// Two grants that are the same cannot be told apart, so neither is
			// offered for removal.
			twins := 0
			for j := range perms {
				if newChangeRef(driveID, n.id, perm).names(&perms[j]) {
					twins++
				}
			}
			if err := c.permission(perm, driveID, siteID, holder, object, origin, shared, twins > 1); err != nil {
				return err
			}
		}
		if n.folder || n.root {
			passes[n.id] = mine
		}
	}
	return nil
}

// permission emits one permission of an item: the group and holders of the
// place that holds it once, and the grant of the item. origin is the folder
// above that has the same permission, when shared.
func (c *collector) permission(perm *permission, driveID, siteID string, holder node, object string, origin node, shared, twin bool) error {
	who, existing := perm.grantees(siteID)
	if existing {
		return nil // a link to what people can reach anyway
	}
	key := driveID + ":" + holder.id + ":" + perm.ID
	group, holders := "m365:perm:"+key, "m365:holders:"+key
	if !c.seen[group] {
		name := capital(perm.describe())
		attrs := map[string]string{"permission": "grant"}
		if perm.Link != nil {
			attrs = map[string]string{"permission": "link", "link_type": perm.Link.Type, "link_scope": perm.Link.Scope,
				"password": fmt.Sprint(perm.HasPassword), "download_blocked": fmt.Sprint(perm.Link.PreventsDownload)}
		}
		if err := c.principal(connector.Principal{Ref: ref(group), Kind: "group", Name: name + " on " + holder.path, Attributes: attrs}); err != nil {
			return err
		}
		if err := c.principal(connector.Principal{Ref: ref(holders), Kind: "group", Name: "Holders of the " + perm.describe() + " on " + holder.path}); err != nil {
			return err
		}
		for _, g := range who {
			id, err := c.person(g)
			if err != nil {
				return err
			}
			m := connector.Membership{Member: id, Group: holders}
			if g.kind == "invite" {
				m.Condition = "has to accept the invitation"
			}
			if err := c.membership(m); err != nil {
				return err
			}
		}
		m := connector.Membership{Member: holders, Group: group, ExpiresAt: perm.expires()}
		var conditions []string
		if perm.HasPassword {
			conditions = append(conditions, "needs the password of the link")
		}
		if perm.Link != nil && perm.Link.Scope == "organization" {
			conditions = append(conditions, "needs to have the link")
		}
		m.Condition = strings.Join(conditions, "; ")
		if !holder.root && (!shared || origin.id == holder.id) && !twin && perm.removable() == "" {
			b, err := json.Marshal(newChangeRef(driveID, holder.id, perm))
			if err != nil {
				return err
			}
			m.ChangeRef = string(b)
		}
		if err := c.membership(m); err != nil {
			return err
		}
	}
	g := connector.Grant{Resource: object, Principal: group, Actions: actions(perm.Roles), Native: perm.describe(), ExpiresAt: perm.expires(),
		Attributes: map[string]string{"permission_id": perm.ID}}
	if shared {
		if origin.root {
			g.Inherited = c.s.id("drive", siteID, driveID)
		} else {
			g.Inherited = c.s.id("item", siteID, driveID, origin.id)
		}
	}
	return c.grant(g)
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

type conversationMember struct {
	UserID   string   `json:"userId"`
	Name     string   `json:"displayName"`
	Email    string   `json:"email"`
	TenantID string   `json:"tenantId"`
	Roles    []string `json:"roles"`
}

// teams emits who is in each team and channel. A standard channel has the
// members of its team; private and shared channels have their own.
func (c *collector) teams(scope connector.Scope) error {
	s := c.s
	teams, err := s.teamList(c.ctx)
	if err != nil {
		return err
	}
	tree := map[string]string{"scope": "tree"}
	done := map[string]bool{}
	for _, t := range teams {
		p := "teams/" + label(t.Name)
		if !scope.MayContain(p) {
			continue
		}
		group, err := c.group(t.ID, t.Name)
		if err != nil {
			return err
		}
		if err := c.grant(connector.Grant{Resource: s.id("team", t.ID), Principal: group, Actions: []string{"list", "read", "write"}, Native: "team member"}); err != nil {
			return err
		}
		channels, err := all[channel](c.ctx, s, "list channels", s.url(nil, "teams", t.ID, "allChannels"))
		if err != nil {
			if _, _, err := refused(err); err != nil {
				return err
			}
			c.gap("the channels of a team could not be listed")
		}
		for _, ch := range channels {
			if !scope.MayContain(p + "/" + label(ch.Name)) {
				continue
			}
			object := s.id("channel", t.ID, ch.ID)
			who := group
			if ch.Type != "standard" {
				who = "m365:channel:" + ch.ID
				if !done[who] {
					done[who] = true
					if err := c.channelMembers(t, ch, who); err != nil {
						return err
					}
				}
			}
			if err := c.grant(connector.Grant{Resource: object, Principal: who, Actions: []string{"list", "read", "write"}, Native: ch.Type + " channel member", Attributes: tree}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *collector) channelMembers(t team, ch channel, group string) error {
	members, err := all[conversationMember](c.ctx, c.s, "list channel members", c.s.url(nil, "teams", t.ID, "channels", ch.ID, "allMembers"))
	p := connector.Principal{Ref: ref(group), Kind: "group", Name: "Members of the " + ch.Type + " channel " + ch.Name, Attributes: map[string]string{}}
	if err != nil {
		if _, _, err := refused(err); err != nil {
			return err
		}
		p.Attributes["members"] = connector.MembersUnknown
		c.gap("the members of a channel could not be read")
	}
	if err := c.principal(p); err != nil {
		return err
	}
	for _, m := range members {
		if m.UserID == "" {
			continue
		}
		attrs := map[string]string{}
		if m.TenantID != "" && !strings.EqualFold(m.TenantID, c.s.set.tenant) || slices.Contains(m.Roles, "guest") {
			attrs["outside"] = "true"
		}
		id := "m365:user:" + m.UserID
		if err := c.principal(connector.Principal{Ref: ref(id), Kind: "user", Name: m.Name, Email: m.Email, Attributes: attrs}); err != nil {
			return err
		}
		if err := c.membership(connector.Membership{Member: id, Group: group}); err != nil {
			return err
		}
	}
	return nil
}

// mailboxes grants each mailbox to its owner. Delegation is not in Graph.
func (c *collector) mailboxes(scope connector.Scope) error {
	people, err := c.s.people(c.ctx)
	if err != nil {
		return err
	}
	for _, u := range people {
		if !scope.MayContain("mail/" + label(u.UPN)) {
			continue
		}
		err := c.s.get(c.ctx, "list mail folders", c.s.url(url.Values{"$top": {"1"}}, "users", u.ID, "mailFolders"), nil)
		if errors.Is(err, connector.ErrNotFound) {
			continue // no mailbox
		}
		if err != nil {
			if _, _, err := refused(err); err != nil {
				return err
			}
		}
		id := "m365:user:" + u.ID
		if err := c.principal(connector.Principal{Ref: ref(id), Kind: "user", Name: u.Name, Email: u.Mail, Enabled: u.Enabled}); err != nil {
			return err
		}
		if err := c.grant(connector.Grant{Resource: c.s.id("mailbox", u.ID), Principal: id, Actions: []string{"delete", "list", "read", "write"}, Native: "mailbox owner",
			Attributes: map[string]string{"scope": "tree"}}); err != nil {
			return err
		}
	}
	return nil
}
