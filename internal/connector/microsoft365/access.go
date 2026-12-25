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
	"github.com/ctlplne/datactl/internal/crypto"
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
	dir        *directory
	broken     []string          // what broke off for the whole tenant
	webs       map[string]string // site ID to the web address of the site
	permReads  int
	groupCount int
}

// closed reports an object whose permissions could not be read. What was known
// about it and about everything inside it stays.
func (c *collector) closed(object, why string) error {
	return c.emit(connector.AccessFact{Gap: &connector.Gap{Object: object, Reason: why}})
}

// unlisted reports a group whose members could not be read. The group has been
// emitted before.
func (c *collector) unlisted(group, why string) error {
	return c.emit(connector.AccessFact{Gap: &connector.Gap{Group: group, Reason: why}})
}

// directory is what the tenant says about people: every user and the three
// audiences. A read of everything reports all of them, a read of single objects
// only those that something names, with the same attributes.
type directory struct {
	principals map[string]connector.Principal // by principal ID
	byUPN      map[string]string              // lower-case user principal name to principal ID
	members    map[string]bool                // lower-case mail addresses of members, not guests
	listed     bool                           // false when the users could not be read
}

func (s *session) directory(ctx context.Context) (*directory, error) {
	d := &directory{principals: map[string]connector.Principal{}, byUPN: map[string]string{}, members: map[string]bool{}, listed: true}
	for _, p := range []connector.Principal{
		{Ref: ref(whoAnonymous), Kind: "anonymous", Name: "Anyone with the link", Attributes: map[string]string{"outside": "true"}},
		{Ref: ref(whoOrganization), Kind: "everyone", Name: "Everyone in the organisation, guests included"},
		{Ref: ref(whoInternal), Kind: "everyone", Name: "Everyone except external users", Attributes: map[string]string{"excludes_outside": "true"}},
	} {
		d.principals[p.Ref.ID] = p
	}
	_, err := each(ctx, s, "list users", s.url(url.Values{"$select": {userSelect}, "$top": {"999"}}, "users"), nil, func(u user) error {
		attrs := map[string]string{"upn": u.UPN}
		if u.Type == "Guest" {
			attrs["outside"] = "true"
		} else {
			for _, m := range []string{u.Mail, u.UPN} {
				d.members[strings.ToLower(m)] = true
			}
		}
		id := "m365:user:" + u.ID
		d.byUPN[strings.ToLower(u.UPN)] = id
		d.principals[id] = connector.Principal{Ref: ref(id), Kind: "user", Name: u.Name, Email: u.Mail, Enabled: u.Enabled, Attributes: attrs}
		if len(d.principals) > 1_000_000 {
			return errors.New("microsoft365: the directory has more users than this connector holds")
		}
		return nil
	})
	if err != nil {
		if _, _, err := refused(err); err != nil {
			return nil, err
		}
		d.listed = false
	}
	return d, nil
}

// known emits a principal of the directory when it is one.
func (c *collector) known(id string) (bool, error) {
	p, ok := c.dir.principals[id]
	if !ok {
		return false, nil
	}
	return true, c.principal(p)
}

// ReadAccess emits who can reach drives, files, sites, lists, channels and
// mailboxes, and why. What one container or group does not let it read is
// reported as a gap; only what broke off for the whole tenant makes the read
// incomplete.
//
// Every permission is one group, with its holders in a second group that is its
// only member. The one membership between the two is what a change removes, so
// that the plan shows everybody who loses access through it, on the item and on
// everything that inherits from it.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	c, err := s.collector(ctx, emit)
	if err != nil {
		return err
	}
	if !c.dir.listed {
		c.broken = append(c.broken, "the users of the directory could not be listed, so guests are not told from members")
	}
	for _, id := range slices.Sorted(maps.Keys(c.dir.principals)) {
		if err := c.principal(c.dir.principals[id]); err != nil {
			return err
		}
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
		if err := c.oneDrives(scope); err != nil {
			return err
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
	if len(c.broken) > 0 {
		return fmt.Errorf("%w: %s", connector.ErrIncomplete, strings.Join(c.broken, "; "))
	}
	return nil
}

func (s *session) collector(ctx context.Context, emit func(connector.AccessFact) error) (*collector, error) {
	d, err := s.cachedDirectory(ctx)
	if err != nil {
		return nil, err
	}
	return &collector{s: s, ctx: ctx, emit: emit, seen: map[string]bool{}, dir: d, webs: map[string]string{}}, nil
}

// cachedDirectory reads the people once per session: a scan of changes asks
// about objects in many small parts.
func (s *session) cachedDirectory(ctx context.Context) (*directory, error) {
	if s.people0 != nil {
		return s.people0, nil
	}
	d, err := s.directory(ctx)
	if err == nil {
		s.people0 = d
	}
	return d, err
}

func (c *collector) oneDrives(scope connector.Scope) error {
	s := c.s
	people, err := s.people(c.ctx)
	if err != nil {
		return err
	}
	for _, u := range people {
		p := "onedrive/" + label(u.UPN)
		if !scope.MayContain(p) {
			continue
		}
		drives, err := all[drive](c.ctx, s, "list drives", s.url(nil, "users", u.ID, "drives"))
		if errors.Is(err, connector.ErrNotFound) {
			continue
		}
		if err != nil {
			if _, _, err := refused(err); err != nil {
				return err
			}
			if err := c.closed(s.id("onedrive", u.ID), "the drives of the user could not be listed"); err != nil {
				return err
			}
			continue
		}
		for _, d := range drives {
			if err := c.drive(d.ID, "user-"+u.ID, p+"/"+label(d.Name), scope); err != nil {
				return err
			}
		}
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

// person returns the principal of a grantee, emitting it and, for a group,
// everybody in it.
func (c *collector) person(g grantee) (string, error) {
	switch g.kind {
	case "anonymous", "organization", "internal":
		id := "m365:" + g.kind
		_, err := c.known(id)
		return id, err
	case "user":
		id := "m365:user:" + g.id
		if ok, err := c.known(id); ok {
			return id, err
		}
		return id, c.principal(connector.Principal{Ref: ref(id), Kind: "user", Name: g.name, Attributes: map[string]string{"directory": "unknown"}})
	case "group":
		return c.group(g.id, g.name)
	case "application":
		id := "m365:application:" + g.id
		return id, c.principal(connector.Principal{Ref: ref(id), Kind: "application", Name: g.name})
	case "invite":
		id := "m365:invite:" + g.id
		attrs := map[string]string{"invitation": "pending"}
		if !c.dir.members[g.id] {
			attrs["outside"] = "true"
		}
		return id, c.principal(connector.Principal{Ref: ref(id), Kind: "external", Name: g.name, Email: g.id, Attributes: attrs})
	case "sitegroup":
		return c.siteGroup(g)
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
	why := ""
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
		why = "the members of the group could not be read"
	case info.Visibility == "HiddenMembership" && len(members) == 0:
		// Without Member.Read.Hidden the list of such a group is not to be
		// trusted to be empty.
		why = "the group has hidden membership"
	}
	if why != "" {
		p.Attributes["members"] = connector.MembersUnknown
	}
	if err := c.principal(p); err != nil {
		return "", err
	}
	if why != "" {
		if err := c.unlisted(pid, why); err != nil {
			return "", err
		}
	}
	for _, m := range members {
		var mid string
		var err error
		switch m.Type {
		case "#microsoft.graph.group":
			mid, err = c.group(m.ID, m.Name)
		case "#microsoft.graph.user":
			mid = "m365:user:" + m.ID
			if ok, kerr := c.known(mid); ok {
				err = kerr
				break
			}
			attrs := map[string]string{}
			if m.UserType == "Guest" {
				attrs["outside"] = "true"
			}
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
	object := s.id("site", x.key)
	name := "People with access to the site " + x.DisplayName
	if err := c.unknown(object, "site:"+x.key, name); err != nil {
		return err
	}
	if x.state != "" {
		return c.closed(object, "the site could not be read")
	}
	c.webs[x.ID] = x.WebURL
	if s.set.siteGroups {
		if err := c.admins(x, object); err != nil {
			return err
		}
	}
	why := ""
	drives, err := all[drive](c.ctx, s, "list drives", s.url(nil, "sites", x.ID, "drives"))
	if err != nil {
		if _, _, err := refused(err); err != nil {
			return err
		}
		why = "the libraries of the site could not be listed"
	}
	for _, d := range drives {
		if err := c.drive(d.ID, x.ID, p+"/"+label(d.Name), scope); err != nil {
			return err
		}
	}
	if s.set.lists {
		lists, err := all[list](c.ctx, s, "list lists", s.url(url.Values{"$select": {"id,displayName,list"}}, "sites", x.ID, "lists"))
		if err != nil {
			if _, _, err := refused(err); err != nil {
				return err
			}
			why = "the lists of the site could not be listed"
		}
		for _, l := range lists {
			if ok, _ := scope.Match(p + "/lists/" + label(l.DisplayName)); ok && !l.List.Hidden && l.List.Template != "documentLibrary" {
				// Graph v1.0 has no permissions of lists.
				if err := c.unknown(s.id("list", x.ID, l.ID), "site:"+x.key, name); err != nil {
					return err
				}
			}
		}
	}
	if why != "" {
		return c.closed(object, why)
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
			object := s.id("drive", siteID, driveID)
			if err := c.closed(object, "the drive could not be read"); err != nil {
				return err
			}
			return c.unknown(object, "drive:"+driveID, "Readers of a drive that could not be read")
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
			if err := c.closed(object, "max_permission_reads was reached before the item was read"); err != nil {
				return err
			}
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
		// Every item has at least the permissions of its site.
		if err != nil || len(perms) == 0 {
			if err := c.unreadable(object); err != nil {
				return err
			}
			continue
		}
		up := passes[n.parent]
		if n.root {
			up = nil
		}
		mine, err := c.node(driveID, siteID, n, up, perms, object)
		if err != nil {
			return err
		}
		if n.folder || n.root {
			passes[n.id] = mine
		}
	}
	return nil
}

func (c *collector) unreadable(object string) error {
	if err := c.closed(object, "the permissions of the item could not be read"); err != nil {
		return err
	}
	return c.unknown(object, "item", "Readers that could not be read")
}

// node works out which of an item's permissions are its own and which its
// folder's, and returns what it passes on. It emits them when object is not
// empty.
func (c *collector) node(driveID, siteID string, n node, up held, perms []permission, object string) (held, error) {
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
		if object == "" {
			continue
		}
		// Two grants that are the same cannot be told apart, so neither is
		// offered for removal.
		twins := 0
		for j := range perms {
			if newChangeRef(driveID, n.id, perm).names(&perms[j]) {
				twins++
			}
		}
		if err := c.permission(perm, driveID, siteID, holder, object, origin, shared, twins > 1); err != nil {
			return nil, err
		}
	}
	return mine, nil
}

// permission emits one permission of an item: the group and holders of the
// place that holds it once, and the grant of the item. origin is the folder
// above that has the same permission, when shared.
func (c *collector) permission(perm *permission, driveID, siteID string, holder node, object string, origin node, shared, twin bool) error {
	who, existing := perm.grantees(siteID)
	if existing {
		return nil // a link to what people can reach anyway
	}
	// A permission whose holders change is another group, so that a read of the
	// objects alone ends what the earlier holders had through it.
	keys := make([]string, len(who))
	for i := range who {
		keys[i] = who[i].key()
	}
	key := driveID + ":" + holder.id + ":" + perm.ID + ":" + strings.TrimPrefix(crypto.Digest([]byte(strings.Join(keys, "\x00"))), "sha256:")[:16]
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
			if err := c.closed(s.id("team", t.ID), "the channels of the team could not be listed"); err != nil {
				return err
			}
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
		return c.unlisted(group, "the members of the channel could not be read")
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
		ok, err := c.known(id)
		if err != nil {
			return err
		}
		if !ok {
			if err := c.principal(connector.Principal{Ref: ref(id), Kind: "user", Name: m.Name, Email: m.Email, Attributes: attrs}); err != nil {
				return err
			}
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
			if err := c.closed(c.s.id("mailbox", u.ID), "the mailbox could not be read"); err != nil {
				return err
			}
		}
		id := "m365:user:" + u.ID
		if ok, err := c.known(id); err != nil {
			return err
		} else if !ok {
			if err := c.principal(connector.Principal{Ref: ref(id), Kind: "user", Name: u.Name, Email: u.Mail, Enabled: u.Enabled}); err != nil {
				return err
			}
		}
		if err := c.grant(connector.Grant{Resource: c.s.id("mailbox", u.ID), Principal: id, Actions: []string{"delete", "list", "read", "write"}, Native: "mailbox owner",
			Attributes: map[string]string{"scope": "tree"}}); err != nil {
			return err
		}
	}
	return nil
}
