package googleworkspace

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// roleActions maps Drive roles to normalised actions.
var roleActions = map[string][]string{
	"owner":         {"admin", "delete", "list", "read", "share", "write"},
	"organizer":     {"admin", "delete", "list", "read", "share", "write"},
	"fileOrganizer": {"delete", "list", "read", "share", "write"},
	"writer":        {"list", "read", "share", "write"},
	"commenter":     {"list", "read"},
	"reader":        {"list", "read"},
}

const audienceDomain = ".audience.googledomains.com"

// changeRef names one permission for the change contract.
type changeRef struct {
	V       int    `json:"v"`
	Op      string `json:"op"` // remove or expire
	File    string `json:"file"`
	Perm    string `json:"perm"`
	Subject string `json:"subject"`         // the person in scope to act as
	Drive   bool   `json:"drive,omitempty"` // membership of a shared drive: the administrator acts
	Until   string `json:"until,omitempty"` // for expire
}

func (r changeRef) String() string {
	b, _ := json.Marshal(r)
	return string(b)
}

type directory struct {
	users   *people
	groups  map[string]dirGroup
	domains map[string]bool
}

func (d *directory) ours(email string) bool {
	_, dom, _ := strings.Cut(email, "@")
	return d.domains[dom]
}

type accessEmitter struct {
	s    *session
	emit func(connector.AccessFact) error
	seen map[string]bool
	dir  *directory
}

// closed reports an object whose permissions could not be read; what was known
// about it and about everything inside it stays.
func (a *accessEmitter) closed(object, why string) error {
	return a.emit(connector.AccessFact{Gap: &connector.Gap{Object: object, Reason: why}})
}

func (a *accessEmitter) principal(p connector.Principal) error {
	if a.seen[p.Ref.ID] {
		return nil
	}
	a.seen[p.Ref.ID] = true
	p.Ref.Path = p.Name
	return a.emit(connector.AccessFact{Principal: &p})
}

func (a *accessEmitter) member(member, group string) error {
	return a.emit(connector.AccessFact{Membership: &connector.Membership{Member: member, Group: group, Inherits: true}})
}

func userID(email string) string    { return "gws:user:" + email }
func groupID(email string) string   { return "gws:group:" + email }
func domainID(domain string) string { return "gws:domain:" + domain }

func unknownGroup(id, name string, outside bool, extra map[string]string) connector.Principal {
	attrs := map[string]string{"members": connector.MembersUnknown}
	for k, v := range extra {
		attrs[k] = v
	}
	if outside {
		attrs["outside"] = "true"
	}
	return connector.Principal{Ref: connector.Ref{ID: id}, Kind: "group", Name: name, Attributes: attrs}
}

var errGrantee = errors.New("googleworkspace: a permission of an unknown type")

// grantee turns the grantee of a permission into a principal that has been
// reported, with what stands behind it, and returns its ID.
func (a *accessEmitter) grantee(ctx context.Context, p permission) (string, error) {
	email := strings.ToLower(p.EmailAddress)
	switch p.Type {
	case "user":
		return userID(email), a.user(email, p.Deleted)
	case "group":
		return groupID(email), a.group(ctx, email)
	case "domain":
		d := strings.ToLower(p.Domain)
		if aud, ok := strings.CutSuffix(d, audienceDomain); ok {
			id := "gws:audience:" + aud
			return id, a.principal(unknownGroup(id, "Target audience "+aud, false, map[string]string{"target_audience": aud}))
		}
		return domainID(d), a.domain(d)
	case "anyone":
		id, name := "gws:anyone:link", "Anyone who has the link"
		if p.AllowFileDiscovery {
			id, name = "gws:anyone:discoverable", "Anyone, who can also find it by searching"
		}
		return id, a.principal(connector.Principal{Ref: connector.Ref{ID: id}, Kind: "anonymous", Name: name, Attributes: map[string]string{"outside": "true"}})
	}
	return "", fmt.Errorf("%w %q", errGrantee, p.Type)
}

// user reports a person once: what the directory says, or only the address.
func (a *accessEmitter) user(email string, deleted bool) error {
	id := userID(email)
	if a.seen[id] {
		return nil
	}
	pr := connector.Principal{Ref: connector.Ref{ID: id}, Kind: "user", Name: email, Email: email, Attributes: map[string]string{"login": email}}
	u, listed := a.dir.users.byEmail[email]
	switch {
	case listed:
		enabled := !u.Suspended && !u.Archived
		pr.Enabled = &enabled
		pr.Attributes = map[string]string{"login": email, "directory_id": u.ID, "full_name": u.Name.FullName, "org_unit": u.OrgUnitPath, "admin": strconv.FormatBool(u.IsAdmin)}
	case !a.dir.ours(email):
		pr.Kind = "external"
		pr.Attributes["outside"] = "true"
	}
	if deleted {
		off := false
		pr.Enabled = &off
	}
	if err := a.principal(pr); err != nil {
		return err
	}
	if _, dom, ok := strings.Cut(email, "@"); ok && listed && a.dir.domains[dom] {
		if err := a.domainPrincipal(dom); err != nil {
			return err
		}
		return a.member(id, domainID(dom))
	}
	return nil
}

func (a *accessEmitter) domainPrincipal(d string) error {
	return a.principal(connector.Principal{Ref: connector.Ref{ID: domainID(d)}, Kind: "group", Name: "Everyone at " + d, Attributes: map[string]string{"domain": d}})
}

// domain reports a domain: one of the customer with its users, any other as a
// group of unknown people outside.
func (a *accessEmitter) domain(d string) error {
	if !a.dir.domains[d] {
		return a.principal(unknownGroup(domainID(d), "Everyone at "+d, true, map[string]string{"domain": d}))
	}
	if err := a.domainPrincipal(d); err != nil {
		return err
	}
	for _, u := range a.dir.users.users {
		if strings.HasSuffix(u.PrimaryEmail, "@"+d) {
			if err := a.user(u.PrimaryEmail, false); err != nil {
				return err
			}
		}
	}
	return nil
}

// group reports a group once, with its members and the groups among them. A
// group that the directory does not have, or whose members cannot be read, is
// somebody who reads with unknown members.
func (a *accessEmitter) group(ctx context.Context, email string) error {
	id := groupID(email)
	if a.seen[id] {
		return nil
	}
	g, ours := a.dir.groups[email]
	if !ours {
		return a.principal(unknownGroup(id, email, !a.dir.ours(email), map[string]string{"login": email}))
	}
	pr := connector.Principal{Ref: connector.Ref{ID: id}, Kind: "group", Name: email, Email: email, Attributes: map[string]string{"login": email, "directory_id": g.ID}}
	members, err := a.s.groupMembers(ctx, email)
	unread := false
	switch {
	case errors.Is(err, connector.ErrDenied), errors.Is(err, connector.ErrNotFound), errors.Is(err, ErrDelegation):
		pr.Attributes["members"], unread = connector.MembersUnknown, true
	case err != nil:
		return err
	}
	if err := a.principal(pr); err != nil {
		return err
	}
	if unread {
		return a.emit(connector.AccessFact{Gap: &connector.Gap{Group: id, Reason: "the members of the group could not be read"}})
	}
	for _, m := range members {
		member := strings.ToLower(m.Email)
		switch {
		case m.Type == "CUSTOMER":
			if err := a.customer(); err != nil {
				return err
			}
			err = a.member("gws:customer:"+a.s.set.customer, id)
		case member == "":
			continue
		case m.Type == "GROUP":
			if err := a.group(ctx, member); err != nil {
				return err
			}
			err = a.member(groupID(member), id)
		default:
			if err := a.user(member, false); err != nil {
				return err
			}
			err = a.member(userID(member), id)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// customer is the group of every user of the customer.
func (a *accessEmitter) customer() error {
	id := "gws:customer:" + a.s.set.customer
	if a.seen[id] {
		return nil
	}
	if err := a.principal(connector.Principal{Ref: connector.Ref{ID: id}, Kind: "group", Name: "All users of the customer"}); err != nil {
		return err
	}
	for _, u := range a.dir.users.users {
		if err := a.user(u.PrimaryEmail, false); err != nil {
			return err
		}
		if err := a.member(userID(u.PrimaryEmail), id); err != nil {
			return err
		}
	}
	return nil
}

// grants reports the permissions of one item. They are what Google computed
// for that item, inherited ones included, so they apply to it alone.
func (a *accessEmitter) grants(ctx context.Context, resource, fileID, subject string, isDrive bool, perms []permission) error {
	for _, p := range perms {
		actions, known := roleActions[p.Role]
		cond := ""
		if !known {
			actions, cond = roleActions["organizer"], "unknown: role "+p.Role+" is not understood"
		}
		if p.View == "metadata" {
			actions = []string{"list"}
		}
		if p.PendingOwner {
			cond = strings.TrimSpace(cond + " pending owner")
		}
		who, err := a.grantee(ctx, p)
		if errors.Is(err, errGrantee) {
			if err := a.closed(resource, "a permission names a kind of holder that datactl does not know"); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		source := "drive_permission"
		if isDrive {
			source = "shared_drive_member"
		}
		attrs := map[string]string{"source": source, "role": p.Role, "permission_id": p.ID}
		if p.Type == "anyone" || p.Type == "domain" {
			attrs["link_only"] = strconv.FormatBool(!p.AllowFileDiscovery)
		}
		if from := p.inheritedFrom(); from != "" && !p.direct() {
			attrs["inherited_from"] = a.s.fileID(from)
		}
		g := connector.Grant{Resource: resource, Principal: who, Actions: slices.Clone(actions), Native: p.Role + " for " + p.Type, Effect: "allow", Condition: cond, Attributes: attrs}
		g.ExpiresAt = parseTime(p.ExpirationTime)
		// Only what is set on the item itself can be removed there. An owner
		// cannot be removed.
		if p.direct() && p.Role != "owner" && p.View == "" && !p.Deleted {
			g.ChangeRef = changeRef{V: 1, Op: "remove", File: fileID, Perm: p.ID, Subject: subject, Drive: isDrive}.String()
		}
		if err := a.emit(connector.AccessFact{Grant: &g}); err != nil {
			return err
		}
	}
	return nil
}

// directory reads the domains, users and groups of the customer, once per
// session. Members are read for the groups that are reported.
func (s *session) directory(ctx context.Context) (*directory, error) {
	s.mu.Lock()
	d := s.dir
	s.mu.Unlock()
	if d != nil {
		return d, nil
	}
	d = &directory{groups: map[string]dirGroup{}, domains: map[string]bool{}}
	var doms struct {
		Domains []dirDomain `json:"domains"`
	}
	if err := s.getJSON(ctx, "ListDomains", s.adminCall(apiBases.admin, "/admin/directory/v1/customer/"+url.PathEscape(s.set.customer)+"/domains", scopeDomains, nil), &doms); err != nil {
		return nil, err
	}
	for _, x := range doms.Domains {
		d.domains[strings.ToLower(x.Name)] = true
		for _, alias := range x.Aliases {
			d.domains[strings.ToLower(alias.Name)] = true
		}
	}
	var err error
	if d.users, err = s.directoryUsers(ctx); err != nil {
		return nil, err
	}
	q := url.Values{"customer": {s.set.customer}, "maxResults": {"200"}}
	err = pages(ctx, "ListGroups", q, func(q url.Values) (string, error) {
		var page struct {
			Groups []dirGroup `json:"groups"`
			Next   string     `json:"nextPageToken"`
		}
		if err := s.getJSON(ctx, "ListGroups", s.adminCall(apiBases.admin, "/admin/directory/v1/groups", scopeGroups, q), &page); err != nil {
			return "", err
		}
		for _, g := range page.Groups {
			d.groups[strings.ToLower(g.Email)] = g
		}
		return page.Next, nil
	})
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.dir = d
	s.mu.Unlock()
	return d, nil
}

func (s *session) emitter(ctx context.Context, emit func(connector.AccessFact) error) (*accessEmitter, error) {
	d, err := s.directory(ctx)
	if err != nil {
		return nil, err
	}
	return &accessEmitter{s: s, emit: emit, seen: map[string]bool{}, dir: d}, nil
}

// directoryFacts reports the whole directory, the way a directory connector
// does.
func (a *accessEmitter) directoryFacts(ctx context.Context) error {
	for _, d := range slices.Sorted(maps.Keys(a.dir.domains)) {
		if err := a.domain(d); err != nil {
			return err
		}
	}
	for _, u := range a.dir.users.users {
		if err := a.user(u.PrimaryEmail, false); err != nil {
			return err
		}
	}
	for _, g := range slices.Sorted(maps.Keys(a.dir.groups)) {
		if err := a.group(ctx, g); err != nil {
			return err
		}
	}
	return nil
}

func (a *accessEmitter) mailboxGrant(email string) error {
	if err := a.user(email, false); err != nil {
		return err
	}
	return a.emit(connector.AccessFact{Grant: &connector.Grant{Resource: a.s.mailboxID(email), Principal: userID(email), Actions: slices.Clone(roleActions["owner"]), Native: "mailbox owner", Effect: "allow",
		Attributes: map[string]string{"source": "mailbox_owner"}}})
}

// ReadObjectAccess reports every permission that is set on single items, so
// that one that is not reported has ended. A file's permissions are read as
// they apply to it, the inherited ones of a shared drive included, so they are
// reported again. The members of a shared drive are reported for the drive,
// and the owner for a mailbox. Messages, labels and the folder that stands for
// a My Drive have no permissions of their own. What cannot be read is a gap.
func (s *session) ReadObjectAccess(ctx context.Context, refs []connector.Ref, emit func(connector.AccessFact) error) error {
	if _, err := s.scopeUsersList(ctx); err != nil {
		return err
	}
	a, err := s.emitter(ctx, emit)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		parts := strings.Split(strings.TrimPrefix(ref.ID, s.id("")), "/")
		if len(parts) < 2 {
			continue
		}
		var perms []permission
		switch parts[0] {
		case "file":
			if perms, err = s.drivePermissions(ctx, parts[1], strings.ToLower(ref.Account), false); err == nil {
				err = a.grants(ctx, ref.ID, parts[1], strings.ToLower(ref.Account), false, perms)
			}
		case "drive":
			if perms, err = s.drivePermissions(ctx, parts[1], s.set.admin, true); err == nil {
				reader := strings.ToLower(ref.Account)
				if reader == "" {
					reader, err = s.reader(ctx, perms)
				}
				if err == nil {
					err = a.grants(ctx, ref.ID, parts[1], reader, true, perms)
				}
			}
		case "mail":
			if len(parts) == 2 {
				err = a.mailboxGrant(parts[1])
			} else {
				err = nil
			}
		default:
			err = nil
		}
		switch {
		case err == nil:
		case ctx.Err() != nil, errors.Is(err, ErrThrottled), errors.Is(err, ErrCredential):
			return err
		default:
			if err := a.closed(ref.ID, "the permissions of the item could not be read"); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReadAccess reports the directory and who can reach each shared drive, file
// and mailbox. An account, drive or file that does not let it read, such as a
// suspended account, is reported as a gap, and so is a group whose members
// cannot be listed.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	a, err := s.emitter(ctx, emit)
	if err != nil {
		return err
	}
	if err := a.directoryFacts(ctx); err != nil {
		return err
	}
	us, err := s.units(ctx, scope)
	if err != nil {
		return err
	}
	reads := 0
	for _, u := range us {
		root := s.root(u)
		if u.kind() == 'd' {
			if err := a.grants(ctx, root.Ref.ID, u.drive.ID, u.email, true, u.members); err != nil {
				return err
			}
		}
		if u.note != "" {
			if err := a.closed(root.Ref.ID, u.note); err != nil {
				return err
			}
			continue
		}
		if u.kind() == 'm' {
			if err := a.mailboxGrant(u.email); err != nil {
				return err
			}
			continue
		}
		q := s.listQuery(u, "id,name,permissions("+permissionFields+")", "")
		err := pages(ctx, "ListFiles", q, func(q url.Values) (string, error) {
			var page struct {
				Files []file `json:"files"`
				Next  string `json:"nextPageToken"`
			}
			if err := s.getJSON(ctx, "ListFiles", call{base: apiBases.drive, path: "/drive/v3/files", query: q, subject: u.email, scope: s.driveScope(), why: forPerson}, &page); err != nil {
				return "", err
			}
			for _, f := range page.Files {
				if ok, _ := scope.Match(u.path() + "/" + f.Name); !ok {
					continue
				}
				perms := f.Permissions
				if len(perms) == 0 { // shared drive items do not carry them in a listing
					if reads >= s.set.maxPerms {
						if err := a.closed(s.fileID(f.ID), "max_permission_reads was reached before the file was read"); err != nil {
							return "", err
						}
						continue
					}
					reads++
					var perr error
					if perms, perr = s.drivePermissions(ctx, f.ID, u.email, false); perr != nil {
						if errors.Is(perr, connector.ErrDenied) || errors.Is(perr, connector.ErrNotFound) {
							if err := a.closed(s.fileID(f.ID), "the permissions of the file could not be read"); err != nil {
								return "", err
							}
							continue
						}
						return "", perr
					}
				}
				if err := a.grants(ctx, s.fileID(f.ID), f.ID, u.email, false, perms); err != nil {
					return "", err
				}
			}
			return page.Next, nil
		})
		if err != nil {
			if _, _, ok := stateFor(err); ok && !errors.Is(err, ErrThrottled) {
				if err := a.closed(root.Ref.ID, "the files could not be listed"); err != nil {
					return err
				}
				continue
			}
			return err
		}
	}
	return nil
}
