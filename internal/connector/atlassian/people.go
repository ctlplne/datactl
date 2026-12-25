package atlassian

import (
	"context"
	"errors"
	"net/url"

	"github.com/ctlplne/datactl/internal/connector"
)

func userID(v string) string  { return "atl:user:" + v }
func groupID(v string) string { return "atl:group:" + v }

const (
	anonymous = "atl:anonymous"
	licensed  = "atl:signed-in"
)

type member struct {
	ID     string `json:"accountId"`
	Type   string `json:"accountType"`
	Name   string `json:"displayName"`
	PName  string `json:"publicName"`
	Email  string `json:"email"`
	Email2 string `json:"emailAddress"`
	Active *bool  `json:"active"`
}

func (m member) principal() connector.Principal {
	p := connector.Principal{Ref: connector.Ref{ID: userID(m.ID)}, Kind: "user", Name: m.Name, Email: m.Email, Enabled: m.Active, Attributes: map[string]string{}}
	if p.Name == "" {
		p.Name = m.PName
	}
	if p.Name == "" {
		p.Name = m.ID
	}
	if p.Email == "" {
		p.Email = m.Email2
	}
	switch m.Type {
	case "app":
		p.Kind = "application"
	case "customer":
		p.Kind, p.Attributes["outside"] = "external", "true"
	}
	return p
}

// facts collects the permission statements of one read, each identity once.
type facts struct {
	emit    func(connector.AccessFact) error
	account string
	seen    map[string]bool
}

func (f *facts) principal(p connector.Principal) error {
	if f.seen[p.Ref.ID] {
		return nil
	}
	f.seen[p.Ref.ID] = true
	p.Ref.Account = f.account
	return f.emit(connector.AccessFact{Principal: &p})
}

func (f *facts) membership(m connector.Membership) error {
	key := "m|" + m.Member + "|" + m.Group
	if f.seen[key] {
		return nil
	}
	f.seen[key] = true
	m.Inherits = true
	return f.emit(connector.AccessFact{Membership: &m})
}

func (f *facts) grant(resource, principal, native string, actions []string, tree bool, ref string) error {
	key := "g|" + resource + "|" + principal + "|" + native + "|" + ref
	if f.seen[key] {
		return nil
	}
	f.seen[key] = true
	g := connector.Grant{Resource: resource, Principal: principal, Actions: actions, Effect: "allow", Native: native, ChangeRef: ref}
	if tree {
		g.Attributes = map[string]string{"scope": "tree"}
	}
	return f.emit(connector.AccessFact{Grant: &g})
}

func (f *facts) gap(object, group, reason string) error {
	return f.emit(connector.AccessFact{Gap: &connector.Gap{Object: object, Group: group, Reason: reason}})
}

// person emits a user that something names and nothing else described yet.
func (f *facts) person(accountID string) (string, error) {
	return userID(accountID), f.principal(member{ID: accountID}.principal())
}

// unknown emits a group of people that datactl cannot list.
func (f *facts) unknown(id, name string) (string, error) {
	return id, f.principal(connector.Principal{Ref: connector.Ref{ID: id}, Kind: "group", Name: name,
		Attributes: map[string]string{"members": connector.MembersUnknown}})
}

func (f *facts) anyone() (string, error) {
	return anonymous, f.principal(connector.Principal{Ref: connector.Ref{ID: anonymous}, Kind: "anonymous", Name: "Anyone without signing in", Attributes: map[string]string{"outside": "true"}})
}

// group emits a group with its members. A group whose members cannot be listed
// is shown as unknown and is a gap.
func (b *base) group(ctx context.Context, f *facts, id, name string) (string, error) {
	gid := groupID(id)
	if f.seen[gid] {
		return gid, nil
	}
	var list []member
	add := func(m member) error {
		if len(list) >= maxItems {
			return errors.New("atlassian: a group has more members than this connector holds")
		}
		list = append(list, m)
		return nil
	}
	var err error
	if b.cl.product == Confluence {
		err = numbered(ctx, b.cl, "/wiki/rest/api/group/"+url.PathEscape(id)+"/membersByGroupId", nil, "start", "limit", "results", add)
	} else {
		err = numbered(ctx, b.cl, "/rest/api/3/group/member", url.Values{"groupId": {id}, "includeInactiveUsers": {"true"}}, "startAt", "maxResults", "values", add)
	}
	p := connector.Principal{Ref: connector.Ref{ID: gid}, Kind: "group", Name: name, Attributes: map[string]string{}}
	unread := errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound)
	if err != nil && !unread {
		return "", err
	}
	if unread {
		p.Attributes["members"] = connector.MembersUnknown
	}
	if err := f.principal(p); err != nil {
		return "", err
	}
	if unread {
		return gid, f.gap("", gid, "the members of the group could not be listed")
	}
	for _, m := range list {
		if m.ID == "" {
			return "", errShape
		}
		if err := f.principal(m.principal()); err != nil {
			return "", err
		}
		if err := f.membership(connector.Membership{Member: userID(m.ID), Group: gid}); err != nil {
			return "", err
		}
	}
	return gid, nil
}
