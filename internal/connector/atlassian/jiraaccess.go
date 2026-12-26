package atlassian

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

type holder struct {
	Type      string `json:"type"`
	Parameter string `json:"parameter"`
	Value     string `json:"value"`
}

// id is what names the holder: value where there is one, else parameter.
func (h holder) id() string {
	if h.Value != "" {
		return h.Value
	}
	return h.Parameter
}

// reading holds what one access read asked for once.
type reading struct {
	s     *jira
	f     *facts
	apps  map[string][]appGroup
	level map[string][]holder
}

type appGroup struct {
	ID   string `json:"groupId"`
	Name string `json:"name"`
}

var browse = []string{"list", "read"}

const (
	viewRole      = "browse projects"
	levelPrefix   = "security level "
	commentPrefix = "comment visibility "
)

// applicationGroups lists the groups whose members have a product: "everyone
// who may use the product" means them.
func (r *reading) applicationGroups(ctx context.Context) (map[string][]appGroup, error) {
	if r.apps != nil {
		return r.apps, nil
	}
	var list []struct {
		Key    string      `json:"key"`
		Groups *[]appGroup `json:"groupDetails"`
	}
	if err := r.s.cl.get(ctx, "/rest/api/3/applicationrole", nil, &list); err != nil {
		return nil, err
	}
	r.apps = map[string][]appGroup{}
	for _, a := range list {
		if a.Key == "" || a.Groups == nil {
			r.apps = nil
			return nil, fmt.Errorf("%w (application role)", errShape)
		}
		r.apps[a.Key] = *a.Groups
	}
	return r.apps, nil
}

// static resolves a holder that means the same people for every issue of a
// project. per is set for those that depend on the issue.
func (r *reading) static(ctx context.Context, p project, h holder) (who []string, per bool, err error) {
	one := func(id string, err error) ([]string, bool, error) { return []string{id}, false, err }
	switch h.Type {
	case "reporter", "assignee", "userCustomField", "groupCustomField":
		return nil, true, nil
	case "anyone":
		a, err := r.f.anyone()
		if err != nil {
			return nil, false, err
		}
		l, err := r.f.unknown(licensed, "Anyone who is signed in")
		return []string{a, l}, false, err
	case "group":
		if h.Value != "" {
			return one(r.s.group(ctx, r.f, h.Value, h.Parameter))
		}
		// Without the group's ID its members cannot be asked for.
		id, err := r.f.unknown("atl:other:group:"+h.Parameter, "Group "+h.Parameter)
		if err == nil {
			err = r.f.gap("", id, "the permission scheme names a group without its ID")
		}
		return one(id, err)
	case "user":
		if h.id() == "" {
			return nil, false, fmt.Errorf("%w (holder value)", errShape)
		}
		return one(r.f.person(h.id()))
	case "applicationRole":
		apps, err := r.applicationGroups(ctx)
		if errors.Is(err, connector.ErrDenied) {
			r.s.note("the groups of product access could not be listed; who they are is shown as unknown")
			return one(r.f.unknown("atl:app:"+h.Parameter, "Everybody with product access"))
		}
		if err != nil {
			return nil, false, err
		}
		// Without a parameter the holder is anybody with any product.
		var keys []string
		for k := range apps {
			if h.Parameter == "" || k == h.Parameter {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		for _, k := range keys {
			for _, g := range apps[k] {
				id, err := r.s.group(ctx, r.f, g.ID, g.Name)
				if err != nil {
					return nil, false, err
				}
				who = append(who, id)
			}
		}
		if len(who) == 0 {
			return one(r.f.unknown("atl:app:"+h.Parameter, "Everybody with product access"))
		}
		return who, false, nil
	case "projectRole":
		if h.id() == "" {
			return nil, false, fmt.Errorf("%w (holder value)", errShape)
		}
		return one(r.role(ctx, p, h.id()))
	case "projectLead":
		var x struct {
			Lead named `json:"lead"`
		}
		if err := r.s.cl.get(ctx, "/rest/api/3/project/"+url.PathEscape(p.ID), nil, &x); err != nil {
			return nil, false, err
		}
		if x.Lead.ID == "" {
			return nil, false, fmt.Errorf("%w (lead.accountId)", errShape)
		}
		return one(r.f.person(x.Lead.ID))
	}
	return one(r.f.unknown("atl:other:"+label(h.Type)+":"+h.id(), "People that \""+label(h.Type)+"\" names, whom datactl cannot list"))
}

// role emits a project role of one project with its actors.
func (r *reading) role(ctx context.Context, p project, roleID string) (string, error) {
	id := "atl:role:" + p.ID + ":" + roleID
	if r.f.seen[id] {
		return id, nil
	}
	var x struct {
		Name   string `json:"name"`
		Actors *[]struct {
			Name string `json:"displayName"`
			User *struct {
				ID string `json:"accountId"`
			} `json:"actorUser"`
			Group *struct {
				ID   string `json:"groupId"`
				Name string `json:"name"`
			} `json:"actorGroup"`
		} `json:"actors"`
	}
	err := r.s.cl.get(ctx, "/rest/api/3/project/"+url.PathEscape(p.ID)+"/role/"+url.PathEscape(roleID), nil, &x)
	unread := errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound)
	if err != nil && !unread {
		return "", err
	}
	if !unread && x.Actors == nil {
		return "", fmt.Errorf("%w (actors)", errShape)
	}
	principal := connector.Principal{Ref: connector.Ref{ID: id}, Kind: "role", Name: "Role " + x.Name + " in " + p.Key, Attributes: map[string]string{}}
	if unread {
		principal.Attributes["members"] = connector.MembersUnknown
		principal.Name = "A role in " + p.Key
	}
	if err := r.f.principal(principal); err != nil {
		return "", err
	}
	if unread {
		return id, r.f.gap("", id, "the members of the project role could not be read")
	}
	for _, a := range *x.Actors {
		var member string
		switch {
		case a.User != nil && a.User.ID != "":
			member, err = userID(a.User.ID), r.f.principal(memberOf(a.User.ID, a.Name))
		case a.Group != nil && a.Group.ID != "":
			member, err = r.s.group(ctx, r.f, a.Group.ID, a.Group.Name)
		default:
			return "", fmt.Errorf("%w (actorUser or actorGroup)", errShape)
		}
		if err != nil {
			return "", err
		}
		if err := r.f.membership(connector.Membership{Member: member, Group: id}); err != nil {
			return "", err
		}
	}
	return id, nil
}

func memberOf(accountID, name string) connector.Principal {
	return member{ID: accountID, Name: name}.principal()
}

// fromIssue resolves a holder that depends on the issue.
func (r *reading) fromIssue(ctx context.Context, h holder, i issue) ([]string, error) {
	var people []member
	switch h.Type {
	case "reporter", "assignee":
		var m member
		if i.field(h.Type, &m) {
			people = append(people, m)
		}
	case "userCustomField":
		var m member
		var list []member
		if i.field(h.id(), &list) {
			people = list
		} else if i.field(h.id(), &m) {
			people = append(people, m)
		}
	case "groupCustomField":
		type g struct {
			ID   string `json:"groupId"`
			Name string `json:"name"`
		}
		var one g
		var list []g
		if !i.field(h.id(), &list) && i.field(h.id(), &one) {
			list = []g{one}
		}
		var out []string
		for _, x := range list {
			if x.ID == "" {
				return nil, fmt.Errorf("%w (groupId)", errShape)
			}
			id, err := r.s.group(ctx, r.f, x.ID, x.Name)
			if err != nil {
				return nil, err
			}
			out = append(out, id)
		}
		return out, nil
	}
	var out []string
	for _, m := range people {
		if m.ID == "" {
			return nil, fmt.Errorf("%w (accountId)", errShape)
		}
		if err := r.f.principal(m.principal()); err != nil {
			return nil, err
		}
		out = append(out, userID(m.ID))
	}
	return out, nil
}

// levelMembers lists who is in an issue security level.
func (r *reading) levelMembers(ctx context.Context, level string) ([]holder, error) {
	if v, ok := r.level[level]; ok {
		return v, nil
	}
	var out []holder
	err := numbered(ctx, r.s.cl, "/rest/api/3/issuesecurityschemes/level/member", url.Values{"levelId": {level}}, "startAt", "maxResults", "values", func(m struct {
		Holder holder `json:"holder"`
	}) error {
		if m.Holder.Type == "" {
			return errShape
		}
		out = append(out, m.Holder)
		return nil
	})
	if err == nil {
		r.level[level] = out
	}
	return out, err
}

// permissions returns who the project's permission scheme lets browse it.
func (s *jira) permissions(ctx context.Context, p project) ([]holder, error) {
	var scheme struct {
		ID int64 `json:"id"`
	}
	if err := s.cl.get(ctx, "/rest/api/3/project/"+url.PathEscape(p.ID)+"/permissionscheme", nil, &scheme); err != nil {
		return nil, err
	}
	if scheme.ID == 0 {
		return nil, errShape
	}
	var a struct {
		Permissions *[]struct {
			Holder     holder `json:"holder"`
			Permission string `json:"permission"`
		} `json:"permissions"`
	}
	if err := s.cl.get(ctx, "/rest/api/3/permissionscheme/"+strconv.FormatInt(scheme.ID, 10)+"/permission", url.Values{"expand": {"all"}}, &a); err != nil {
		return nil, err
	}
	if a.Permissions == nil {
		return nil, errShape
	}
	var out []holder
	for _, x := range *a.Permissions {
		if x.Permission == "" || x.Holder.Type == "" {
			return nil, fmt.Errorf("%w (permission grant)", errShape)
		}
		if x.Permission == "BROWSE_PROJECTS" {
			out = append(out, x.Holder)
		}
	}
	return out, nil
}

// ReadAccess emits who may browse each project and who is in the security level
// of each issue that has one.
func (s *jira) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	projects, err := s.projects(ctx, scope)
	if err != nil {
		return err
	}
	r := &reading{s: s, f: &facts{emit: emit, account: s.set.cloud, seen: map[string]bool{}}, level: map[string][]holder{}}
	if s.set.site == "" {
		if err := r.f.gap(s.unprobed().Ref.ID, "", noSite); err != nil {
			return err
		}
	}
	for _, p := range projects {
		if err := r.project(ctx, p); err != nil {
			return err
		}
	}
	return nil
}

func (r *reading) project(ctx context.Context, p project) error {
	object := r.s.id("project", p.ID)
	// closed records that the project could not be looked into.
	closed := func(err error, why string) error {
		if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
			return r.f.gap(object, "", why)
		}
		return err
	}
	holders, err := r.s.permissions(ctx, p)
	if err != nil {
		return closed(err, "the permission scheme of the project could not be read")
	}
	var perIssue []holder
	for _, h := range holders {
		who, per, err := r.static(ctx, p, h)
		if err != nil {
			return err
		}
		if per {
			perIssue = append(perIssue, h)
		}
		for _, w := range who {
			if err := r.f.grant(object, w, viewRole, browse, true, ""); err != nil {
				return err
			}
		}
	}
	fields := []string{"security", "reporter", "assignee", "comment"}
	want := func(list []holder) (added bool) {
		for _, h := range list {
			if (h.Type == "userCustomField" || h.Type == "groupCustomField") && !slices.Contains(fields, h.id()) {
				fields, added = append(fields, h.id()), true
			}
		}
		return added
	}
	want(perIssue)
	var issues []issue
	levels := map[string]error{}
	// Which custom fields a security level names is known only once an issue
	// shows the level, so the search runs again if one was not asked for.
	for again := true; again; {
		again, issues = false, nil
		err = r.s.search(ctx, "project = "+quoted(p.Key)+" ORDER BY created", strings.Join(fields, ","), func(i issue) error {
			if len(issues) >= maxItems {
				return errors.New("atlassian: a project has more issues than this connector holds")
			}
			issues = append(issues, i)
			return nil
		})
		if err != nil {
			return closed(err, "the issues of the project could not be searched")
		}
		if err := r.s.secured(ctx, p, "", issues); err != nil {
			return closed(err, "the issues of the project could not be searched")
		}
		for _, i := range issues {
			level := i.level()
			if _, done := levels[level]; level == "" || done {
				continue
			}
			members, err := r.levelMembers(ctx, level)
			if err != nil && !errors.Is(err, connector.ErrDenied) && !errors.Is(err, connector.ErrNotFound) {
				return err
			}
			levels[level] = err
			again = want(members) || again
		}
	}
	open := "" // an issue without a security level, to ask for
	for _, i := range issues {
		if err := r.issue(ctx, p, perIssue, i, levels[i.level()]); err != nil {
			return err
		}
		if open == "" && i.level() == "" {
			open = i.ID
		}
	}
	return r.publicProject(ctx, p, open, slices.ContainsFunc(holders, func(h holder) bool { return h.Type == "anyone" }))
}

// issue emits what holds for one issue alone: holders that depend on it, and
// its security level. unread says why the level's members are not known.
func (r *reading) issue(ctx context.Context, p project, perIssue []holder, i issue, unread error) error {
	issueID := r.s.id("issue", i.ID)
	for _, h := range perIssue {
		name := h.id()
		if h.Type == "reporter" || h.Type == "assignee" {
			name = h.Type
		}
		// Empty is nobody; absent is unknown.
		if _, there := i.Fields[name]; !there {
			if err := r.f.gap(issueID, "", "the issue was answered without the field "+label(name)+", which names who may browse it"); err != nil {
				return err
			}
		}
		who, err := r.fromIssue(ctx, h, i)
		if err != nil {
			return err
		}
		for _, w := range who {
			if err := r.f.grant(issueID, w, viewRole+" as "+h.Type, browse, true, ""); err != nil {
				return err
			}
		}
	}
	if err := r.comments(ctx, p, i); err != nil {
		return err
	}
	level := i.level()
	if level == "" {
		return nil
	}
	if unread != nil {
		return r.f.gap(issueID, "", "the members of the issue's security level could not be read")
	}
	for _, h := range r.level[level] {
		who, per, err := r.static(ctx, p, h)
		if per {
			who, err = r.fromIssue(ctx, h, i)
		}
		if err != nil {
			return err
		}
		for _, w := range who {
			// Being in the level opens nothing by itself: see the rules.
			if err := r.f.grant(issueID, w, levelPrefix+level, []string{"level-member"}, false, ""); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReadObjectAccess reads again what holds for single issues that a scan of
// changes named. Permission schemes and roles wait for the next full scan.
func (s *jira) ReadObjectAccess(ctx context.Context, refs []connector.Ref, emit func(connector.AccessFact) error) error {
	r := &reading{s: s, f: &facts{emit: emit, account: s.set.cloud, seen: map[string]bool{}}, level: map[string][]holder{}}
	schemes := map[string][]holder{}
	done := map[string]bool{}
	for _, ref := range refs {
		parts, ok := s.parseID(ref.ID)
		// A restricted comment is read again with its issue.
		if !ok || len(parts) < 2 || parts[0] != "issue" && parts[0] != "restricted" || done[parts[1]] {
			continue
		}
		done[parts[1]] = true
		var i issue
		var p project
		closed := func(err error) error {
			if errors.Is(err, connector.ErrNotFound) {
				return nil // gone: nothing is set on it
			}
			if errors.Is(err, connector.ErrDenied) {
				return r.f.gap(ref.ID, "", "the permissions of the issue could not be read")
			}
			return err
		}
		if err := s.cl.get(ctx, "/rest/api/3/issue/"+url.PathEscape(parts[1]), url.Values{"fields": {"*all"}}, &i); err != nil {
			if err = closed(err); err != nil {
				return err
			}
			continue
		}
		if !i.field("project", &p) || p.ID == "" {
			return fmt.Errorf("%w (fields.project)", errShape)
		}
		all, known := schemes[p.ID]
		if !known {
			var err error
			if all, err = s.permissions(ctx, p); err != nil {
				if err = closed(err); err != nil {
					return err
				}
				continue
			}
			schemes[p.ID] = all
		}
		if err := s.secured(ctx, p, " AND issue = "+strconv.Quote(parts[1]), []issue{i}); err != nil {
			if err = closed(err); err != nil {
				return err
			}
			continue
		}
		var perIssue []holder
		for _, h := range all {
			switch h.Type {
			case "reporter", "assignee", "userCustomField", "groupCustomField":
				perIssue = append(perIssue, h)
			}
		}
		var unread error
		if level := i.level(); level != "" {
			if _, err := r.levelMembers(ctx, level); errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
				unread = err
			} else if err != nil {
				return err
			}
		}
		if err := r.issue(ctx, p, perIssue, i, unread); err != nil {
			return err
		}
	}
	return nil
}

// comments emits who may read each restricted part of an issue's comments.
func (r *reading) comments(ctx context.Context, p project, i issue) error {
	audiences, err := r.s.audiences(ctx, i)
	if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
		return r.f.gap(r.s.id("issue", i.ID), "", "the comments of the issue could not be listed")
	}
	if err != nil {
		return err
	}
	for _, a := range audiences {
		object := r.s.id("restricted", i.ID, a.key())
		var who string
		switch {
		case a.Type == "group" && a.Identifier != "":
			who, err = r.s.group(ctx, r.f, a.Identifier, a.Value)
		case a.Type == "role" && a.Identifier != "":
			who, err = r.role(ctx, p, a.Identifier)
		default:
			who, err = r.f.unknown("atl:other:visibility:"+a.key(), "The "+label(a.Type)+" "+label(a.Value))
			if err == nil {
				err = r.f.gap("", who, "a comment names an audience without its ID")
			}
		}
		if err != nil {
			return err
		}
		// Being in the audience opens nothing by itself: see the rules.
		if err := r.f.grant(object, who, commentPrefix+a.key(), []string{"comment-audience"}, false, ""); err != nil {
			return err
		}
	}
	return nil
}

// publicProject asks whether the project, or one issue of it, is shown without
// signing in, and says where that disagrees with the permission scheme. What
// either of them opens stays open.
func (r *reading) publicProject(ctx context.Context, p project, issue string, scheme bool) error {
	asks := []ask{{path: "/rest/api/3/project/" + url.PathEscape(p.ID), id: p.ID}}
	if issue != "" {
		asks = append(asks, ask{path: "/rest/api/3/issue/" + url.PathEscape(issue), query: url.Values{"fields": {"updated"}}, id: issue})
	}
	if r.s.set.site == "" {
		return nil
	}
	ok, err := r.s.siteProved(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return r.f.gap(r.s.id("project", p.ID), "", otherSite)
	}
	got, err := r.s.cl.public(ctx, r.s.set.site, asks...)
	switch {
	case err != nil:
		return err
	case got == unsure:
		return r.f.gap(r.s.id("project", p.ID), "", unsureReason)
	case got == refused && scheme:
		r.s.note("the permission scheme of the project " + label(p.Key) + " lets anyone browse it, and asked without signing in the site refused: it is shown as open to anyone")
		return nil
	case got == refused:
		return nil
	case !scheme:
		r.s.note("the project " + label(p.Key) + " is read without signing in, although its permission scheme does not say so")
	}
	return r.f.open(r.s.id("project", p.ID))
}
