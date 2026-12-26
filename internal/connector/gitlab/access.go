package gitlab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// changeRef names what a change ends, removes or closes.
type changeRef struct {
	Version int    `json:"v"`
	Op      string `json:"op"` // member, share, private, deploy-key or deploy-token
	Project int64  `json:"project,omitempty"`
	Group   int64  `json:"group,omitempty"`
	User    int64  `json:"user,omitempty"`
	Invited int64  `json:"invited,omitempty"`
	ID      int64  `json:"id,omitempty"` // key or token
}

func (r changeRef) String() string {
	r.Version = 1
	b, _ := json.Marshal(r)
	return string(b)
}

// Access levels of GitLab.
const (
	guest      = 10
	planner    = 15
	reporter   = 20
	developer  = 30
	maintainer = 40
)

var levels = []int{guest, planner, reporter, 25, developer, maintainer, 50}

// certain is the lowest role that GitLab's documentation shows to read a
// feature. From Guest up to it, the answer stays open.
var certain = map[string]int{code: reporter, issues: guest, merges: reporter, wiki: reporter, snippets: reporter, packages: reporter,
	artifacts: reporter, uploads: reporter, confidential: planner}

const (
	anyone   = "gl:anyone"
	signedIn = "gl:signed-in"
)

func userID(id int64) string { return "gl:user:" + pid(id) }

type member struct {
	ID      int64            `json:"id"`
	Name    string           `json:"username"`
	State   string           `json:"state"`
	Level   *int             `json:"access_level"`
	Expires *string          `json:"expires_at"`
	Custom  *json.RawMessage `json:"member_role"`
}

// current reports a membership that has not ended.
func current(expires string) (bool, error) {
	if expires == "" {
		return true, nil
	}
	t, err := time.Parse(time.DateOnly, expires[:min(len(expires), 10)])
	if err != nil {
		return false, fmt.Errorf("%w (expires_at)", errShape)
	}
	return t.After(now().UTC()), nil
}

// members lists the direct members of a group or project, or with all those
// who are members through inheritance and invitations too.
func (s *session) members(ctx context.Context, of string, all bool) ([]member, error) {
	path := of + "/members"
	if all {
		path += "/all"
	}
	var out []member
	err := list(ctx, s, path, nil, func(m member) error {
		if m.ID == 0 || m.Name == "" || m.Level == nil || m.State == "" {
			return fmt.Errorf("%w (member)", errShape)
		}
		expires := ""
		if m.Expires != nil {
			expires = *m.Expires
		}
		ok, err := current(expires)
		if err != nil || !ok {
			return err
		}
		if m.Custom != nil && string(*m.Custom) != "null" {
			s.note("some members have a custom role, which may allow more than the role that it is based on")
		}
		out = append(out, m)
		return nil
	})
	return out, err
}

type deployKey struct {
	ID      int64   `json:"id"`
	Title   string  `json:"title"`
	Key     string  `json:"key"`
	CanPush *bool   `json:"can_push"`
	Expires *string `json:"expires_at"`
}

type deployToken struct {
	ID      int64     `json:"id"`
	Name    string    `json:"name"`
	Revoked *bool     `json:"revoked"`
	Expired *bool     `json:"expired"`
	Scopes  *[]string `json:"scopes"`
}

type facts struct {
	s      *session
	emit   func(connector.AccessFact) error
	seen   map[string]bool
	groups map[string][]member // direct members by group path, once
	bots   map[int64]bool
}

func (s *session) facts(emit func(connector.AccessFact) error) *facts {
	return &facts{s: s, emit: emit, seen: map[string]bool{}, groups: map[string][]member{}, bots: map[int64]bool{}}
}

func (f *facts) principal(p connector.Principal) (string, error) {
	if f.seen[p.Ref.ID] {
		return p.Ref.ID, nil
	}
	f.seen[p.Ref.ID] = true
	p.Ref.Account = f.s.set.group
	return p.Ref.ID, f.emit(connector.AccessFact{Principal: &p})
}

func (f *facts) user(m member) (string, error) {
	enabled := m.State == "active"
	p := connector.Principal{Ref: connector.Ref{ID: userID(m.ID)}, Kind: "user", Name: m.Name, Enabled: &enabled, Attributes: map[string]string{}}
	if f.bots[m.ID] {
		p.Kind = "service"
	}
	return f.principal(p)
}

func (f *facts) gap(object, group, why string) error {
	return f.emit(connector.AccessFact{Gap: &connector.Gap{Object: object, Group: group, Reason: why}})
}

func (f *facts) membership(member, group, ref string) error {
	key := "m|" + member + "|" + group
	if f.seen[key] {
		return nil
	}
	f.seen[key] = true
	return f.emit(connector.AccessFact{Membership: &connector.Membership{Member: member, Group: group, Inherits: true, ChangeRef: ref}})
}

func (f *facts) grant(resource, principal, native string, actions []string, condition, ref string) error {
	key := "g|" + resource + "|" + principal + "|" + native + "|" + actions[0] + "|" + ref
	if f.seen[key] {
		return nil
	}
	f.seen[key] = true
	return f.emit(connector.AccessFact{Grant: &connector.Grant{Resource: resource, Principal: principal, Actions: actions, Effect: "allow", Native: native,
		Condition: condition, ChangeRef: ref, Attributes: map[string]string{"scope": "tree"}}})
}

func refused(err error) bool {
	return errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound)
}

func join(a, b string) string {
	if a == "" || b == "" {
		return a + b
	}
	return a + "; " + b
}

// role grants a principal what a role gives on every part of a project.
func (f *facts) role(p project, principal string, level int, why, condition, ref string) error {
	for _, feature := range features {
		if level < guest || p.level(feature) == "disabled" {
			continue
		}
		object := f.s.id("project", pid(p.ID), feature)
		open := condition
		if level < certain[feature] {
			if feature == confidential {
				continue
			}
			open = join(open, "GitLab's documentation does not clearly say that this role reads "+feature)
		}
		if err := f.grant(object, principal, why, []string{"list", "read"}, open, ref); err != nil {
			return err
		}
		if feature != code {
			continue
		}
		if level >= developer {
			if err := f.grant(object, principal, why, []string{"write"}, join(condition, "protected branches limit where this role may push"), ref); err != nil {
				return err
			}
		}
		if level >= maintainer {
			if err := f.grant(object, principal, why, []string{"admin"}, condition, ref); err != nil {
				return err
			}
		}
	}
	return nil
}

// leveled emits one group for each role that a set of people holds, and grants
// each group on the project. When the people cannot be listed, every role is a
// group whose members are unknown.
func (f *facts) leveled(p project, prefix, name string, people []member, unread bool, capped int, why, condition, ref, leaveRef string, group int64) error {
	by := map[int][]member{}
	for _, m := range people {
		level := *m.Level
		if capped > 0 {
			level = min(level, capped)
		}
		by[level] = append(by[level], m)
	}
	if unread {
		for _, l := range levels {
			if capped == 0 || l <= capped {
				by[l] = nil
			}
		}
	}
	for _, level := range slices.Sorted(maps.Keys(by)) {
		if level < guest {
			continue
		}
		id := prefix + ":" + strconv.Itoa(level)
		fresh := !f.seen[id]
		principal := connector.Principal{Ref: connector.Ref{ID: id}, Kind: "group", Name: name + " with role " + strconv.Itoa(level), Attributes: map[string]string{}}
		if unread {
			principal.Attributes["members"] = connector.MembersUnknown
		}
		if _, err := f.principal(principal); err != nil {
			return err
		}
		if fresh && unread {
			if err := f.gap("", id, "the members could not be listed"); err != nil {
				return err
			}
		}
		for _, m := range by[level] {
			who, err := f.user(m)
			if err != nil {
				return err
			}
			leave := ""
			if leaveRef != "" {
				leave = changeRef{Op: "member", Group: group, User: m.ID}.String()
			}
			if err := f.membership(who, id, leave); err != nil {
				return err
			}
		}
		if err := f.role(p, id, level, why, condition, ref); err != nil {
			return err
		}
	}
	return nil
}

func (f *facts) direct(ctx context.Context, g group) ([]member, bool, error) {
	if v, ok := f.groups[g.Path]; ok {
		return v, v == nil, nil
	}
	people, err := f.s.members(ctx, "/groups/"+pid(g.ID), false)
	if refused(err) {
		f.groups[g.Path] = nil
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	if people == nil {
		people = []member{}
	}
	f.groups[g.Path] = people
	return people, false, nil
}

// invited reads who of an invited group comes with a share. Members of a group
// that a project is shared with include the inherited ones; a group that a
// group is shared with brings its direct members only.
func (f *facts) invited(ctx context.Context, id int64, all bool) ([]member, bool, error) {
	people, err := f.s.members(ctx, "/groups/"+pid(id), all)
	if refused(err) {
		return nil, true, nil
	}
	return people, false, err
}

// bot marks the accounts of access tokens, which are machines.
func (f *facts) bot(ctx context.Context, of string) error {
	err := list(ctx, f.s, of+"/access_tokens", nil, func(t struct {
		User int64 `json:"user_id"`
	}) error {
		f.bots[t.User] = true
		return nil
	})
	if refused(err) {
		f.s.note("access tokens could not be listed; their accounts are shown as people")
		return nil
	}
	return err
}

func (f *facts) tokens(ctx context.Context, p project, of string, ref changeRef) error {
	err := list(ctx, f.s, of+"/deploy_tokens", nil, func(t deployToken) error {
		if t.ID == 0 || t.Scopes == nil || t.Revoked == nil || t.Expired == nil {
			return fmt.Errorf("%w (deploy token)", errShape)
		}
		if *t.Revoked || *t.Expired {
			return nil
		}
		who, err := f.principal(connector.Principal{Ref: connector.Ref{ID: "gl:deploy-token:" + pid(t.ID)}, Kind: "service", Name: "Deploy token " + t.Name})
		if err != nil {
			return err
		}
		x := ref
		x.ID = t.ID
		for _, scope := range *t.Scopes {
			var feature string
			switch {
			case scope == "read_repository":
				feature = code
			case strings.HasSuffix(scope, "package_registry"):
				feature = packages
			default:
				continue
			}
			if p.level(feature) == "disabled" {
				continue
			}
			if err := f.grant(f.s.id("project", pid(p.ID), feature), who, "deploy token "+scope, []string{"list", "read"}, "", x.String()); err != nil {
				return err
			}
		}
		return nil
	})
	if refused(err) {
		return f.gap(f.s.id("project", pid(p.ID)), "", "deploy tokens could not be listed")
	}
	return err
}

// project emits who reaches each part of one project.
func (f *facts) project(ctx context.Context, t *tree, p project) error {
	s := f.s
	object := s.id("project", pid(p.ID))
	condition := ""
	if t.root.IPs != "" {
		condition = "only from the addresses that the group allows"
	}
	if err := f.bot(ctx, api(p)); err != nil {
		return err
	}

	// Who is not a member.
	private := changeRef{Op: "private", Project: p.ID}.String()
	for _, feature := range features {
		if l := p.level(feature); l != "enabled" && l != "public" || p.Visibility == "private" {
			continue
		}
		who, err := f.principal(connector.Principal{Ref: connector.Ref{ID: signedIn}, Kind: "group", Name: "Anyone who is signed in, external users aside",
			Attributes: map[string]string{"members": connector.MembersUnknown}})
		if err != nil {
			return err
		}
		target := s.id("project", pid(p.ID), feature)
		if err := f.grant(target, who, p.Visibility+" project", []string{"list", "read"}, "", private); err != nil {
			return err
		}
		if p.Visibility == "public" {
			anybody, err := f.principal(connector.Principal{Ref: connector.Ref{ID: anyone}, Kind: "anonymous", Name: "Anyone on the internet", Attributes: map[string]string{"outside": "true"}})
			if err != nil {
				return err
			}
			if err := f.grant(target, anybody, "public project", []string{"list", "read"}, "", private); err != nil {
				return err
			}
		}
	}

	// Members of the project itself.
	people, err := s.members(ctx, api(p), false)
	if refused(err) {
		if err := f.gap(object, "", "the members of the project could not be listed"); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	for _, m := range people {
		who, err := f.user(m)
		if err != nil {
			return err
		}
		if err := f.role(p, who, *m.Level, "project member with role "+strconv.Itoa(*m.Level), condition, changeRef{Op: "member", Project: p.ID, User: m.ID}.String()); err != nil {
			return err
		}
	}

	// Members of the groups around it, and groups that those are shared with.
	for _, g := range t.above(p.Namespace.ID) {
		if err := f.bot(ctx, "/groups/"+pid(g.ID)); err != nil {
			return err
		}
		people, unread, err := f.direct(ctx, g)
		if err != nil {
			return err
		}
		if err := f.leveled(p, "gl:group:"+pid(g.ID), "Members of "+g.Path, people, unread, 0, "member of the group "+g.Path, condition, "", "leave", g.ID); err != nil {
			return err
		}
		for _, x := range *g.Shares {
			if err := f.share(ctx, p, x, false, condition, changeRef{Op: "share", Group: g.ID, Invited: x.Group}); err != nil {
				return err
			}
		}
		if err := f.tokens(ctx, p, "/groups/"+pid(g.ID), changeRef{Op: "deploy-token", Group: g.ID}); err != nil {
			return err
		}
	}
	for _, x := range *p.Shares {
		if err := f.share(ctx, p, x, true, condition, changeRef{Op: "share", Project: p.ID, Invited: x.Group}); err != nil {
			return err
		}
	}

	// Keys and tokens of machines.
	err = list(ctx, s, api(p)+"/deploy_keys", nil, func(k deployKey) error {
		if k.ID == 0 || k.CanPush == nil {
			return fmt.Errorf("%w (deploy key)", errShape)
		}
		if k.Expires != nil {
			if ok, err := current(*k.Expires); err != nil || !ok {
				return err
			}
		}
		if p.level(code) == "disabled" {
			return nil
		}
		who, err := f.principal(connector.Principal{Ref: connector.Ref{ID: "gl:deploy-key:" + pid(k.ID)}, Kind: "service", Name: "Deploy key " + k.Title})
		if err != nil {
			return err
		}
		ref := changeRef{Op: "deploy-key", Project: p.ID, ID: k.ID}.String()
		target := s.id("project", pid(p.ID), code)
		if err := f.grant(target, who, "deploy key", []string{"list", "read"}, "", ref); err != nil {
			return err
		}
		if !*k.CanPush {
			return nil
		}
		return f.grant(target, who, "deploy key", []string{"write"}, "", ref)
	})
	if refused(err) {
		if err := f.gap(object, "", "deploy keys could not be listed"); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return f.tokens(ctx, p, api(p), changeRef{Op: "deploy-token", Project: p.ID})
}

// share emits what one invitation of a group gives on a project: each of its
// people keeps the lower of the own role and the invitation's.
func (f *facts) share(ctx context.Context, p project, x share, projectShare bool, condition string, ref changeRef) error {
	if x.Group == 0 || x.Level == 0 {
		return fmt.Errorf("%w (shared_with_groups)", errShape)
	}
	if ok, err := current(x.Expires); err != nil || !ok {
		return err
	}
	people, unread, err := f.invited(ctx, x.Group, projectShare)
	if err != nil {
		return err
	}
	kind := "gl:invited-direct:"
	if projectShare {
		kind = "gl:invited-all:"
	}
	return f.leveled(p, kind+pid(x.Group)+":"+strconv.Itoa(x.Level), "Invited group "+pid(x.Group), people, unread, x.Level, "invited group", condition, ref.String(), "", 0)
}

// ReadAccess emits who reaches the parts of every project.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	t, err := s.read(ctx, scope)
	if err != nil {
		return err
	}
	f := s.facts(emit)
	for _, p := range t.projects {
		if err := f.project(ctx, t, p); err != nil {
			return err
		}
	}
	s.note("protected branches, custom roles, external users, administrators of the instance and enforced single sign-on are not evaluated")
	return nil
}

// ReadObjectAccess reads again who reaches the projects that a scan of changes
// named.
func (s *session) ReadObjectAccess(ctx context.Context, refs []connector.Ref, emit func(connector.AccessFact) error) error {
	wanted := map[string]bool{}
	for _, r := range refs {
		if parts, ok := s.parseID(r.ID); ok && len(parts) >= 2 && parts[0] == "project" {
			wanted[parts[1]] = true
		}
	}
	if len(wanted) == 0 {
		return nil
	}
	t, err := s.read(ctx, connector.Scope{})
	if err != nil {
		return err
	}
	f := s.facts(emit)
	for _, p := range t.projects {
		if wanted[pid(p.ID)] {
			if err := f.project(ctx, t, p); err != nil {
				return err
			}
		}
	}
	return nil
}
