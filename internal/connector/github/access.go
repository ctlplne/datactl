package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"

	"github.com/ctlplne/datactl/internal/connector"
)

// changeRef names what a change removes or closes.
type changeRef struct {
	Version int    `json:"v"`
	Op      string `json:"op"` // team, collaborator, key or private
	Repo    int64  `json:"repo"`
	Name    string `json:"name"` // owner/name of the repository
	Team    string `json:"team,omitempty"`
	User    string `json:"user,omitempty"`
	Key     int64  `json:"key,omitempty"`
}

func (r changeRef) String() string {
	b, _ := json.Marshal(r)
	return string(b)
}

type account struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Type  string `json:"type"`
}

// rights are the permission flags that GitHub reports for a team or a
// collaborator, custom roles included.
type rights struct {
	Pull     bool `json:"pull"`
	Triage   bool `json:"triage"`
	Push     bool `json:"push"`
	Maintain bool `json:"maintain"`
	Admin    bool `json:"admin"`
}

func (r rights) level() string {
	switch {
	case r.Admin:
		return "admin"
	case r.Maintain:
		return "maintain"
	case r.Push:
		return "push"
	case r.Triage:
		return "triage"
	case r.Pull:
		return "pull"
	}
	return ""
}

func actions(level string) []string {
	switch level {
	case "admin":
		return []string{"admin", "delete", "list", "read", "write"}
	case "maintain", "push", "write":
		return []string{"list", "read", "write"}
	case "triage", "pull", "read":
		return []string{"list", "read"}
	}
	return nil
}

type teamOnRepo struct {
	ID    int64   `json:"id"`
	Slug  string  `json:"slug"`
	Name  string  `json:"name"`
	Perms *rights `json:"permissions"`
}

type collaborator struct {
	account
	Perms *rights `json:"permissions"`
}

type deployKey struct {
	ID       int64  `json:"id"`
	Title    string `json:"title"`
	Key      string `json:"key"`
	ReadOnly *bool  `json:"read_only"`
}

func (s *session) teamsOf(ctx context.Context, full string) ([]teamOnRepo, error) {
	var out []teamOnRepo
	err := list(ctx, s, api(full)+"/teams", nil, "", func(t teamOnRepo) error {
		if t.Slug == "" || t.Perms == nil || t.Perms.level() == "" {
			return fmt.Errorf("%w (team permissions)", errShape)
		}
		out = append(out, t)
		return nil
	})
	return out, err
}

// collaborators lists those who were given access to the repository itself,
// or with "outside" those who are not members of the organisation.
func (s *session) collaborators(ctx context.Context, full, affiliation string) ([]collaborator, error) {
	var out []collaborator
	err := list(ctx, s, api(full)+"/collaborators", url.Values{"affiliation": {affiliation}}, "", func(c collaborator) error {
		if c.ID == 0 || c.Login == "" || c.Perms == nil || c.Perms.level() == "" {
			return fmt.Errorf("%w (collaborator)", errShape)
		}
		out = append(out, c)
		return nil
	})
	return out, err
}

func (s *session) keys(ctx context.Context, full string) ([]deployKey, error) {
	var out []deployKey
	err := list(ctx, s, api(full)+"/keys", nil, "", func(k deployKey) error {
		if k.ID == 0 || k.ReadOnly == nil {
			return fmt.Errorf("%w (deploy key)", errShape)
		}
		out = append(out, k)
		return nil
	})
	return out, err
}

const (
	anyone     = "gh:anyone"
	enterprise = "gh:enterprise"
)

func userID(id int64) string { return "gh:user:" + strconv.FormatInt(id, 10) }

type facts struct {
	s    *session
	emit func(connector.AccessFact) error
	seen map[string]bool
}

func (f *facts) principal(p connector.Principal) (string, error) {
	if f.seen[p.Ref.ID] {
		return p.Ref.ID, nil
	}
	f.seen[p.Ref.ID] = true
	p.Ref.Account = f.s.set.org
	return p.Ref.ID, f.emit(connector.AccessFact{Principal: &p})
}

func (f *facts) user(a account, outside bool) (string, error) {
	p := connector.Principal{Ref: connector.Ref{ID: userID(a.ID)}, Kind: "user", Name: a.Login, Attributes: map[string]string{}}
	if a.Type == "Bot" {
		p.Kind = "application"
	}
	if outside {
		p.Attributes["outside"] = "true"
	}
	return f.principal(p)
}

func (f *facts) member(member, group string) error {
	key := "m|" + member + "|" + group
	if f.seen[key] {
		return nil
	}
	f.seen[key] = true
	return f.emit(connector.AccessFact{Membership: &connector.Membership{Member: member, Group: group, Inherits: true}})
}

func (f *facts) grant(resource, principal, native string, acts []string, condition, ref string) error {
	return f.emit(connector.AccessFact{Grant: &connector.Grant{Resource: resource, Principal: principal, Actions: acts, Effect: "allow", Native: native,
		Condition: condition, ChangeRef: ref, Attributes: map[string]string{"scope": "tree"}}})
}

func (f *facts) gap(object, group, why string) error {
	return f.emit(connector.AccessFact{Gap: &connector.Gap{Object: object, Group: group, Reason: why}})
}

// closed reports a refusal as a gap. Another failure is an error.
func (f *facts) closed(err error, object, why string) error {
	if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
		return f.gap(object, "", why)
	}
	return err
}

// group emits a group and the people that a listing puts into it.
func (f *facts) group(ctx context.Context, id, name, path string, q url.Values) error {
	var people []account
	err := list(ctx, f.s, path, q, "", func(a account) error {
		if a.ID == 0 || a.Login == "" {
			return fmt.Errorf("%w (member)", errShape)
		}
		people = append(people, a)
		return nil
	})
	unread := errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound)
	if err != nil && !unread {
		return err
	}
	p := connector.Principal{Ref: connector.Ref{ID: id}, Kind: "group", Name: name, Attributes: map[string]string{}}
	if unread {
		p.Attributes["members"] = connector.MembersUnknown
	}
	if _, err := f.principal(p); err != nil {
		return err
	}
	if unread {
		return f.gap("", id, "the members could not be listed")
	}
	for _, a := range people {
		who, err := f.user(a, false)
		if err != nil {
			return err
		}
		if err := f.member(who, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) membersID() string { return "gh:org:members" }
func (s *session) ownersID() string  { return "gh:org:owners" }
func teamID(id int64) string         { return "gh:team:" + strconv.FormatInt(id, 10) }

// organisation emits the owners, the members and the teams, and what the
// organisation grants over all its repositories.
func (f *facts) organisation(ctx context.Context) error {
	s := f.s
	org := url.PathEscape(s.set.org)
	object := s.id("org", s.set.org)
	if err := f.group(ctx, s.ownersID(), "Owners of "+s.set.org, "/orgs/"+org+"/members", url.Values{"role": {"admin"}}); err != nil {
		return err
	}
	if err := f.grant(object, s.ownersID(), "organisation owner", actions("admin"), "", ""); err != nil {
		return err
	}
	if err := f.group(ctx, s.membersID(), "Members of "+s.set.org, "/orgs/"+org+"/members", url.Values{"role": {"all"}}); err != nil {
		return err
	}
	var o struct {
		Base *string `json:"default_repository_permission"`
	}
	switch err := s.get(ctx, "/orgs/"+org, &o); {
	case err != nil:
		if err := f.closed(err, object, "the organisation could not be read"); err != nil {
			return err
		}
	case o.Base == nil:
		// GitHub shows it to owners; without it members may read everything.
		if err := f.gap(object, "", "the base permission of members is not shown to this account"); err != nil {
			return err
		}
	case *o.Base == "none":
	case actions(*o.Base) != nil:
		if err := f.grant(object, s.membersID(), "base permission "+*o.Base, actions(*o.Base), "", ""); err != nil {
			return err
		}
	default:
		if err := f.gap(object, "", "the base permission of members is not one that is understood"); err != nil {
			return err
		}
	}
	err := list(ctx, s, "/orgs/"+org+"/teams", nil, "", func(t struct {
		ID   int64  `json:"id"`
		Slug string `json:"slug"`
		Name string `json:"name"`
	}) error {
		if t.ID == 0 || t.Slug == "" {
			return fmt.Errorf("%w (team)", errShape)
		}
		// GitHub lists the members of child teams with those of the parent,
		// which is how a child inherits its parent's repositories.
		return f.group(ctx, teamID(t.ID), "Team "+t.Slug, "/orgs/"+org+"/teams/"+url.PathEscape(t.Slug)+"/members", nil)
	})
	if err != nil {
		if err := f.closed(err, object, "the teams could not be listed"); err != nil {
			return err
		}
	}
	return f.apps(ctx, object)
}

// apps emits the GitHub Apps installed on the organisation that may read
// repository contents. Which repositories an installation was limited to is
// not said to others.
func (f *facts) apps(ctx context.Context, object string) error {
	s := f.s
	err := list(ctx, s, "/orgs/"+url.PathEscape(s.set.org)+"/installations", nil, "installations", func(x struct {
		AppID     int64             `json:"app_id"`
		Slug      string            `json:"app_slug"`
		Selection string            `json:"repository_selection"`
		Perms     map[string]string `json:"permissions"`
	}) error {
		if x.AppID == 0 || x.Perms == nil || x.Selection != "all" && x.Selection != "selected" {
			return fmt.Errorf("%w (installation)", errShape)
		}
		contents := x.Perms["contents"]
		if contents == "" {
			return nil
		}
		who, err := f.principal(connector.Principal{Ref: connector.Ref{ID: "gh:app:" + strconv.FormatInt(x.AppID, 10)}, Kind: "application", Name: "GitHub App " + x.Slug})
		if err != nil {
			return err
		}
		condition := ""
		if x.Selection == "selected" {
			condition = "only the repositories that the app was installed on, which GitHub does not say"
		}
		return f.grant(object, who, "installed app", actions(contents), condition, "")
	})
	if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
		s.note("installed apps could not be listed (organisation Administration read, and only an owner's token): none are shown")
		return nil
	}
	return err
}

// repository emits who reads one repository besides what the organisation
// grants over all of them.
func (f *facts) repository(ctx context.Context, r repo) error {
	s := f.s
	object := s.id("repo", rid(r))
	ref := func(c changeRef) string {
		c.Version, c.Repo, c.Name = 1, r.ID, r.FullName
		return c.String()
	}
	switch r.Visibility {
	case "public":
		who, err := f.principal(connector.Principal{Ref: connector.Ref{ID: anyone}, Kind: "anonymous", Name: "Anyone on the internet", Attributes: map[string]string{"outside": "true"}})
		if err != nil {
			return err
		}
		if err := f.grant(object, who, "public repository", actions("pull"), "", ref(changeRef{Op: "private"})); err != nil {
			return err
		}
	case "internal":
		who, err := f.principal(connector.Principal{Ref: connector.Ref{ID: enterprise}, Kind: "group", Name: "All members of the enterprise",
			Attributes: map[string]string{"members": connector.MembersUnknown}})
		if err != nil {
			return err
		}
		if err := f.member(s.membersID(), who); err != nil {
			return err
		}
		if err := f.grant(object, who, "internal repository", actions("pull"), "", ""); err != nil {
			return err
		}
	}
	teams, err := s.teamsOf(ctx, r.FullName)
	if err != nil {
		if err := f.closed(err, object, "the teams of the repository could not be listed"); err != nil {
			return err
		}
	}
	for _, t := range teams {
		who := teamID(t.ID)
		if !f.seen[who] {
			// A team that the organisation's list did not show.
			if _, err := f.principal(connector.Principal{Ref: connector.Ref{ID: who}, Kind: "group", Name: "Team " + t.Slug, Attributes: map[string]string{"members": connector.MembersUnknown}}); err != nil {
				return err
			}
			if err := f.gap("", who, "the members could not be listed"); err != nil {
				return err
			}
		}
		if err := f.grant(object, who, "team "+t.Perms.level(), actions(t.Perms.level()), "", ref(changeRef{Op: "team", Team: t.Slug})); err != nil {
			return err
		}
	}
	direct, err := s.collaborators(ctx, r.FullName, "direct")
	var outsiders []collaborator
	if err == nil {
		outsiders, err = s.collaborators(ctx, r.FullName, "outside")
	}
	if err != nil {
		if err := f.closed(err, object, "the collaborators of the repository could not be listed"); err != nil {
			return err
		}
	}
	for _, c := range direct {
		outside := slices.ContainsFunc(outsiders, func(o collaborator) bool { return o.ID == c.ID })
		who, err := f.user(c.account, outside)
		if err != nil {
			return err
		}
		native, change := "collaborator "+c.Perms.level(), ""
		if outside {
			native, change = "outside collaborator "+c.Perms.level(), ref(changeRef{Op: "collaborator", User: c.Login})
		}
		if err := f.grant(object, who, native, actions(c.Perms.level()), "", change); err != nil {
			return err
		}
	}
	keys, err := s.keys(ctx, r.FullName)
	if err != nil {
		if err := f.closed(err, object, "the deploy keys of the repository could not be listed"); err != nil {
			return err
		}
	}
	for _, k := range keys {
		who, err := f.principal(connector.Principal{Ref: connector.Ref{ID: "gh:key:" + strconv.FormatInt(k.ID, 10)}, Kind: "service", Name: "Deploy key " + k.Title + " of " + r.Name})
		if err != nil {
			return err
		}
		acts := actions("push")
		if *k.ReadOnly {
			acts = actions("pull")
		}
		if err := f.grant(object, who, "deploy key", acts, "", ref(changeRef{Op: "key", Key: k.ID})); err != nil {
			return err
		}
	}
	pending := 0
	err = list(ctx, s, api(r.FullName)+"/invitations", nil, "", func(struct{}) error { pending++; return nil })
	if err != nil && !errors.Is(err, connector.ErrDenied) && !errors.Is(err, connector.ErrNotFound) {
		return err
	}
	if pending > 0 {
		s.note(fmt.Sprintf("%s has %d pending invitations, which give nobody access yet", label(r.Name), pending))
	}
	return nil
}

const unevaluated = "single sign-on and IP allow lists have no REST API and are not evaluated"

// ReadAccess emits who owns and belongs to the organisation and who reads each
// repository.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	repos, err := s.repositories(ctx, scope)
	if err != nil {
		return err
	}
	f := &facts{s: s, emit: emit, seen: map[string]bool{}}
	if err := f.organisation(ctx); err != nil {
		return err
	}
	for _, r := range repos {
		if err := f.repository(ctx, r); err != nil {
			return err
		}
	}
	s.note(unevaluated)
	return nil
}

// ReadObjectAccess reads again who reads the repositories that a scan of
// changes named. Members of teams and of the organisation wait for a full scan.
func (s *session) ReadObjectAccess(ctx context.Context, refs []connector.Ref, emit func(connector.AccessFact) error) error {
	f := &facts{s: s, emit: emit, seen: map[string]bool{}}
	var repos []repo
	for _, ref := range refs {
		parts, ok := s.parseID(ref.ID)
		if !ok || len(parts) != 2 || parts[0] != "repo" {
			continue
		}
		if repos == nil {
			var err error
			if repos, err = s.repositories(ctx, connector.Scope{}); err != nil {
				return err
			}
			// Groups that grants name must be known to this read.
			quiet := &facts{s: s, emit: func(x connector.AccessFact) error {
				if x.Grant != nil {
					return nil
				}
				return emit(x)
			}, seen: f.seen}
			if err := quiet.organisation(ctx); err != nil {
				return err
			}
		}
		for _, r := range repos {
			if rid(r) == parts[1] {
				if err := f.repository(ctx, r); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
