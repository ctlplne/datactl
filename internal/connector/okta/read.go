package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

type user struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Profile *struct {
		Login      string `json:"login"`
		Email      string `json:"email"`
		First      string `json:"firstName"`
		Last       string `json:"lastName"`
		Department string `json:"department"`
	} `json:"profile"`
}

// enabled says whether somebody in this state can sign in. A state that is not
// known is an error, since it may be one in which they cannot.
func enabled(status string) (bool, error) {
	switch status {
	case "ACTIVE", "PASSWORD_EXPIRED", "RECOVERY", "PROVISIONED", "STAGED":
		return true, nil
	case "DEPROVISIONED", "SUSPENDED", "LOCKED_OUT":
		return false, nil
	}
	return false, fmt.Errorf("%w (user status)", errShape)
}

type group struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Profile *struct {
		Name string `json:"name"`
	} `json:"profile"`
}

type rule struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Actions struct {
		Assign struct {
			Groups []string `json:"groupIds"`
		} `json:"assignUserToGroups"`
	} `json:"actions"`
}

type application struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"`
	SignOn string `json:"signOnMode"`
}

type appUser struct {
	ID     string `json:"id"`
	Scope  string `json:"scope"`
	Status string `json:"status"`
}

func (s *session) apps(ctx context.Context) ([]application, error) {
	var out []application
	// Without includeNonDeleted the listing leaves applications out that are not
	// active.
	err := list(ctx, s, "/api/v1/apps", url.Values{"limit": {"200"}, "includeNonDeleted": {"true"}}, func(a application) error {
		if a.ID == "" || a.Label == "" || a.Status != "ACTIVE" && a.Status != "INACTIVE" && a.Status != "DELETED" {
			return fmt.Errorf("%w (application)", errShape)
		}
		if a.Status != "DELETED" {
			out = append(out, a)
		}
		return nil
	})
	slices.SortFunc(out, func(a, b application) int { return strings.Compare(a.ID, b.ID) })
	return out, err
}

func (s *session) host() string {
	u, err := url.Parse(s.set.base)
	if err != nil {
		return ""
	}
	return u.Host
}

func (s *session) appID(id string) string { return "okta://" + s.host() + "/app/" + url.PathEscape(id) }
func (s *session) orgID() string          { return "okta://" + s.host() }

func label(v string) string {
	if v = strings.TrimSpace(strings.ReplaceAll(v, "/", "_")); v == "" || v == "." || v == ".." {
		return "_"
	}
	return v
}

// Discover lists the organisation and its applications.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Object) error, checkpoint func(string) error) error {
	apps, err := s.apps(ctx)
	if err != nil {
		return err
	}
	if cursor == "" {
		if err := emit(connector.Object{Ref: connector.Ref{Account: s.host(), ID: s.orgID(), Path: "okta"}, Kind: "organisation", Name: "okta", State: connector.StatePresent}); err != nil {
			return err
		}
	}
	for _, a := range apps {
		if cursor != "" && a.ID <= cursor {
			continue
		}
		o := connector.Object{Ref: connector.Ref{Account: s.host(), ID: s.appID(a.ID), Path: "okta/" + label(a.Label) + " (" + a.ID + ")"}, Parent: s.orgID(),
			Kind: "application", Name: label(a.Label), State: connector.StatePresent, Attributes: map[string]string{"status": a.Status, "sign_on": a.SignOn}}
		if ok, _ := scope.Match(o.Ref.Path); !ok {
			continue
		}
		if err := emit(o); err != nil {
			return err
		}
		if err := checkpoint(a.ID); err != nil {
			return err
		}
	}
	return nil
}

// Estimate counts applications.
func (s *session) Estimate(ctx context.Context, _ connector.Scope) (connector.Estimate, error) {
	apps, err := s.apps(ctx)
	n := int64(len(apps))
	return connector.Estimate{Objects: n, Requests: 10 + 2*n}, err
}

func userID(id string) string  { return "okta:user:" + id }
func groupID(id string) string { return "okta:group:" + id }

// changeRef names what a change removes.
type changeRef struct {
	Version int    `json:"v"`
	Op      string `json:"op"` // assignment or membership
	App     string `json:"app,omitempty"`
	Group   string `json:"group,omitempty"`
	User    string `json:"user"`
}

func (r changeRef) String() string {
	r.Version = 1
	b, _ := json.Marshal(r)
	return string(b)
}

type facts struct {
	s    *session
	emit func(connector.AccessFact) error
	seen map[string]bool
}

func (f *facts) principal(p connector.Principal) error {
	if f.seen[p.Ref.ID] {
		return nil
	}
	f.seen[p.Ref.ID] = true
	p.Ref.Account = f.s.host()
	return f.emit(connector.AccessFact{Principal: &p})
}

// ensure emits somebody that something names and the listing did not show.
func (f *facts) ensure(id string) error {
	return f.principal(connector.Principal{Ref: connector.Ref{ID: userID(id)}, Kind: "user", Name: id, Attributes: map[string]string{"state": "unknown"}})
}

func (f *facts) gap(object, group, why string) error {
	return f.emit(connector.AccessFact{Gap: &connector.Gap{Object: object, Group: group, Reason: why}})
}

func refused(err error) bool {
	return errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound)
}

// administrators are those who hold an admin role. The listing's shape was not
// confirmed: what cannot be understood is said, not guessed.
func (s *session) administrators(ctx context.Context) (map[string]bool, error) {
	var a struct {
		Value []struct {
			ID string `json:"id"`
		} `json:"value"`
	}
	err := s.get(ctx, "/api/v1/iam/assignees/users", &a)
	if errors.Is(err, ErrCredential) || errors.Is(err, ErrThrottled) {
		return nil, err
	}
	if err != nil || a.Value == nil {
		s.note("who administers the organisation is not known: the listing of role assignees could not be read")
		return nil, nil //nolint:nilerr // said in the notes; nothing is claimed about anybody
	}
	out := map[string]bool{}
	for _, x := range a.Value {
		out[x.ID] = true
	}
	return out, nil
}

func (s *session) factorsOf(ctx context.Context, id string) string {
	var list []struct {
		Type   string `json:"factorType"`
		Status string `json:"status"`
	}
	if err := s.get(ctx, "/api/v1/users/"+url.PathEscape(id)+"/factors", &list); err != nil {
		s.note("enrolled factors could not be read for some people; theirs are unknown")
		return "unknown"
	}
	var out []string
	for _, x := range list {
		if x.Type == "" {
			return "unknown"
		}
		if x.Status == "ACTIVE" {
			out = append(out, x.Type)
		}
	}
	slices.Sort(out)
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(slices.Compact(out), " ")
}

func (f *facts) people(ctx context.Context) error {
	s := f.s
	admins, err := s.administrators(ctx)
	if err != nil {
		return err
	}
	count := 0
	add := func(u user) error {
		if u.ID == "" || u.Profile == nil || u.Profile.Login == "" {
			return fmt.Errorf("%w (user)", errShape)
		}
		on, err := enabled(u.Status)
		if err != nil {
			return err
		}
		if count++; count > maxItems {
			return errors.New("okta: more people than this connector holds")
		}
		attrs := map[string]string{"identity_class": "human", "state": u.Status, "login": u.Profile.Login}
		if u.Profile.Department != "" {
			attrs["department"] = u.Profile.Department
		}
		if admins[u.ID] {
			attrs["administrator"] = "true"
		}
		if s.set.factors && on {
			attrs["factors"] = s.factorsOf(ctx, u.ID)
		}
		name := strings.TrimSpace(u.Profile.First + " " + u.Profile.Last)
		if name == "" {
			name = u.Profile.Login
		}
		return f.principal(connector.Principal{Ref: connector.Ref{ID: userID(u.ID)}, Kind: "user", Name: name, Email: strings.ToLower(u.Profile.Email), Enabled: &on, Attributes: attrs})
	}
	if err := list(ctx, s, "/api/v1/users", url.Values{"limit": {"200"}}, add); err != nil {
		return err
	}
	// The listing without a filter omits deactivated people; only a filter
	// returns them. A person in both listings is taken once.
	err = list(ctx, s, "/api/v1/users", url.Values{"limit": {"200"}, "filter": {deactivated}}, add)
	if !refused(err) && !errors.Is(err, errRejected) {
		return err
	}
	const who = "okta:group:deactivated-unknown"
	if err := f.principal(connector.Principal{Ref: connector.Ref{ID: who}, Kind: "group", Name: "People who left", Attributes: map[string]string{"members": connector.MembersUnknown}}); err != nil {
		return err
	}
	return f.gap("", who, "deactivated people could not be listed, so people who left may be missing")
}

// deactivated is the documented filter for people whom the plain listing omits.
const deactivated = `status eq "DEPROVISIONED"`

// ruled are the groups that an active rule puts people into.
func (s *session) ruled(ctx context.Context) (map[string]bool, error) {
	out := map[string]bool{}
	known := true
	err := list(ctx, s, "/api/v1/groups/rules", url.Values{"limit": {"200"}}, func(r rule) error {
		if r.Status == "ACTIVE" && len(r.Actions.Assign.Groups) == 0 {
			known = false
		}
		if r.Status != "INACTIVE" {
			for _, g := range r.Actions.Assign.Groups {
				out[g] = true
			}
		}
		return nil
	})
	if refused(err) {
		known, err = false, nil
	}
	if !known {
		s.note("group rules could not all be read: a removed membership may be added again by a rule")
	}
	return out, err
}

func (f *facts) groups(ctx context.Context) error {
	s := f.s
	ruled, err := s.ruled(ctx)
	if err != nil {
		return err
	}
	var all []group
	if err := list(ctx, s, "/api/v1/groups", url.Values{"limit": {"200"}}, func(g group) error {
		if g.ID == "" || g.Profile == nil || g.Profile.Name == "" {
			return fmt.Errorf("%w (group)", errShape)
		}
		all = append(all, g)
		return nil
	}); err != nil {
		return err
	}
	for _, g := range all {
		var members []string
		err := list(ctx, s, "/api/v1/groups/"+url.PathEscape(g.ID)+"/users", url.Values{"limit": {"200"}}, func(u user) error {
			if u.ID == "" {
				return fmt.Errorf("%w (member id)", errShape)
			}
			members = append(members, u.ID)
			return nil
		})
		unread := refused(err)
		if err != nil && !unread {
			return err
		}
		p := connector.Principal{Ref: connector.Ref{ID: groupID(g.ID)}, Kind: "group", Name: g.Profile.Name, Attributes: map[string]string{"type": g.Type}}
		if unread {
			p.Attributes["members"] = connector.MembersUnknown
		}
		if ruled[g.ID] {
			p.Attributes["filled_by_rule"] = "true"
		}
		if err := f.principal(p); err != nil {
			return err
		}
		if unread {
			if err := f.gap("", p.Ref.ID, "the members of the group could not be listed"); err != nil {
				return err
			}
			continue
		}
		for _, id := range members {
			if err := f.ensure(id); err != nil {
				return err
			}
			m := connector.Membership{Member: userID(id), Group: p.Ref.ID, Inherits: true}
			// Only a group that people put members into by hand can lose one.
			if g.Type == "OKTA_GROUP" && !ruled[g.ID] {
				m.ChangeRef = changeRef{Op: "membership", Group: g.ID, User: id}.String()
			}
			if err := f.emit(connector.AccessFact{Membership: &m}); err != nil {
				return err
			}
		}
	}
	return nil
}

var use = []string{"list", "read"}

func (f *facts) application(ctx context.Context, a application) error {
	s := f.s
	object := s.appID(a.ID)
	grant := func(principal, native, ref string) error {
		return f.emit(connector.AccessFact{Grant: &connector.Grant{Resource: object, Principal: principal, Actions: use, Effect: "allow", Native: native, ChangeRef: ref}})
	}
	base := "/api/v1/apps/" + url.PathEscape(a.ID)
	var direct []appUser
	err := list(ctx, s, base+"/users", url.Values{"limit": {"200"}}, func(u appUser) error {
		if u.ID == "" || u.Scope != "USER" && u.Scope != "GROUP" {
			return fmt.Errorf("%w (application user)", errShape)
		}
		if u.Scope == "USER" {
			direct = append(direct, u)
		}
		return nil
	})
	if refused(err) {
		return f.gap(object, "", "the assignments of the application could not be listed")
	}
	if err != nil {
		return err
	}
	var groups []string
	err = list(ctx, s, base+"/groups", url.Values{"limit": {"200"}}, func(g struct {
		ID string `json:"id"`
	}) error {
		if g.ID == "" {
			return fmt.Errorf("%w (application group)", errShape)
		}
		groups = append(groups, g.ID)
		return nil
	})
	if refused(err) {
		return f.gap(object, "", "the group assignments of the application could not be listed")
	}
	if err != nil {
		return err
	}
	// An inactive application can be reached by nobody.
	if a.Status != "ACTIVE" {
		return nil
	}
	for _, u := range direct {
		if err := f.ensure(u.ID); err != nil {
			return err
		}
		if err := grant(userID(u.ID), "assigned", changeRef{Op: "assignment", App: a.ID, User: u.ID}.String()); err != nil {
			return err
		}
	}
	for _, id := range groups {
		if !f.seen[groupID(id)] {
			if err := f.principal(connector.Principal{Ref: connector.Ref{ID: groupID(id)}, Kind: "group", Name: id, Attributes: map[string]string{"members": connector.MembersUnknown}}); err != nil {
				return err
			}
			if err := f.gap("", groupID(id), "the group was not listed"); err != nil {
				return err
			}
		}
		if err := grant(groupID(id), "assigned through a group", ""); err != nil {
			return err
		}
	}
	return nil
}

// machines lists what signs in without a person: API tokens and applications
// that are OAuth clients.
func (f *facts) machines(ctx context.Context, apps []application) error {
	s := f.s
	for _, a := range apps {
		if a.SignOn == "OPENID_CONNECT" {
			on := a.Status == "ACTIVE"
			if err := f.principal(connector.Principal{Ref: connector.Ref{ID: "okta:client:" + a.ID}, Kind: "application", Name: "OAuth client " + a.Label, Enabled: &on}); err != nil {
				return err
			}
		}
	}
	err := list(ctx, s, "/api/v1/api-tokens", nil, func(t struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		User    string `json:"userId"`
		Expires string `json:"expiresAt"`
	}) error {
		if t.ID == "" {
			return fmt.Errorf("%w (api token)", errShape)
		}
		on := true
		if at, err := time.Parse(time.RFC3339, t.Expires); err == nil {
			on = at.After(now())
		}
		return f.principal(connector.Principal{Ref: connector.Ref{ID: "okta:token:" + t.ID}, Kind: "service", Name: "API token " + t.Name, Enabled: &on,
			Attributes: map[string]string{"owner": userID(t.User)}})
	})
	if refused(err) {
		s.note("API tokens could not be listed")
		return nil
	}
	return err
}

// ReadAccess emits people, groups, machines and who is assigned to each
// application.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	apps, err := s.apps(ctx)
	if err != nil {
		return err
	}
	f := &facts{s: s, emit: emit, seen: map[string]bool{}}
	if err := f.people(ctx); err != nil {
		return err
	}
	if err := f.groups(ctx); err != nil {
		return err
	}
	if err := f.machines(ctx, apps); err != nil {
		return err
	}
	for _, a := range apps {
		if ok, _ := scope.Match("okta/" + label(a.Label) + " (" + a.ID + ")"); !ok {
			continue
		}
		if err := f.application(ctx, a); err != nil {
			return err
		}
	}
	s.note("sign-on policies are not evaluated: an assigned person may still be refused by one")
	return nil
}

var logged = map[string]string{
	"user.authentication.sso": "read", "application.user_membership.add": "share", "application.user_membership.remove": "share",
	"group.user_membership.add": "share", "group.user_membership.remove": "share",
}

// ReadActivity reports sign-ins to applications and changes of assignments from
// the system log.
func (s *session) ReadActivity(ctx context.Context, since time.Time, emit func(connector.Activity) error) (time.Time, error) {
	if !s.set.activity {
		return since, fmt.Errorf("%w: the system log is not switched on", connector.ErrDenied)
	}
	q := url.Values{"sortOrder": {"ASCENDING"}, "limit": {"1000"}}
	if !since.IsZero() {
		q.Set("since", since.Add(time.Millisecond).UTC().Format(time.RFC3339Nano))
	}
	address := s.set.base + "/api/v1/logs?" + q.Encode()
	through := since
	for range maxPages {
		b, next, err := s.send(ctx, "GET", address)
		if err != nil {
			return since, err
		}
		var events []struct {
			Published time.Time `json:"published"`
			Type      string    `json:"eventType"`
			Actor     struct {
				ID string `json:"id"`
			} `json:"actor"`
			Target []struct {
				ID   string `json:"id"`
				Type string `json:"type"`
			} `json:"target"`
			Outcome struct {
				Result string `json:"result"`
			} `json:"outcome"`
			Client struct {
				IP    string `json:"ipAddress"`
				Agent struct {
					Raw string `json:"rawUserAgent"`
				} `json:"userAgent"`
			} `json:"client"`
		}
		if json.Unmarshal(b, &events) != nil || events == nil {
			return since, fmt.Errorf("%w (system log)", errShape)
		}
		for _, e := range events {
			if e.Published.IsZero() || e.Type == "" {
				return since, fmt.Errorf("%w (log event)", errShape)
			}
			if e.Published.After(through) {
				through = e.Published.UTC()
			}
			action := logged[e.Type]
			if action == "" || e.Actor.ID == "" {
				continue
			}
			resource := ""
			for _, t := range e.Target {
				if t.Type == "AppInstance" {
					resource = s.appID(t.ID)
				}
			}
			if resource == "" {
				resource = s.orgID()
			}
			outcome := "unknown"
			switch e.Outcome.Result {
			case "SUCCESS", "ALLOW":
				outcome = "success"
			case "FAILURE", "DENY":
				outcome = "denied"
			}
			if err := emit(connector.Activity{At: e.Published.UTC(), Principal: userID(e.Actor.ID), Resource: resource, Action: action, Outcome: outcome, Native: e.Type,
				Client: e.Client.Agent.Raw, Address: e.Client.IP}); err != nil {
				return since, err
			}
		}
		// The log always names a next page to poll; an empty one ends it.
		if len(events) == 0 || next == "" {
			return through, nil
		}
		if next == "elsewhere" {
			return since, errors.New("okta: the system log did not say how to go on within the organisation")
		}
		address = next
	}
	return since, errors.New("okta: the system log has too many pages")
}
