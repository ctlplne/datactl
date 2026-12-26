package opensearch

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

// maxGrants bounds what one read of permissions reports.
const maxGrants = 500000

// indexRule is one entry of a role about indices.
type indexRule struct {
	names    []matcher
	personal bool // exact username substitution, evaluated separately from shared patterns
	// gives lists the privileges one by one, so that each can be taken out.
	gives  []privilege
	query  bool     // documents are restricted by a query
	only   []string // fields that can be seen; empty means all
	except []string // fields that cannot be seen
	masked []string
}

type privilege struct {
	native  string
	actions []string
	ref     string // change reference
}

type role struct {
	name    string
	indices []indexRule
	cluster []string // actions of datactl on the cluster itself
	repo    []string // actions of datactl on snapshot repositories
}

// collected is what one read of permissions collects before it reports it.
type collected struct {
	principals    map[string]*connector.Principal
	memberships   map[string]connector.Membership
	grants        []connector.Grant
	gaps          cloudstore.Gaps
	unlistedUsers bool // external or unreadable accounts can hold a personal index
	full          bool // the bound on grants was reached
}

func (a *collected) principal(id, kind, name string) *connector.Principal {
	if p := a.principals[id]; p != nil {
		return p
	}
	p := &connector.Principal{Ref: connector.Ref{ID: id}, Kind: kind, Name: name, Attributes: map[string]string{}}
	a.principals[id] = p
	return p
}

func (a *collected) member(m connector.Membership) {
	m.Inherits = true
	key := m.Member + "\x00" + m.Group
	if old, ok := a.memberships[key]; !ok || old.ChangeRef == "" {
		a.memberships[key] = m
	}
}

func (a *collected) grant(g connector.Grant) {
	if len(a.grants) >= maxGrants {
		a.full = true
		return
	}
	g.Effect = "allow"
	a.grants = append(a.grants, g)
}

func userID(n string) string    { return "search:user:" + n }
func roleID(n string) string    { return "search:role:" + n }
func backendID(n string) string { return "search:backend:" + n }

// ReadAccess implements connector.AccessReader.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	inv, err := s.listInventory(ctx, scope)
	if err != nil {
		return err
	}
	a := &collected{principals: map[string]*connector.Principal{}, memberships: map[string]connector.Membership{}}
	t := &targets{s: s, inv: inv, fields: map[string][]string{}}
	err = s.repositories(ctx, func(o connector.Object) error {
		t.repositories = append(t.repositories, o.Ref.ID)
		return nil
	})
	if err != nil {
		return err
	}
	secured, err := s.security(ctx)
	if err != nil {
		return err
	}
	switch secured {
	case securityOff:
		// Something in front of the cluster can still ask for a sign-in, and
		// then nobody can say who gets through.
		open, err := s.open(ctx)
		if err != nil {
			return err
		}
		if !open {
			a.gaps.Object(s.clusterID(), "the cluster asks nobody to sign in but something in front of it does, so who can reach this is not known")
			break
		}
		a.principal("search:everyone", "everyone", "anybody who reaches the cluster")
		a.grant(connector.Grant{Resource: s.clusterID(), Principal: "search:everyone", Actions: everyAction, Native: "no security"})
		s.note("the cluster does not ask anybody to sign in: whoever reaches it can read, change and delete everything")
	default:
		if s.elastic {
			err = s.elasticAccess(ctx, a, t)
		} else {
			err = s.openAccess(ctx, a, t)
		}
		if err != nil {
			return err
		}
		if err := s.anonymous(ctx, a); err != nil {
			return err
		}
	}
	if err := a.emit(emit); err != nil {
		return err
	}
	if a.full {
		return errors.Join(connector.ErrIncomplete, errors.New("opensearch: more grants than one read reports"))
	}
	return nil
}

func (a *collected) emit(emit func(connector.AccessFact) error) error {
	ids := make([]string, 0, len(a.principals))
	for id := range a.principals {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		if err := emit(connector.AccessFact{Principal: a.principals[id]}); err != nil {
			return err
		}
	}
	keys := make([]string, 0, len(a.memberships))
	for k := range a.memberships {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		m := a.memberships[k]
		if err := emit(connector.AccessFact{Membership: &m}); err != nil {
			return err
		}
	}
	for i := range a.grants {
		if err := emit(connector.AccessFact{Grant: &a.grants[i]}); err != nil {
			return err
		}
	}
	return a.gaps.Emit(emit)
}

// targets are the objects that grants can be on.
type targets struct {
	s            *session
	inv          *inventory
	repositories []string
	fields       map[string][]string // the mapped fields of an index, read when a rule restricts fields
}

func (t *targets) columns(ctx context.Context, i *indexInfo) ([]string, error) {
	if f, ok := t.fields[i.name]; ok {
		return f, nil
	}
	m, err := t.s.readMapping(ctx, i.name)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, c := range m.columns() {
		out = append(out, c.Name)
	}
	t.fields[i.name] = out
	return out, nil
}

// visible applies the field rules to the fields of an index. A nil answer means
// that nothing is hidden.
func visible(fields, only, except []string) []string {
	hit := func(patterns []string, f string) bool {
		return slices.ContainsFunc(patterns, func(p string) bool {
			re := wildcard(p)
			// A rule on an object covers the fields inside it.
			for x := f; ; {
				if re.MatchString(x) {
					return true
				}
				i := strings.LastIndexByte(x, '.')
				if i < 0 {
					return false
				}
				x = x[:i]
			}
		})
	}
	var out []string
	for _, f := range fields {
		if f == columnID || (len(only) == 0 || hit(only, f)) && !hit(except, f) {
			out = append(out, f)
		}
	}
	if len(out) == len(fields) {
		return nil
	}
	return out
}

// reach is what a rule gives on one object.
type reach struct {
	name       string // the index or alias that matched
	columns    []string
	conditions []string
}

// over lists the objects that a rule covers and what it leaves open there.
func (t *targets) over(ctx context.Context, r *indexRule, found func(object string, x reach) error) error {
	match := func(name string) (bool, string) {
		if r.personal {
			return true, ""
		}
		ok, open := false, ""
		for _, m := range r.names {
			if !m.matches(name) {
				continue
			}
			if m.open == "" {
				return true, ""
			}
			ok, open = true, m.open
		}
		return ok, open
	}
	limits := func(i *indexInfo, extra ...string) (reach, error) {
		x := reach{conditions: extra}
		if r.query {
			x.conditions = append(x.conditions, "only the documents that the query of the role selects")
		}
		if len(r.masked) > 0 {
			x.conditions = append(x.conditions, "the values of "+strings.Join(r.masked, ", ")+" are masked")
		}
		if len(r.only)+len(r.except) > 0 {
			if i == nil {
				x.conditions = append(x.conditions, "only some fields")
				return x, nil
			}
			fields, err := t.columns(ctx, i)
			switch {
			case errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound):
				x.conditions = append(x.conditions, "only some fields")
			case err != nil:
				return x, err
			default:
				x.columns = visible(fields, r.only, r.except)
			}
		}
		return x, nil
	}
	nonEmpty := func(v ...string) []string { return slices.DeleteFunc(v, func(s string) bool { return s == "" }) }
	for _, i := range t.inv.indices {
		if ok, open := match(i.name); ok {
			x, err := limits(i, nonEmpty(open)...)
			if err != nil {
				return err
			}
			x.name = i.name
			if err := found(i.id, x); err != nil {
				return err
			}
			if !r.personal {
				continue
			}
		}
		// A right on an alias reaches the indices behind it through the alias.
		for _, alias := range i.aliases {
			ok, open := match(alias)
			if !ok {
				continue
			}
			x, err := limits(i, nonEmpty("only through the alias "+alias, open)...)
			if err != nil {
				return err
			}
			x.name = alias
			if t.filtered(alias) {
				x.conditions = append(x.conditions, "only the documents that the filter of the alias selects")
			}
			if err := found(i.id, x); err != nil {
				return err
			}
		}
	}
	for _, al := range t.inv.aliases {
		if ok, open := match(al.name); ok {
			x, err := limits(nil, nonEmpty(open)...)
			if err != nil {
				return err
			}
			x.name = al.name
			if err := found(t.s.aliasID(al.name), x); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *targets) filtered(alias string) bool {
	return slices.ContainsFunc(t.inv.aliases, func(a aliasInfo) bool { return a.name == alias && a.filtered })
}

// OpenSearch connects a user to a role directly or through one mapping
// group. Resolve the intersection once per role, never per index.
func (a *collected) holders(role string) map[string]bool {
	holders := map[string]bool{}
	for _, m := range a.memberships {
		if m.Group == role {
			holders[m.Member] = true
		}
	}
	for _, m := range a.memberships {
		if holders[m.Group] && strings.HasPrefix(m.Member, "search:user:") {
			holders[m.Member] = true
		}
	}
	return holders
}

// grantRole keeps shared grants on the role. A grant bound to the login
// name cannot be shared with the other members of that role.
func (s *session) grantRole(ctx context.Context, a *collected, t *targets, to string, r *role) error {
	var holders map[string]bool
	for i := range r.indices {
		rule := &r.indices[i]
		if rule.personal && holders == nil {
			holders = a.holders(to)
		}
		err := t.over(ctx, rule, func(object string, x reach) error {
			principal := to
			if rule.personal {
				principal = userID(x.name)
				if !holders[principal] {
					if a.unlistedUsers {
						a.gaps.Object(object, "a user named after this index or alias may hold the role, but not all users can be listed")
					}
					return nil
				}
			}
			for _, p := range rule.gives {
				a.grant(connector.Grant{Resource: object, Principal: principal, Actions: p.actions, Native: p.native,
					Columns: x.columns, Condition: strings.Join(x.conditions, "; "), ChangeRef: p.ref,
					Attributes: map[string]string{"scope": "this", "role": r.name}})
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	s.grantCluster(a, t, to, r.name, r.cluster, r.repo)
	return nil
}

func (s *session) grantCluster(a *collected, t *targets, to, roleName string, cluster, repo []string) {
	attr := map[string]string{"scope": "this", "role": roleName}
	if len(cluster) > 0 {
		a.grant(connector.Grant{Resource: s.clusterID(), Principal: to, Actions: cluster, Native: "cluster privileges", Attributes: attr})
	}
	if len(repo) > 0 {
		for _, id := range t.repositories {
			a.grant(connector.Grant{Resource: id, Principal: to, Actions: repo, Native: "snapshot privileges", Attributes: attr})
		}
	}
}

// unread records that a part of the permissions could not be read. Any other
// failure ends the read.
func (s *session) unread(a *collected, what string, err error) error {
	if !errors.Is(err, connector.ErrDenied) {
		return err
	}
	a.gaps.Object(s.clusterID(), what+" may not be read, so who can reach this is not fully known")
	return nil
}

type security int

const (
	securityOn security = iota
	securityOff
)

// security tells whether the cluster asks for a sign-in at all.
func (s *session) security(ctx context.Context) (security, error) {
	if s.elastic {
		var x struct {
			Features struct {
				Security struct {
					Enabled *bool `json:"enabled"`
				} `json:"security"`
			} `json:"features"`
		}
		err := s.c.get(ctx, "/_xpack", nil, &x)
		switch {
		case errors.Is(err, connector.ErrDenied):
			return securityOn, nil // a refusal is itself a kind of security
		case err != nil:
			return securityOn, err
		case x.Features.Security.Enabled != nil && !*x.Features.Security.Enabled:
			return securityOff, nil
		}
		return securityOn, nil
	}
	err := s.c.get(ctx, "/_plugins/_security/authinfo", nil, nil)
	// Without the security plugin nothing answers under its path.
	if code := status(err); code == 400 || code == 404 {
		return securityOff, nil
	}
	if errors.Is(err, connector.ErrDenied) {
		return securityOn, nil
	}
	return securityOn, err
}

// open tells whether a request without a credential gets an answer.
func (s *session) open(ctx context.Context) (bool, error) {
	bare, err := newClient(ctx, s.cfg, s.set, "", "", readRequests)
	if err != nil {
		return false, err
	}
	defer bare.close()
	err = bare.get(ctx, "/", nil, nil)
	if errors.Is(err, connector.ErrDenied) {
		return false, nil
	}
	return err == nil, err
}

// anonymous asks the cluster who a request without a credential is.
func (s *session) anonymous(ctx context.Context, a *collected) error {
	bare, err := newClient(ctx, s.cfg, s.set, "", "", readRequests)
	if err != nil {
		return err
	}
	defer bare.close()
	var who struct {
		User     string   `json:"username"`
		OSUser   string   `json:"user_name"`
		Roles    []string `json:"roles"`
		Backends []string `json:"backend_roles"`
	}
	path := "/_plugins/_security/authinfo"
	if s.elastic {
		path = "/_security/_authenticate"
	}
	err = bare.get(ctx, path, nil, &who)
	if errors.Is(err, connector.ErrDenied) {
		return nil // nobody gets in without a credential
	}
	if err != nil {
		return err
	}
	a.principal("search:anonymous", "anonymous", "requests without a credential")
	for _, r := range who.Roles {
		if r == "own_index" {
			continue
		}
		a.principal(roleID(r), "role", r)
		a.member(connector.Membership{Member: "search:anonymous", Group: roleID(r)})
	}
	for _, b := range who.Backends {
		a.principal(backendID(b), "group", b)
		a.member(connector.Membership{Member: "search:anonymous", Group: backendID(b)})
	}
	s.note("requests without a credential are accepted")
	return nil
}

// OpenSearch ----------------------------------------------------------------

type osUser struct {
	Reserved bool     `json:"reserved"`
	Backends []string `json:"backend_roles"`
	Roles    []string `json:"opendistro_security_roles"`
}

type osRole struct {
	Reserved bool     `json:"reserved"`
	Static   bool     `json:"static"`
	Cluster  []string `json:"cluster_permissions"`
	Indices  []struct {
		Patterns []string `json:"index_patterns"`
		DLS      string   `json:"dls"`
		FLS      []string `json:"fls"`
		Masked   []string `json:"masked_fields"`
		Actions  []string `json:"allowed_actions"`
	} `json:"index_permissions"`
}

type osMapping struct {
	Users    []string `json:"users"`
	Backends []string `json:"backend_roles"`
	And      []string `json:"and_backend_roles"`
	Hosts    []string `json:"hosts"`
}

const securityAPI = "/_plugins/_security/api/"

func (s *session) actionGroups(ctx context.Context) (map[string][]string, error) {
	var out map[string]struct {
		Actions []string `json:"allowed_actions"`
	}
	if err := s.c.get(ctx, securityAPI+"actiongroups", nil, &out); err != nil {
		return nil, err
	}
	groups := map[string][]string{}
	for n, g := range out {
		groups[n] = g.Actions
	}
	return groups, nil
}

// openRole translates one role of the security plugin.
func openRole(name string, r osRole, groups map[string][]string) (*role, bool) {
	out := &role{name: name}
	unknown := false
	cluster, u := expand(r.Cluster, groups)
	unknown = unknown || u
	for _, p := range cluster {
		re := wildcard(p)
		if re.MatchString("restapi:admin/roles") || re.MatchString("cluster:admin/opendistro_security/roles/put") {
			out.cluster = []string{aAdmin}
		}
		if re.MatchString("cluster:admin/snapshot/restore") {
			out.repo = appendNew(out.repo, aRead)
		}
		if re.MatchString("cluster:admin/repository/put") {
			out.repo = appendNew(out.repo, aAdmin)
		}
	}
	for _, e := range r.Indices {
		rule := indexRule{query: strings.TrimSpace(e.DLS) != ""}
		personal := false
		for _, p := range e.Patterns {
			if p == "${user_name}" || p == "${user.name}" {
				personal = true
				continue
			}
			rule.names = append(rule.names, indexMatcher(p))
		}
		for _, f := range e.FLS {
			if x, ok := strings.CutPrefix(f, "~"); ok {
				rule.except = append(rule.except, x)
			} else {
				rule.only = append(rule.only, f)
			}
		}
		for _, f := range e.Masked {
			field, _, _ := strings.Cut(f, "::")
			rule.masked = append(rule.masked, field)
		}
		patterns, u := expand(e.Actions, groups)
		unknown = unknown || u
		var actions []string
		for _, p := range patterns {
			for _, x := range fromActions(p) {
				actions = appendNew(actions, x)
			}
		}
		if len(actions) > 0 {
			slices.Sort(actions)
			rule.gives = []privilege{{native: clip(strings.Join(e.Actions, ",")), actions: actions}}
			if len(rule.names) > 0 {
				out.indices = append(out.indices, rule)
			}
			if personal {
				rule.names, rule.personal = nil, true
				out.indices = append(out.indices, rule)
			}
		}
	}
	slices.Sort(out.repo)
	return out, unknown
}

func appendNew(list []string, v string) []string {
	if slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

func clip(s string) string {
	if len(s) > 200 {
		return strings.ToValidUTF8(s[:200], "")
	}
	return s
}

func sortedKeys[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *session) openAccess(ctx context.Context, a *collected, t *targets) error {
	var users map[string]osUser
	var roles map[string]osRole
	var mappings map[string]osMapping
	usersErr := s.c.get(ctx, securityAPI+"internalusers", nil, &users)
	if usersErr != nil {
		if err := s.unread(a, "the internal users", usersErr); err != nil {
			return err
		}
	}
	rolesErr := s.c.get(ctx, securityAPI+"roles", nil, &roles)
	if rolesErr != nil {
		if err := s.unread(a, "the roles", rolesErr); err != nil {
			return err
		}
	}
	if err := s.c.get(ctx, securityAPI+"rolesmapping", nil, &mappings); err != nil {
		if err := s.unread(a, "the role mappings", err); err != nil {
			return err
		}
	}
	groups, err := s.actionGroups(ctx)
	if err != nil {
		if err := s.unread(a, "the action groups", err); err != nil {
			return err
		}
	}
	// Whether somebody other than the internal users can hold a backend role.
	outside := true
	var cfg struct {
		Config struct {
			Dynamic struct {
				Authc map[string]struct {
					Enabled *bool `json:"http_enabled"`
					Backend struct {
						Type string `json:"type"`
					} `json:"authentication_backend"`
				} `json:"authc"`
				Authz map[string]json.RawMessage `json:"authz"`
			} `json:"dynamic"`
		} `json:"config"`
	}
	switch err := s.c.get(ctx, securityAPI+"securityconfig", nil, &cfg); {
	case err == nil && len(cfg.Config.Dynamic.Authc) > 0:
		outside = len(cfg.Config.Dynamic.Authz) > 0
		for _, d := range cfg.Config.Dynamic.Authc {
			if t := d.Backend.Type; (d.Enabled == nil || *d.Enabled) && t != "intern" && t != "internal" {
				outside = true
			}
		}
	case err != nil && !errors.Is(err, connector.ErrDenied) && !errors.Is(err, connector.ErrNotFound):
		return err
	}
	a.unlistedUsers = outside || usersErr != nil
	if outside {
		s.note("users of outside realms are not listed; a backend role says that its members are unknown")
	}
	backend := func(b string) string {
		p := a.principal(backendID(b), "group", b)
		if outside || usersErr != nil {
			p.Attributes["members"] = connector.MembersUnknown
		}
		return p.Ref.ID
	}
	holds := func(member, name, ref string) {
		a.principal(roleID(name), "role", name)
		a.member(connector.Membership{Member: member, Group: roleID(name), ChangeRef: ref})
	}
	for _, n := range sortedKeys(users) {
		u := users[n]
		p := a.principal(userID(n), "user", n)
		if u.Reserved {
			p.Attributes["reserved"] = "true"
		}
		for _, b := range u.Backends {
			a.member(connector.Membership{Member: p.Ref.ID, Group: backend(b)})
		}
		for _, r := range u.Roles {
			holds(p.Ref.ID, r, "")
		}
	}
	for _, name := range sortedKeys(mappings) {
		m := mappings[name]
		for _, entry := range m.Users {
			ref := mappingRef(name, "users", entry)
			switch {
			case entry == "*":
				p := a.principal("search:signed-in", "everyone", "everybody who signs in")
				holds(p.Ref.ID, name, ref)
				for u := range users {
					a.member(connector.Membership{Member: userID(u), Group: p.Ref.ID})
				}
			case strings.ContainsAny(entry, "*?"):
				p := a.principal("search:pattern:"+entry, "group", "users named like "+entry)
				p.Attributes["members"] = connector.MembersUnknown
				holds(p.Ref.ID, name, ref)
				re := wildcard(entry)
				for u := range users {
					if re.MatchString(u) {
						a.member(connector.Membership{Member: userID(u), Group: p.Ref.ID})
					}
				}
			default:
				if _, ok := users[entry]; !ok {
					a.principal(userID(entry), "external", entry)
				}
				holds(userID(entry), name, ref)
			}
		}
		for _, b := range m.Backends {
			holds(backend(b), name, mappingRef(name, "backend_roles", b))
		}
		if len(m.And) > 0 {
			p := a.principal("search:all-of:"+name, "group", "holders of all of "+strings.Join(m.And, ", "))
			if outside || usersErr != nil {
				p.Attributes["members"] = connector.MembersUnknown
			}
			holds(p.Ref.ID, name, "")
			for n, u := range users {
				if !slices.ContainsFunc(m.And, func(b string) bool { return !slices.Contains(u.Backends, b) }) {
					a.member(connector.Membership{Member: userID(n), Group: p.Ref.ID})
				}
			}
		}
		if len(m.Hosts) > 0 {
			p := a.principal("search:hosts:"+name, "group", "requests from the hosts of the mapping of "+name)
			p.Attributes["members"] = connector.MembersUnknown
			holds(p.Ref.ID, name, "")
		}
	}
	// Every role that is held or defined, with what it gives.
	for _, n := range sortedKeys(roles) {
		a.principal(roleID(n), "role", n)
		r, unknown := openRole(n, roles[n], groups)
		if unknown {
			a.gaps.Object(s.clusterID(), "a role names a permission that is not understood, so who can reach this is not fully known")
		}
		if err := s.grantRole(ctx, a, t, roleID(n), r); err != nil {
			return err
		}
	}
	return nil
}

// Elasticsearch -------------------------------------------------------------

type esRole struct {
	Cluster []string `json:"cluster"`
	Indices []struct {
		Names         []string        `json:"names"`
		Privileges    []string        `json:"privileges"`
		Query         json.RawMessage `json:"query"`
		FieldSecurity *struct {
			Grant  []string `json:"grant"`
			Except []string `json:"except"`
		} `json:"field_security"`
	} `json:"indices"`
	Metadata map[string]any `json:"metadata"`
}

// superuser is built in and can do everything.
var superuser = &role{name: "superuser", cluster: []string{aAdmin}, repo: []string{aAdmin, aRead},
	indices: []indexRule{{names: []matcher{indexMatcher("*")}, gives: []privilege{{native: "all", actions: everyAction}}}}}

// elasticRole translates one role or role descriptor. Each privilege of an
// index entry is kept apart, so that it can be taken out by itself.
func elasticRole(name string, r esRole, changeable bool) (*role, bool) {
	out := &role{name: name}
	unknown := false
	for _, p := range r.Cluster {
		switch p {
		case "all":
			out.cluster, out.repo = []string{aAdmin}, []string{aAdmin, aRead}
		case "manage_security":
			out.cluster = []string{aAdmin}
		case "manage", "create_snapshot":
			out.repo = appendNew(out.repo, aRead)
		}
	}
	for _, e := range r.Indices {
		rule := indexRule{query: len(e.Query) > 0 && string(e.Query) != `""` && string(e.Query) != "null"}
		for _, p := range e.Names {
			rule.names = append(rule.names, indexMatcher(p))
		}
		if f := e.FieldSecurity; f != nil {
			if !slices.Equal(f.Grant, []string{"*"}) {
				rule.only = f.Grant
			}
			rule.except = f.Except
		}
		for _, p := range e.Privileges {
			actions, known := elasticIndex[p]
			switch {
			case known:
			case strings.HasPrefix(p, "indices:"):
				actions = fromActions(p)
			default:
				unknown = true
			}
			if len(actions) == 0 {
				continue
			}
			g := privilege{native: p, actions: actions}
			if changeable {
				g.ref = grantRef(name, e.Names, p)
			}
			rule.gives = append(rule.gives, g)
		}
		if len(rule.gives) > 0 {
			out.indices = append(out.indices, rule)
		}
	}
	slices.Sort(out.repo)
	return out, unknown
}

type esKey struct {
	ID          string              `json:"id"`
	Name        string              `json:"name"`
	Invalidated bool                `json:"invalidated"`
	Expiration  int64               `json:"expiration"`
	Username    string              `json:"username"`
	Descriptors map[string]esRole   `json:"role_descriptors"`
	LimitedBy   []map[string]esRole `json:"limited_by"`
}

func (s *session) elasticAccess(ctx context.Context, a *collected, t *targets) error {
	var users map[string]struct {
		Roles    []string       `json:"roles"`
		Enabled  *bool          `json:"enabled"`
		Metadata map[string]any `json:"metadata"`
	}
	var roles map[string]esRole
	var mappings map[string]struct {
		Enabled   *bool             `json:"enabled"`
		Roles     []string          `json:"roles"`
		Templates []json.RawMessage `json:"role_templates"`
	}
	if err := s.c.get(ctx, "/_security/user", nil, &users); err != nil {
		if err := s.unread(a, "the users", err); err != nil {
			return err
		}
	}
	rolesErr := s.c.get(ctx, "/_security/role", nil, &roles)
	if rolesErr != nil {
		if err := s.unread(a, "the roles", rolesErr); err != nil {
			return err
		}
	}
	if err := s.c.get(ctx, "/_security/role_mapping", nil, &mappings); err != nil {
		if err := s.unread(a, "the role mappings", err); err != nil {
			return err
		}
	}
	held := map[string]bool{}
	holds := func(member, name string) {
		held[name] = true
		a.principal(roleID(name), "role", name)
		a.member(connector.Membership{Member: member, Group: roleID(name)})
	}
	for _, n := range sortedKeys(users) {
		u := users[n]
		p := a.principal(userID(n), "user", n)
		p.Enabled = u.Enabled
		if u.Metadata["_reserved"] == true {
			p.Attributes["reserved"] = "true"
		}
		for _, r := range u.Roles {
			holds(p.Ref.ID, r)
		}
	}
	for _, name := range sortedKeys(mappings) {
		m := mappings[name]
		if m.Enabled != nil && !*m.Enabled {
			continue
		}
		p := a.principal("search:mapping:"+name, "group", "users that the role mapping "+name+" selects")
		p.Attributes["members"] = connector.MembersUnknown
		for _, r := range m.Roles {
			holds(p.Ref.ID, r)
		}
		if len(m.Templates) > 0 {
			a.gaps.Object(s.clusterID(), "a role mapping makes role names from a template, so what its users can reach is not known")
		}
	}
	for _, n := range sortedKeys(roles) {
		held[n] = true
		a.principal(roleID(n), "role", n)
		reserved := roles[n].Metadata["_reserved"] == true
		r, unknown := elasticRole(n, roles[n], !reserved)
		if unknown {
			a.gaps.Object(s.clusterID(), "a role names a privilege that is not understood, so who can reach this is not fully known")
		}
		if err := s.grantRole(ctx, a, t, roleID(n), r); err != nil {
			return err
		}
	}
	for _, n := range sortedKeys(held) {
		if _, ok := roles[n]; ok {
			continue
		}
		switch {
		case n == "superuser":
			if err := s.grantRole(ctx, a, t, roleID(n), superuser); err != nil {
				return err
			}
		case rolesErr == nil:
			a.gaps.Object(s.clusterID(), "a role is held that the cluster does not describe, such as a role kept in a file, so who can reach this is not fully known")
		}
	}
	return s.apiKeys(ctx, a, t)
}

// apiKeys reports the keys. A key can do what its own descriptors and the
// rights of whoever made it both allow.
func (s *session) apiKeys(ctx context.Context, a *collected, t *targets) error {
	var out struct {
		Keys []esKey `json:"api_keys"`
	}
	if err := s.c.get(ctx, "/_security/api_key", map[string][]string{"with_limited_by": {"true"}}, &out); err != nil {
		return s.unread(a, "the API keys", err)
	}
	for _, k := range out.Keys {
		if k.Invalidated || k.Expiration > 0 && time.UnixMilli(k.Expiration).Before(time.Now()) {
			continue
		}
		p := a.principal("search:apikey:"+k.ID, "application", "API key "+k.Name)
		p.Attributes["owner"] = k.Username
		var expires time.Time
		if k.Expiration > 0 {
			expires = time.UnixMilli(k.Expiration).UTC()
		}
		var limit, own []esRole
		for _, set := range k.LimitedBy {
			for _, n := range sortedKeys(set) {
				limit = append(limit, set[n])
			}
		}
		for _, n := range sortedKeys(k.Descriptors) {
			own = append(own, k.Descriptors[n])
		}
		if len(limit) == 0 {
			a.gaps.Object(s.clusterID(), "what limits an API key is not shown, so what it can reach is not known")
			continue
		}
		have, err := s.holding(ctx, a, t, limit)
		if err != nil {
			return err
		}
		if len(own) > 0 {
			ask, err := s.holding(ctx, a, t, own)
			if err != nil {
				return err
			}
			have = both(ask, have)
		}
		for _, object := range sortedKeys(have) {
			for _, h := range have[object] {
				a.grant(connector.Grant{Resource: object, Principal: p.Ref.ID, Actions: h.actions, Native: "API key",
					Columns: h.columns, Condition: h.condition, ExpiresAt: expires, Attributes: map[string]string{"scope": "this"}})
			}
		}
	}
	return nil
}

// holding is what a set of role descriptors gives, object by object.
type holding struct {
	actions   []string
	columns   []string // nil means all
	condition string
}

func (s *session) holding(ctx context.Context, a *collected, t *targets, list []esRole) (map[string][]holding, error) {
	out := map[string][]holding{}
	for _, d := range list {
		r, unknown := elasticRole("", d, false)
		if unknown {
			a.gaps.Object(s.clusterID(), "an API key names a privilege that is not understood")
		}
		for i := range r.indices {
			rule := &r.indices[i]
			var actions []string
			for _, p := range rule.gives {
				for _, x := range p.actions {
					actions = appendNew(actions, x)
				}
			}
			slices.Sort(actions)
			if err := t.over(ctx, rule, func(object string, x reach) error {
				out[object] = append(out[object], holding{actions, x.columns, strings.Join(x.conditions, "; ")})
				return nil
			}); err != nil {
				return nil, err
			}
		}
		if len(r.cluster) > 0 {
			out[s.clusterID()] = append(out[s.clusterID()], holding{actions: r.cluster})
		}
		for _, id := range t.repositories {
			if len(r.repo) > 0 {
				out[id] = append(out[id], holding{actions: r.repo})
			}
		}
	}
	return out, nil
}

// both keeps what is in a and in b: every pair of ways, with the actions that
// both give and what either leaves open.
func both(a, b map[string][]holding) map[string][]holding {
	out := map[string][]holding{}
	for object, ways := range a {
		seen := map[string]bool{}
		for _, x := range ways {
			for _, y := range b[object] {
				h := holding{columns: x.columns, condition: x.condition}
				for _, v := range x.actions {
					if slices.Contains(y.actions, v) {
						h.actions = append(h.actions, v)
					}
				}
				if y.columns != nil {
					if h.columns == nil {
						h.columns = y.columns
					} else {
						h.columns = slices.DeleteFunc(slices.Clone(h.columns), func(c string) bool { return !slices.Contains(y.columns, c) })
					}
				}
				if y.condition != "" && y.condition != h.condition {
					h.condition = strings.TrimPrefix(h.condition+"; "+y.condition, "; ")
				}
				key := strings.Join(h.actions, ",") + "|" + strconv.Itoa(len(h.columns)) + "|" + strings.Join(h.columns, ",") + "|" + h.condition
				if len(h.actions) > 0 && !seen[key] {
					seen[key] = true
					out[object] = append(out[object], h)
				}
			}
		}
	}
	return out
}
