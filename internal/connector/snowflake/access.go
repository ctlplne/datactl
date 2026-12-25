package snowflake

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

func (s *session) userID(name string) string { return s.id("user", objectPath(name)) }
func (s *session) roleID(db, name string) string {
	if db != "" {
		return s.id("database_role", objectPath(db, name))
	}
	if name == "PUBLIC" {
		return s.id("public", "PUBLIC")
	}
	return s.id("role", objectPath(name))
}
func (s *session) shareID(name string) string { return s.id("share_reader", objectPath(name)) }

type userInfo struct {
	defaultRole string
	allRoles    bool // DEFAULT_SECONDARY_ROLES is ALL
}

type collector struct {
	s     *session
	scope connector.Scope
	emit  func(connector.AccessFact) error
	seen  map[string]bool
	users map[string]userInfo
	// resources by the key of kind and names
	resources map[string]string
	databases []string
}

func (c *collector) principal(p connector.Principal) error {
	if c.seen[p.Ref.ID] {
		return nil
	}
	c.seen[p.Ref.ID] = true
	p.Ref.Account = c.s.set.accountID
	return c.emit(connector.AccessFact{Principal: &p})
}

// role makes sure that a role which a grant names is a principal. A role that
// the list of roles does not have, such as one of an application, stands for
// members that are unknown.
func (c *collector) role(db, name, kind string) (string, error) {
	id := c.s.roleID(db, name)
	if c.seen[id] {
		return id, nil
	}
	path := objectPath(name)
	if db != "" {
		path = objectPath(db, name)
	}
	return id, c.principal(connector.Principal{Ref: connector.Ref{ID: id, Path: path}, Kind: "role", Name: name,
		Attributes: map[string]string{"role_type": kind, "members": connector.MembersUnknown}})
}

// ReadAccess reads users, roles, database roles, shares and their grants from
// ACCOUNT_USAGE. A row there can be up to two hours old, shares three.
//
// What a user holds at sign-in is PUBLIC and the default role with everything
// below it, or every granted role when DEFAULT_SECONDARY_ROLES is ALL. Other
// granted roles need a step, USE ROLE, so their memberships do not inherit.
// Privileges granted to a user directly work only with all secondary roles
// active. An owner has every privilege on the object, and still needs USAGE on
// its database and schema (security-access-control-overview).
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	c := &collector{s: s, scope: scope, emit: emit, seen: map[string]bool{}, users: map[string]userInfo{}, resources: map[string]string{}}
	if err := c.readResources(ctx); err != nil {
		return err
	}
	if err := c.principal(connector.Principal{Ref: connector.Ref{ID: s.roleID("", "PUBLIC"), Path: "PUBLIC"}, Kind: "everyone", Name: "PUBLIC",
		Attributes: map[string]string{"note": "every user and role holds what PUBLIC holds"}}); err != nil {
		return err
	}
	var gap error
	// keep records a part that could not be read completely.
	keep := func(err error) error {
		if errors.Is(err, connector.ErrIncomplete) {
			gap = err
			return nil
		}
		return err
	}
	for _, step := range []func(context.Context) error{c.readUsers, c.readRoles, c.readUserGrants, c.readRoleGrants} {
		if err := keep(step(ctx)); err != nil {
			return err
		}
	}
	if err := keep(c.readFutureGrants(ctx)); err != nil {
		return err
	}
	err := c.readShares(ctx)
	if errors.Is(err, connector.ErrDenied) {
		err = errors.Join(connector.ErrIncomplete, errors.New("the role cannot read what is shared with other accounts"))
	}
	if err := keep(err); err != nil {
		return err
	}
	return gap
}

// ReadObjectAccess reports every grant on the objects, with all identities and
// memberships, so that a table that a scan of changes found does not look as if
// nobody could read it. The grants of the account are read once for a session:
// Snowflake has no cheaper way to ask about single objects.
func (s *session) ReadObjectAccess(ctx context.Context, objects []connector.Ref, emit func(connector.AccessFact) error) error {
	s.mu.Lock()
	facts, gap, read := s.access, s.accessGap, s.accessRead
	s.mu.Unlock()
	if !read {
		err := s.ReadAccess(ctx, connector.Scope{}, func(f connector.AccessFact) error {
			if len(facts) >= maxResultRows {
				return fmt.Errorf("%w: %w", connector.ErrIncomplete, ErrTooLarge)
			}
			facts = append(facts, f)
			return nil
		})
		if err != nil && !errors.Is(err, connector.ErrIncomplete) {
			return err
		}
		gap = err
		s.mu.Lock()
		s.access, s.accessGap, s.accessRead = facts, gap, true
		s.mu.Unlock()
	}
	wanted := map[string]bool{}
	for _, o := range objects {
		wanted[o.ID] = true
	}
	for _, f := range facts {
		if f.Grant != nil && !wanted[f.Grant.Resource] {
			continue
		}
		if err := emit(f); err != nil {
			return err
		}
	}
	return gap
}

func (c *collector) readResources(ctx context.Context) error {
	s := c.s
	if err := s.all(ctx, statement{sql: qDatabases}, func(r row) error {
		if d := s.databaseObject(r); s.wanted(c.scope, d.name) {
			c.resources[key("DATABASE", d.name)] = d.obj.Ref.ID
			c.databases = append(c.databases, d.name)
		}
		return nil
	}); err != nil {
		return err
	}
	in := func(db, kind, id string, names ...string) {
		if c.resources[key("DATABASE", db)] != "" {
			c.resources[key(append([]string{kind}, names...)...)] = id
		}
	}
	if err := s.all(ctx, statement{sql: qSchemasAll}, func(r row) error {
		db := r.str("catalog_name")
		in(db, "SCHEMA", s.idn("schema", r.num("schema_id")), db, r.str("schema_name"))
		return nil
	}); err != nil {
		return err
	}
	if err := s.all(ctx, statement{sql: qTablesAll}, func(r row) error {
		db := r.str("table_catalog")
		if tableKinds[upperWords(r.str("table_type"))] != "" {
			in(db, "TABLE", s.idn("table", r.num("table_id")), db, r.str("table_schema"), r.str("table_name"))
		}
		return nil
	}); err != nil {
		return err
	}
	return s.all(ctx, statement{sql: qStagesAll}, func(r row) error {
		db := r.str("stage_catalog")
		in(db, "STAGE", s.idn("stage", r.num("stage_id")), db, r.str("stage_schema"), r.str("stage_name"))
		return nil
	})
}

func (c *collector) readUsers(ctx context.Context) error {
	now := time.Now()
	return c.s.all(ctx, statement{sql: qUsers}, func(r row) error {
		name := r.str("name")
		u := userInfo{defaultRole: r.str("default_role"), allRoles: strings.EqualFold(r.str("default_secondary_role"), "ALL")}
		c.users[name] = u
		kind := "user"
		if strings.Contains(upperWords(r.str("type")), "SERVICE") {
			kind = "service"
		}
		enabled := !strings.EqualFold(r.str("disabled"), "true")
		if e := millis(r, "expires_ms"); !e.IsZero() && !e.After(now) {
			enabled = false
		}
		return c.principal(connector.Principal{Ref: connector.Ref{ID: c.s.userID(name), Path: objectPath(name)}, Kind: kind, Name: name, Email: r.str("email"), Enabled: &enabled,
			Attributes: map[string]string{"login_name": r.str("login_name"), "default_role": u.defaultRole, "default_secondary_roles": r.str("default_secondary_role"), "type": r.str("type")}})
	})
}

func (c *collector) readRoles(ctx context.Context) error {
	return c.s.all(ctx, statement{sql: qRoles}, func(r row) error {
		name, db, kind := r.str("name"), "", upperWords(r.str("role_type"))
		if name == "PUBLIC" && kind == "ROLE" {
			return nil
		}
		path := objectPath(name)
		switch kind {
		case "ROLE":
		case "DATABASE_ROLE":
			db = r.str("role_database_name")
			if c.resources[key("DATABASE", db)] == "" {
				return nil
			}
			path = objectPath(db, name)
		default:
			return nil // made a principal when a grant names it
		}
		return c.principal(connector.Principal{Ref: connector.Ref{ID: c.s.roleID(db, name), Path: path}, Kind: "role", Name: path,
			Attributes: map[string]string{"role_type": kind, "owner": r.str("owner")}})
	})
}

// directGrants stands for what was granted to a user directly, which the user
// can use only after USE SECONDARY ROLES ALL. It is a step, as USE ROLE is, so
// that it counts neither for the table nor for the database and schema before.
func (c *collector) directGrants(user string) (string, error) {
	id := c.s.id("direct", objectPath(user))
	if c.seen[id] {
		return id, nil
	}
	if err := c.principal(connector.Principal{Ref: connector.Ref{ID: id, Path: objectPath(user)}, Kind: "role", Name: "direct grants to " + user,
		Attributes: map[string]string{"note": "privileges granted to the user itself, active only with all secondary roles"}}); err != nil {
		return "", err
	}
	return id, c.emit(connector.AccessFact{Membership: &connector.Membership{Member: c.s.userID(user), Group: id, Inherits: false,
		Attributes: map[string]string{"not_changeable": "it stands for the grants to the user"}}})
}

// membership emits one. A grant that Snowflake itself made, which shows with
// an empty GRANTED_BY, cannot be revoked and gets no change reference.
func (c *collector) membership(member, group string, inherits bool, by string, expires time.Time, ref changeRef) error {
	m := &connector.Membership{Member: member, Group: group, Inherits: inherits, ExpiresAt: expires, Attributes: map[string]string{}}
	if by == "" {
		m.Attributes["not_changeable"] = "granted by Snowflake itself"
	} else {
		m.ChangeRef = ref.String()
		m.Attributes["granted_by"] = by
	}
	return c.emit(connector.AccessFact{Membership: m})
}

func (c *collector) readUserGrants(ctx context.Context) error {
	return c.s.all(ctx, statement{sql: qGrantsToUsers}, func(r row) error {
		user, role := r.str("grantee_name"), r.str("role")
		u, known := c.users[user]
		if !known {
			return nil
		}
		group, err := c.role("", role, "ROLE")
		if err != nil {
			return err
		}
		return c.membership(c.s.userID(user), group, u.allRoles || role == u.defaultRole, r.str("granted_by"), millis(r, "expires_ms"),
			changeRef{Op: opMembership, To: toUser, Grantee: user, Role: role})
	})
}

// privilegeActions says what a privilege on a kind of object lets somebody do.
// The second result limits the grant to the object itself.
func privilegeActions(on, privilege string) (actions []string, thisOnly bool) {
	switch {
	case privilege == "IMPORTED PRIVILEGES" && on == "DATABASE":
		return []string{"read"}, false
	case on == "DATABASE" || on == "SCHEMA":
		switch privilege {
		case "USAGE":
			return []string{"list"}, true
		case "OWNERSHIP":
			return []string{"list", "admin"}, true
		}
		return nil, true
	case privilege == "OWNERSHIP":
		return []string{"read", "write", "delete", "admin"}, true
	case privilege == "SELECT", on == "STAGE" && (privilege == "READ" || privilege == "USAGE"):
		return []string{"read"}, true
	case privilege == "INSERT", privilege == "UPDATE", privilege == "WRITE":
		return []string{"write"}, true
	case privilege == "DELETE", privilege == "TRUNCATE":
		return []string{"delete"}, true
	}
	return nil, true
}

// target finds the object of a grant row.
func (c *collector) target(on, db, schema, name string) (string, []string) {
	switch on {
	case "DATABASE":
		return c.resources[key("DATABASE", name)], []string{name}
	case "SCHEMA":
		return c.resources[key("SCHEMA", db, name)], []string{db, name}
	case "STAGE":
		return c.resources[key("STAGE", db, schema, name)], []string{db, schema, name}
	}
	return c.resources[key("TABLE", db, schema, name)], []string{db, schema, name}
}

func (c *collector) readRoleGrants(ctx context.Context) error {
	s := c.s
	return s.all(ctx, statement{sql: qGrantsToRoles}, func(r row) error {
		on, privilege, name := upperWords(r.str("granted_on")), strings.ToUpper(r.str("privilege")), r.str("name")
		db, schema, by := r.str("table_catalog"), r.str("table_schema"), r.str("granted_by")
		grantee, to := r.str("grantee_name"), upperWords(r.str("granted_to"))
		// A database role receives grants only in its own database, so the
		// database of the object is the database of the role. The view has no
		// column of its own for it.
		ref := changeRef{Grantee: grantee}
		var who string
		var err error
		switch to {
		case "ROLE":
			ref.To = toRole
			who, err = c.role("", grantee, "ROLE")
		case "DATABASE_ROLE":
			ref.To = toDatabaseRole
			ref.Database = db
			if on == "DATABASE" {
				ref.Database = name
			}
			if c.resources[key("DATABASE", ref.Database)] == "" {
				return nil
			}
			who, err = c.role(ref.Database, grantee, "DATABASE_ROLE")
		case "USER":
			ref.To = toUser
			u, known := c.users[grantee]
			if !known {
				return nil
			}
			who = s.userID(grantee)
			if !u.allRoles {
				who, err = c.directGrants(grantee)
			}
		default: // applications and class instances
			who, err = c.role("", grantee, to)
		}
		if err != nil {
			return err
		}
		switch on {
		case "ROLE", "DATABASE_ROLE":
			if privilege != "USAGE" || to == "USER" {
				return nil // owning a role does not give what it holds
			}
			roleDB := ""
			if on == "DATABASE_ROLE" {
				roleDB = db
				if parts, err := splitName(name); db == "" && err == nil && len(parts) == 2 {
					roleDB, name = parts[0], parts[1]
				}
				if c.resources[key("DATABASE", roleDB)] == "" {
					return nil
				}
			}
			group, err := c.role(roleDB, name, on)
			if err != nil {
				return err
			}
			ref.Op, ref.Role, ref.RoleDB = opMembership, name, roleDB
			if to != "ROLE" && to != "DATABASE_ROLE" {
				by = ""
			}
			return c.membership(who, group, true, by, time.Time{}, ref)
		case "ACCOUNT":
			if privilege != "MANAGE GRANTS" {
				return nil
			}
			// Whoever may grant anything may grant themselves the right to read.
			for _, d := range c.databases {
				if err := c.emit(connector.AccessFact{Grant: &connector.Grant{Resource: c.resources[key("DATABASE", d)], Principal: who, Actions: []string{"admin", "share"},
					Native: "MANAGE GRANTS on the account", Effect: "allow", Attributes: map[string]string{"scope": "tree", "implicit": "manage_grants", "not_changeable": "a privilege on the account"}}}); err != nil {
					return err
				}
			}
			return nil
		}
		resource, names := c.target(on, db, schema, name)
		if resource == "" {
			return nil // not in the inventory: out of scope, or newer than the catalogue
		}
		actions, thisOnly := privilegeActions(on, privilege)
		if len(actions) == 0 {
			return nil
		}
		g := &connector.Grant{Resource: resource, Principal: who, Actions: actions, Native: privilege, Effect: "allow", GrantedBy: by,
			Attributes: map[string]string{"on": on, "grant_option": strings.ToLower(r.str("grant_option"))}}
		if thisOnly {
			g.Attributes["scope"] = "this"
		} else {
			g.Attributes["scope"] = "tree"
		}
		ref.Op, ref.Privilege, ref.On, ref.Names = opGrant, privilege, onWord(on), names
		switch {
		case privilege == "OWNERSHIP":
			g.Attributes["not_changeable"] = "ownership is moved with GRANT OWNERSHIP, not revoked"
		case by == "":
			g.Attributes["not_changeable"] = "granted by Snowflake itself"
		case (to == "ROLE" || to == "DATABASE_ROLE") && slices.Contains(revocable, privilege):
			g.ChangeRef = ref.String()
		}
		return c.emit(connector.AccessFact{Grant: g})
	})
}

// maxFutureScopes bounds the SHOW FUTURE GRANTS commands of one reading.
const maxFutureScopes = 2000

// readFutureGrants records on each database and schema who will be able to
// read the tables that are created in it later. It reports them as grants on
// the container itself, so that they give no right to any table that exists.
// SHOW shows what the role may see. An empty answer of a role without MANAGE
// GRANTS does not prove that there are none, and nothing here says so.
func (c *collector) readFutureGrants(ctx context.Context) error {
	if !c.s.set.futureGrants {
		return nil
	}
	var containers []string
	for k := range c.resources {
		if strings.HasPrefix(k, "DATABASE\x00") || strings.HasPrefix(k, "SCHEMA\x00") {
			containers = append(containers, k)
		}
	}
	slices.Sort(containers)
	refused := 0
	for i, k := range containers {
		if i >= maxFutureScopes {
			return fmt.Errorf("%w: future grants of more than %d databases and schemas are not read", connector.ErrIncomplete, maxFutureScopes)
		}
		parts := strings.Split(k, "\x00")
		err := c.s.showRows(ctx, "SHOW FUTURE GRANTS IN "+parts[0]+" "+qualified(parts[1:]...), func(r row) error {
			on, privilege, grantee := onWord(r.str("grant_on")), strings.ToUpper(r.str("privilege")), r.str("grantee_name")
			actions, _ := privilegeActions(strings.ReplaceAll(on, " ", "_"), privilege)
			if len(actions) == 0 || grantee == "" {
				return nil
			}
			db, kind := "", upperWords(r.str("grant_to"))
			if kind == "DATABASE_ROLE" {
				db = parts[1]
				if p, err := splitName(grantee); err == nil && len(p) == 2 {
					db, grantee = p[0], p[1]
				}
			}
			who, err := c.role(db, grantee, kind)
			if err != nil {
				return err
			}
			return c.emit(connector.AccessFact{Grant: &connector.Grant{Resource: c.resources[k], Principal: who, Actions: actions, Effect: "allow",
				Native:     privilege + " on future " + strings.ToLower(on) + " objects",
				Attributes: map[string]string{"scope": "this", "future": "true", "not_changeable": "revoke it with REVOKE ON FUTURE"}}})
		})
		switch {
		case errors.Is(err, connector.ErrDenied):
			refused++
		case err != nil:
			return err
		}
	}
	if refused > 0 {
		return fmt.Errorf("%w: the role may not show the future grants of %d databases and schemas, so who can read new tables there is unknown", connector.ErrIncomplete, refused)
	}
	return nil
}

// readShares makes each outbound share a reader whose members, the accounts it
// is offered to, are outside and unknown.
func (c *collector) readShares(ctx context.Context) error {
	s := c.s
	share := func(name, accounts string) (string, error) {
		id := s.shareID(name)
		p := connector.Principal{Ref: connector.Ref{ID: id, Path: objectPath(name)}, Kind: "external", Name: "share " + name,
			Attributes: map[string]string{"outside": "true", "target_accounts": accounts}}
		return id, c.principal(p)
	}
	if err := s.all(ctx, statement{sql: qShares}, func(r row) error {
		if db := r.str("database_name"); db != "" && c.resources[key("DATABASE", db)] == "" {
			return nil
		}
		_, err := share(r.str("name"), r.str("target_accounts"))
		return err
	}); err != nil {
		return err
	}
	return s.all(ctx, statement{sql: qGrantsToShares}, func(r row) error {
		on, privilege, name := upperWords(r.str("granted_on")), strings.ToUpper(r.str("privilege")), r.str("object_name")
		db, schema := r.str("object_database"), r.str("object_schema")
		if on == "DATABASE_ROLE" {
			if c.resources[key("DATABASE", db)] == "" {
				return nil
			}
			who, err := share(r.str("share_name"), "")
			if err != nil {
				return err
			}
			group, err := c.role(db, name, on)
			if err != nil {
				return err
			}
			return c.emit(connector.AccessFact{Membership: &connector.Membership{Member: who, Group: group, Inherits: true, Attributes: map[string]string{"not_changeable": "a share is changed by its owner"}}})
		}
		resource, _ := c.target(on, db, schema, name)
		actions, thisOnly := privilegeActions(on, privilege)
		if resource == "" || len(actions) == 0 {
			return nil
		}
		who, err := share(r.str("share_name"), "")
		if err != nil {
			return err
		}
		g := &connector.Grant{Resource: resource, Principal: who, Actions: actions, Native: privilege, Effect: "allow",
			Attributes: map[string]string{"on": on, "scope": "tree", "not_changeable": "a share is changed by its owner"}}
		if thisOnly {
			g.Attributes["scope"] = "this"
		}
		return c.emit(connector.AccessFact{Grant: g})
	})
}
