package redshift

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

type collector struct {
	s    *session
	emit func(connector.AccessFact) error
	err  error
	seen map[string]bool
	// objects by schema and name; schemas by name
	tables  map[string]string
	schemas map[string]string
	kinds   map[string]string
}

// out keeps the first error of emit, so that the handlers of rows stay short.
func (c *collector) out(f connector.AccessFact) {
	if c.err == nil {
		c.err = c.emit(f)
	}
}

func (s *session) principalID(kind, name string) string {
	if strings.EqualFold(kind, "public") {
		return s.id("public", "PUBLIC")
	}
	return s.id(strings.ToLower(kind), name)
}

// principal makes the user, group or role that a grant names.
func (c *collector) principal(kind, name string, p connector.Principal) string {
	kind = strings.ToLower(kind)
	id := c.s.principalID(kind, name)
	if c.seen[id] {
		return id
	}
	c.seen[id] = true
	p.Ref = connector.Ref{Account: c.s.set.target, ID: id, Path: objectPath(name)}
	p.Name = name
	if p.Kind == "" {
		p.Kind = map[string]string{"user": "user", "group": "group", "role": "role", "public": "everyone"}[kind]
		if p.Kind == "" {
			p.Kind, p.Attributes = "role", map[string]string{"members": connector.MembersUnknown}
		}
	}
	c.out(connector.AccessFact{Principal: &p})
	return id
}

func (c *collector) member(member, group string, ref *changeRef) {
	m := &connector.Membership{Member: member, Group: group, Inherits: true}
	if ref != nil {
		m.ChangeRef = ref.String()
	} else {
		m.Attributes = map[string]string{"not_changeable": "group membership is changed with ALTER GROUP"}
	}
	c.out(connector.AccessFact{Membership: m})
}

var actions = map[string][]string{"SELECT": {"read"}, "INSERT": {"write"}, "UPDATE": {"write"}, "DELETE": {"delete"}, "TRUNCATE": {"delete"}, "DROP": {"delete", "admin"}, "ALTER": {"admin"}}

// ReadAccess reads users, groups, roles and their grants. What the user that
// reads cannot see is a gap of the database or of each schema, with the
// statement that would open it. Superusers hold every right; an owner holds
// every right on its object. Reading a table also needs USAGE on its schema.
// Role and group memberships take no step. Default privileges are shown on the
// schema as rights to what will be created, and give nothing on what exists.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	r := s.reader
	rt, err := s.rightsOf(ctx, r)
	if err != nil {
		return err
	}
	// Facts are held back until the warehouse was asked whether it agrees with
	// what the views show.
	var held []connector.AccessFact
	c := &collector{s: s, emit: func(f connector.AccessFact) error {
		if len(held) >= maxRows {
			return fmt.Errorf("%w: more than %d permission facts", connector.ErrIncomplete, maxRows)
		}
		held = append(held, f)
		return nil
	}, seen: map[string]bool{}, tables: map[string]string{}, schemas: map[string]string{}, kinds: map[string]string{}}
	schemas, err := s.schemas(ctx, scope)
	if err != nil {
		return err
	}
	owners := map[string]string{} // object ID -> owner user id
	oids, nsOwner := map[string]string{}, map[string]string{}
	if err := optional(each(ctx, s.scan, qNamespaces, nil, func(v record) { nsOwner[v["nspname"]] = v["nspowner"] })); err != nil {
		return err
	}
	for _, sc := range schemas {
		id := s.schemaID(sc.name)
		c.schemas[sc.name] = id
		owners[id] = nsOwner[sc.name]
		relOwner := map[string]string{}
		if err := optional(each(ctx, s.scan, qClasses, []string{sc.name}, func(v record) { oids[key(sc.name, v["relname"])], relOwner[v["relname"]] = v["oid"], v["relowner"] })); err != nil {
			return err
		}
		if err := optional(each(ctx, s.scan, qTables, []string{sc.name}, func(v record) {
			name, oid := v["table_name"], oids[key(sc.name, v["table_name"])]
			if tableKinds[strings.ToLower(v["table_type"])] == "external_table" {
				oid = ""
			}
			c.tables[key(sc.name, name)] = s.tableID(oid, sc.name, name)
			owners[c.tables[key(sc.name, name)]] = relOwner[name]
		})); err != nil {
			return err
		}
	}
	public := c.principal("public", "PUBLIC", connector.Principal{Attributes: map[string]string{"note": "every user holds what PUBLIC holds"}})
	userName := map[string]string{} // usesysid -> name
	now := time.Now()
	var supers []string
	if err := each(ctx, r, qUsers, nil, func(v record) {
		name := v["usename"]
		userName[v["usesysid"]] = name
		enabled := true
		if until, err := time.Parse("2006-01-02 15:04:05", strings.TrimSuffix(v["valuntil"], "+00")); err == nil && until.Before(now) {
			enabled = false
		}
		id := c.principal("user", name, connector.Principal{Enabled: &enabled, Attributes: map[string]string{"superuser": strconv.FormatBool(v.yes("usesuper"))}})
		if v.yes("usesuper") {
			supers = append(supers, id)
		}
	}); err != nil {
		return err
	}
	// Who is in a group or holds a role is complete only with access to the
	// system tables. Without it, the members of a role are unknown.
	roleAttrs := func() map[string]string {
		if rt.systemTables {
			return map[string]string{}
		}
		return map[string]string{"members": connector.MembersUnknown}
	}
	if err := optional(each(ctx, r, qRoles, nil, func(v record) {
		c.principal("role", v["role_name"], connector.Principal{Attributes: roleAttrs()})
	})); err != nil {
		return err
	}
	if err := optional(each(ctx, r, qGroups, nil, func(v record) {
		group := c.principal("group", v["groname"], connector.Principal{})
		for _, uid := range strings.Split(strings.Trim(v["grolist"], "{}"), ",") {
			if name := userName[strings.TrimSpace(uid)]; name != "" {
				c.member(c.s.principalID("user", name), group, nil)
			}
		}
	})); err != nil {
		return err
	}
	if err := optional(each(ctx, r, qUserGrants, nil, func(v record) {
		user, role := v["user_name"], v["role_name"]
		c.member(c.principal("user", user, connector.Principal{}), c.principal("role", role, connector.Principal{Attributes: roleAttrs()}),
			&changeRef{Op: opRole, GranteeType: "user", Grantee: user, Role: role})
	})); err != nil {
		return err
	}
	if err := optional(each(ctx, r, qRoleParents, nil, func(v record) {
		parent, child := v["role_name"], v["granted_role_name"]
		c.member(c.principal("role", parent, connector.Principal{Attributes: roleAttrs()}), c.principal("role", child, connector.Principal{Attributes: roleAttrs()}),
			&changeRef{Op: opRole, GranteeType: "role", Grantee: parent, Role: child})
	})); err != nil {
		return err
	}
	database := s.databaseID()
	for _, id := range supers {
		c.out(connector.AccessFact{Grant: &connector.Grant{Resource: database, Principal: id, Actions: []string{"read", "write", "delete", "admin"}, Native: "SUPERUSER", Effect: "allow",
			Attributes: map[string]string{"implicit": "superuser", "scope": "tree", "not_changeable": "a superuser"}}})
	}
	for resource, uid := range owners {
		name := userName[uid]
		if name == "" {
			continue
		}
		c.out(connector.AccessFact{Grant: &connector.Grant{Resource: resource, Principal: c.s.principalID("user", name), Actions: []string{"read", "write", "delete", "admin"}, Native: "OWNER", Effect: "allow",
			Attributes: map[string]string{"scope": "this", "not_changeable": "ownership is moved with ALTER ... OWNER TO"}}})
	}
	_ = public
	grantee := func(v record, name, kind string) string {
		return c.principal(v[kind], v[name], connector.Principal{})
	}
	grant := func(resource, who, privilege string, acts []string, columns []string, scope string, ref *changeRef, why string) {
		g := &connector.Grant{Resource: resource, Principal: who, Actions: acts, Native: privilege, Effect: "allow", Columns: columns, Attributes: map[string]string{"scope": scope}}
		if ref != nil {
			g.ChangeRef = ref.String()
		} else {
			g.Attributes["not_changeable"] = why
		}
		c.out(connector.AccessFact{Grant: g})
	}
	direct := func(v record, ref changeRef) *changeRef {
		ref.GranteeType, ref.Grantee = strings.ToLower(v["identity_type"]), v["identity_name"]
		return &ref
	}
	if err := optional(each(ctx, r, qRelationPriv, nil, func(v record) {
		schema, table, priv := v["namespace_name"], v["relation_name"], strings.ToUpper(v["privilege_type"])
		if res, acts := c.tables[key(schema, table)], actions[priv]; res != "" && len(acts) > 0 {
			grant(res, grantee(v, "identity_name", "identity_type"), priv, acts, nil, "this", direct(v, changeRef{Op: opPrivilege, On: onTable, Schema: schema, Object: table, Privilege: priv}), "")
		}
	})); err != nil {
		return err
	}
	columns := map[[4]string][]string{}
	var columnOrder [][4]string
	columnRows := map[[4]string]record{}
	if err := optional(each(ctx, r, qColumnPriv, nil, func(v record) {
		k := [4]string{key(v["namespace_name"], v["relation_name"]), strings.ToUpper(v["privilege_type"]), strings.ToLower(v["identity_type"]), v["identity_name"]}
		if _, ok := columns[k]; !ok {
			columnOrder, columnRows[k] = append(columnOrder, k), v
		}
		columns[k] = append(columns[k], v["column_name"])
	})); err != nil {
		return err
	}
	for _, k := range columnOrder {
		v, cols := columnRows[k], columns[k]
		slices.Sort(cols)
		if res, acts := c.tables[k[0]], actions[k[1]]; res != "" && len(acts) > 0 {
			grant(res, grantee(v, "identity_name", "identity_type"), k[1], acts, cols, "this",
				direct(v, changeRef{Op: opPrivilege, On: onColumn, Schema: v["namespace_name"], Object: v["relation_name"], Privilege: k[1], Columns: cols}), "")
		}
	}
	// A privilege on a schema, and a scoped privilege on the tables of a schema
	// or database.
	scoped := func(v record, resource, on, schema string) {
		priv, scope := strings.ToUpper(v["privilege_type"]), strings.ToUpper(v["privilege_scope"])
		switch {
		case scope == "TABLES":
			if acts := actions[priv]; len(acts) > 0 {
				grant(resource, grantee(v, "identity_name", "identity_type"), priv+" for tables in "+on, acts, nil, "tree", nil, "revoke it with REVOKE ... FOR TABLES IN")
			}
		case scope == "SCHEMA" && (priv == "USAGE" || priv == "ALTER"):
			acts := []string{"list"}
			if priv == "ALTER" {
				acts = []string{"admin"}
			}
			grant(resource, grantee(v, "identity_name", "identity_type"), priv, acts, nil, "this", direct(v, changeRef{Op: opPrivilege, On: onSchema, Schema: schema, Privilege: priv}), "")
		}
	}
	if err := optional(each(ctx, r, qSchemaPriv, nil, func(v record) {
		if res := c.schemas[v["namespace_name"]]; res != "" {
			scoped(v, res, "schema", v["namespace_name"])
		}
	})); err != nil {
		return err
	}
	if err := optional(each(ctx, r, qDatabasePriv, nil, func(v record) {
		if scope := strings.ToUpper(v["privilege_scope"]); scope == "TABLES" {
			scoped(v, database, "database", "")
		}
	})); err != nil {
		return err
	}
	if err := optional(each(ctx, r, qDefaultPriv, nil, func(v record) {
		res, priv := c.schemas[v["schema_name"]], strings.ToUpper(v["privilege_type"])
		if res == "" {
			res = database
		}
		if acts := actions[priv]; len(acts) > 0 && strings.EqualFold(v["object_type"], "RELATION") {
			grant(res, grantee(v, "grantee_name", "grantee_type"), priv+" on tables that "+v["owner_name"]+" creates later", acts, nil, "this", nil, "change it with ALTER DEFAULT PRIVILEGES")
		}
	})); err != nil {
		return err
	}
	// Each share is a reader outside: who it goes to is not this warehouse's to say.
	shareID := map[string]string{}
	if err := optional(each(ctx, r, qShareObjects, nil, func(v record) {
		name, kind := v["share_name"], strings.ToLower(v["object_type"])
		id := shareID[name]
		if id == "" {
			id = s.id("share_reader", name)
			shareID[name] = id
			c.out(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{Account: s.set.target, ID: id, Path: objectPath(name)}, Kind: "external", Name: "datashare " + name,
				Attributes: map[string]string{"outside": "true", "members": connector.MembersUnknown}}})
		}
		schema, table, ok := strings.Cut(v["object_name"], ".")
		if res := c.tables[key(schema, table)]; ok && res != "" && (strings.Contains(kind, "table") || strings.Contains(kind, "view")) {
			grant(res, id, "datashare", []string{"read"}, nil, "this", nil, "a datashare is changed with ALTER DATASHARE")
			grant(c.schemas[schema], id, "USAGE", []string{"list"}, nil, "this", nil, "a datashare is changed with ALTER DATASHARE")
		}
	})); err != nil {
		return err
	}
	c.gaps(rt, schemas)
	if c.err != nil {
		return c.err
	}
	// A superuser sees every grant, and there is nothing to compare.
	if !rt.superuser && rt.relations {
		v, err := s.verify(ctx, r, c, held)
		if err != nil {
			return err
		}
		v.mark(held)
		c.gapsOfVerification(rt, schemas, v)
		if c.err != nil {
			return c.err
		}
	}
	for _, f := range held {
		if err := emit(f); err != nil {
			return err
		}
	}
	return nil
}

// gaps says where grants may exist that the user could not see, and which
// statement would let it see them.
func (c *collector) gaps(rt *rights, schemas []schemaInfo) {
	if !rt.systemTables {
		c.out(connector.AccessFact{Gap: &connector.Gap{Object: c.s.databaseID(),
			Reason: "grants on the database, schemas and columns and the holders of roles are not all visible: GRANT ACCESS SYSTEM TABLE TO ROLE <role of " + quote(rt.user) + ">"}})
	}
	if !rt.relations {
		for _, sc := range schemas {
			c.out(connector.AccessFact{Gap: &connector.Gap{Object: c.schemas[sc.name],
				Reason: "grants of others on the tables of this schema are not visible: ALTER USER " + quote(rt.user) + " SYSLOG ACCESS UNRESTRICTED"}})
		}
	}
}
