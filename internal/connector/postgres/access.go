package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/connector"
)

// ReadAccess emits principals, memberships and grants.
//
// How to read the facts:
//   - Principal kind "everyone" is PUBLIC; every role holds what PUBLIC holds.
//   - A membership with Inherits=false gives no privileges, only the ability
//     to SET ROLE to the group where the set option allows it.
//   - Table and column grants are ACL entries, with NULL ACLs expanded to the
//     documented defaults. The owner appears through its own ACL entries and,
//     separately, as an OWNER grant with the admin action.
//   - Table access needs USAGE on the schema as well. Each table or column
//     grant carries Attributes["schema_usage"] = granted or missing for that
//     grantee, and schema USAGE grants are emitted as facts of their own.
//   - Superusers and the predefined roles pg_read_all_data and
//     pg_write_all_data are implicit grants on the database object, flagged
//     with Attributes["implicit"].
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	sys, dbs, err := s.listDatabases(ctx)
	if err != nil {
		return err
	}
	var roles []roleRow
	var version int
	err = s.inTx(ctx, s.primaryDB(), func(tx pgx.Tx, pc *pconn) error {
		version = pc.info.versionNum
		var err error
		roles, err = s.readRoles(ctx, tx, sys, version, emit)
		return err
	})
	if err != nil {
		return err
	}
	byOID := map[uint32]roleRow{}
	for _, r := range roles {
		byOID[r.oid] = r
	}
	var dbOwnerRole *roleRow
	for i := range roles {
		if roles[i].name == "pg_database_owner" {
			dbOwnerRole = &roles[i]
		}
	}
	for _, d := range dbs {
		if !scope.MayContain(d.name) {
			continue
		}
		dbRes := dbID(sys, d.oid)
		// Implicit access of superusers and predefined roles on this database.
		for _, r := range roles {
			if r.super {
				if err := emitGrant(emit, connector.Grant{Resource: dbRes, Principal: roleID(sys, r.oid), Actions: []string{"read", "write", "delete", "admin"}, Native: "SUPERUSER",
					Effect: "allow", Attributes: map[string]string{"implicit": "superuser", "scope": "every object, regardless of ACLs and row security"}}); err != nil {
					return err
				}
			}
			var covers string
			var acts []string
			switch r.name {
			case "pg_read_all_data":
				covers, acts = "SELECT on all tables, views and sequences, USAGE on all schemas", []string{"read"}
			case "pg_write_all_data":
				covers, acts = "INSERT, UPDATE and DELETE on all tables, USAGE on all schemas", []string{"write", "delete"}
			case "pg_read_server_files", "pg_write_server_files", "pg_execute_server_program":
				covers, acts = "reads or writes files or runs programs on the database server through COPY", []string{"admin"}
			}
			if covers != "" {
				if err := emitGrant(emit, connector.Grant{Resource: dbRes, Principal: roleID(sys, r.oid), Actions: acts, Native: r.name + " (predefined role)", Effect: "allow",
					Attributes: map[string]string{"implicit": "predefined_role", "covers": covers}}); err != nil {
					return err
				}
			}
		}
		if dbOwnerRole != nil {
			if err := emit(connector.AccessFact{Membership: &connector.Membership{Member: roleID(sys, d.ownerOID), Group: roleID(sys, dbOwnerRole.oid), Inherits: true,
				Condition:  "implicit: owner of database " + d.name,
				Attributes: map[string]string{"implicit": "database_owner", "database": d.name, "database_id": dbRes}}}); err != nil {
				return err
			}
		}
		if err := emitGrant(emit, connector.Grant{Resource: dbRes, Principal: roleID(sys, d.ownerOID), Actions: []string{"admin"}, Native: "OWNER", Effect: "allow",
			Attributes: map[string]string{"implicit": "ownership"}}); err != nil {
			return err
		}
		if err := s.readDatabaseACL(ctx, sys, d, emit); err != nil {
			return err
		}
		if !d.canOpen || !d.allowConn {
			continue
		}
		if err := s.readObjectAccess(ctx, sys, d, scope, byOID, emit); err != nil {
			return err
		}
	}
	return nil
}

type roleRow struct {
	oid                                                       uint32
	name                                                      string
	super, inherit, createRole, createDB, login, repl, bypass bool
	connLimit                                                 int
	validUntil                                                *time.Time
}

func emitGrant(emit func(connector.AccessFact) error, g connector.Grant) error {
	return emit(connector.AccessFact{Grant: &g})
}

func (s *session) readRoles(ctx context.Context, tx pgx.Tx, sys string, version int, emit func(connector.AccessFact) error) ([]roleRow, error) {
	pub := connector.Principal{Ref: connector.Ref{Account: sys, ID: publicID(sys), Path: "PUBLIC"}, Kind: "everyone", Name: "PUBLIC",
		Attributes: map[string]string{"note": "every role holds what PUBLIC holds"}}
	if err := emit(connector.AccessFact{Principal: &pub}); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT oid, rolname::text, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls, rolconnlimit, rolvaliduntil
		FROM pg_catalog.pg_roles ORDER BY oid`)
	if err != nil {
		return nil, wrapQuery(err)
	}
	var roles []roleRow
	for rows.Next() {
		var r roleRow
		if err := rows.Scan(&r.oid, &r.name, &r.super, &r.inherit, &r.createRole, &r.createDB, &r.login, &r.repl, &r.bypass, &r.connLimit, &r.validUntil); err != nil {
			rows.Close()
			return nil, err
		}
		roles = append(roles, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, wrapQuery(err)
	}
	now := time.Now()
	for _, r := range roles {
		p := connector.Principal{Ref: connector.Ref{Account: sys, ID: roleID(sys, r.oid), Path: r.name}, Kind: "group", Name: r.name,
			Attributes: map[string]string{
				"superuser": strconv.FormatBool(r.super), "inherit": strconv.FormatBool(r.inherit), "login": strconv.FormatBool(r.login),
				"bypass_rls": strconv.FormatBool(r.bypass), "createrole": strconv.FormatBool(r.createRole), "createdb": strconv.FormatBool(r.createDB),
				"replication": strconv.FormatBool(r.repl), "connection_limit": strconv.Itoa(r.connLimit), "role_oid": strconv.FormatUint(uint64(r.oid), 10),
			}}
		if r.login {
			p.Kind = "user"
			en := true
			p.Enabled = &en
			if r.validUntil != nil && !r.validUntil.After(now) {
				// Only the password ends then. Certificates, peer and directory
				// sign-in go on working.
				p.Attributes["password_expired"] = "true"
			}
		}
		if r.validUntil != nil {
			p.Attributes["valid_until"] = r.validUntil.UTC().Format(time.RFC3339)
		}
		if strings.HasPrefix(r.name, "pg_") {
			p.Attributes["predefined"] = "true"
		}
		if err := emit(connector.AccessFact{Principal: &p}); err != nil {
			return nil, err
		}
	}
	// Memberships. PostgreSQL 16 stores inherit and set options per grant; before
	// that the member's own INHERIT attribute decides.
	// Several roles can give the same membership. The member then has whatever
	// any of them allows, and it ends only when all of them are taken back.
	inherits, sets := "m.inherit_option", "m.set_option"
	if version < 160000 {
		inherits, sets = "mm.rolinherit", "true"
	}
	mrows, err := tx.Query(ctx, `SELECT m.roleid, m.member, g.rolname::text, mm.rolname::text, bool_or(m.admin_option), bool_or(`+inherits+`), bool_or(`+sets+`),
			array_agg(coalesce(gr.rolname::text, m.grantor::text) ORDER BY gr.rolname, m.grantor)
		FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles g ON g.oid = m.roleid JOIN pg_catalog.pg_roles mm ON mm.oid = m.member
		LEFT JOIN pg_catalog.pg_roles gr ON gr.oid = m.grantor GROUP BY m.roleid, m.member, g.rolname, mm.rolname ORDER BY m.roleid, m.member`)
	if err != nil {
		return nil, wrapQuery(err)
	}
	defer mrows.Close()
	for mrows.Next() {
		var group, member uint32
		var gn, mn string
		var admin, inherit, set bool
		var by []string
		if err := mrows.Scan(&group, &member, &gn, &mn, &admin, &inherit, &set, &by); err != nil {
			return nil, err
		}
		ref, err := json.Marshal(map[string]any{"v": 1, "op": "revoke_membership", "role": gn, "member": mn})
		if err != nil {
			return nil, err
		}
		m := connector.Membership{Member: roleID(sys, member), Group: roleID(sys, group), Inherits: inherit,
			Condition: fmt.Sprintf("inherit=%t set=%t admin=%t granted by %s", inherit, set, admin, strings.Join(by, ", ")),
			ChangeRef: string(ref),
			Attributes: map[string]string{"inherit_option": strconv.FormatBool(inherit), "set_option": strconv.FormatBool(set), "admin_option": strconv.FormatBool(admin),
				"granted_by": strings.Join(by, ",")}}
		if version < 160000 {
			m.Attributes["inherit_source"] = "member role INHERIT attribute (before PostgreSQL 16)"
		}
		if err := emit(connector.AccessFact{Membership: &m}); err != nil {
			return nil, err
		}
	}
	return roles, mrows.Err()
}

type aclEntry struct {
	grantee, grantor         uint32
	granteeName, grantorName string
	priv                     string
	grantable                bool
}

// actionFor maps a PostgreSQL privilege onto the normalised vocabulary.
func actionFor(priv string) string {
	switch priv {
	case "SELECT":
		return "read"
	case "INSERT", "UPDATE", "CREATE", "TEMPORARY":
		return "write"
	case "DELETE", "TRUNCATE":
		return "delete"
	case "USAGE", "CONNECT":
		return "list"
	}
	return "admin" // REFERENCES, TRIGGER, MAINTAIN and the rest
}

func (s *session) readDatabaseACL(ctx context.Context, sys string, d dbInfo, emit func(connector.AccessFact) error) error {
	return s.inTx(ctx, s.primaryDB(), func(tx pgx.Tx, _ *pconn) error {
		rows, err := tx.Query(ctx, `SELECT x.grantor, x.grantee, pg_catalog.pg_get_userbyid(x.grantor), CASE WHEN x.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(x.grantee) END,
			x.privilege_type, x.is_grantable
			FROM pg_catalog.pg_database d CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(d.datacl, pg_catalog.acldefault('d', d.datdba))) x
			WHERE d.oid = $1 ORDER BY x.grantee, x.grantor, x.is_grantable, x.privilege_type`, d.oid)
		if err != nil {
			return wrapQuery(err)
		}
		defer rows.Close()
		var es []aclEntry
		for rows.Next() {
			var e aclEntry
			if err := rows.Scan(&e.grantor, &e.grantee, &e.grantorName, &e.granteeName, &e.priv, &e.grantable); err != nil {
				return err
			}
			es = append(es, e)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return emitACL(sys, dbID(sys, d.oid), "database", d.name, "", "", 0, nil, nil, es, nil, emit)
	})
}

// objectRef names the object a change executor must address.
type objectRef struct {
	Version    int      `json:"v"`
	Op         string   `json:"op"`
	Kind       string   `json:"kind"`
	Database   string   `json:"database"`
	Schema     string   `json:"schema,omitempty"`
	Object     string   `json:"object,omitempty"`
	OID        uint32   `json:"oid,omitempty"`
	Privileges []string `json:"privileges"`
	Columns    []string `json:"columns,omitempty"`
	Grantee    string   `json:"grantee"`
	Grantor    string   `json:"grantor"`
	GrantOpt   bool     `json:"grant_option,omitempty"`
}

// emitACL turns the entries of one object into grants, one per grantee,
// grantor, grant-option flag and action class. usage maps a grantee to the
// state of schema USAGE; nil means it does not apply.
func emitACL(sys, resource, kind, name, schema, db string, oid uint32, columns []string, usage func(grantee uint32) string, es []aclEntry, cond func(e aclEntry, action string) string, emit func(connector.AccessFact) error) error {
	type key struct {
		grantee, grantor uint32
		grantable        bool
		action           string
	}
	groups := map[key][]string{}
	names := map[key]aclEntry{}
	var order []key
	for _, e := range es {
		k := key{e.grantee, e.grantor, e.grantable, actionFor(e.priv)}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
			names[k] = e
		}
		groups[k] = append(groups[k], e.priv)
	}
	if db == "" {
		db = name
	}
	for _, k := range order {
		e := names[k]
		privs := groups[k]
		slices.Sort(privs)
		principal := publicID(sys)
		if k.grantee != 0 {
			principal = roleID(sys, k.grantee)
		}
		ref, _ := json.Marshal(objectRef{Version: 1, Op: "revoke", Kind: kind, Database: db, Schema: schema, Object: objectName(kind, name), OID: oid, Privileges: privs, Columns: columns,
			Grantee: e.granteeName, Grantor: e.grantorName, GrantOpt: k.grantable})
		g := connector.Grant{Resource: resource, Principal: principal, Actions: []string{k.action}, Native: strings.Join(privs, ","), Effect: "allow", Columns: columns,
			GrantedBy: roleID(sys, k.grantor), ChangeRef: string(ref), Attributes: map[string]string{"kind": kind}}
		if k.grantable {
			g.Attributes["grant_option"] = "true"
		}
		if usage != nil {
			g.Attributes["schema_usage"] = usage(k.grantee)
		}
		if cond != nil {
			g.Condition = cond(e, k.action)
		}
		if err := emitGrant(emit, g); err != nil {
			return err
		}
	}
	return nil
}

func objectName(kind, name string) string {
	if kind == "database" || kind == "schema" {
		return ""
	}
	return name
}

// rlsText describes the policies that restrict one action on a relation.
func rlsText(pols []policy, action string) string {
	var parts []string
	for _, p := range pols {
		switch action {
		case "read":
			if p.Command != "SELECT" && p.Command != "ALL" {
				continue
			}
		case "write":
			if p.Command != "INSERT" && p.Command != "UPDATE" && p.Command != "ALL" {
				continue
			}
		case "delete":
			if p.Command != "DELETE" && p.Command != "ALL" {
				continue
			}
		default:
			continue
		}
		kind := "permissive"
		if !p.Permissive {
			kind = "restrictive"
		}
		expr := p.Using
		if expr == "" {
			expr = p.WithCheck
		}
		parts = append(parts, fmt.Sprintf("%s [%s, %s, to %s]: %s", p.Name, p.Command, kind, strings.Join(p.Roles, ","), expr))
	}
	if len(parts) == 0 {
		return "row level security is enabled and no policy allows this action, so no rows are visible to roles it applies to"
	}
	return "row level security applies unless the grantee owns the table, bypasses RLS or is a superuser; rows visible only where policies allow: " + strings.Join(parts, " | ")
}

func (s *session) readObjectAccess(ctx context.Context, sys string, d dbInfo, scope connector.Scope, roles map[uint32]roleRow, emit func(connector.AccessFact) error) error {
	return s.inTx(ctx, d.name, func(tx pgx.Tx, pc *pconn) error {
		schemas := map[uint32]string{}
		// Schemas.
		rows, err := tx.Query(ctx, `SELECT n.oid, n.nspname::text, n.nspowner, pg_catalog.pg_get_userbyid(n.nspowner), x.grantor, x.grantee, pg_catalog.pg_get_userbyid(x.grantor),
			CASE WHEN x.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(x.grantee) END, x.privilege_type, x.is_grantable
			FROM pg_catalog.pg_namespace n CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) x
			WHERE `+userSchemaFilter+` ORDER BY n.oid, x.grantee, x.grantor, x.is_grantable, x.privilege_type`)
		if err != nil {
			return wrapQuery(err)
		}
		var cur uint32
		var curName string
		var es []aclEntry
		flush := func() error {
			if cur == 0 || !scope.MayContain(d.name+"/"+curName) {
				return nil
			}
			return emitACL(sys, schemaID(sys, d.oid, cur), "schema", curName, "", d.name, cur, nil, nil, es, nil, emit)
		}
		seenOwner := map[uint32]bool{}
		for rows.Next() {
			var oid, owner uint32
			var name, ownerName string
			var e aclEntry
			if err := rows.Scan(&oid, &name, &owner, &ownerName, &e.grantor, &e.grantee, &e.grantorName, &e.granteeName, &e.priv, &e.grantable); err != nil {
				rows.Close()
				return err
			}
			if oid != cur {
				if err := flush(); err != nil {
					rows.Close()
					return err
				}
				cur, curName, es = oid, name, nil
				schemas[oid] = name
			}
			if !seenOwner[oid] && scope.MayContain(d.name+"/"+name) {
				seenOwner[oid] = true
				if err := emitGrant(emit, connector.Grant{Resource: schemaID(sys, d.oid, oid), Principal: roleID(sys, owner), Actions: []string{"admin"}, Native: "OWNER", Effect: "allow",
					Attributes: map[string]string{"implicit": "ownership"}}); err != nil {
					rows.Close()
					return err
				}
			}
			es = append(es, e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return wrapQuery(err)
		}
		if err := flush(); err != nil {
			return err
		}

		// Row security policies, by relation.
		pols := map[uint32][]policy{}
		prows, err := tx.Query(ctx, `SELECT p.polrelid, p.polname::text, p.polcmd::text, p.polpermissive,
			ARRAY(SELECT CASE WHEN r = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(r) END FROM unnest(p.polroles) r),
			coalesce(pg_catalog.pg_get_expr(p.polqual, p.polrelid), ''), coalesce(pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid), '')
			FROM pg_catalog.pg_policy p ORDER BY p.polrelid, p.polname`)
		if err != nil {
			return wrapQuery(err)
		}
		for prows.Next() {
			var rel uint32
			var p policy
			var cmd string
			if err := prows.Scan(&rel, &p.Name, &cmd, &p.Permissive, &p.Roles, &p.Using, &p.WithCheck); err != nil {
				prows.Close()
				return err
			}
			p.Command = policyCommand(cmd)
			p.Using, p.WithCheck = clip(p.Using, 400), clip(p.WithCheck, 400)
			pols[rel] = append(pols[rel], p)
		}
		prows.Close()
		if err := prows.Err(); err != nil {
			return wrapQuery(err)
		}

		// Relations.
		const usageExpr = `CASE WHEN x.grantee = 0 THEN
				EXISTS (SELECT 1 FROM pg_catalog.aclexplode(coalesce(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) y WHERE y.grantee = 0 AND y.privilege_type = 'USAGE')
			ELSE pg_catalog.has_schema_privilege(x.grantee, n.oid, 'USAGE') END`
		rrows, err := tx.Query(ctx, `SELECT c.oid, c.relnamespace, n.nspname::text, c.relname::text, c.relowner, pg_catalog.pg_get_userbyid(c.relowner), c.relrowsecurity, c.relforcerowsecurity,
			x.grantor, x.grantee, pg_catalog.pg_get_userbyid(x.grantor), CASE WHEN x.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(x.grantee) END,
			x.privilege_type, x.is_grantable, `+usageExpr+`
			FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(c.relacl, pg_catalog.acldefault('r', c.relowner))) x
			WHERE c.relkind IN ('r','p','v','m','f') AND `+userSchemaFilter+`
			ORDER BY c.oid, x.grantee, x.grantor, x.is_grantable, x.privilege_type`)
		if err != nil {
			return wrapQuery(err)
		}
		var rel struct {
			oid, owner   uint32
			schema, name string
			rls, forced  bool
			ownerName    string
			es           []aclEntry
			usage        map[uint32]string
			inScope      bool
		}
		flushRel := func() error {
			if rel.oid == 0 || !rel.inScope {
				return nil
			}
			cond := func(e aclEntry, action string) string {
				if !rel.rls || action == "admin" || action == "list" {
					return ""
				}
				if e.grantee == rel.owner && !rel.forced {
					return ""
				}
				if r, ok := roles[e.grantee]; ok && (r.super || r.bypass) {
					return ""
				}
				return rlsText(pols[rel.oid], action)
			}
			usage := func(g uint32) string { return rel.usage[g] }
			return emitACL(sys, relID(sys, d.oid, rel.oid), "table", rel.name, rel.schema, d.name, rel.oid, nil, usage, rel.es, cond, emit)
		}
		for rrows.Next() {
			var oid, nsp, owner uint32
			var schema, name, ownerName string
			var rls, forced, usage bool
			var e aclEntry
			if err := rrows.Scan(&oid, &nsp, &schema, &name, &owner, &ownerName, &rls, &forced, &e.grantor, &e.grantee, &e.grantorName, &e.granteeName, &e.priv, &e.grantable, &usage); err != nil {
				rrows.Close()
				return err
			}
			if oid != rel.oid {
				if err := flushRel(); err != nil {
					rrows.Close()
					return err
				}
				ok, _ := scope.Match(d.name + "/" + schema + "/" + name)
				rel.oid, rel.owner, rel.schema, rel.name, rel.rls, rel.forced, rel.ownerName = oid, owner, schema, name, rls, forced, ownerName
				rel.es, rel.usage, rel.inScope = nil, map[uint32]string{}, ok
				if ok {
					if err := emitGrant(emit, connector.Grant{Resource: relID(sys, d.oid, oid), Principal: roleID(sys, owner), Actions: []string{"admin"}, Native: "OWNER", Effect: "allow",
						Attributes: map[string]string{"implicit": "ownership", "kind": "table"}}); err != nil {
						rrows.Close()
						return err
					}
				}
			}
			if usage {
				rel.usage[e.grantee] = "granted"
			} else {
				rel.usage[e.grantee] = "missing"
			}
			rel.es = append(rel.es, e)
		}
		rrows.Close()
		if err := rrows.Err(); err != nil {
			return wrapQuery(err)
		}
		if err := flushRel(); err != nil {
			return err
		}

		// Column grants.
		crows, err := tx.Query(ctx, `SELECT c.oid, n.nspname::text, c.relname::text, c.relowner, c.relrowsecurity, c.relforcerowsecurity,
			x.grantor, x.grantee, pg_catalog.pg_get_userbyid(x.grantor), CASE WHEN x.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(x.grantee) END,
			x.privilege_type, x.is_grantable, array_agg(a.attname::text ORDER BY a.attnum), bool_and(`+usageExpr+`)
			FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) x
			WHERE a.attacl IS NOT NULL AND a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r','p','v','m','f') AND `+userSchemaFilter+`
			GROUP BY c.oid, n.nspname, c.relname, c.relowner, c.relrowsecurity, c.relforcerowsecurity, x.grantor, x.grantee, x.privilege_type, x.is_grantable
			ORDER BY c.oid, x.grantee, x.grantor, x.is_grantable, x.privilege_type`)
		if err != nil {
			return wrapQuery(err)
		}
		defer crows.Close()
		for crows.Next() {
			var oid, owner uint32
			var schema, name string
			var rls, forced, usage, grantable bool
			var e aclEntry
			var cols []string
			if err := crows.Scan(&oid, &schema, &name, &owner, &rls, &forced, &e.grantor, &e.grantee, &e.grantorName, &e.granteeName, &e.priv, &grantable, &cols, &usage); err != nil {
				return err
			}
			e.grantable = grantable
			if ok, _ := scope.Match(d.name + "/" + schema + "/" + name); !ok {
				continue
			}
			u := "missing"
			if usage {
				u = "granted"
			}
			cond := func(e aclEntry, action string) string {
				if !rls || action == "admin" {
					return ""
				}
				if r, ok := roles[e.grantee]; ok && (r.super || r.bypass) {
					return ""
				}
				return rlsText(pols[oid], action)
			}
			if err := emitACL(sys, relID(sys, d.oid, oid), "column", name, schema, d.name, oid, cols, func(uint32) string { return u }, []aclEntry{e}, cond, emit); err != nil {
				return err
			}
		}
		return wrapQuery(crows.Err())
	})
}
