package mongodb

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/ctlplne/datactl/internal/connector"
)

// Access facts.
//
// MongoDB's model is small and additive: a user holds roles, a role holds
// privileges and other roles, and a privilege is a set of actions on a
// resource. There are no denials, no row-level policies and no field-level
// policies in the server; a view that projects fields is the only way to
// expose part of a collection, and is reported with what it exposes.
//
// Users are identified by the database that holds them and their name. A role
// is identified the same way, and a built-in role of a database (read,
// readWrite, dbOwner and the like) is the role of that name in that database,
// whose privileges apply to that database. Every privilege is expanded onto
// the databases and collections that exist, because the access model of the
// product holds grants on objects:
//
//	{db: "",  collection: ""}   a grant on every database object (level any_database)
//	{db: "x", collection: ""}   a grant on the database x (level database)
//	{db: "x", collection: "c"}  a grant on the collection x.c (level collection)
//	{db: "",  collection: "c"}  a grant on every collection named c (level any_database_collection)
//	{anyResource: true}         a grant on every database object (level any_resource)
//
// Cluster privileges are not about data and are not expanded. System
// collections are not objects. A server that does not enforce access control
// gives every client every right: that is the principal "anonymous".

func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	ps, _, err := s.privileges(ctx)
	if err != nil {
		return err
	}
	dbs, _, err := s.databases(ctx)
	if err != nil {
		return err
	}
	// The objects that grants attach to, in the IDs discovery uses.
	type objects struct {
		db    string
		colls []collEntry
	}
	var world []objects
	for _, d := range dbs {
		if d.notVisible || !scope.MayContain(d.name) {
			continue
		}
		cs, whole, err := s.listCollections(ctx, d.name)
		if err == nil && !whole || KindOf(err) == ErrPermission {
			// What is not listed is not gone.
			if gerr := emit(connector.AccessFact{Gap: &connector.Gap{Object: dbID(d.name), Reason: "the account may not list the collections of the database"}}); gerr != nil {
				return gerr
			}
		}
		if err != nil {
			if KindOf(err) == ErrPermission || KindOf(err) == ErrNotFound {
				world = append(world, objects{db: d.name})
				continue
			}
			return err
		}
		keep := cs[:0]
		for _, c := range cs {
			if ok, _ := scope.Match(d.name + "/" + c.name); ok && c.unsupportedReason() == "" {
				keep = append(keep, c)
			}
		}
		world = append(world, objects{db: d.name, colls: keep})
	}

	var incomplete []string

	// Users.
	type user struct {
		db, name string
		roles    [][2]string
		attrs    map[string]string
	}
	var users []user
	userDocs, userNote, err := s.userDocuments(ctx, dbs)
	if err != nil {
		return err
	}
	if userNote != "" {
		incomplete = append(incomplete, userNote)
	}
	for _, d := range userDocs {
		u := user{db: str(d, "db"), name: str(d, "user"), attrs: map[string]string{"auth_db": str(d, "db")}}
		if id, err := d.LookupErr("userId"); err == nil {
			u.attrs["user_id"] = uuidText(id)
		}
		if mv, err := d.LookupErr("mechanisms"); err == nil {
			ms, _ := mv.Array().Values()
			var names []string
			for _, m := range ms {
				names = append(names, m.StringValue())
			}
			u.attrs["mechanisms"] = strings.Join(names, ",")
		}
		if ar, err := d.LookupErr("authenticationRestrictions"); err == nil {
			if vals, _ := ar.Array().Values(); len(vals) > 0 {
				u.attrs["network_restrictions"] = ar.String()
			}
		}
		if rv, err := d.LookupErr("roles"); err == nil {
			rs, _ := rv.Array().Values()
			for _, r := range rs {
				rd := r.Document()
				u.roles = append(u.roles, [2]string{str(rd, "db"), str(rd, "role")})
			}
		}
		users = append(users, u)
	}
	sort.Slice(users, func(i, j int) bool { return users[i].db+"."+users[i].name < users[j].db+"."+users[j].name })

	// Roles, reached from the users and from each other. A role that points
	// back at one already seen is not followed again, so a cycle ends.
	type role struct {
		db, name string
		builtin  bool
		parents  [][2]string
		privs    []privilege
	}
	roles := map[[2]string]*role{}
	var frontier [][2]string
	for _, u := range users {
		frontier = append(frontier, u.roles...)
	}
	for len(frontier) > 0 {
		var batch bson.A
		for _, k := range frontier {
			if _, seen := roles[k]; !seen {
				roles[k] = nil // reserved
				batch = append(batch, bson.D{{Key: "role", Value: k[1]}, {Key: "db", Value: k[0]}})
			}
		}
		frontier = nil
		for start := 0; start < len(batch); start += 50 {
			chunk := batch[start:min(start+50, len(batch))]
			raw, err := s.run(ctx, "admin", bson.D{{Key: "rolesInfo", Value: chunk}, {Key: "showPrivileges", Value: true}, {Key: "showBuiltinRoles", Value: true}})
			if err != nil {
				if KindOf(err) == ErrPermission {
					return newErr(ErrPermission, codeUnauthorized, connector.ErrDenied, "roles cannot be read: viewRole is missing; run %s", grantStatement("", "viewRole"))
				}
				return err
			}
			rv, _ := raw.LookupErr("roles")
			rvals, _ := rv.Array().Values()
			got := map[[2]string]bool{}
			for _, v := range rvals {
				d := v.Document()
				r := &role{db: str(d, "db"), name: str(d, "role"), builtin: b(d, "isBuiltin")}
				if pv, err := d.LookupErr("privileges"); err == nil {
					r.privs = parsePrivileges(pv)
				}
				if rl, err := d.LookupErr("roles"); err == nil {
					rs, _ := rl.Array().Values()
					for _, x := range rs {
						xd := x.Document()
						k := [2]string{str(xd, "db"), str(xd, "role")}
						r.parents = append(r.parents, k)
						if _, seen := roles[k]; !seen {
							frontier = append(frontier, k)
						}
					}
				}
				key := [2]string{r.db, r.name}
				roles[key] = r
				got[key] = true
			}
			for _, c := range chunk {
				cd := c.(bson.D)
				k := [2]string{cd[1].Value.(string), cd[0].Value.(string)}
				if !got[k] {
					incomplete = append(incomplete, "role "+k[0]+"."+k[1]+" is named by a user or role but the server does not list it")
					delete(roles, k)
				}
			}
		}
	}

	// Principals first, then memberships, then grants.
	t := true
	anon := s.probeUnauthenticated(ctx) == "open" || ps.open
	for _, u := range users {
		p := connector.Principal{Ref: connector.Ref{ID: userID(u.db, u.name), Namespace: u.db, Path: u.db + "." + u.name}, Kind: "user", Name: u.db + "." + u.name, Enabled: &t, Attributes: u.attrs}
		if u.db == "$external" {
			p.Attributes["external"] = "true"
		}
		if err := emit(connector.AccessFact{Principal: &p}); err != nil {
			return err
		}
	}
	keys := make([][2]string, 0, len(roles))
	for k, r := range roles {
		if r != nil {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i][0]+"."+keys[i][1] < keys[j][0]+"."+keys[j][1] })
	for _, k := range keys {
		r := roles[k]
		p := connector.Principal{Ref: connector.Ref{ID: roleID(r.db, r.name), Namespace: r.db, Path: r.db + "." + r.name}, Kind: "role", Name: r.db + "." + r.name,
			Attributes: map[string]string{"builtin": fmt.Sprint(r.builtin), "db": r.db}}
		if err := emit(connector.AccessFact{Principal: &p}); err != nil {
			return err
		}
	}
	if anon {
		p := connector.Principal{Ref: connector.Ref{ID: anonymousID, Path: "anonymous"}, Kind: "anonymous", Name: "any client that can reach the server", Enabled: &t,
			Attributes: map[string]string{"implicit": "no_authentication"}}
		if err := emit(connector.AccessFact{Principal: &p}); err != nil {
			return err
		}
	}
	for _, u := range users {
		for _, rk := range u.roles {
			if roles[rk] == nil {
				continue
			}
			m := connector.Membership{Member: userID(u.db, u.name), Group: roleID(rk[0], rk[1]), Inherits: true}
			if err := emit(connector.AccessFact{Membership: &m}); err != nil {
				return err
			}
		}
	}
	for _, k := range keys {
		for _, pk := range roles[k].parents {
			if roles[pk] == nil {
				continue
			}
			m := connector.Membership{Member: roleID(k[0], k[1]), Group: roleID(pk[0], pk[1]), Inherits: true}
			if err := emit(connector.AccessFact{Membership: &m}); err != nil {
				return err
			}
		}
	}

	grant := func(principal, resource string, native string, acts []string, level string, p privilege, extra map[string]string) error {
		at := map[string]string{"level": level}
		if p.db != "" {
			at["privilege_db"] = p.db
		}
		if p.coll != "" {
			at["privilege_collection"] = p.coll
		}
		for k, v := range extra {
			at[k] = v
		}
		g := connector.Grant{Resource: resource, Principal: principal, Actions: acts, Native: native, Effect: "allow", Attributes: at}
		return emit(connector.AccessFact{Grant: &g})
	}
	expand := func(principal string, p privilege, extra map[string]string) error {
		acts := normalise(p.actions)
		if len(acts) == 0 || p.cluster {
			return nil
		}
		native := strings.Join(p.actions, ",")
		switch {
		case p.anything || (p.db == "" && p.coll == ""):
			level := "any_database"
			if p.anything {
				level = "any_resource"
			}
			for _, w := range world {
				if err := grant(principal, dbID(w.db), native, acts, level, p, extra); err != nil {
					return err
				}
			}
		case p.coll == "":
			for _, w := range world {
				if w.db == p.db {
					return grant(principal, dbID(w.db), native, acts, "database", p, extra)
				}
			}
		default:
			if strings.HasPrefix(p.coll, "system.") {
				return nil
			}
			level := "collection"
			if p.db == "" {
				level = "any_database_collection"
			}
			for _, w := range world {
				if p.db != "" && w.db != p.db {
					continue
				}
				for _, c := range w.colls {
					if c.name == p.coll {
						if err := grant(principal, c.id(), native, acts, level, p, extra); err != nil {
							return err
						}
					}
				}
			}
		}
		return nil
	}
	for _, k := range keys {
		r := roles[k]
		for _, p := range r.privs {
			if err := expand(roleID(r.db, r.name), p, nil); err != nil {
				return err
			}
		}
	}
	if anon {
		everything := privilege{anything: true, actions: []string{"anyAction"}}
		if err := expand(anonymousID, everything, map[string]string{"implicit": "no_authentication"}); err != nil {
			return err
		}
	}
	if len(incomplete) > 0 {
		return fmt.Errorf("%w: %s", connector.ErrIncomplete, strings.Join(incomplete, "; "))
	}
	return nil
}

// maxRestrictionLookups bounds the per-user queries that read network
// restrictions, which the server answers only for one user at a time.
const maxRestrictionLookups = 200

// userDocuments lists users. The cluster privilege viewUser lists every user
// in one command; with only database-level viewUser the listing is the users
// of the admin database and of the databases that were listed, and the note
// says so.
func (s *session) userDocuments(ctx context.Context, dbs []dbEntry) ([]bson.Raw, string, error) {
	var out []bson.Raw
	raw, err := s.run(ctx, "admin", bson.D{{Key: "usersInfo", Value: bson.D{{Key: "forAllDBs", Value: true}}}})
	note := ""
	switch {
	case err == nil:
		uv, _ := raw.LookupErr("users")
		vals, _ := uv.Array().Values()
		for _, v := range vals {
			out = append(out, v.Document())
		}
	case KindOf(err) == ErrPermission:
		note = "users of databases other than admin and the listed ones are not visible: the account lacks the cluster privilege viewUser (" + clusterGrantStatement("viewUser") + ")"
		seen := map[string]bool{}
		for _, db := range append([]string{"admin"}, func() []string {
			var n []string
			for _, d := range dbs {
				if !d.notVisible {
					n = append(n, d.name)
				}
			}
			return n
		}()...) {
			if seen[db] {
				continue
			}
			seen[db] = true
			r, err := s.run(ctx, db, bson.D{{Key: "usersInfo", Value: 1}})
			if KindOf(err) == ErrPermission {
				note += "; the account may not list the users of " + db
				continue
			}
			if err != nil {
				return nil, "", err
			}
			uv, _ := r.LookupErr("users")
			vals, _ := uv.Array().Values()
			for _, v := range vals {
				out = append(out, v.Document())
			}
		}
		if len(out) == 0 && note != "" {
			return nil, "", newErr(ErrPermission, codeUnauthorized, connector.ErrDenied, "users cannot be listed: viewUser is missing; run %s", clusterGrantStatement("viewUser"))
		}
	default:
		return nil, "", err
	}
	if len(out) <= maxRestrictionLookups {
		for i, d := range out {
			r, err := s.run(ctx, str(d, "db"), bson.D{{Key: "usersInfo", Value: bson.D{{Key: "user", Value: str(d, "user")}, {Key: "db", Value: str(d, "db")}}}, {Key: "showAuthenticationRestrictions", Value: true}})
			if err != nil {
				if KindOf(err) == ErrPermission {
					break
				}
				return nil, "", err
			}
			if uv, err := r.LookupErr("users"); err == nil {
				if vals, _ := uv.Array().Values(); len(vals) == 1 {
					out[i] = vals[0].Document()
				}
			}
		}
	}
	return out, note, nil
}
