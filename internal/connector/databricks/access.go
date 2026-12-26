package databricks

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

const (
	maxFacts      = 1_000_000
	maxPrincipals = 100000
)

// The kinds of object that a privilege on a container reaches.
const (
	onTables    = "table view external_table"
	onVolumes   = "folder file"
	onFunctions = "function model"
)

// privilege says what a privilege of Unity Catalog gives and on what kinds of
// object. A privilege that is not listed here gives no access to data.
func privilege(name string) (actions []string, applies string) {
	switch name {
	case "SELECT":
		return []string{"read"}, onTables
	case "MODIFY", "INSERT", "UPDATE":
		return []string{"write"}, onTables
	case "DELETE":
		return []string{"delete"}, onTables
	case "READ_VOLUME":
		return []string{"read"}, onVolumes
	case "WRITE_VOLUME":
		return []string{"write", "delete"}, onVolumes
	case "EXECUTE":
		return []string{"read"}, onFunctions
	case "ALL_PRIVILEGES":
		return []string{"read", "write", "delete", "list"}, ""
	case "MANAGE":
		return []string{"admin"}, ""
	case "USE_CATALOG", "USE_SCHEMA", "BROWSE", "READ_METADATA":
		return []string{"list"}, ""
	case "READ_FILES":
		return []string{"read"}, ""
	case "WRITE_FILES":
		return []string{"write"}, ""
	}
	return nil, ""
}

type assignment struct {
	Principal  string   `json:"principal"`
	Privileges []string `json:"privileges"`
}

func (s *session) direct(ctx context.Context, kind, full, principal string) ([]assignment, error) {
	q := paged()
	if principal != "" {
		q.Set("principal", principal)
	}
	var out []assignment
	err := list(ctx, s.c, uc+"permissions/"+kind+"/"+escapePath(full), q, "privilege_assignments", func(a assignment) error { out = append(out, a); return nil })
	return out, err
}

type effective struct {
	Principal  string `json:"principal"`
	Privileges []struct {
		Name     string `json:"privilege"`
		FromType string `json:"inherited_from_type"`
		From     string `json:"inherited_from_name"`
	} `json:"privileges"`
}

func (s *session) effective(ctx context.Context, kind, full, principal string) ([]effective, error) {
	var out []effective
	err := list(ctx, s.c, uc+"effective-permissions/"+kind+"/"+escapePath(full), paged("principal", principal), "privilege_assignments",
		func(a effective) error { out = append(out, a); return nil })
	return out, err
}

type scimEntry struct {
	ID          string `json:"id"`
	UserName    string `json:"userName"`
	Display     string `json:"displayName"`
	Application string `json:"applicationId"`
	Active      *bool  `json:"active"`
	Members     []struct {
		Value string `json:"value"`
	} `json:"members"`
}

func (s *session) scim(ctx context.Context, what string, each func(scimEntry)) error {
	for start := 1; start <= maxPrincipals; {
		var page struct {
			Total     int         `json:"totalResults"`
			Resources []scimEntry `json:"Resources"`
		}
		if err := s.c.get(ctx, "/api/2.0/preview/scim/v2/"+what, url.Values{"startIndex": {strconv.Itoa(start)}, "count": {"100"}}, &page); err != nil {
			return err
		}
		for _, r := range page.Resources {
			each(r)
		}
		start += len(page.Resources)
		if len(page.Resources) == 0 || start > page.Total {
			return nil
		}
	}
	return fmt.Errorf("%w: more than %d principals", connector.ErrIncomplete, maxPrincipals)
}

type collector struct {
	s    *session
	emit func(connector.AccessFact) error
	err  error
	n    int
	// principals by the name that grants use
	known map[string]string
}

// out keeps the first error of emit.
func (c *collector) out(f connector.AccessFact) {
	if c.err != nil {
		return
	}
	if c.n++; c.n > maxFacts {
		c.err = fmt.Errorf("%w: more than %d permission facts", connector.ErrIncomplete, maxFacts)
		return
	}
	c.err = c.emit(f)
}

func (c *collector) gap(object, reason string) {
	c.out(connector.AccessFact{Gap: &connector.Gap{Object: object, Reason: reason}})
}

func (c *collector) add(name string, p connector.Principal) string {
	id := c.s.id("principal", name)
	c.known[strings.ToLower(name)] = id
	p.Ref = connector.Ref{Account: c.s.set.host, ID: id, Path: objectPath(name)}
	if p.Name == "" {
		p.Name = name
	}
	c.out(connector.AccessFact{Principal: &p})
	return id
}

// principal finds who a grant names. A name that no listing showed may be
// anything, so its members are unknown.
func (c *collector) principal(name string) string {
	if id := c.known[strings.ToLower(name)]; id != "" {
		return id
	}
	if name == "account users" {
		return c.add(name, connector.Principal{Kind: "everyone", Attributes: map[string]string{"note": "every user and service principal of the account"}})
	}
	return c.add(name, connector.Principal{Kind: "group", Attributes: map[string]string{"members": connector.MembersUnknown, "note": "not among the users, service principals and groups that the workspace lists"}})
}

// principals reads who the workspace lists. A listing that is refused leaves a
// gap, and the grants still name their holders.
func (c *collector) principals(ctx context.Context, root string) error {
	byID := map[string]string{}
	type group struct {
		id      string
		members []string
	}
	var groups []group
	read := func(what string, each func(scimEntry)) error {
		err := c.s.scim(ctx, what, each)
		if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
			c.gap(root, "the "+what+" of the workspace may not be listed, so who is behind a group or a name is unknown")
			return nil
		}
		if errors.Is(err, connector.ErrIncomplete) {
			c.gap(root, "not all "+what+" are listed")
			return nil
		}
		return err
	}
	if err := read("Users", func(u scimEntry) {
		if u.UserName != "" {
			byID[u.ID] = c.add(u.UserName, connector.Principal{Kind: "user", Email: u.UserName, Enabled: u.Active})
		}
	}); err != nil {
		return err
	}
	if err := read("ServicePrincipals", func(p scimEntry) {
		if p.Application != "" {
			byID[p.ID] = c.add(p.Application, connector.Principal{Kind: "service", Name: firstOf(p.Display, p.Application), Enabled: p.Active})
		}
	}); err != nil {
		return err
	}
	if err := read("Groups", func(g scimEntry) {
		if g.Display == "" || g.Display == "account users" {
			return
		}
		x := group{}
		for _, m := range g.Members {
			x.members = append(x.members, m.Value)
		}
		// The pages give no way to tell a group of the workspace from a group of
		// the account, whose members may not all be shown to a workspace. The
		// listed members are readers, and every group may have more.
		x.id = c.add(g.Display, connector.Principal{Kind: "group", Attributes: map[string]string{"members": connector.MembersUnknown}})
		byID[g.ID] = x.id
		groups = append(groups, x)
	}); err != nil {
		return err
	}
	for _, g := range groups {
		unknown := false
		for _, m := range g.members {
			id := byID[m]
			if id == "" {
				unknown = true
				continue
			}
			c.out(connector.AccessFact{Membership: &connector.Membership{Member: id, Group: g.id, Inherits: true,
				Attributes: map[string]string{"not_changeable": "membership is managed in the account"}}})
		}
		if unknown {
			c.gap(root, "a group has members that the workspace does not list")
		}
	}
	return nil
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// securable is one object that can hold grants.
type securable struct {
	kind, full, object, owner string
	level                     string // metastore, catalog, schema or empty
	condition                 string
}

func (c *collector) grant(res, who, native string, actions []string, attrs map[string]string, condition string, ref *changeRef) {
	g := &connector.Grant{Resource: res, Principal: who, Actions: actions, Native: native, Effect: "allow", Condition: condition, Attributes: attrs}
	if ref != nil {
		g.ChangeRef = ref.String()
	}
	c.out(connector.AccessFact{Grant: g})
}

// on reads the owner and the direct grants of one object.
func (c *collector) on(ctx context.Context, x securable) error {
	scope := "this"
	if x.level != "" || x.kind == "volume" {
		scope = "tree"
	}
	if x.owner != "" {
		who := c.principal(x.owner)
		attrs := func(sc string) map[string]string {
			return map[string]string{"scope": sc, "level": x.level, "not_changeable": "ownership is moved with ALTER ... OWNER TO"}
		}
		// Owning a container gives the right to manage what is in it, not to
		// read it.
		if x.level == "" {
			c.grant(x.object, who, "OWNER", []string{"read", "write", "delete", "admin"}, attrs(scope), x.condition, nil)
		} else {
			c.grant(x.object, who, "OWNER", []string{"admin", "list"}, attrs("tree"), "", nil)
		}
		if x.level == "catalog" {
			c.grant(x.object, who, "OWNER_USE", []string{"list"}, attrs("this"), "whether owning the catalog gives USE SCHEMA below it is not confirmed", nil)
		}
	}
	l, err := c.s.direct(ctx, x.kind, x.full, "")
	if errors.Is(err, connector.ErrDenied) {
		c.gap(x.object, "the grants of this object may not be read: GRANT READ METADATA ON METASTORE to the service principal")
		return nil
	}
	if errors.Is(err, connector.ErrNotFound) {
		c.gap(x.object, "the object was not found while its grants were read")
		return nil
	}
	if err != nil {
		return err
	}
	for _, a := range l {
		if a.Principal == "" {
			continue
		}
		who := c.principal(a.Principal)
		for _, p := range a.Privileges {
			actions, applies := privilege(p)
			if actions == nil {
				continue
			}
			// Of the metastore, only the right to read metadata is passed down.
			sc := scope
			if x.level == "metastore" && p != "READ_METADATA" {
				sc = "this"
			}
			attrs := map[string]string{"scope": sc, "level": x.level}
			if applies != "" {
				attrs["applies"] = applies
			}
			c.grant(x.object, who, p, actions, attrs, x.condition,
				&changeRef{Op: opPrivilege, Type: x.kind, Name: x.full, Principal: a.Principal, Privilege: p})
		}
	}
	return nil
}

// grantPolicies marks a container on which attribute-based policies give
// rights that are not worked out here.
func (c *collector) grantPolicies(object string, p policies) {
	switch {
	case !p.known:
		c.gap(object, "attribute-based policies may not be read, so they may give further rights or hide rows")
	case len(p.named("POLICY_TYPE_GRANT")) > 0:
		c.gap(object, "attribute-based grant policies may give further rights: "+strings.Join(p.named("POLICY_TYPE_GRANT"), ", "))
	}
}

// ReadAccess reads the principals that the workspace lists, the owners and
// grants of everything in scope, and the recipients of shares. Grants on a
// catalog or schema cover what is in it; reading also needs USE CATALOG and USE
// SCHEMA. Whatever may not be read is a gap.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	c := &collector{s: s, emit: emit, known: map[string]string{}}
	m, err := s.metastore(ctx)
	if err != nil {
		return err
	}
	root := s.id("metastore", m.ID)
	if err := c.principals(ctx, root); err != nil {
		return err
	}
	// Without READ METADATA on the metastore, listings leave out what the
	// principal may not see, without saying so.
	whole, err := s.seesEverything(ctx, m)
	if err != nil {
		return err
	}
	if !whole {
		c.gap(root, "catalogs, schemas and tables that this principal may not see are missing: GRANT READ METADATA ON METASTORE TO "+quote(s.set.clientID))
	}
	if err := c.on(ctx, securable{kind: "metastore", full: m.ID, object: root, owner: m.Owner, level: "metastore"}); err != nil {
		return err
	}
	cats, err := s.catalogs(ctx, scope)
	if err != nil {
		return err
	}
	// name of a shared object -> ID
	shared := map[string]string{}
	for _, cat := range cats {
		id := s.id("catalog", cat.Name)
		if cat.Name == hive {
			c.gap(id, "the table access control of the legacy Hive metastore is not read, so who reads its tables is unknown")
			continue
		}
		if err := c.on(ctx, securable{kind: "catalog", full: cat.Name, object: id, owner: cat.Owner, level: "catalog"}); err != nil {
			return err
		}
		schemas, err := s.schemas(ctx, scope, cat.Name)
		if errors.Is(err, connector.ErrDenied) {
			c.gap(id, "the schemas of this catalog may not be listed")
			continue
		}
		if err != nil {
			return err
		}
		for _, sc := range schemas {
			if err := s.accessSchema(ctx, c, cat, sc, shared); err != nil {
				return err
			}
			if c.err != nil {
				return c.err
			}
		}
	}
	if err := s.accessBeside(ctx, c, root, shared); err != nil {
		return err
	}
	return c.err
}

func (s *session) seesEverything(ctx context.Context, m metastore) (bool, error) {
	me, err := s.me(ctx)
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(me, func(n string) bool { return strings.EqualFold(n, m.Owner) }) {
		return true, nil
	}
	// The groups of an identity may hold it; each name is asked.
	for _, name := range me {
		l, err := s.effective(ctx, "metastore", m.ID, name)
		if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		for _, a := range l {
			for _, p := range a.Privileges {
				if p.Name == "READ_METADATA" || p.Name == "READ METADATA" {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func (s *session) accessSchema(ctx context.Context, c *collector, cat catalog, sc schema, shared map[string]string) error {
	names := func(n ...string) []string { return append([]string{cat.Name, sc.Name}, n...) }
	id := s.id("schema", names()...)
	in, err := s.contents(ctx, cat.Name, sc.Name)
	if err != nil {
		return err
	}
	if len(in.denied) > 0 {
		c.gap(id, "not everything in this schema may be listed: "+strings.Join(in.denied, ", "))
	}
	full := func(n ...string) string { return strings.Join(names(n...), ".") }
	shared["SCHEMA "+full()] = id
	if err := c.on(ctx, securable{kind: "schema", full: full(), object: id, owner: sc.Owner, level: "schema"}); err != nil {
		return err
	}
	pol, err := s.policies(ctx, "schema", names()...)
	if err != nil {
		return err
	}
	c.grantPolicies(id, pol)
	add := func(kind, objectKind, name, owner string) error {
		object := s.id(objectKind, names(name)...)
		shared[strings.ToUpper(objectKind)+" "+full(name)] = object
		return c.on(ctx, securable{kind: kind, full: full(name), object: object, owner: owner})
	}
	for _, t := range in.tables {
		if err := add("table", "table", t.Name, t.Owner); err != nil {
			return err
		}
	}
	for _, v := range in.volumes {
		if err := add("volume", "volume", v.Name, v.Owner); err != nil {
			return err
		}
	}
	for _, f := range in.functions {
		if err := add("function", "function", f.Name, f.Owner); err != nil {
			return err
		}
	}
	// A registered model holds its grants as a function.
	for _, f := range in.models {
		if err := add("function", "model", f.Name, f.Owner); err != nil {
			return err
		}
	}
	return nil
}

// accessBeside reads the grants of external locations and credentials, and who
// the shares go to.
func (s *session) accessBeside(ctx context.Context, c *collector, root string, shared map[string]string) error {
	for _, x := range []struct{ kind, object, path, field, securable string }{
		{"location", "location", "external-locations", "external_locations", "external_location"},
		{"credential", "credential", "storage-credentials", "storage_credentials", "storage_credential"},
	} {
		var l []named
		err := list(ctx, s.c, uc+x.path, paged(), x.field, func(n named) error { l = append(l, n); return nil })
		if errors.Is(err, connector.ErrDenied) {
			c.gap(root, x.field+" may not be listed, so who reaches storage by them is unknown")
			continue
		}
		if err != nil {
			return err
		}
		for _, n := range l {
			if err := c.on(ctx, securable{kind: x.securable, full: n.Name, object: s.id(x.object, n.Name), owner: n.Owner}); err != nil {
				return err
			}
		}
	}
	recipients := map[string]string{}
	err := list(ctx, s.c, uc+"recipients", paged(), "recipients", func(r named) error {
		attrs := map[string]string{"outside": "true", "members": connector.MembersUnknown, "authentication": r.Auth}
		if r.Auth == "TOKEN" {
			attrs["note"] = "whoever holds the token of this recipient"
		}
		id := s.id("recipient", r.Name)
		c.out(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{Account: s.set.host, ID: id, Path: objectPath(r.Name)}, Kind: "external", Name: "recipient " + r.Name, Attributes: attrs}})
		recipients[r.Name] = id
		return nil
	})
	if errors.Is(err, connector.ErrDenied) {
		c.gap(root, "recipients may not be listed: GRANT USE RECIPIENT ON METASTORE")
	} else if err != nil {
		return err
	}
	shares, unknown, err := s.shares(ctx)
	if err != nil {
		return err
	}
	for _, u := range unknown {
		c.gap(root, u)
	}
	used := map[string]bool{}
	for _, sh := range shares {
		var to []assignment
		err := list(ctx, s.c, uc+"shares/"+escapePath(sh.Name)+"/permissions", paged(), "privilege_assignments", func(a assignment) error { to = append(to, a); return nil })
		if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
			c.gap(root, "who the share "+sh.Name+" goes to may not be read")
			continue
		}
		if err != nil {
			return err
		}
		for _, a := range to {
			who := recipients[a.Principal]
			if who == "" {
				who = s.id("recipient", a.Principal)
				recipients[a.Principal] = who
				c.out(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{Account: s.set.host, ID: who, Path: objectPath(a.Principal)}, Kind: "external", Name: "recipient " + a.Principal,
					Attributes: map[string]string{"outside": "true", "members": connector.MembersUnknown}}})
			}
			if !slices.Contains(a.Privileges, "SELECT") {
				continue
			}
			ref := &changeRef{Op: opRecipient, Type: "share", Name: sh.Name, Principal: a.Principal, Privilege: "SELECT"}
			for _, o := range sh.Objects {
				kind := map[string]string{"TABLE": "TABLE", "VIEW": "TABLE", "MATERIALIZED_VIEW": "TABLE", "STREAMING_TABLE": "TABLE", "FOREIGN_TABLE": "TABLE",
					"SCHEMA": "SCHEMA", "VOLUME": "VOLUME", "MODEL": "MODEL", "FUNCTION": "FUNCTION"}[o.Type]
				res := shared[kind+" "+o.Name]
				if res == "" {
					c.gap(root, "the share "+sh.Name+" holds something that was not listed, or of a kind that is not known")
					continue
				}
				scope, cond := "this", ""
				if kind == "SCHEMA" || kind == "VOLUME" {
					scope = "tree"
				}
				if len(o.Partitions) > 0 {
					cond = "only the shared partitions"
				}
				c.grant(res, who, "SHARE SELECT", []string{"read"}, map[string]string{"scope": scope, "level": ""}, cond, ref)
				// A recipient needs nothing above the object.
				parts := strings.Split(o.Name, ".")
				for _, up := range []struct {
					native, id string
					n          int
				}{{"USE_CATALOG", s.id("catalog", parts[0]), 1}, {"USE_SCHEMA", s.id("schema", parts[:min(2, len(parts))]...), 2}} {
					if len(parts) >= up.n && !used[who+up.id] {
						used[who+up.id] = true
						c.grant(up.id, who, up.native, []string{"list"}, map[string]string{"scope": "this", "level": "", "not_changeable": "implied by the share"}, "", nil)
					}
				}
			}
		}
	}
	return nil
}
