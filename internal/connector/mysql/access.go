package mysql

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// ReadAccess emits principals, memberships and grants.
//
// How to read the facts:
//   - Accounts are user@host. Roles are accounts too; MariaDB roles have no
//     host. Kind "user" can log in, kind "group" is a role. PUBLIC is kind
//     "everyone": the MariaDB role of that name, and in MySQL the holder of the
//     mandatory roles. Every account holds what PUBLIC holds.
//   - A membership with Inherits=true gives the member the role's privileges
//     when the member connects: the role is a default role of the member, is
//     mandatory, or activate_all_roles_on_login is on, or the member is itself a
//     role. Inherits=false means the member must run SET ROLE to use it.
//   - A grant on a database object with Attributes["level"] "global" or
//     "database" covers every table in that database. Database patterns with
//     wildcards are expanded to the databases they match today. Every
//     database-level grant keeps the stored pattern in Attributes["pattern"],
//     whether it is exact ("match" = "exact": no unescaped wildcard) or a
//     wildcard, and its rank in Attributes["rank"] (higher is searched first).
//     The server does not simply add up the database-level entries that match
//     a database, and the consumer must not either. For one database:
//     MariaDB ("rank_scope" = "principal"): each account and each active role
//     is ranked on its own: the entries with the highest rank among those of
//     that principal that match supply its database-level privileges, and the
//     results of all principals are added.
//     MySQL ("rank_scope" = "merged"), when the account has no active role:
//     the entries of the account that match are ranked and the entries with
//     the highest rank supply the privileges.
//     MySQL, when the account has at least one active role (a membership with
//     Inherits true, directly or through other roles): the entries of the
//     account and of all its active roles are pooled; if any of them is
//     exact, only the exact ones count, added together; otherwise all
//     matching wildcard entries are added together.
//     Privileges at the global, table and column levels are added to the result.
//     A grant on a table object with Columns set covers only those columns.
//   - Effect "deny" is a partial revoke (MySQL): it removes the privilege from
//     the global-level grants of the same principal for that database.
//     Privileges the account has through a role are the role's own and are
//     removed only by a restriction of that role.
//   - Execute rights on routines are grants on the database object with
//     Attributes["kind"] = "routine". Views and routines that run with
//     SQL SECURITY DEFINER carry an "admin" grant for their definer with
//     Attributes["indirect"]: whoever may read the view reads with the
//     definer's authority.
//   - Proxy grants are memberships with Inherits=false: the proxy account can act
//     as the proxied one through an authentication plug-in that maps it.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	schemas, _, err := s.listSchemas(ctx)
	if err != nil {
		return err
	}
	a := &accessCtx{s: s, scope: scope, emit: emit, fam: s.serverInfoNow().fam, now: time.Now().UTC()}
	for _, d := range schemas {
		if scope.MayContain(d.name) {
			a.dbs = append(a.dbs, d)
		}
	}
	if err := a.loadVariables(ctx); err != nil {
		return err
	}
	pub := connector.Principal{Ref: connector.Ref{ID: publicID, Path: "PUBLIC"}, Kind: "everyone", Name: "PUBLIC",
		Attributes: map[string]string{"note": "every account holds what PUBLIC holds"}}
	if a.fam == famMySQL {
		pub.Attributes["note"] = "every account holds the mandatory roles; PUBLIC stands for them"
	}
	if err := emit(connector.AccessFact{Principal: &pub}); err != nil {
		return err
	}
	steps := []func(context.Context) error{
		a.loadRoles, a.principals, a.memberships, a.proxies, a.globalGrants, a.databaseGrants, a.tableGrants, a.columnGrants, a.routineGrants, a.definerFacts,
	}
	for _, step := range steps {
		if err := step(ctx); err != nil {
			return err
		}
	}
	return nil
}

type accessCtx struct {
	s     *session
	scope connector.Scope
	emit  func(connector.AccessFact) error
	fam   family
	now   time.Time
	dbs   []schemaInfo

	wildcards, foldCase bool
	activateAll         bool
	mandatory           []string
	defaultLifetime     int
	proxyAdmin          map[string]bool            // account IDs that hold PROXY ON ''@'' WITH GRANT OPTION
	roles               map[string]bool            // account IDs that are roles
	defaults            map[string]map[string]bool // account ID -> default role IDs
}

// stream runs a query in a read-only transaction and hands each row to fn. A
// missing privilege on a table of the mysql schema is reported by name.
func (a *accessCtx) stream(ctx context.Context, q string, args []any, fn func(rows *sql.Rows) error) error {
	err := a.streamRaw(ctx, q, args, fn)
	if KindOf(err) == ErrPermission {
		if _, after, ok := strings.Cut(q, " FROM mysql."); ok {
			table, _, _ := strings.Cut(after, " ")
			return newErr(ErrPermission, 0, connector.ErrDenied, "the account cannot read mysql.%s: grant SELECT on it to read accounts, roles and grants", table)
		}
	}
	return err
}

func (a *accessCtx) streamRaw(ctx context.Context, q string, args []any, fn func(rows *sql.Rows) error) error {
	return a.s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
		rows, err := c.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := fn(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	})
}

func (a *accessCtx) loadVariables(ctx context.Context) error {
	return a.s.retry(ctx, func() error {
		return a.s.unit(ctx, false, func(ctx context.Context, c *sql.Conn) error {
			var lctn int
			if err := c.QueryRowContext(ctx, "SELECT @@global.lower_case_table_names").Scan(&lctn); err != nil {
				return err
			}
			a.foldCase = lctn != 0
			a.wildcards = true
			if a.fam == famMariaDB {
				var lt sql.NullInt64
				if err := c.QueryRowContext(ctx, "SELECT @@global.default_password_lifetime").Scan(&lt); err == nil && lt.Valid {
					a.defaultLifetime = int(lt.Int64)
				}
				return nil
			}
			var pr, all, lt int
			var mandatory string
			if err := c.QueryRowContext(ctx, "SELECT @@global.partial_revokes, @@global.activate_all_roles_on_login, @@global.mandatory_roles, @@global.default_password_lifetime").Scan(&pr, &all, &mandatory, &lt); err != nil {
				return err
			}
			a.wildcards = pr == 0
			a.activateAll = all == 1
			a.defaultLifetime = lt
			a.mandatory = splitAccounts(mandatory)
			return nil
		})
	})
}

// principalID maps an account to its ID. The MariaDB role PUBLIC is the
// everyone principal.
func (a *accessCtx) principalID(user, host string) string {
	if a.fam == famMariaDB && host == "" && user == "PUBLIC" {
		return publicID
	}
	return accountID(user, host)
}

func accountName(fam family, user, host string) string {
	if fam == famMariaDB && host == "" {
		return user
	}
	if user == "" {
		user = "''"
	}
	return user + "@" + host
}

// userRow is one account of the user table.
type userRow struct {
	user, host   string
	privs        []string
	plugin       string
	isRole       bool
	roleKnown    bool
	defaultRole  string
	expired      *bool
	locked       *bool
	lifetime     *int // days, nil when the account has no setting
	changed      time.Time
	restrictions []restriction
	stateKnown   bool
}

type restriction struct {
	Database   string   `json:"Database"`
	Privileges []string `json:"Privileges"`
}

// userQuery returns the query for accounts. It never selects the column that
// holds the password hash.
func (a *accessCtx) userQuery(useGlobalPriv bool) (string, int) {
	if a.fam == famMariaDB {
		if useGlobalPriv {
			return `SELECT Host, User, IFNULL(JSON_VALUE(Priv,'$.access'),'0'), IFNULL(JSON_VALUE(Priv,'$.plugin'),''), IFNULL(JSON_VALUE(Priv,'$.is_role'),''),
				IFNULL(JSON_VALUE(Priv,'$.default_role'),''), IFNULL(JSON_VALUE(Priv,'$.account_locked'),''), IFNULL(JSON_VALUE(Priv,'$.password_lifetime'),''),
				IFNULL(JSON_VALUE(Priv,'$.password_last_changed'),'') FROM mysql.global_priv ORDER BY Host, User`, 9
		}
		cols := []string{"Host", "User", "plugin", "password_expired", "is_role", "default_role"}
		for _, p := range globalPrivs {
			if p.column == "Create_role" || p.column == "Drop_role" {
				continue
			}
			cols = append(cols, p.column+"_priv")
		}
		return "SELECT " + strings.Join(cols, ", ") + " FROM mysql.user ORDER BY Host, User", len(cols)
	}
	cols := []string{"Host", "User", "plugin", "password_expired", "IFNULL(CAST(password_last_changed AS CHAR),'')", "password_lifetime", "account_locked",
		"IFNULL(CAST(JSON_EXTRACT(User_attributes, '$.Restrictions') AS CHAR),'')"}
	for _, p := range globalPrivs {
		cols = append(cols, p.column+"_priv")
	}
	return "SELECT " + strings.Join(cols, ", ") + " FROM mysql.user ORDER BY Host, User", len(cols)
}

// users streams the accounts.
func (a *accessCtx) users(ctx context.Context, fn func(u userRow) error) error {
	useGP := a.fam == famMariaDB
	for {
		q, n := a.userQuery(useGP)
		err := a.stream(ctx, q, nil, func(rows *sql.Rows) error {
			dest := make([]any, n)
			vals := make([]sql.NullString, n)
			for i := range dest {
				dest[i] = &vals[i]
			}
			if err := rows.Scan(dest...); err != nil {
				return err
			}
			u, err := a.parseUser(vals, useGP)
			if err != nil {
				return err
			}
			return fn(u)
		})
		if err != nil && a.fam == famMariaDB && useGP && KindOf(err) == ErrPermission {
			useGP = false // fall back to the view: no lock or lifetime state, no hash exposure
			continue
		}
		return err
	}
}

func yes(s sql.NullString) bool { return s.Valid && strings.EqualFold(s.String, "Y") }

func (a *accessCtx) parseUser(v []sql.NullString, globalPriv bool) (userRow, error) {
	u := userRow{host: v[0].String, user: v[1].String}
	b := func(x bool) *bool { return &x }
	switch {
	case a.fam == famMariaDB && globalPriv:
		access, _ := strconv.ParseUint(v[2].String, 10, 64)
		for i := 0; i < 64; i++ {
			if access&(1<<uint(i)) == 0 {
				continue
			}
			if i < len(mariaDBAccessBits) {
				u.privs = append(u.privs, mariaDBAccessBits[i])
			} else {
				// A privilege added after this table was written is not lost: it is
				// reported as an administrative privilege that is not named.
				u.privs = append(u.privs, "PRIVILEGE BIT "+strconv.Itoa(i))
			}
		}
		u.plugin = v[3].String
		u.isRole, u.roleKnown = v[4].String == "1", true
		u.defaultRole = v[5].String
		u.stateKnown = true
		u.locked = b(strings.EqualFold(v[6].String, "true") || v[6].String == "1")
		if n, err := strconv.Atoi(v[7].String); err == nil {
			u.lifetime = &n
		}
		if sec, err := strconv.ParseInt(v[8].String, 10, 64); err == nil {
			if sec == 0 {
				u.expired = b(true)
			} else {
				u.changed = time.Unix(sec, 0).UTC()
			}
		}
	case a.fam == famMariaDB:
		u.plugin = v[2].String
		u.expired = b(yes(v[3]))
		u.isRole, u.roleKnown = yes(v[4]), true
		u.defaultRole = v[5].String
		i := 6
		for _, p := range globalPrivs {
			if p.column == "Create_role" || p.column == "Drop_role" {
				continue
			}
			if yes(v[i]) {
				u.privs = append(u.privs, p.name)
			}
			i++
		}
	default:
		u.plugin = v[2].String
		u.expired = b(yes(v[3]))
		if t, err := time.ParseInLocation("2006-01-02 15:04:05", v[4].String, time.UTC); err == nil {
			u.changed = t
		}
		if n, err := strconv.Atoi(v[5].String); err == nil {
			u.lifetime = &n
		}
		u.locked = b(yes(v[6]))
		u.stateKnown = true
		if r := v[7].String; r != "" {
			if err := json.Unmarshal([]byte(r), &u.restrictions); err != nil {
				return u, fmt.Errorf("mysql: the partial revoke list of an account is not valid JSON")
			}
		}
		for i, p := range globalPrivs {
			if yes(v[8+i]) {
				u.privs = append(u.privs, p.name)
			}
		}
	}
	return u, nil
}

// loadRoles finds which accounts are roles and which roles are defaults.
func (a *accessCtx) loadRoles(ctx context.Context) error {
	a.roles = map[string]bool{}
	a.defaults = map[string]map[string]bool{}
	a.proxyAdmin = map[string]bool{}
	// PROXY ON ''@'' (MariaDB: ''@'%') WITH GRANT OPTION is the right to grant
	// PROXY on any account; every default installation gives it to root. It
	// names no account that could be proxied.
	if err := a.stream(ctx, "SELECT Host, User FROM mysql.proxies_priv WHERE Proxied_user = '' AND With_grant <> 0", nil, func(rows *sql.Rows) error {
		var host, user string
		if err := rows.Scan(&host, &user); err != nil {
			return err
		}
		a.proxyAdmin[a.principalID(user, host)] = true
		return nil
	}); err != nil {
		return err
	}
	if a.fam == famMariaDB {
		return a.users(ctx, func(u userRow) error {
			id := a.principalID(u.user, u.host)
			if u.isRole {
				a.roles[id] = true
			}
			if u.defaultRole != "" {
				a.defaults[id] = map[string]bool{accountID(u.defaultRole, ""): true}
			}
			return nil
		})
	}
	// MySQL has no flag for a role: it is an account that is locked and has an
	// expired password because nobody can log in as it. Roles that are granted
	// to someone are also named by role_edges.
	err := a.users(ctx, func(u userRow) error {
		if u.locked != nil && *u.locked && u.expired != nil && *u.expired {
			a.roles[accountID(u.user, u.host)] = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	err = a.stream(ctx, "SELECT DISTINCT FROM_USER, FROM_HOST FROM mysql.role_edges", nil, func(rows *sql.Rows) error {
		var user, host string
		if err := rows.Scan(&user, &host); err != nil {
			return err
		}
		a.roles[accountID(user, host)] = true
		return nil
	})
	if err != nil {
		return err
	}
	return a.stream(ctx, "SELECT USER, HOST, DEFAULT_ROLE_USER, DEFAULT_ROLE_HOST FROM mysql.default_roles", nil, func(rows *sql.Rows) error {
		var user, host, ru, rh string
		if err := rows.Scan(&user, &host, &ru, &rh); err != nil {
			return err
		}
		id := accountID(user, host)
		if a.defaults[id] == nil {
			a.defaults[id] = map[string]bool{}
		}
		a.defaults[id][accountID(ru, rh)] = true
		return nil
	})
}

func (a *accessCtx) principals(ctx context.Context) error {
	return a.users(ctx, func(u userRow) error {
		id := a.principalID(u.user, u.host)
		if id == publicID {
			return nil
		}
		isRole := a.roles[id]
		p := connector.Principal{Ref: connector.Ref{ID: id, Path: accountName(a.fam, u.user, u.host)}, Kind: "user", Name: accountName(a.fam, u.user, u.host),
			Attributes: map[string]string{"user": u.user, "host": u.host, "plugin": u.plugin}}
		at := p.Attributes
		if isRole {
			p.Kind = "group"
			at["role"] = "true"
		}
		if u.user == "" {
			at["anonymous"] = "true"
		}
		if a.proxyAdmin[id] {
			at["proxy_admin"] = "true"
		}
		if u.host == "%" {
			at["host_any"] = "true"
		}
		if len(u.privs) > 0 {
			at["global_privileges"] = clip(strings.Join(u.privs, ","), 1500)
		}
		if u.defaultRole != "" {
			at["default_role"] = u.defaultRole
		}
		if len(u.restrictions) > 0 {
			at["partial_revokes"] = clip(plainJSON(u.restrictions), 1500)
		}
		expired := u.expired != nil && *u.expired
		if u.lifetime == nil && a.defaultLifetime > 0 {
			l := a.defaultLifetime
			u.lifetime = &l
		}
		if u.lifetime != nil && *u.lifetime > 0 {
			at["password_lifetime_days"] = strconv.Itoa(*u.lifetime)
			if !u.changed.IsZero() && u.changed.AddDate(0, 0, *u.lifetime).Before(a.now) {
				expired = true
			}
		}
		if !u.changed.IsZero() {
			at["password_last_changed"] = u.changed.Format(time.RFC3339)
		}
		if u.expired != nil || u.lifetime != nil {
			at["password_expired"] = strconv.FormatBool(expired)
		}
		if u.locked != nil {
			at["locked"] = strconv.FormatBool(*u.locked)
		} else {
			at["locked"] = "unknown"
			at["account_state_note"] = "lock state is not readable with the privileges granted on the user table"
		}
		if !isRole {
			var en *bool
			switch {
			case u.locked != nil && *u.locked, expired, u.plugin == "mysql_no_login":
				f := false
				en = &f
			case u.locked != nil:
				t := true
				en = &t
			}
			p.Enabled = en
		}
		return a.emit(connector.AccessFact{Principal: &p})
	})
}

// plainJSON encodes without HTML escaping.
func plainJSON(v any) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return ""
	}
	return strings.TrimSpace(b.String())
}

type changeRef struct {
	Version    int      `json:"v"`
	Op         string   `json:"op"`
	Level      string   `json:"level,omitempty"`
	Database   string   `json:"database,omitempty"`
	Object     string   `json:"object,omitempty"`
	Columns    []string `json:"columns,omitempty"`
	Privileges []string `json:"privileges,omitempty"`
	Role       string   `json:"role,omitempty"`
	RoleHost   string   `json:"role_host,omitempty"`
	User       string   `json:"user"`
	Host       string   `json:"host"`
	GrantOpt   bool     `json:"grant_option,omitempty"`
}

func refJSON(r changeRef) string {
	r.Version = 1
	b, _ := json.Marshal(r)
	return string(b)
}

func (a *accessCtx) memberships(ctx context.Context) error {
	if a.fam == famMariaDB {
		return a.stream(ctx, "SELECT Host, User, Role, Admin_option FROM mysql.roles_mapping ORDER BY Host, User, Role", nil, func(rows *sql.Rows) error {
			var host, user, role, admin string
			if err := rows.Scan(&host, &user, &role, &admin); err != nil {
				return err
			}
			return a.membership(user, host, role, "", strings.EqualFold(admin, "Y"))
		})
	}
	err := a.stream(ctx, "SELECT FROM_HOST, FROM_USER, TO_HOST, TO_USER, WITH_ADMIN_OPTION FROM mysql.role_edges ORDER BY TO_HOST, TO_USER, FROM_HOST, FROM_USER", nil, func(rows *sql.Rows) error {
		var fh, fu, th, tu, admin string
		if err := rows.Scan(&fh, &fu, &th, &tu, &admin); err != nil {
			return err
		}
		return a.membership(tu, th, fu, fh, strings.EqualFold(admin, "Y"))
	})
	if err != nil {
		return err
	}
	for _, m := range a.mandatory {
		role, host := splitAccountText(m)
		// A mandatory role is granted to every account but, like any other role,
		// is only active after SET ROLE unless activate_all_roles_on_login is on.
		cond := "mandatory role: granted to every account (mandatory_roles) but not active at login; an account must run SET ROLE to use it"
		if a.activateAll {
			cond = "mandatory role: granted to every account and active at login because activate_all_roles_on_login is on"
		}
		g := connector.Membership{Member: publicID, Group: accountID(role, host), Inherits: a.activateAll, Condition: cond,
			Attributes: map[string]string{"mandatory": "true"}}
		if err := a.emit(connector.AccessFact{Membership: &g}); err != nil {
			return err
		}
	}
	return nil
}

// membership emits one role grant.
func (a *accessCtx) membership(user, host, role, roleHost string, admin bool) error {
	member := a.principalID(user, host)
	group := a.principalID(role, roleHost)
	var inherits bool
	var why string
	switch {
	case a.roles[member]:
		inherits, why = true, "granted to a role: active whenever that role is"
	case a.activateAll:
		inherits, why = true, "active at login: activate_all_roles_on_login is on"
	case a.defaults[member][group]:
		inherits, why = true, "active at login: default role of the account"
	default:
		why = "not active at login: the account must run SET ROLE to use it"
	}
	m := connector.Membership{Member: member, Group: group, Inherits: inherits, Condition: why,
		ChangeRef:  refJSON(changeRef{Op: "revoke_role", Role: role, RoleHost: roleHost, User: user, Host: host}),
		Attributes: map[string]string{"admin_option": strconv.FormatBool(admin), "default_role": strconv.FormatBool(a.defaults[member][group])}}
	return a.emit(connector.AccessFact{Membership: &m})
}

// splitAccountText splits "`r1`@`%`" into role and host; a role without a host
// has host "%".
func splitAccountText(s string) (user, host string) {
	parts := splitOutside(s, '@')
	user = unquoteIdent(strings.TrimSpace(parts[0]))
	host = "%"
	if len(parts) > 1 {
		host = unquoteIdent(strings.TrimSpace(parts[1]))
	}
	return user, host
}

func (a *accessCtx) proxies(ctx context.Context) error {
	return a.stream(ctx, "SELECT Host, User, Proxied_host, Proxied_user, With_grant FROM mysql.proxies_priv ORDER BY Host, User, Proxied_host, Proxied_user", nil, func(rows *sql.Rows) error {
		var host, user, ph, pu string
		var with int
		if err := rows.Scan(&host, &user, &ph, &pu, &with); err != nil {
			return err
		}
		if pu == "" && with != 0 {
			return nil // reported on the principal as proxy_admin
		}
		m := connector.Membership{Member: a.principalID(user, host), Group: a.principalID(pu, ph), Inherits: false,
			Condition:  "PROXY privilege: the account can act as the proxied account through an authentication plug-in that maps it; it does not hold its privileges by itself",
			ChangeRef:  refJSON(changeRef{Op: "revoke_proxy", User: user, Host: host, Role: pu, RoleHost: ph}),
			Attributes: map[string]string{"proxy": "true", "with_grant_option": strconv.FormatBool(with != 0)}}
		return a.emit(connector.AccessFact{Membership: &m})
	})
}

func (a *accessCtx) configured(db string) bool {
	if isSystemSchema(db) {
		return false
	}
	return a.s.st.all || slices.Contains(a.s.st.databases, db)
}

// dbMatches returns the in-scope databases a stored pattern covers.
func (a *accessCtx) dbMatches(pattern string) []schemaInfo {
	var out []schemaInfo
	if !a.wildcards || !hasWildcard(pattern) {
		name := pattern
		if a.wildcards {
			name = unescapeDB(pattern)
		}
		for _, d := range a.dbs {
			if d.name == name || (a.foldCase && strings.EqualFold(d.name, name)) {
				out = append(out, d)
			}
		}
		return out
	}
	for _, d := range a.dbs {
		if matchDB(pattern, d.name, true, a.foldCase) {
			out = append(out, d)
		}
	}
	return out
}

// emitGrants emits one grant per action group of privs.
func (a *accessCtx) emitGrants(user, host, resource string, privs []string, level string, columns []string, grantor string, attrs map[string]string, ref changeRef) error {
	if len(privs) == 0 {
		return nil
	}
	grantable := slices.Contains(privs, "GRANT OPTION")
	groups := actionGroups(privs)
	for _, act := range actionOrder {
		ps := groups[act]
		if len(ps) == 0 {
			continue
		}
		at := map[string]string{"level": level}
		for k, v := range attrs {
			at[k] = v
		}
		if grantable {
			at["grant_option"] = "true"
		}
		r := ref
		r.Op, r.Level, r.Privileges, r.User, r.Host, r.Columns = "revoke", level, ps, user, host, columns
		g := connector.Grant{Resource: resource, Principal: a.principalID(user, host), Actions: []string{act}, Native: strings.Join(ps, ","), Effect: "allow",
			Columns: columns, ChangeRef: refJSON(r), Attributes: at}
		if grantor != "" {
			g.GrantedBy = grantor
		}
		if err := a.emit(connector.AccessFact{Grant: &g}); err != nil {
			return err
		}
	}
	return nil
}

func (a *accessCtx) globalGrants(ctx context.Context) error {
	if len(a.dbs) == 0 {
		return nil
	}
	return a.users(ctx, func(u userRow) error {
		for _, d := range a.dbs {
			if err := a.emitGrants(u.user, u.host, dbID(d.name), u.privs, "global", nil, "", nil, changeRef{Database: "*"}); err != nil {
				return err
			}
		}
		for _, r := range u.restrictions {
			for _, d := range a.dbs {
				if d.name != r.Database {
					continue
				}
				groups := actionGroups(r.Privileges)
				for _, act := range actionOrder {
					ps := groups[act]
					if len(ps) == 0 {
						continue
					}
					g := connector.Grant{Resource: dbID(d.name), Principal: a.principalID(u.user, u.host), Actions: []string{act}, Native: strings.Join(ps, ","), Effect: "deny",
						ChangeRef:  refJSON(changeRef{Op: "restore_privileges", Level: "database", Database: d.name, Privileges: ps, User: u.user, Host: u.host}),
						Attributes: map[string]string{"level": "database", "partial_revoke": "true"}}
					if err := a.emit(connector.AccessFact{Grant: &g}); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
}

func (a *accessCtx) databaseGrants(ctx context.Context) error {
	if len(a.dbs) == 0 {
		return nil
	}
	cols := dbPrivs
	if a.fam == famMariaDB {
		cols = append(slices.Clone(dbPrivs), mariaDBExtraDBPrivs...)
	}
	names := []string{"Host", "Db", "User"}
	for _, p := range cols {
		names = append(names, p.column+"_priv")
	}
	return a.stream(ctx, "SELECT "+strings.Join(names, ", ")+" FROM mysql.db ORDER BY Db, User, Host", nil, func(rows *sql.Rows) error {
		vals := make([]sql.NullString, len(names))
		dest := make([]any, len(names))
		for i := range dest {
			dest[i] = &vals[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		host, pattern, user := vals[0].String, vals[1].String, vals[2].String
		var privs []string
		for i, p := range cols {
			if yes(vals[3+i]) {
				privs = append(privs, p.name)
			}
		}
		for _, d := range a.dbMatches(pattern) {
			// The first matching entry in rank order supplies the database-level
			// privileges, so the consumer needs the stored pattern and its rank.
			at := map[string]string{"pattern": pattern, "rank": strconv.Itoa(patternRank(pattern, a.wildcards)), "match": "exact", "rank_scope": "merged"}
			if a.fam == famMariaDB {
				at["rank_scope"] = "principal"
			}
			if a.wildcards && hasWildcard(pattern) {
				at["match"] = "wildcard"
			}
			if err := a.emitGrants(user, host, dbID(d.name), privs, "database", nil, "", at, changeRef{Database: pattern}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (a *accessCtx) tableGrants(ctx context.Context) error {
	return a.stream(ctx, "SELECT Host, Db, User, Table_name, Grantor, Table_priv FROM mysql.tables_priv ORDER BY Db, Table_name, User, Host", nil, func(rows *sql.Rows) error {
		var host, db, user, table, grantor, set string
		if err := rows.Scan(&host, &db, &user, &table, &grantor, &set); err != nil {
			return err
		}
		if !a.configured(db) {
			return nil
		}
		if ok, _ := a.scope.Match(db + "/" + table); !ok {
			return nil
		}
		var privs []string
		for _, m := range splitSet(set) {
			privs = append(privs, setPrivName(m))
		}
		return a.emitGrants(user, host, tableID(db, table), privs, "table", nil, grantor, nil, changeRef{Database: db, Object: table})
	})
}

func (a *accessCtx) columnGrants(ctx context.Context) error {
	type key struct{ host, user, db, table string }
	var cur key
	byPriv := map[string][]string{}
	started := false
	flush := func() error {
		if !started {
			return nil
		}
		// Privileges that cover the same columns are one grant.
		type group struct {
			cols  []string
			privs []string
		}
		var groups []*group
		for priv, cols := range byPriv {
			var g *group
			for _, x := range groups {
				if slices.Equal(x.cols, cols) {
					g = x
				}
			}
			if g == nil {
				g = &group{cols: cols}
				groups = append(groups, g)
			}
			g.privs = append(g.privs, priv)
		}
		slices.SortFunc(groups, func(x, y *group) int { return strings.Compare(strings.Join(x.cols, ","), strings.Join(y.cols, ",")) })
		for _, g := range groups {
			if err := a.emitGrants(cur.user, cur.host, tableID(cur.db, cur.table), g.privs, "column", g.cols, "", nil, changeRef{Database: cur.db, Object: cur.table}); err != nil {
				return err
			}
		}
		return nil
	}
	err := a.stream(ctx, "SELECT Host, Db, User, Table_name, Column_priv, Column_name FROM mysql.columns_priv ORDER BY Db, Table_name, User, Host, Column_name", nil, func(rows *sql.Rows) error {
		var k key
		var set, col string
		if err := rows.Scan(&k.host, &k.db, &k.user, &k.table, &set, &col); err != nil {
			return err
		}
		if !a.configured(k.db) {
			return nil
		}
		if ok, _ := a.scope.Match(k.db + "/" + k.table); !ok {
			return nil
		}
		if started && k != cur {
			if err := flush(); err != nil {
				return err
			}
			clear(byPriv)
		}
		cur, started = k, true
		for _, m := range splitSet(set) {
			p := setPrivName(m)
			byPriv[p] = append(byPriv[p], col)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return flush()
}

// routineDefiners maps "db\x00type\x00name" to the definer of routines that
// run with their definer's rights.
func (a *accessCtx) routineDefiners(ctx context.Context) (map[string]string, error) {
	out := map[string]string{}
	for _, d := range a.dbs {
		err := a.stream(ctx, "SELECT ROUTINE_NAME, ROUTINE_TYPE, IFNULL(DEFINER,''), IFNULL(SECURITY_TYPE,'') FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = ?", []any{d.name}, func(rows *sql.Rows) error {
			var name, typ, definer, sec string
			if err := rows.Scan(&name, &typ, &definer, &sec); err != nil {
				return err
			}
			if sec == "DEFINER" {
				out[d.name+"\x00"+typ+"\x00"+name] = definer
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (a *accessCtx) routineGrants(ctx context.Context) error {
	if len(a.dbs) == 0 {
		return nil
	}
	definers, err := a.routineDefiners(ctx)
	if err != nil {
		return err
	}
	return a.stream(ctx, "SELECT Host, Db, User, Routine_name, Routine_type, Grantor, Proc_priv FROM mysql.procs_priv ORDER BY Db, Routine_name, User, Host", nil, func(rows *sql.Rows) error {
		var host, db, user, name, typ, grantor, set string
		if err := rows.Scan(&host, &db, &user, &name, &typ, &grantor, &set); err != nil {
			return err
		}
		if !a.configured(db) {
			return nil
		}
		var privs []string
		for _, m := range splitSet(set) {
			privs = append(privs, setPrivName(m))
		}
		at := map[string]string{"kind": "routine", "routine": name, "routine_type": typ}
		if def, ok := definers[db+"\x00"+typ+"\x00"+name]; ok {
			at["sql_security"] = "DEFINER"
			at["definer"] = def
			at["indirect"] = "the routine runs with its definer's privileges, so its caller reaches whatever the definer can read or change through it"
		}
		for _, d := range a.dbs {
			if d.name != db {
				continue
			}
			if err := a.emitGrants(user, host, dbID(db), privs, "routine", nil, grantor, at, changeRef{Database: db, Object: name}); err != nil {
				return err
			}
		}
		return nil
	})
}

// definerFacts says which account the views and routines of each database run
// as: reading such a view reads with the definer's authority, an indirect path
// to data that the reader's own grants do not show.
func (a *accessCtx) definerFacts(ctx context.Context) error {
	for _, d := range a.dbs {
		err := a.stream(ctx, "SELECT TABLE_NAME, IFNULL(DEFINER,'') FROM information_schema.VIEWS WHERE TABLE_SCHEMA = ? AND SECURITY_TYPE = 'DEFINER'", []any{d.name}, func(rows *sql.Rows) error {
			var name, definer string
			if err := rows.Scan(&name, &definer); err != nil {
				return err
			}
			if ok, _ := a.scope.Match(d.name + "/" + name); !ok || definer == "" {
				return nil
			}
			user, host := splitDefiner(definer)
			g := connector.Grant{Resource: tableID(d.name, name), Principal: a.principalID(user, host), Actions: []string{"admin"}, Native: "SQL SECURITY DEFINER", Effect: "allow",
				Attributes: map[string]string{"level": "definer", "implicit": "definer", "kind": "view",
					"indirect": "reads of this view run with the privileges of its definer, so readers reach what the definer can read through it"}}
			return a.emit(connector.AccessFact{Grant: &g})
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// splitDefiner splits "user@host" at the last "@".
func splitDefiner(s string) (user, host string) {
	i := strings.LastIndex(s, "@")
	if i < 0 {
		return s, "%"
	}
	return s[:i], s[i+1:]
}
