package postgres

import (
	"context"
	_ "embed" // the helper script
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ctlplne/datactl/internal/connector"
)

// Changes run through a connection of their own with the account the operator
// configured for them. Every change is one transaction: compare the target with
// what was reviewed, change it, check that it really changed, commit.

//go:embed change_helper.sql
var changeHelper string

type changer struct {
	s     *session
	conns map[string]*pgx.Conn
}

// OpenChanger implements connector.ChangeOpener.
func (d driver) OpenChanger(ctx context.Context, cfg connector.Config) (connector.Changer, error) {
	user := cfg.Setting(descriptor, "change_user")
	if user == "" {
		return nil, errors.New("postgres: no account for changes is configured")
	}
	if user == cfg.Setting(descriptor, "user") {
		return nil, errors.New("postgres: the account for changes must not be the one that scans")
	}
	read := cfg
	read.Settings = map[string]string{}
	for k, v := range cfg.Settings {
		read.Settings[k] = v
	}
	read.Settings["user"], read.Settings["application_name"] = user, cfg.Setting(descriptor, "application_name")+"-change"
	read.Secrets = func(ctx context.Context, key string) (string, error) {
		if key == "password" {
			key = "change_password"
		}
		return cfg.Secrets(ctx, key)
	}
	s, err := d.Open(ctx, read)
	if err != nil {
		return nil, err
	}
	return &changer{s: s.(*session), conns: map[string]*pgx.Conn{}}, nil
}

func (c *changer) Close() error {
	for _, conn := range c.conns {
		_ = conn.Close(context.Background())
	}
	return c.s.Close()
}

func (c *changer) conn(ctx context.Context, database string) (*pgx.Conn, error) {
	if conn := c.conns[database]; conn != nil && !conn.IsClosed() {
		return conn, nil
	}
	cc, err := c.s.connConfig(database)
	if err != nil {
		return nil, err
	}
	cc.RuntimeParams["default_transaction_read_only"] = "off"
	conn, err := pgx.ConnectConfig(ctx, cc)
	if err != nil {
		return nil, fmt.Errorf("postgres: connect as the account for changes: %s", safeErr(err))
	}
	c.conns[database] = conn
	return conn, nil
}

func (c *changer) Identity(ctx context.Context) (string, error) {
	conn, err := c.conn(ctx, c.s.primaryDB())
	if err != nil {
		return "", err
	}
	var name string
	err = conn.QueryRow(ctx, "SELECT current_user::text").Scan(&name)
	return name, wrapQuery(err)
}

// changeRef is what the scan stored with a membership or grant.
type changeRef struct {
	objectRef
	Role    string `json:"role"`
	Member  string `json:"member"`
	Grantor string `json:"grantor"`
}

// membershipGrant is one row behind a membership. The same membership can be
// given by several roles, and only all of them together make up what a person
// means by "is a member of".
type membershipGrant struct {
	Grantor string `json:"by"`
	Admin   bool   `json:"admin"`
	Inherit bool   `json:"inherit"`
	Set     bool   `json:"set"`
}

func parseRef(ref string) (changeRef, error) {
	var r changeRef
	dec := json.NewDecoder(strings.NewReader(ref))
	if err := dec.Decode(&r); err != nil || r.Version != 1 {
		return r, fmt.Errorf("%w: the change reference is not valid", connector.ErrImpossible)
	}
	r.objectRef.Grantor = r.Grantor
	return r, nil
}

func (r *changeRef) database(c *changer) string {
	if r.Op == "revoke" && r.Kind != "database" && r.Database != "" {
		return r.Database
	}
	return c.s.primaryDB()
}

func (c *changer) Inspect(ctx context.Context, ref string) (connector.Target, error) {
	r, err := parseRef(ref)
	if err != nil {
		return connector.Target{}, err
	}
	conn, err := c.conn(ctx, r.database(c))
	if err != nil {
		return connector.Target{}, err
	}
	return inspectTarget(ctx, conn, r)
}

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func inspectTarget(ctx context.Context, q querier, r changeRef) (connector.Target, error) {
	switch r.Op {
	case "revoke_membership":
		return inspectMembership(ctx, q, r)
	case "revoke":
		return inspectGrant(ctx, q, r)
	}
	return connector.Target{}, fmt.Errorf("%w: this kind of change is not supported: %q", connector.ErrImpossible, r.Op)
}

func inspectMembership(ctx context.Context, q querier, r changeRef) (connector.Target, error) {
	var version int
	if err := q.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&version); err != nil {
		return connector.Target{}, wrapQuery(err)
	}
	t := connector.Target{Detail: map[string]string{}, Text: fmt.Sprintf("membership of %s in %s", r.Member, r.Role)}
	// The OIDs tell a role apart from another one that later got its name.
	var role, member string
	err := q.QueryRow(ctx, `SELECT COALESCE((SELECT oid::text FROM pg_catalog.pg_roles WHERE rolname = $1), ''), COALESCE((SELECT oid::text FROM pg_catalog.pg_roles WHERE rolname = $2), '')`, r.Role, r.Member).Scan(&role, &member)
	if err != nil {
		return t, wrapQuery(err)
	}
	t.Detail["role_oid"], t.Detail["member_oid"] = role, member
	options := "m.admin_option, m.inherit_option, m.set_option"
	if version < 160000 {
		options = "m.admin_option, mm.rolinherit, true"
	}
	rows, err := q.Query(ctx, `SELECT m.xmin::text, m.grantor::text, COALESCE(g.rolname::text, ''), `+options+` FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles mm ON mm.oid = m.member
		LEFT JOIN pg_catalog.pg_roles g ON g.oid = m.grantor WHERE m.roleid::text = $1 AND m.member::text = $2 ORDER BY g.rolname, m.grantor`, role, member)
	if err != nil {
		return t, wrapQuery(err)
	}
	defer rows.Close()
	var grants []membershipGrant
	var parts, do, undo []string
	for rows.Next() {
		var g membershipGrant
		var xmin, by string
		if err := rows.Scan(&xmin, &by, &g.Grantor, &g.Admin, &g.Inherit, &g.Set); err != nil {
			return t, err
		}
		grants = append(grants, g)
		parts = append(parts, fmt.Sprintf("%s/%s/%t/%t/%t", by, xmin, g.Admin, g.Inherit, g.Set))
		do, undo = append(do, revokeMembership(r, g, version)), append(undo, giveMembership(r, g, version))
	}
	if err := rows.Err(); err != nil {
		return t, wrapQuery(err)
	}
	if t.Applied = len(grants) == 0; t.Applied {
		t.Statement = revokeMembership(r, membershipGrant{}, version)
		return t, nil
	}
	list, err := json.Marshal(grants)
	if err != nil {
		return t, err
	}
	t.Detail["grants"] = string(list)
	t.Version = role + "/" + member + "/" + strings.Join(parts, ",")
	t.Statement, t.Undo = strings.Join(do, ";\n"), strings.Join(undo, ";\n")
	return t, nil
}

func revokeMembership(r changeRef, g membershipGrant, version int) string {
	s := fmt.Sprintf("REVOKE %s FROM %s", quoted(r.Role), quoted(r.Member))
	if version >= 160000 && g.Grantor != "" {
		s += " GRANTED BY " + quoted(g.Grantor)
	}
	return s
}

func giveMembership(r changeRef, g membershipGrant, version int) string {
	s := fmt.Sprintf("GRANT %s TO %s", quoted(r.Role), quoted(r.Member))
	if version >= 160000 {
		s += strings.ToUpper(fmt.Sprintf(" WITH ADMIN %t, INHERIT %t, SET %t", g.Admin, g.Inherit, g.Set))
	} else if g.Admin {
		s += " WITH ADMIN OPTION"
	}
	if g.Grantor != "" {
		s += " GRANTED BY " + quoted(g.Grantor)
	}
	return s
}

func quoted(s string) string { return pgx.Identifier{s}.Sanitize() }

// inspectGrant looks only at the entries that the reference names. What other
// people grant on the same object meanwhile neither matters nor is touched.
func inspectGrant(ctx context.Context, q querier, r changeRef) (connector.Target, error) {
	t := connector.Target{Detail: map[string]string{}}
	var sql, on string
	var args []any
	columns := ""
	switch r.Kind {
	case "table", "column":
		var schema, name string
		err := q.QueryRow(ctx, "SELECT n.nspname::text, c.relname::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = $1::oid", strconv.FormatUint(uint64(r.OID), 10)).Scan(&schema, &name)
		if errors.Is(err, pgx.ErrNoRows) {
			t.Text = fmt.Sprintf("%s on %s.%s, which no longer exists", strings.Join(r.Privileges, ", "), r.Schema, r.Object)
			t.Applied = true
			return t, nil
		}
		if err != nil {
			return t, wrapQuery(err)
		}
		if schema != r.Schema || name != r.Object {
			return t, fmt.Errorf("%w: the table is now called %s.%s", connector.ErrConflict, schema, name)
		}
		_, on, _ = grantWords(r)
		if r.Kind == "table" {
			sql = `SELECT x.privilege_type, x.is_grantable, '' FROM pg_catalog.pg_class c CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(c.relacl, pg_catalog.acldefault('r', c.relowner))) x WHERE c.oid = $1::oid`
			args = append(args, strconv.FormatUint(uint64(r.OID), 10))
		} else {
			sql = `SELECT x.privilege_type, x.is_grantable, a.attname::text FROM pg_catalog.pg_attribute a CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) x WHERE a.attrelid = $1::oid AND a.attname = ANY($5) AND NOT a.attisdropped`
			args = append(args, strconv.FormatUint(uint64(r.OID), 10))
			columns = " (" + strings.Join(r.Columns, ", ") + ")"
		}
	case "schema":
		sql = `SELECT x.privilege_type, x.is_grantable, '' FROM pg_catalog.pg_namespace n CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) x WHERE n.nspname = $1`
		args = append(args, r.Schema)
		_, on, _ = grantWords(r)
	case "database":
		sql = `SELECT x.privilege_type, x.is_grantable, '' FROM pg_catalog.pg_database d CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(d.datacl, pg_catalog.acldefault('d', d.datdba))) x WHERE d.datname = $1`
		args = append(args, r.Database)
		_, on, _ = grantWords(r)
	default:
		return t, fmt.Errorf("%w: this kind of object is not supported: %q", connector.ErrImpossible, r.Kind)
	}
	args = append(args, r.Grantee, r.Grantor, r.Privileges)
	sql += ` AND x.grantee = CASE WHEN $2 = 'PUBLIC' THEN 0::oid ELSE (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $2) END
		AND x.grantor = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $3) AND x.privilege_type = ANY($4) ORDER BY 1, 3`
	if r.Kind == "column" {
		args = append(args, r.Columns)
	}
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return t, wrapQuery(err)
	}
	defer rows.Close()
	var found []string
	have := map[string]bool{}
	grantable := false
	for rows.Next() {
		var priv, col string
		var opt bool
		if err := rows.Scan(&priv, &opt, &col); err != nil {
			return t, err
		}
		have[priv+"/"+col] = true
		grantable = grantable || opt
		found = append(found, fmt.Sprintf("%s/%s/%t", priv, col, opt))
	}
	if err := rows.Err(); err != nil {
		return t, wrapQuery(err)
	}
	privs := slices.Clone(r.Privileges)
	slices.Sort(privs)
	want := []string{""}
	if r.Kind == "column" {
		want = r.Columns
	}
	all := true
	for _, p := range privs {
		for _, col := range want {
			all = all && have[p+"/"+col]
		}
	}
	t.Applied = !all
	t.Text = fmt.Sprintf("%s on %s for %s", strings.Join(privs, ", ")+columns, on, r.Grantee)
	do := []string{revokeGrant(r)}
	if t.Applied {
		if len(found) > 0 {
			t.Detail["remaining"] = strings.Join(found, ",")
		}
		t.Statement = do[0]
		return t, nil
	}
	if r.Kind == "table" {
		keep, err := columnGrants(ctx, q, r)
		if err != nil {
			return t, err
		}
		do = append(do, keep...)
	}
	t.Version = r.Grantee + "/" + r.Grantor + "/" + strings.Join(found, ",")
	t.Detail["grantable"] = strconv.FormatBool(grantable)
	t.Statement, t.Undo = strings.Join(do, ";\n"), giveGrant(r, grantable)
	return t, nil
}

// grantWords returns the privileges and the object of a grant in SQL.
func grantWords(r changeRef) (what, on, grantee string) {
	columns := ""
	switch r.Kind {
	case "schema":
		on = "SCHEMA " + quoted(r.Schema)
	case "database":
		on = "DATABASE " + quoted(r.Database)
	default:
		on = "TABLE " + quoted(r.Schema) + "." + quoted(r.Object)
	}
	if r.Kind == "column" {
		list := make([]string, len(r.Columns))
		for i, c := range r.Columns {
			list[i] = quoted(c)
		}
		columns = " (" + strings.Join(list, ", ") + ")"
	}
	parts := slices.Sorted(slices.Values(r.Privileges))
	for i := range parts {
		parts[i] += columns
	}
	grantee = "PUBLIC"
	if r.Grantee != "PUBLIC" {
		grantee = quoted(r.Grantee)
	}
	return strings.Join(parts, ", "), on, grantee
}

func revokeGrant(r changeRef) string {
	what, on, grantee := grantWords(r)
	return fmt.Sprintf("REVOKE %s ON %s FROM %s", what, on, grantee)
}

func giveGrant(r changeRef, grantable bool) string {
	what, on, grantee := grantWords(r)
	s := fmt.Sprintf("GRANT %s ON %s TO %s", what, on, grantee)
	if grantable {
		s += " WITH GRANT OPTION"
	}
	return s
}

// columnGrants lists the grants on single columns that PostgreSQL would take
// away together with the one on the table. They are grants of their own, so
// the same transaction gives them back.
func columnGrants(ctx context.Context, q querier, r changeRef) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT x.privilege_type, x.is_grantable, array_agg(a.attname::text ORDER BY a.attnum)
		FROM pg_catalog.pg_attribute a CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) x WHERE a.attrelid = $1::oid AND NOT a.attisdropped
		AND x.grantee = CASE WHEN $2 = 'PUBLIC' THEN 0::oid ELSE (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $2) END
		AND x.grantor = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $3) AND x.privilege_type = ANY($4) GROUP BY 1, 2 ORDER BY 1, 2`,
		strconv.FormatUint(uint64(r.OID), 10), r.Grantee, r.Grantor, r.Privileges)
	if err != nil {
		return nil, wrapQuery(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		one := r
		one.Kind = "column"
		var priv string
		var opt bool
		if err := rows.Scan(&priv, &opt, &one.Columns); err != nil {
			return nil, err
		}
		one.Privileges = []string{priv}
		out = append(out, giveGrant(one, opt))
	}
	return out, wrapQuery(rows.Err())
}

func (c *changer) Apply(ctx context.Context, ref string, expect connector.Target) error {
	return c.change(ctx, ref, func(ctx context.Context, tx pgx.Tx, r changeRef) error {
		now, err := inspectTarget(ctx, tx, r)
		if err != nil {
			return err
		}
		if now.Applied || now.Version != expect.Version {
			return connector.ErrConflict
		}
		if err := c.send(ctx, tx, r, "remove", now); err != nil {
			return err
		}
		left, err := inspectTarget(ctx, tx, r)
		if err != nil {
			return err
		}
		if !left.Applied || left.Detail["remaining"] != "" {
			// PostgreSQL answers a revoke without the needed rights with a mere
			// warning.
			return fmt.Errorf("%w: the server accepted the command and the permission is still there; the account for changes lacks the right to remove it", connector.ErrDenied)
		}
		return nil
	})
}

func (c *changer) Revert(ctx context.Context, ref string, was connector.Target) error {
	return c.change(ctx, ref, func(ctx context.Context, tx pgx.Tx, r changeRef) error {
		now, err := inspectTarget(ctx, tx, r)
		if err != nil {
			return err
		}
		if !now.Applied || now.Detail["remaining"] != "" {
			return fmt.Errorf("%w: a permission of this kind exists again", connector.ErrConflict)
		}
		for _, k := range []string{"role_oid", "member_oid"} {
			if now.Detail[k] != was.Detail[k] {
				return fmt.Errorf("%w: a role was removed or created again under the same name", connector.ErrConflict)
			}
		}
		if err := c.send(ctx, tx, r, "restore", was); err != nil {
			return err
		}
		again, err := inspectTarget(ctx, tx, r)
		if err != nil {
			return err
		}
		if again.Applied {
			return fmt.Errorf("%w: the server accepted the command and the permission is not there", connector.ErrDenied)
		}
		return nil
	})
}

// send performs one change through the helper when it is installed, and with
// the account's own rights otherwise.
func (c *changer) send(ctx context.Context, tx pgx.Tx, r changeRef, action string, t connector.Target) error {
	var helper bool
	var version int
	if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT has_schema_privilege(n.oid, 'USAGE') FROM pg_catalog.pg_namespace n WHERE n.nspname = 'datactl_change'), false),
		current_setting('server_version_num')::int`).Scan(&helper, &version); err != nil {
		return wrapQuery(err)
	}
	if r.Op == "revoke_membership" {
		var grants []membershipGrant
		if err := json.Unmarshal([]byte(t.Detail["grants"]), &grants); err != nil || len(grants) == 0 {
			return fmt.Errorf("%w: the reviewed state of the membership is not known", connector.ErrImpossible)
		}
		for _, g := range grants {
			var err error
			switch {
			case helper:
				_, err = tx.Exec(ctx, "SELECT datactl_change."+action+"_membership($1::name, $2::name, $3::name)", r.Role, r.Member, g.Grantor)
			case action == "remove":
				_, err = tx.Exec(ctx, revokeMembership(r, g, version))
			default:
				_, err = tx.Exec(ctx, giveMembership(r, g, version))
			}
			if err != nil {
				return refusal(err)
			}
		}
		return nil
	}
	if !helper || r.Kind == "database" {
		if err := c.asGrantor(ctx, tx, r); err != nil {
			return err
		}
		do := []string{giveGrant(r, t.Detail["grantable"] == "true")}
		if action == "remove" {
			do = []string{revokeGrant(r)}
			if r.Kind == "table" {
				keep, err := columnGrants(ctx, tx, r)
				if err != nil {
					return err
				}
				do = append(do, keep...)
			}
		}
		for _, sql := range do {
			if _, err := tx.Exec(ctx, sql); err != nil {
				return refusal(err)
			}
		}
		return nil
	}
	columns := r.Columns
	if columns == nil {
		columns = []string{}
	}
	if _, err := tx.Exec(ctx, "SELECT datactl_change.object_grant($1, $2, $3::name, $4::name, $5::name[], $6::text[], $7::name, $8)",
		action, r.Kind, r.Schema, r.Object, columns, r.Privileges, r.Grantee, t.Detail["grantable"] == "true"); err != nil {
		return refusal(err)
	}
	return nil
}

// asGrantor lets the change happen in the name of the role that made the
// grant, because PostgreSQL only lets a grantor take back its own grants. A
// superuser and a member of the owner act for the owner anyway. They stay who
// they are, because the owner may have no way into its own schema.
func (c *changer) asGrantor(ctx context.Context, tx pgx.Tx, r changeRef) error {
	if r.Op != "revoke" || r.Grantor == "" {
		return nil
	}
	var owner, args = "", []any{r.Grantor}
	switch r.Kind {
	case "table", "column":
		owner, args = "SELECT relowner FROM pg_catalog.pg_class WHERE oid = $2::oid", append(args, strconv.FormatUint(uint64(r.OID), 10))
	case "schema":
		owner, args = "SELECT nspowner FROM pg_catalog.pg_namespace WHERE nspname = $2", append(args, r.Schema)
	case "database":
		owner, args = "SELECT datdba FROM pg_catalog.pg_database WHERE datname = $2", append(args, r.Database)
	}
	var direct bool
	if err := tx.QueryRow(ctx, `SELECT current_user::text = $1 OR COALESCE((SELECT g.oid = (`+owner+`) AND pg_catalog.pg_has_role(current_user, g.oid, 'USAGE') FROM pg_catalog.pg_roles g WHERE g.rolname = $1), false)`, args...).Scan(&direct); err != nil {
		return wrapQuery(err)
	}
	if direct {
		return nil
	}
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+pgx.Identifier{r.Grantor}.Sanitize()); err != nil {
		return fmt.Errorf("%w: the account for changes cannot act as %s, which made this grant", connector.ErrDenied, r.Grantor)
	}
	return nil
}

// change runs fn in one transaction. Until the commit is sent nothing has
// happened. When the answer to the commit is lost, the outcome is uncertain.
func (c *changer) change(ctx context.Context, ref string, fn func(ctx context.Context, tx pgx.Tx, r changeRef) error) error {
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	conn, err := c.conn(ctx, r.database(c))
	if err != nil {
		return err
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return wrapQuery(err)
	}
	if err := fn(ctx, tx, r); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) {
			return refusal(err)
		}
		return connector.ErrUncertain
	}
	return nil
}

// refusal turns a server error into something an operator can act on.
func refusal(err error) error {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) {
		return errors.New("postgres: the connection was lost before the change was committed; nothing was changed")
	}
	switch pe.Code {
	case "42501":
		return fmt.Errorf("%w: %s", connector.ErrDenied, pe.Message)
	case "2BP01":
		return fmt.Errorf("%w: other permissions were passed on from this one; remove them first (%s)", connector.ErrConflict, pe.Message)
	}
	switch pe.Code[:min(2, len(pe.Code))] {
	case "08", "40", "53", "55", "57", "58": // lost connection, deadlock, no resources, lock timeout, shutdown
		return fmt.Errorf("postgres: %s (%s)", pe.Message, pe.Code)
	}
	return fmt.Errorf("%w: %s (%s)", connector.ErrImpossible, pe.Message, pe.Code)
}
