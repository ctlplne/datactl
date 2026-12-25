package redshift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	opPrivilege = "revoke_privilege"
	opRole      = "revoke_role"

	onSchema = "schema"
	onTable  = "table"
	onColumn = "column"
)

type changeRef struct {
	V           int      `json:"v"`
	Op          string   `json:"op"`
	GranteeType string   `json:"grantee_type"` // user, role, group or public
	Grantee     string   `json:"grantee"`
	Role        string   `json:"role,omitempty"`
	On          string   `json:"on,omitempty"`
	Schema      string   `json:"schema,omitempty"`
	Object      string   `json:"object,omitempty"`
	Columns     []string `json:"columns,omitempty"`
	Privilege   string   `json:"privilege,omitempty"`
}

func (r changeRef) String() string {
	r.V = 1
	b, _ := json.Marshal(r)
	return string(b)
}

// The privileges that a statement is built for, by the kind of object.
var revocable = map[string][]string{
	onSchema: {"USAGE", "ALTER", "CREATE"},
	onTable:  {"SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "REFERENCES", "ALTER", "TRUNCATE"},
	onColumn: {"SELECT", "UPDATE"},
}

func parseRef(s string) (changeRef, error) {
	var r changeRef
	bad := fmt.Errorf("%w: this change reference is not one of this connector", connector.ErrImpossible)
	if len(s) > 4000 || json.Unmarshal([]byte(s), &r) != nil || r.V != 1 || r.Grantee == "" {
		return r, bad
	}
	switch r.Op {
	case opRole:
		if r.Role == "" || r.GranteeType != "user" && r.GranteeType != "role" {
			return r, bad
		}
	case opPrivilege:
		if !slices.Contains(revocable[r.On], r.Privilege) || r.Schema == "" || (r.On == onSchema) != (r.Object == "") || (r.On == onColumn) != (len(r.Columns) > 0) ||
			!slices.Contains([]string{"user", "role", "group", "public"}, r.GranteeType) || slices.Contains(r.Columns, "") {
			return r, bad
		}
	default:
		return r, bad
	}
	return r, nil
}

func (r changeRef) grantee() string {
	switch r.GranteeType {
	case "role":
		return "ROLE " + quote(r.Grantee)
	case "group":
		return "GROUP " + quote(r.Grantee)
	case "public":
		return "PUBLIC"
	}
	return quote(r.Grantee)
}

func (r changeRef) what() string {
	switch r.On {
	case onSchema:
		return r.Privilege + " ON SCHEMA " + quote(r.Schema)
	case onColumn:
		cols := make([]string, len(r.Columns))
		for i, c := range r.Columns {
			cols[i] = quote(c)
		}
		return r.Privilege + " (" + strings.Join(cols, ", ") + ") ON " + qualified(r.Schema, r.Object)
	}
	return r.Privilege + " ON TABLE " + qualified(r.Schema, r.Object)
}

func (r changeRef) revoke() string {
	if r.Op == opRole {
		return "REVOKE ROLE " + quote(r.Role) + " FROM " + r.grantee()
	}
	return "REVOKE " + r.what() + " FROM " + r.grantee()
}

func (r changeRef) grant(option bool) string {
	if r.Op == opRole {
		s := "GRANT ROLE " + quote(r.Role) + " TO " + r.grantee()
		if option {
			s += " WITH ADMIN OPTION"
		}
		return s
	}
	s := "GRANT " + r.what() + " TO " + r.grantee()
	if option {
		s += " WITH GRANT OPTION"
	}
	return s
}

type changer struct{ s *session }

// OpenChanger opens a session with the database user for changes.
func (*conn) OpenChanger(ctx context.Context, cfg connector.Config) (connector.Changer, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if set.change.user == "" {
		return nil, errors.New("redshift: no user for changes is configured")
	}
	if cfg.Net == nil {
		return nil, errors.New("redshift: no network policy; refusing to connect")
	}
	r, err := open(ctx, cfg, set, set.change)
	if err != nil {
		return nil, err
	}
	return &changer{&session{cfg: cfg, set: set, scan: r, reader: r}}, nil
}

func (c *changer) Close() error { return c.s.Close() }

// Identity is the user that the warehouse sees. It must be the one that was
// configured: a secret could belong to another one.
func (c *changer) Identity(ctx context.Context) (string, error) {
	rt, err := c.s.rightsOf(ctx, c.s.scan)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(strings.TrimPrefix(rt.user, "IAM:"), c.s.set.change.user) {
		return "", errors.New("redshift: the credential for changes does not sign in as change_user")
	}
	return rt.user, nil
}

// look reads the live grants that the reference names. A user that cannot see
// all grants of a kind cannot say that one is gone.
func (c *changer) look(ctx context.Context, r changeRef) (found bool, option bool, err error) {
	rt, err := c.s.rightsOf(ctx, c.s.scan)
	if err != nil {
		return false, false, err
	}
	if r.Op == opPrivilege && r.On == onTable && !rt.relations {
		return false, false, errors.New("redshift: the user for changes cannot see the grants of others on tables (SYSLOG ACCESS UNRESTRICTED)")
	}
	if (r.Op == opRole || r.On != onTable) && !rt.systemTables {
		return false, false, errors.New("redshift: the user for changes cannot see the grants of others (ACCESS SYSTEM TABLE)")
	}
	same := func(v record) bool {
		return v["identity_name"] == r.Grantee && strings.EqualFold(v["identity_type"], r.GranteeType) && strings.EqualFold(v["privilege_type"], r.Privilege)
	}
	columns := map[string]bool{}
	switch {
	case r.Op == opRole && r.GranteeType == "user":
		err = each(ctx, c.s.scan, qUserGrants, nil, func(v record) { found = found || v["user_name"] == r.Grantee && v["role_name"] == r.Role })
	case r.Op == opRole:
		err = each(ctx, c.s.scan, qRoleParents, nil, func(v record) { found = found || v["role_name"] == r.Grantee && v["granted_role_name"] == r.Role })
	case r.On == onTable:
		err = each(ctx, c.s.scan, qRelationPriv, nil, func(v record) {
			if same(v) && v["namespace_name"] == r.Schema && v["relation_name"] == r.Object {
				found, option = true, option || v.yes("admin_option")
			}
		})
	case r.On == onSchema:
		err = each(ctx, c.s.scan, qSchemaPriv, nil, func(v record) {
			if same(v) && v["namespace_name"] == r.Schema && strings.EqualFold(v["privilege_scope"], "SCHEMA") {
				found, option = true, option || v.yes("admin_option")
			}
		})
	default:
		err = each(ctx, c.s.scan, qColumnPriv, nil, func(v record) {
			if same(v) && v["namespace_name"] == r.Schema && v["relation_name"] == r.Object {
				columns[v["column_name"]] = true
			}
		})
		found = !slices.ContainsFunc(r.Columns, func(n string) bool { return !columns[n] })
		if !found && slices.ContainsFunc(r.Columns, func(n string) bool { return columns[n] }) {
			return false, false, fmt.Errorf("%w: only some of the columns are still granted", connector.ErrImpossible)
		}
	}
	return found, option, err
}

func (c *changer) target(ctx context.Context, r changeRef) (connector.Target, error) {
	found, option, err := c.look(ctx, r)
	if err != nil {
		return connector.Target{}, err
	}
	t := connector.Target{Applied: !found, Statement: r.revoke(), Detail: map[string]string{"grant_option": fmt.Sprint(option)}, Text: r.revoke()}
	if found {
		t.Version, t.Undo = "present/"+fmt.Sprint(option), r.grant(option)
	}
	return t, nil
}

func (c *changer) Inspect(ctx context.Context, ref string) (connector.Target, error) {
	r, err := parseRef(ref)
	if err != nil {
		return connector.Target{}, err
	}
	return c.target(ctx, r)
}

// write sends one statement and looks again: a revoke of somebody else's grant
// can succeed and change nothing.
func (c *changer) write(ctx context.Context, r changeRef, sql string, want bool) error {
	if err := c.s.scan.write(ctx, sql); err != nil {
		if errors.Is(err, connector.ErrDenied) || errors.Is(err, ErrFailed) || errors.Is(err, connector.ErrNotFound) {
			return fmt.Errorf("%w: %w", connector.ErrImpossible, err)
		}
		return err
	}
	found, _, err := c.look(ctx, r)
	if err != nil {
		return fmt.Errorf("%w: %w", connector.ErrUncertain, err)
	}
	if found != want {
		return fmt.Errorf("%w: the statement succeeded and the grant did not change; Redshift lets only a superuser or the grantor revoke it", connector.ErrImpossible)
	}
	return nil
}

func (c *changer) Apply(ctx context.Context, ref string, expect connector.Target) error {
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	now, err := c.target(ctx, r)
	if err != nil {
		return err
	}
	if now.Applied || now.Version != expect.Version {
		return connector.ErrConflict
	}
	return c.write(ctx, r, r.revoke(), false)
}

func (c *changer) Revert(ctx context.Context, ref string, was connector.Target) error {
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	now, err := c.target(ctx, r)
	if err != nil {
		return err
	}
	if !now.Applied {
		return connector.ErrConflict
	}
	return c.write(ctx, r, r.grant(was.Detail["grant_option"] == "true"), true)
}
