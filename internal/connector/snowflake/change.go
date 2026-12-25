package snowflake

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// changeDelay is how much later the effect of a change is looked for: the
// grants in ACCOUNT_USAGE are up to two hours old.
const changeDelay = 135 * time.Minute

// ObservationDelay implements connector.Lagging.
func (*conn) ObservationDelay() time.Duration { return changeDelay }

type changer struct{ s *session }

// OpenChanger opens a session with the user for changes. It signs in with a
// key pair and runs SHOW, GRANT and REVOKE only, which need no warehouse.
func (c *conn) OpenChanger(_ context.Context, cfg connector.Config) (connector.Changer, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if set.change.user == "" {
		return nil, errors.New("snowflake: no user for changes is configured")
	}
	if cfg.Net == nil {
		return nil, errors.New("snowflake: no network policy; refusing to connect")
	}
	return &changer{newSession(cfg, set, set.change, ModeKeyPair)}, nil
}

func (c *changer) Close() error { return c.s.Close() }

// Identity signs in and returns the user and role that make the changes.
func (c *changer) Identity(ctx context.Context) (string, error) {
	if err := c.s.showRows(ctx, "SHOW GRANTS TO USER "+quote(c.s.who.user), func(row) error { return nil }); err != nil {
		return "", err
	}
	return "user " + c.s.who.user + " with role " + c.s.who.role, nil
}

// sameName compares a name of a SHOW result with the parts of a stored name.
func sameName(shown string, parts ...string) bool {
	p, err := splitName(shown)
	if err == nil && slices.Equal(p, parts) {
		return true
	}
	return len(parts) == 1 && shown == parts[0]
}

// found is one live grant that the reference names.
type found struct {
	created, by string
	option      bool
}

func (c *changer) look(ctx context.Context, r changeRef) ([]found, error) {
	var out []found
	add := func(x row) {
		out = append(out, found{created: x.str("created_on"), by: x.str("granted_by"), option: strings.EqualFold(x.str("grant_option"), "true")})
	}
	if r.Op == opMembership && r.RoleDB == "" {
		to := strings.ToUpper(r.To)
		err := c.s.showRows(ctx, "SHOW GRANTS OF ROLE "+quote(r.Role), func(x row) error {
			if upperWords(x.str("granted_to")) == to && sameName(x.str("grantee_name"), r.Grantee) {
				add(x)
			}
			return nil
		})
		return out, err
	}
	err := c.s.showRows(ctx, "SHOW GRANTS TO "+r.granteeSQL(), func(x row) error {
		on, privilege := upperWords(x.str("granted_on")), strings.ToUpper(x.str("privilege"))
		if r.Op == opMembership {
			if on == "DATABASE_ROLE" && privilege == "USAGE" && sameName(x.str("name"), r.RoleDB, r.Role) {
				add(x)
			}
		} else if onWord(on) == r.On && privilege == r.Privilege && sameName(x.str("name"), r.Names...) {
			add(x)
		}
		return nil
	})
	return out, err
}

// future says which future grants would give the privilege to new objects
// again. It is a note for the reviewer; a refusal to show them is said too.
func (c *changer) future(ctx context.Context, r changeRef) string {
	if r.Op != opGrant || len(r.Names) != 3 {
		return ""
	}
	var notes []string
	for _, scope := range []struct{ word, name string }{{"SCHEMA", qualified(r.Names[:2]...)}, {"DATABASE", quote(r.Names[0])}} {
		err := c.s.showRows(ctx, "SHOW FUTURE GRANTS IN "+scope.word+" "+scope.name, func(x row) error {
			if onWord(x.str("grant_on")) == r.On && strings.EqualFold(x.str("privilege"), r.Privilege) && sameName(x.str("grantee_name"), r.Grantee) {
				notes = append(notes, "A future grant in the "+strings.ToLower(scope.word)+" "+scope.name+" gives "+r.Privilege+" again to new objects; it is not removed by this change.")
			}
			return nil
		})
		if err != nil {
			return "Whether a future grant gives " + r.Privilege + " again to new objects is unknown."
		}
	}
	return strings.Join(slices.Compact(notes), " ")
}

func (c *changer) target(ctx context.Context, r changeRef) (connector.Target, error) {
	t := connector.Target{Detail: map[string]string{}}
	rows, err := c.look(ctx, r)
	if err != nil {
		return t, err
	}
	if r.Op == opMembership {
		t.Text = strings.ToLower(r.roleSQL()) + " held by " + strings.ToLower(r.granteeSQL())
	} else {
		t.Text = r.Privilege + " on " + strings.ToLower(r.On) + " " + qualified(r.Names...) + " for " + strings.ToLower(r.granteeSQL())
	}
	t.Statement = r.revoke()
	if t.Applied = len(rows) == 0; t.Applied {
		return t, nil
	}
	var parts []string
	option := false
	for _, f := range rows {
		if f.by == "" {
			return t, fmt.Errorf("%w: Snowflake granted this itself and it cannot be revoked", connector.ErrImpossible)
		}
		option = option || f.option
		parts = append(parts, f.created+"/"+f.by+"/"+strconv.FormatBool(f.option))
	}
	slices.Sort(parts)
	t.Version = strings.Join(parts, ",")
	t.Detail["grant_option"] = strconv.FormatBool(option)
	t.Detail["granted_by"] = rows[0].by
	t.Undo = r.grant(option)
	return t, nil
}

func (c *changer) Inspect(ctx context.Context, ref string) (connector.Target, error) {
	r, err := parseRef(ref)
	if err != nil {
		return connector.Target{}, err
	}
	t, err := c.target(ctx, r)
	if err != nil {
		return t, err
	}
	if note := c.future(ctx, r); note != "" {
		t.Text += ". " + note
	}
	return t, nil
}

func (c *changer) write(ctx context.Context, sql string) error {
	_, err := c.s.run(ctx, statement{sql: sql, noWarehouse: true, write: true}, nil)
	var refused *apiError
	if err != nil && !errors.Is(err, connector.ErrUncertain) && errors.As(err, &refused) && refused.status == http.StatusUnprocessableEntity {
		// For example a revoke of a privilege that was passed on to others.
		return fmt.Errorf("%w: %w", connector.ErrImpossible, err)
	}
	return err
}

// Apply looks again and revokes only when the grant is still as reviewed.
// Snowflake has no conditional revoke, so a change between these two requests
// is not noticed.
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
	return c.write(ctx, r.revoke())
}

// Revert grants again, with the grant option that it had. The grant is then
// made by the role for changes, so GRANTED_BY can differ from before.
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
	return c.write(ctx, r.grant(was.Detail["grant_option"] == "true"))
}
