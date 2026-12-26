package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
)

const assignmentIsFinal = "datactl does not give an application assignment back: Okta warns that what the application kept about the person cannot be recovered. An administrator can assign the person again."

func (r changeRef) whole() bool {
	switch r.Op {
	case "assignment":
		return r.App != "" && r.User != "" && r.Group == ""
	case "membership":
		return r.Group != "" && r.User != "" && r.App == ""
	}
	return false
}

func parseRef(v string) (changeRef, error) {
	var r changeRef
	if len(v) > 1024 || json.Unmarshal([]byte(v), &r) != nil || r.Version != 1 || !r.whole() {
		return r, fmt.Errorf("%w: the change reference is not valid", connector.ErrImpossible)
	}
	return r, nil
}

type changer struct{ s, scan *session }

// OpenChanger implements connector.ChangeOpener. The account for changes is
// never the one that scans.
func (*conn) OpenChanger(_ context.Context, cfg connector.Config) (connector.Changer, error) {
	set, err := parse(cfg)
	if err != nil {
		return nil, err
	}
	if set.changeUser == "" {
		return nil, errors.New("okta: no account for changes is configured")
	}
	if cfg.Net == nil {
		return nil, errors.New("okta: no network policy; refusing to connect")
	}
	return &changer{s: newSession(cfg, set, changing(set)), scan: newSession(cfg, set, reading(set))}, nil
}

func (c *changer) Close() error { return errors.Join(c.s.Close(), c.scan.Close()) }

// who names the account behind a session: the application, or the token's user.
func (s *session) who(ctx context.Context) (string, error) {
	if s.cred.clientID != "" {
		if _, err := s.authorization(ctx); err != nil {
			return "", err
		}
		return s.cred.clientID, nil
	}
	var u struct {
		ID string `json:"id"`
	}
	if err := s.get(ctx, "/api/v1/users/me", &u); err != nil {
		return "", err
	}
	if u.ID == "" {
		return "", fmt.Errorf("%w (user id)", errShape)
	}
	return u.ID, nil
}

// Identity proves that the credential for changes is the configured account and
// not the one that scans.
func (c *changer) Identity(ctx context.Context) (string, error) {
	who, err := c.s.who(ctx)
	if err != nil {
		return "", fmt.Errorf("%w: the credential for changes does not sign in: %w", connector.ErrDenied, err)
	}
	if who != c.s.set.changeUser {
		return "", fmt.Errorf("%w: the credential for changes belongs to %s, not to %s", connector.ErrDenied, who, c.s.set.changeUser)
	}
	scanner, err := c.scan.who(ctx)
	if err != nil {
		return "", err
	}
	if scanner == who {
		return "", fmt.Errorf("%w: the account for changes is the one that scans", connector.ErrDenied)
	}
	return "Okta account " + who, nil
}

func (r changeRef) path() string {
	if r.Op == "assignment" {
		return "/api/v1/apps/" + url.PathEscape(r.App) + "/users/" + url.PathEscape(r.User)
	}
	return "/api/v1/groups/" + url.PathEscape(r.Group) + "/users/" + url.PathEscape(r.User)
}

// member says whether the person is in the group, by listing it.
func (c *changer) member(ctx context.Context, r changeRef) (bool, error) {
	found := false
	err := list(ctx, c.s, "/api/v1/groups/"+url.PathEscape(r.Group)+"/users", url.Values{"limit": {"200"}}, func(u user) error {
		found = found || u.ID == r.User
		return nil
	})
	return found, err
}

func (c *changer) Inspect(ctx context.Context, ref string) (connector.Target, error) {
	var t connector.Target
	if _, err := c.Identity(ctx); err != nil {
		return t, err
	}
	r, err := parseRef(ref)
	if err != nil {
		return t, err
	}
	t.Statement, t.Detail = "DELETE "+r.path(), map[string]string{}
	if r.Op == "assignment" {
		t.Text = "assignment of user " + r.User + " to the application " + r.App
		t.Undo = "Nothing by datactl. " + assignmentIsFinal
		t.Detail[connector.NoWayBack] = assignmentIsFinal
		var u appUser
		err := c.s.get(ctx, r.path(), &u)
		if errors.Is(err, connector.ErrNotFound) {
			t.Applied = true
			return t, nil
		}
		if err != nil {
			return t, err
		}
		if u.ID != r.User || u.Scope == "" {
			return t, fmt.Errorf("%w (application user)", errShape)
		}
		// The direct assignment is what this change removes. What a group
		// gives is another path, which the plan shows.
		if u.Scope != "USER" {
			t.Applied, t.Text = true, t.Text+" (the person is assigned through a group, not directly)"
			return t, nil
		}
		t.Version = crypto.Digest([]byte("assignment|" + u.Scope + "|" + u.Status))
		return t, nil
	}
	t.Text = "membership of user " + r.User + " in the group " + r.Group
	t.Undo = "Add the person to the group again."
	ruled, err := c.s.ruled(ctx)
	if err != nil {
		return t, err
	}
	if ruled[r.Group] {
		return t, fmt.Errorf("%w: a group rule fills the group and would add the person again", connector.ErrImpossible)
	}
	if notes := c.s.Notes(); len(notes) > 0 {
		t.Text += ". " + strings.Join(notes, ". ")
	}
	in, err := c.member(ctx, r)
	if errors.Is(err, connector.ErrNotFound) {
		return t, fmt.Errorf("%w: the group no longer exists", connector.ErrImpossible)
	}
	if err != nil {
		return t, err
	}
	if !in {
		t.Applied = true
		return t, nil
	}
	t.Version = crypto.Digest([]byte("member|" + r.Group + "|" + r.User))
	return t, nil
}

// Apply reads the target again, sends one write and looks once more.
func (c *changer) Apply(ctx context.Context, ref string, expect connector.Target) error {
	now, err := c.Inspect(ctx, ref)
	if err != nil {
		return err
	}
	if now.Applied || now.Version != expect.Version {
		return connector.ErrConflict
	}
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	if _, _, err := c.s.send(ctx, http.MethodDelete, c.s.set.base+r.path()); err != nil {
		if errors.Is(err, connector.ErrNotFound) {
			return fmt.Errorf("%w: %w", connector.ErrConflict, err)
		}
		return err
	}
	after, err := c.Inspect(ctx, ref)
	if err != nil || !after.Applied {
		return fmt.Errorf("%w: Okta accepted the request and the access is still there or cannot be read", connector.ErrUncertain)
	}
	return nil
}

// Revert puts somebody back into a group. An application assignment stays
// removed.
func (c *changer) Revert(ctx context.Context, ref string, _ connector.Target) error {
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	if r.Op != "membership" {
		return fmt.Errorf("%w: %s", connector.ErrImpossible, assignmentIsFinal)
	}
	if _, err := c.Identity(ctx); err != nil {
		return err
	}
	if _, _, err := c.s.send(ctx, http.MethodPut, c.s.set.base+r.path()); err != nil {
		return err
	}
	if in, err := c.member(ctx, r); err != nil || !in {
		return fmt.Errorf("%w: the person does not show in the group", connector.ErrUncertain)
	}
	return nil
}
