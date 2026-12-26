package gitlab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/crypto"
)

const (
	privateIsFinal = "datactl never makes a project public or internal. Whoever owns it can change the visibility again in GitLab."
	privateWarning = "Making it private ends access for everyone who is not a member; forks, links and CI jobs of others that read it stop working."
	tokenIsFinal   = "A revoked deploy token cannot be restored: GitLab gives a new token value, which every user of the old one would need."
)

func (r changeRef) whole() bool {
	one := (r.Project == 0) != (r.Group == 0)
	switch r.Op {
	case "member":
		return one && r.User != 0
	case "share":
		return one && r.Invited != 0
	case "private":
		return r.Project != 0 && r.Group == 0
	case "deploy-key":
		return r.Project != 0 && r.ID != 0
	case "deploy-token":
		return one && r.ID != 0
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

// of is the group or project that the reference is about.
func (r changeRef) of() string {
	if r.Project != 0 {
		return "/projects/" + pid(r.Project)
	}
	return "/groups/" + pid(r.Group)
}

func (r changeRef) where() string {
	if r.Project != 0 {
		return "project " + pid(r.Project)
	}
	return "group " + pid(r.Group)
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
		return nil, errors.New("gitlab: no account for changes is configured")
	}
	if cfg.Net == nil {
		return nil, errors.New("gitlab: no network policy; refusing to connect")
	}
	return &changer{s: newSession(cfg, set, "change_token"), scan: newSession(cfg, set, "token")}, nil
}

func (c *changer) Close() error { return errors.Join(c.s.Close(), c.scan.Close()) }

func (s *session) who(ctx context.Context) (int64, error) {
	var u struct {
		ID int64 `json:"id"`
	}
	if err := s.get(ctx, "/user", &u); err != nil {
		return 0, err
	}
	if u.ID == 0 {
		return 0, fmt.Errorf("%w (user id)", errShape)
	}
	return u.ID, nil
}

// Identity proves that the token for changes belongs to the configured user and
// not to the one that scans.
func (c *changer) Identity(ctx context.Context) (string, error) {
	who, err := c.s.who(ctx)
	if err != nil {
		return "", fmt.Errorf("%w: the token for changes does not sign in: %w", connector.ErrDenied, err)
	}
	if pid(who) != c.s.set.changeUser {
		return "", fmt.Errorf("%w: the token for changes belongs to user %d, not to %s", connector.ErrDenied, who, c.s.set.changeUser)
	}
	scanner, err := c.scan.who(ctx)
	if err != nil {
		return "", err
	}
	if scanner == who {
		return "", fmt.Errorf("%w: the account for changes is the one that scans", connector.ErrDenied)
	}
	return "GitLab user " + pid(who), nil
}

func (c *changer) shares(ctx context.Context, r changeRef) ([]share, error) {
	var x struct {
		ID     int64    `json:"id"`
		Shares *[]share `json:"shared_with_groups"`
	}
	if err := c.s.get(ctx, r.of(), &x); err != nil {
		return nil, err
	}
	if x.ID == 0 || x.Shares == nil {
		return nil, fmt.Errorf("%w (shared_with_groups)", errShape)
	}
	return *x.Shares, nil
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
	t.Detail = map[string]string{}
	gone := func(err error) (connector.Target, error) {
		if errors.Is(err, connector.ErrNotFound) {
			return t, fmt.Errorf("%w: the %s is gone or hidden from the account for changes", connector.ErrImpossible, r.where())
		}
		return t, err
	}
	switch r.Op {
	case "member":
		t.Text = "membership of user " + pid(r.User) + " in the " + r.where()
		t.Statement = "DELETE " + r.of() + "/members/" + pid(r.User) + "?skip_subresources=true"
		people, err := c.s.members(ctx, r.of(), false)
		if err != nil {
			return gone(err)
		}
		i := slices.IndexFunc(people, func(m member) bool { return m.ID == r.User })
		if i < 0 {
			t.Applied = true
			return t, nil
		}
		m := people[i]
		t.Detail["access_level"] = strconv.Itoa(*m.Level)
		if m.Expires != nil {
			t.Detail["expires_at"] = *m.Expires
		}
		t.Text = "membership of " + m.Name + " with role " + t.Detail["access_level"] + " in the " + r.where()
		t.Undo = "Add " + m.Name + " to the " + r.where() + " again with the same role and end date."
		if m.Custom != nil && string(*m.Custom) != "null" {
			t.Detail[connector.NoWayBack] = "The membership has a custom role, which datactl cannot give back."
		}
		t.Version = crypto.Digest([]byte(t.Detail["access_level"] + "|" + t.Detail["expires_at"]))
	case "share":
		t.Text = "invitation of group " + pid(r.Invited) + " into the " + r.where()
		t.Statement = "DELETE " + r.of() + "/share/" + pid(r.Invited)
		list, err := c.shares(ctx, r)
		if err != nil {
			return gone(err)
		}
		i := slices.IndexFunc(list, func(x share) bool { return x.Group == r.Invited })
		if i < 0 {
			t.Applied = true
			return t, nil
		}
		t.Detail["group_access"], t.Detail["expires_at"] = strconv.Itoa(list[i].Level), list[i].Expires
		t.Undo = "Invite group " + pid(r.Invited) + " into the " + r.where() + " again with the same highest role and end date."
		t.Version = crypto.Digest([]byte(t.Detail["group_access"] + "|" + t.Detail["expires_at"]))
	case "private":
		var p struct {
			ID         int64  `json:"id"`
			Visibility string `json:"visibility"`
		}
		if err := c.s.get(ctx, r.of(), &p); err != nil {
			return gone(err)
		}
		if p.ID == 0 || p.Visibility == "" {
			return t, fmt.Errorf("%w (visibility)", errShape)
		}
		t.Text = p.Visibility + " visibility of the " + r.where() + ". " + privateWarning
		t.Statement, t.Undo = "PUT "+r.of()+" visibility=private", "Nothing by datactl. "+privateIsFinal
		t.Detail[connector.NoWayBack] = privateIsFinal
		if p.Visibility == "private" {
			t.Applied = true
			return t, nil
		}
		t.Version = crypto.Digest([]byte(p.Visibility))
	case "deploy-key":
		t.Text = "deploy key " + pid(r.ID) + " of the " + r.where()
		t.Statement = "DELETE " + r.of() + "/deploy_keys/" + pid(r.ID)
		var found *deployKey
		err := list(ctx, c.s, r.of()+"/deploy_keys", nil, func(k deployKey) error {
			if k.CanPush == nil {
				return fmt.Errorf("%w (deploy key)", errShape)
			}
			if k.ID == r.ID {
				found = &k
			}
			return nil
		})
		if err != nil {
			return gone(err)
		}
		if found == nil {
			t.Applied = true
			return t, nil
		}
		t.Text = "deploy key " + found.Title + " of the " + r.where()
		t.Detail["title"], t.Detail["key"], t.Detail["can_push"] = found.Title, found.Key, strconv.FormatBool(*found.CanPush)
		if found.Expires != nil {
			t.Detail["expires_at"] = *found.Expires
		}
		t.Undo = "Add the same public key to the " + r.where() + " again, under a new number."
		if found.Key == "" {
			t.Detail[connector.NoWayBack] = "GitLab did not show the public key, so datactl cannot add it again."
		}
		t.Version = crypto.Digest([]byte(found.Key + "|" + t.Detail["can_push"] + "|" + t.Detail["expires_at"]))
	case "deploy-token":
		t.Text = "deploy token " + pid(r.ID) + " of the " + r.where()
		t.Statement, t.Undo = "DELETE "+r.of()+"/deploy_tokens/"+pid(r.ID), "Nothing. "+tokenIsFinal
		t.Detail[connector.NoWayBack] = tokenIsFinal
		there := false
		err := list(ctx, c.s, r.of()+"/deploy_tokens", nil, func(x deployToken) error {
			if x.Revoked == nil {
				return fmt.Errorf("%w (deploy token)", errShape)
			}
			there = there || x.ID == r.ID && !*x.Revoked
			return nil
		})
		if err != nil {
			return gone(err)
		}
		if !there {
			t.Applied = true
			return t, nil
		}
		t.Version = crypto.Digest([]byte("token|" + pid(r.ID)))
	}
	return t, nil
}

func (c *changer) write(ctx context.Context, method, path string, form url.Values) error {
	var query url.Values
	if method == http.MethodDelete {
		query, form = form, nil
	}
	resp, err := c.s.send(ctx, method, c.s.address(path, query), form) //nolint:bodyclose // drained below
	if err != nil {
		return err
	}
	cloudhttp.Drain(resp)
	return nil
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
	switch r.Op {
	case "member":
		// Without it GitLab would also end the person's memberships in every
		// subgroup and project below, which nobody reviewed.
		err = c.write(ctx, http.MethodDelete, r.of()+"/members/"+pid(r.User), url.Values{"skip_subresources": {"true"}})
	case "share":
		err = c.write(ctx, http.MethodDelete, r.of()+"/share/"+pid(r.Invited), nil)
	case "private":
		err = c.write(ctx, http.MethodPut, r.of(), url.Values{"visibility": {"private"}})
	case "deploy-key":
		err = c.write(ctx, http.MethodDelete, r.of()+"/deploy_keys/"+pid(r.ID), nil)
	case "deploy-token":
		err = c.write(ctx, http.MethodDelete, r.of()+"/deploy_tokens/"+pid(r.ID), nil)
	}
	if errors.Is(err, connector.ErrNotFound) {
		return fmt.Errorf("%w: %w", connector.ErrConflict, err)
	}
	if err != nil {
		return err
	}
	after, err := c.Inspect(ctx, ref)
	if err != nil || !after.Applied {
		return fmt.Errorf("%w: GitLab accepted the request and the access is still there or cannot be read", connector.ErrUncertain)
	}
	return nil
}

// Revert gives back a membership, a share or a deploy key.
func (c *changer) Revert(ctx context.Context, ref string, was connector.Target) error {
	if _, err := c.Identity(ctx); err != nil {
		return err
	}
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	if why := was.Detail[connector.NoWayBack]; why != "" || r.Op == "private" || r.Op == "deploy-token" {
		return fmt.Errorf("%w: %s", connector.ErrImpossible, why)
	}
	before, err := c.Inspect(ctx, ref)
	if err != nil {
		return err
	}
	// A new deploy key has another number, so it is looked for by its value.
	hasKey := func() (bool, error) {
		found := false
		err := list(ctx, c.s, r.of()+"/deploy_keys", nil, func(k deployKey) error { found = found || k.Key == was.Detail["key"]; return nil })
		return found, err
	}
	form := url.Values{}
	if v := was.Detail["expires_at"]; v != "" {
		form.Set("expires_at", v)
	}
	switch r.Op {
	case "member":
		if !before.Applied {
			return nil
		}
		form.Set("user_id", pid(r.User))
		form.Set("access_level", was.Detail["access_level"])
		err = c.write(ctx, http.MethodPost, r.of()+"/members", form)
	case "share":
		if !before.Applied {
			return nil
		}
		form.Set("group_id", pid(r.Invited))
		form.Set("group_access", was.Detail["group_access"])
		err = c.write(ctx, http.MethodPost, r.of()+"/share", form)
	case "deploy-key":
		there, herr := hasKey()
		if herr != nil || there {
			return herr
		}
		form.Set("title", was.Detail["title"])
		form.Set("key", was.Detail["key"])
		form.Set("can_push", was.Detail["can_push"])
		err = c.write(ctx, http.MethodPost, r.of()+"/deploy_keys", form)
	}
	if err != nil {
		return err
	}
	if r.Op == "deploy-key" {
		if there, err := hasKey(); err != nil || !there {
			return fmt.Errorf("%w: the key does not show after adding it", connector.ErrUncertain)
		}
		return nil
	}
	after, err := c.Inspect(ctx, ref)
	if err != nil || after.Applied || after.Version != was.Version {
		return fmt.Errorf("%w: it does not show as it was", connector.ErrUncertain)
	}
	return nil
}
