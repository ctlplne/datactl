package atlassian

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/ctlplne/datactl/internal/connector"
)

// changeRef names what a change removes: one entry of a page's view restriction,
// or one permission of a space.
type changeRef struct {
	Version    int    `json:"v"`
	Op         string `json:"op"` // restriction or space
	Page       string `json:"page,omitempty"`
	User       string `json:"user,omitempty"`
	Group      string `json:"group,omitempty"`
	Space      string `json:"space,omitempty"`
	SpaceID    string `json:"space_id,omitempty"`
	Permission string `json:"permission,omitempty"`
}

func (r changeRef) String() string {
	b, _ := json.Marshal(r)
	return string(b)
}

func (r changeRef) whole() bool {
	switch r.Op {
	case "restriction":
		return r.Page != "" && (r.User == "") != (r.Group == "")
	case "space":
		return r.Space != "" && r.SpaceID != "" && r.Permission != ""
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

const spaceIsFinal = "datactl does not give space permissions. A space administrator can grant it again in the space settings."

type changer struct {
	s    *confluence
	scan *confluence
}

// OpenChanger implements connector.ChangeOpener for Confluence. The account for
// changes is never the one that scans.
func (*confluenceKind) OpenChanger(_ context.Context, cfg connector.Config) (connector.Changer, error) {
	set, err := parse(confluenceDescriptor, cfg)
	if err != nil {
		return nil, err
	}
	if set.changeUser == "" {
		return nil, errors.New("atlassian: no account for changes is configured")
	}
	scan, err := open(cfg, confluenceDescriptor)
	if err != nil {
		return nil, err
	}
	mine := base{cl: newClient(cfg, Confluence, set.cloud, set.changeEmail, "", "change_token"), set: set, notes: &notes{}}
	return &changer{s: &confluence{base: mine}, scan: &confluence{base: scan}}, nil
}

func (c *changer) Close() error { return errors.Join(c.s.Close(), c.scan.Close()) }

// Identity proves that the token for changes is the configured account and not
// the one that scans.
func (c *changer) Identity(ctx context.Context) (string, error) {
	who, err := c.s.identity(ctx)
	if err != nil {
		return "", fmt.Errorf("%w: the token for changes does not sign in: %w", connector.ErrDenied, err)
	}
	if who != c.s.set.changeUser {
		return "", fmt.Errorf("%w: the token for changes belongs to %s, not to %s", connector.ErrDenied, who, c.s.set.changeUser)
	}
	scanner, err := c.scan.identity(ctx)
	if err != nil {
		return "", err
	}
	if scanner == who {
		return "", fmt.Errorf("%w: the account for changes is the one that scans", connector.ErrDenied)
	}
	return "account " + who, nil
}

func (s *confluence) checkChanger(ctx context.Context, r *connector.CheckReport) {
	if s.set.changeUser == "" {
		return
	}
	c := &changer{s: &confluence{base: base{cl: newClient(s.cl.cfg, Confluence, s.set.cloud, s.set.changeEmail, "", "change_token"), set: s.set, notes: &notes{}}}, scan: s}
	defer func() { _ = c.s.Close() }()
	if _, err := c.Identity(ctx); err != nil {
		r.Missing = append(r.Missing, "changes: the token for changes does not sign in as change_user, or that is the account that scans")
	}
}

func (c *changer) Inspect(ctx context.Context, ref string) (connector.Target, error) {
	if _, err := c.Identity(ctx); err != nil {
		return connector.Target{}, err
	}
	r, err := parseRef(ref)
	if err != nil {
		return connector.Target{}, err
	}
	if r.Op == "space" {
		return c.inspectSpace(ctx, r)
	}
	return c.inspectRestriction(ctx, r)
}

func (c *changer) inspectSpace(ctx context.Context, r changeRef) (connector.Target, error) {
	t := connector.Target{Text: "permission " + r.Permission + " of the space " + r.Space, Statement: "DELETE /wiki/rest/api/space/" + r.Space + "/permission/" + r.Permission,
		Undo: "Nothing by datactl. " + spaceIsFinal, Detail: map[string]string{connector.NoWayBack: spaceIsFinal}}
	list, err := c.s.spacePermissions(ctx, r.SpaceID)
	if err != nil {
		return t, err
	}
	i := slices.IndexFunc(list, func(p spacePermission) bool { return p.ID == r.Permission })
	if i < 0 {
		t.Applied = true
		return t, nil
	}
	p := list[i]
	t.Text = p.Operation.Key + " " + p.Operation.Target + " of " + p.Principal.Type + " " + p.Principal.ID + " on the space " + r.Space
	t.Version = digest(r.Permission, p.Principal.Type, p.Principal.ID, p.Operation.Key, p.Operation.Target)
	return t, nil
}

func (c *changer) inspectRestriction(ctx context.Context, r changeRef) (connector.Target, error) {
	who := "user " + r.User
	if r.Group != "" {
		who = "group " + r.Group
	}
	t := connector.Target{Text: who + " in the view restriction of the page " + r.Page, Statement: "DELETE /wiki/rest/api/content/" + r.Page + "/restriction/byOperation/read: " + who,
		Undo: "Put the " + who + " back into the view restriction of the page " + r.Page + ".", Detail: map[string]string{}}
	list, err := c.s.restrictionOf(ctx, r.Page)
	if errors.Is(err, connector.ErrNotFound) {
		return t, fmt.Errorf("%w: the page no longer exists, or the account for changes may not view it", connector.ErrImpossible)
	}
	if err != nil {
		return t, err
	}
	present := slices.ContainsFunc(list.Users, func(m member) bool { return r.User != "" && m.ID == r.User })
	for _, g := range list.Groups {
		present = present || r.Group != "" && g.ID == r.Group
	}
	if !present {
		t.Applied = true
		return t, nil
	}
	// Without any entry there is no restriction, and everybody in the space
	// would read the page: that is the opposite of what was asked for.
	if list.entries() < 2 {
		return t, fmt.Errorf("%w: it is the last entry of the restriction, and removing it would open the page to everybody who reads the space", connector.ErrImpossible)
	}
	t.Version = digest(r.Page, who)
	return t, nil
}

// restrictionPath is where one entry of a view restriction is added or removed.
func restrictionPath(r changeRef) (string, url.Values) {
	p := "/wiki/rest/api/content/" + url.PathEscape(r.Page) + "/restriction/byOperation/read/"
	if r.Group != "" {
		return p + "byGroupId/" + url.PathEscape(r.Group), nil
	}
	return p + "user", url.Values{"accountId": {r.User}}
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
	path, q := "/wiki/rest/api/space/"+url.PathEscape(r.Space)+"/permission/"+url.PathEscape(r.Permission), url.Values(nil)
	if r.Op == "restriction" {
		path, q = restrictionPath(r)
	}
	if err := c.s.cl.write(ctx, http.MethodDelete, path, q); err != nil {
		if errors.Is(err, connector.ErrNotFound) {
			return fmt.Errorf("%w: %w", connector.ErrConflict, err)
		}
		return err
	}
	after, err := c.Inspect(ctx, ref)
	if err != nil || !after.Applied {
		return fmt.Errorf("%w: Confluence accepted the request and the permission is still there or cannot be read", connector.ErrUncertain)
	}
	return nil
}

// Revert puts a restriction exception back. A space permission stays removed.
func (c *changer) Revert(ctx context.Context, ref string, _ connector.Target) error {
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	if r.Op == "space" {
		return fmt.Errorf("%w: %s", connector.ErrImpossible, spaceIsFinal)
	}
	if _, err := c.Identity(ctx); err != nil {
		return err
	}
	path, q := restrictionPath(r)
	if err := c.s.cl.write(ctx, http.MethodPut, path, q); err != nil {
		return err
	}
	list, err := c.s.restrictionOf(ctx, r.Page)
	if err != nil {
		return fmt.Errorf("%w: the restriction cannot be read after writing it", connector.ErrUncertain)
	}
	back := slices.ContainsFunc(list.Users, func(m member) bool { return r.User != "" && m.ID == r.User })
	for _, g := range list.Groups {
		back = back || r.Group != "" && g.ID == r.Group
	}
	if !back {
		return fmt.Errorf("%w: Confluence accepted the request and the entry is not there", connector.ErrUncertain)
	}
	return nil
}
