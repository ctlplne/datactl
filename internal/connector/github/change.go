package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/crypto"
)

const (
	collaboratorIsFinal = "datactl does not add the person back: GitHub would only send an invitation that they have to accept. Somebody who administers the repository can invite them again. GitHub also removes their forks of this private repository, unassigns their issues and removes their star."
	privateIsFinal      = "datactl never makes a repository public. Making it public again would not bring back what is lost."
	privateWarning      = "Making it private detaches public forks, which stay public; erases all stars and watchers; unpublishes a GitHub Pages site on GitHub Free; and switches off code scanning and custom Dependabot alert rules without the licence for them."
)

func (r changeRef) whole() bool {
	if r.Repo == 0 || !strings.Contains(r.Name, "/") {
		return false
	}
	switch r.Op {
	case "team":
		return r.Team != ""
	case "collaborator":
		return r.User != ""
	case "key":
		return r.Key != 0
	case "private":
		return true
	}
	return false
}

func (s *session) parseRef(v string) (changeRef, error) {
	var r changeRef
	bad := fmt.Errorf("%w: the change reference is not valid", connector.ErrImpossible)
	if len(v) > 1024 || json.Unmarshal([]byte(v), &r) != nil || r.Version != 1 || !r.whole() {
		return r, bad
	}
	if owner, _, _ := strings.Cut(r.Name, "/"); !strings.EqualFold(owner, s.set.org) {
		return r, bad
	}
	return r, nil
}

type changer struct {
	s, scan *session
}

// OpenChanger implements connector.ChangeOpener. The account for changes is
// never the one that scans.
func (*conn) OpenChanger(_ context.Context, cfg connector.Config) (connector.Changer, error) {
	set, err := parse(cfg)
	if err != nil {
		return nil, err
	}
	if set.changeAccount == "" {
		return nil, errors.New("github: no account for changes is configured")
	}
	if cfg.Net == nil {
		return nil, errors.New("github: no network policy; refusing to connect")
	}
	return &changer{s: newSession(cfg, set, changeCredential(set)),
		scan: newSession(cfg, set, credential{app: set.appID, installation: set.installation, key: "private_key", token: "token"})}, nil
}

func changeCredential(set *settings) credential {
	if set.changeInstallation != "" {
		return credential{app: set.changeAccount, installation: set.changeInstallation, key: "change_private_key"}
	}
	return credential{token: "change_token"}
}

func (c *changer) Close() error { return errors.Join(c.s.Close(), c.scan.Close()) }

// who names the account behind a session: the app, or the token's login.
func (s *session) who(ctx context.Context) (string, error) {
	var a struct {
		ID       int64  `json:"id"`
		ClientID string `json:"client_id"`
		Login    string `json:"login"`
	}
	if s.cred.app == "" {
		if err := s.get(ctx, "/user", &a); err != nil {
			return "", err
		}
		if a.Login == "" {
			return "", fmt.Errorf("%w (login)", errShape)
		}
		return a.Login, nil
	}
	jwt, err := s.appToken(ctx)
	if err != nil {
		return "", err
	}
	resp, err := s.roundTrip(ctx, http.MethodGet, s.set.api+"/app", jwt, "", nil, "") //nolint:bodyclose // closed by ReadLimited
	if err != nil {
		return "", err
	}
	b, err := cloudhttp.ReadLimited(resp, maxJSON)
	if err != nil {
		return "", fmt.Errorf("github: %w", err)
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(b, &a) != nil || a.ID == 0 {
		return "", fmt.Errorf("%w (http %d)", ErrCredential, resp.StatusCode)
	}
	// The setting may hold the app's ID or its client ID.
	if a.ClientID != "" && a.ClientID == s.cred.app {
		return a.ClientID, nil
	}
	return strconv.FormatInt(a.ID, 10), nil
}

// Identity proves that the credential for changes is the configured account
// and not the one that scans.
func (c *changer) Identity(ctx context.Context) (string, error) {
	who, err := c.s.who(ctx)
	if err != nil {
		return "", fmt.Errorf("%w: the credential for changes does not sign in: %w", connector.ErrDenied, err)
	}
	if !strings.EqualFold(who, c.s.set.changeAccount) {
		return "", fmt.Errorf("%w: the credential for changes belongs to %s, not to %s", connector.ErrDenied, who, c.s.set.changeAccount)
	}
	scanner, err := c.scan.who(ctx)
	if err != nil {
		return "", err
	}
	if strings.EqualFold(scanner, who) {
		return "", fmt.Errorf("%w: the account for changes is the one that scans", connector.ErrDenied)
	}
	return "GitHub account " + who, nil
}

func (c *changer) repo(ctx context.Context, r changeRef) (repo, error) {
	var x repo
	err := c.s.get(ctx, api(r.Name), &x)
	if errors.Is(err, connector.ErrNotFound) {
		return x, fmt.Errorf("%w: the repository is gone, renamed, or hidden from the account for changes", connector.ErrImpossible)
	}
	if err != nil {
		return x, err
	}
	// The name may have been given to another repository meanwhile.
	if x.ID != r.Repo {
		return x, fmt.Errorf("%w: the repository of that name is not the one that was reviewed", connector.ErrImpossible)
	}
	return x, nil
}

func (c *changer) Inspect(ctx context.Context, ref string) (connector.Target, error) {
	var t connector.Target
	if _, err := c.Identity(ctx); err != nil {
		return t, err
	}
	r, err := c.s.parseRef(ref)
	if err != nil {
		return t, err
	}
	x, err := c.repo(ctx, r)
	if err != nil {
		return t, err
	}
	t.Detail = map[string]string{}
	switch r.Op {
	case "private":
		t.Text = "public visibility of " + r.Name + ". " + privateWarning
		t.Statement, t.Undo = "PATCH "+api(r.Name)+` {"visibility":"private"}`, "Nothing by datactl. "+privateIsFinal
		t.Detail[connector.NoWayBack] = privateIsFinal + " " + privateWarning
		if x.Visibility != "public" {
			t.Applied = true
			return t, nil
		}
		t.Version = crypto.Digest([]byte("public|" + rid(x)))
	case "team":
		t.Text = "access of the team " + r.Team + " to " + r.Name
		t.Statement = "DELETE /orgs/" + c.s.set.org + "/teams/" + r.Team + "/repos/" + r.Name
		teams, err := c.s.teamsOf(ctx, r.Name)
		if err != nil {
			return t, err
		}
		i := slices.IndexFunc(teams, func(x teamOnRepo) bool { return x.Slug == r.Team })
		if i < 0 {
			t.Applied = true
			return t, nil
		}
		t.Detail["permission"] = teams[i].Perms.level()
		t.Undo = "Give the team " + r.Team + " " + t.Detail["permission"] + " on " + r.Name + " again. A custom role is given back as its base permission."
		t.Version = crypto.Digest([]byte("team|" + t.Detail["permission"]))
	case "collaborator":
		t.Text = "outside collaborator " + r.User + " of " + r.Name
		t.Statement, t.Undo = "DELETE "+api(r.Name)+"/collaborators/"+r.User, "Nothing by datactl. "+collaboratorIsFinal
		t.Detail[connector.NoWayBack] = collaboratorIsFinal
		outside, err := c.s.collaborators(ctx, r.Name, "outside")
		if err != nil {
			return t, err
		}
		i := slices.IndexFunc(outside, func(x collaborator) bool { return strings.EqualFold(x.Login, r.User) })
		if i < 0 {
			direct, err := c.s.collaborators(ctx, r.Name, "direct")
			if err != nil {
				return t, err
			}
			if slices.ContainsFunc(direct, func(x collaborator) bool { return strings.EqualFold(x.Login, r.User) }) {
				return t, fmt.Errorf("%w: %s is a member of the organisation now, not an outside collaborator", connector.ErrImpossible, r.User)
			}
			t.Applied = true
			return t, nil
		}
		t.Version = crypto.Digest([]byte("collaborator|" + outside[i].Perms.level()))
	case "key":
		id := strconv.FormatInt(r.Key, 10)
		t.Text = "deploy key " + id + " of " + r.Name
		t.Statement = "DELETE " + api(r.Name) + "/keys/" + id
		keys, err := c.s.keys(ctx, r.Name)
		if err != nil {
			return t, err
		}
		i := slices.IndexFunc(keys, func(x deployKey) bool { return x.ID == r.Key })
		if i < 0 {
			t.Applied = true
			return t, nil
		}
		k := keys[i]
		t.Text = "deploy key " + k.Title + " of " + r.Name
		t.Detail["title"], t.Detail["read_only"], t.Detail["key"] = k.Title, strconv.FormatBool(*k.ReadOnly), k.Key
		t.Undo = "Add the same public key to " + r.Name + " again, under a new number."
		if k.Key == "" {
			t.Detail[connector.NoWayBack] = "GitHub did not show the public key, so datactl cannot add it again."
		}
		t.Version = crypto.Digest([]byte("key|" + k.Key + "|" + t.Detail["read_only"]))
	}
	return t, nil
}

func (c *changer) write(ctx context.Context, method, path string, body any) error {
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	_, _, _, err := c.s.fetch(ctx, method, c.s.address(path, nil), b)
	return err
}

func (c *changer) teamPath(r changeRef) string {
	return "/orgs/" + url.PathEscape(c.s.set.org) + "/teams/" + url.PathEscape(r.Team) + "/repos/" + strings.TrimPrefix(api(r.Name), "/repos/")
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
	r, err := c.s.parseRef(ref)
	if err != nil {
		return err
	}
	switch r.Op {
	case "private":
		err = c.write(ctx, http.MethodPatch, api(r.Name), map[string]string{"visibility": "private"})
	case "team":
		err = c.write(ctx, http.MethodDelete, c.teamPath(r), nil)
	case "collaborator":
		err = c.write(ctx, http.MethodDelete, api(r.Name)+"/collaborators/"+url.PathEscape(r.User), nil)
	case "key":
		err = c.write(ctx, http.MethodDelete, api(r.Name)+"/keys/"+strconv.FormatInt(r.Key, 10), nil)
	}
	if errors.Is(err, connector.ErrNotFound) {
		return fmt.Errorf("%w: %w", connector.ErrConflict, err)
	}
	if err != nil {
		return err
	}
	after, err := c.Inspect(ctx, ref)
	if err != nil || !after.Applied {
		return fmt.Errorf("%w: GitHub accepted the request and the access is still there or cannot be read", connector.ErrUncertain)
	}
	return nil
}

// Revert gives a team its permission or a repository its deploy key back.
func (c *changer) Revert(ctx context.Context, ref string, was connector.Target) error {
	if _, err := c.Identity(ctx); err != nil {
		return err
	}
	r, err := c.s.parseRef(ref)
	if err != nil {
		return err
	}
	if why := was.Detail[connector.NoWayBack]; why != "" || r.Op == "private" || r.Op == "collaborator" {
		return fmt.Errorf("%w: %s", connector.ErrImpossible, why)
	}
	if _, err := c.repo(ctx, r); err != nil {
		return err
	}
	if r.Op == "team" {
		level := was.Detail["permission"]
		if actions(level) == nil {
			return fmt.Errorf("%w: the earlier permission is not on record", connector.ErrImpossible)
		}
		if err := c.write(ctx, http.MethodPut, c.teamPath(r), map[string]string{"permission": level}); err != nil {
			return err
		}
		teams, err := c.s.teamsOf(ctx, r.Name)
		if err != nil || !slices.ContainsFunc(teams, func(x teamOnRepo) bool { return x.Slug == r.Team && x.Perms.level() == level }) {
			return fmt.Errorf("%w: the team does not show with its permission", connector.ErrUncertain)
		}
		return nil
	}
	has := func() (bool, error) {
		keys, err := c.s.keys(ctx, r.Name)
		return slices.ContainsFunc(keys, func(x deployKey) bool { return x.Key == was.Detail["key"] }), err
	}
	there, err := has()
	if err != nil || there {
		return err
	}
	body := map[string]any{"title": was.Detail["title"], "key": was.Detail["key"], "read_only": was.Detail["read_only"] == "true"}
	if err := c.write(ctx, http.MethodPost, api(r.Name)+"/keys", body); err != nil {
		return err
	}
	if there, err = has(); err != nil || !there {
		return fmt.Errorf("%w: the key does not show after adding it", connector.ErrUncertain)
	}
	return nil
}
