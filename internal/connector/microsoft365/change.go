package microsoft365

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/crypto"
)

const linkIsFinal = "A removed sharing link cannot be restored: its address stops working for good. Somebody who may share the item can create a new link, which has another address that has to be sent again."

type changer struct{ s *session }

// changeCredential is that of the second application. A certificate wins over a
// secret.
func changeCredential(ctx context.Context, cfg connector.Config) credential {
	c := credential{clientID: cfg.Setting(descriptor, "change_user"), mode: ModeSecret, secretKey: "change_client_secret", certKey: "change_client_certificate"}
	if cfg.Secrets != nil {
		if pem, err := cfg.Secrets(ctx, c.certKey); err == nil && strings.TrimSpace(pem) != "" {
			c.mode = ModeCertificate
		}
	}
	return c
}

// OpenChanger implements connector.ChangeOpener. The application for changes is
// never the one that scans.
func (*conn) OpenChanger(ctx context.Context, cfg connector.Config) (connector.Changer, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Setting(descriptor, "change_user") == "" {
		return nil, errors.New("microsoft365: no application for changes is configured")
	}
	if cfg.Net == nil {
		return nil, errors.New("microsoft365: no network policy; refusing to connect")
	}
	return &changer{s: newSession(cfg, s, changeCredential(ctx, cfg))}, nil
}

func (c *changer) Close() error { return c.s.Close() }

func (c *changer) Identity(ctx context.Context) (string, error) {
	if _, err := c.s.tok.Token(ctx); err != nil {
		return "", fmt.Errorf("%w: the application for changes cannot sign in: %w", connector.ErrDenied, err)
	}
	return "application " + c.s.cred.clientID + " in tenant " + c.s.set.tenant, nil
}

func parseRef(ref string) (changeRef, error) {
	var r changeRef
	if len(ref) > 4096 || json.Unmarshal([]byte(ref), &r) != nil || r.Version != 1 || r.Drive == "" || r.Item == "" || r.Link == "" && len(r.To) == 0 {
		return r, fmt.Errorf("%w: the change reference is not valid", connector.ErrImpossible)
	}
	return r, nil
}

// state is what a fresh look at the target found.
type state struct {
	target connector.Target
	perm   *permission // nil when it is gone
	etag   string
}

// where is the path of an item for people.
func where(it *driveItem) string {
	name := it.Name
	if it.Parent != nil {
		if _, p, ok := strings.Cut(it.Parent.Path, "root:"); ok {
			if u, err := url.PathUnescape(p); err == nil {
				name = strings.TrimPrefix(u+"/"+it.Name, "/")
			}
		}
	}
	return name
}

func (c *changer) permissions(ctx context.Context, drive, item string) ([]permission, error) {
	return all[permission](ctx, c.s, "list permissions", c.s.url(nil, "drives", drive, "items", item, "permissions"))
}

// look reads the item and its permission, and refuses what may not be removed:
// what is inherited from a folder above or from the site, what belongs to a
// site group or an owner.
func (c *changer) look(ctx context.Context, r changeRef) (state, error) {
	var st state
	var it driveItem
	fields := url.Values{"$select": {"id,name,eTag,root,parentReference"}}
	err := c.s.get(ctx, "get item", c.s.url(fields, "drives", r.Drive, "items", r.Item), &it)
	if errors.Is(err, connector.ErrNotFound) {
		return st, fmt.Errorf("%w: the item no longer exists, or the application for changes cannot see it", connector.ErrImpossible)
	}
	if err != nil {
		return st, err
	}
	st.etag = it.ETag
	list, err := c.permissions(ctx, r.Drive, r.Item)
	if err != nil {
		return st, err
	}
	path := where(&it)
	var found []int
	for i := range list {
		if r.names(&list[i]) {
			found = append(found, i)
		}
	}
	switch {
	case len(found) == 0:
		st.target = connector.Target{Applied: true, Text: "permission on " + path, Statement: deletion(r, "")}
		return st, nil
	case len(found) > 1:
		return st, fmt.Errorf("%w: %s has two grants that are the same; remove them in SharePoint", connector.ErrImpossible, path)
	}
	perm := &list[found[0]]
	if it.Root != nil || it.Parent == nil || it.Parent.ID == "" {
		return st, fmt.Errorf("%w: the %s on %s is on the root of the library and comes from the site's permissions; change it in the site", connector.ErrImpossible, perm.describe(), path)
	}
	if why := perm.removable(); why != "" {
		return st, fmt.Errorf("%w: the %s on %s is not removed: %s", connector.ErrImpossible, perm.describe(), path, why)
	}
	if err := c.inherited(ctx, r, perm, &it); err != nil {
		return st, err
	}
	version, err := json.Marshal(perm)
	if err != nil {
		return st, err
	}
	st.perm = perm
	st.target = connector.Target{Version: crypto.Digest(version), Detail: map[string]string{}, Text: perm.describe() + " on " + path, Statement: deletion(r, perm.ID)}
	if t := perm.expires(); !t.IsZero() {
		st.target.Expires = &t
	}
	if perm.Link != nil {
		st.target.Detail[connector.NoWayBack] = linkIsFinal
		st.target.Undo = "Nothing. " + linkIsFinal
		return st, nil
	}
	g, _ := perm.grantees("")
	var recipients []string
	for _, x := range g {
		if x.kind != "user" && x.kind != "group" {
			st.target.Detail[connector.NoWayBack] = "datactl can give a direct grant back to people and groups of the directory only; give this one back in SharePoint."
			st.target.Undo = "Nothing by datactl. " + st.target.Detail[connector.NoWayBack]
			return st, nil
		}
		recipients = append(recipients, x.id)
	}
	back, err := json.Marshal(grantBack{Roles: perm.Roles, Recipients: recipients})
	if err != nil {
		return st, err
	}
	st.target.Detail["grant"] = string(back)
	st.target.Undo = "POST " + apiRoot + "/drives/" + r.Drive + "/items/" + r.Item + "/invite " + string(invitation(perm.Roles, recipients))
	return st, nil
}

// inherited refuses a permission that the folder above has too, and names the
// highest place that has it.
func (c *changer) inherited(ctx context.Context, r changeRef, perm *permission, it *driveItem) error {
	if in := perm.Inherited; in != nil && in.ID != "" && in.ID != r.Item {
		return fmt.Errorf("%w: it is inherited from another folder; change it there", connector.ErrImpossible)
	}
	sig, from := perm.signature(), ""
	parent := it.Parent.ID
	for depth := 0; parent != "" && depth < maxDepth; depth++ {
		list, err := c.permissions(ctx, r.Drive, parent)
		if err != nil {
			return err // not knowing is not a licence to remove
		}
		if !slices.ContainsFunc(list, func(p permission) bool { return p.signature() == sig }) {
			break
		}
		var up driveItem
		if err := c.s.get(ctx, "get item", c.s.url(url.Values{"$select": {"id,name,root,parentReference"}}, "drives", r.Drive, "items", parent), &up); err != nil {
			return err
		}
		from = up.Name
		if up.Root != nil {
			from = "the library itself, from the site's permissions"
			break
		}
		if up.Parent == nil {
			break
		}
		parent = up.Parent.ID
	}
	if from != "" {
		return fmt.Errorf("%w: the %s on %s is inherited from %s; change it there, it is not removed here", connector.ErrImpossible, perm.describe(), where(it), from)
	}
	return nil
}

func deletion(r changeRef, id string) string {
	if id == "" {
		id = "{id of the grant}"
	}
	return "DELETE " + apiRoot + "/drives/" + r.Drive + "/items/" + r.Item + "/permissions/" + id + " with If-Match"
}

func (c *changer) Inspect(ctx context.Context, ref string) (connector.Target, error) {
	r, err := parseRef(ref)
	if err != nil {
		return connector.Target{}, err
	}
	st, err := c.look(ctx, r)
	return st.target, err
}

// write sends one request that changes something, once.
func (c *changer) write(ctx context.Context, op string, req request) error {
	resp, err := c.s.send(ctx, req, false) //nolint:bodyclose // closed by ReadLimited
	if err != nil {
		return fmt.Errorf("microsoft365 %s: %w", op, err)
	}
	b, rerr := cloudhttp.ReadLimited(resp, 1<<20)
	switch {
	case resp.StatusCode == http.StatusMultiStatus:
		return fmt.Errorf("microsoft365 %s: %w: only a part succeeded", op, connector.ErrUncertain)
	case resp.StatusCode/100 == 2:
		return nil
	case resp.StatusCode >= 500 && resp.StatusCode != http.StatusServiceUnavailable:
		return fmt.Errorf("microsoft365 %s: %w (http %d)", op, connector.ErrUncertain, resp.StatusCode)
	case rerr != nil:
		return fmt.Errorf("microsoft365 %s: http %d", op, resp.StatusCode)
	}
	err = parseError(resp.StatusCode, b).wrap(op)
	if errors.Is(err, ErrChanged) {
		return fmt.Errorf("%w: %w", connector.ErrConflict, err)
	}
	return err
}

// Apply deletes the permission when it is still as reviewed. The permissions of
// an item have no version of their own, so they are read just before, and the
// deletion carries the item's eTag in If-Match.
func (c *changer) Apply(ctx context.Context, ref string, expect connector.Target) error {
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	st, err := c.look(ctx, r)
	if err != nil {
		return err
	}
	if st.perm == nil || st.target.Version != expect.Version {
		return connector.ErrConflict
	}
	err = c.write(ctx, "delete permission", request{method: http.MethodDelete, url: c.s.url(nil, "drives", r.Drive, "items", r.Item, "permissions", st.perm.ID),
		header: http.Header{"If-Match": {st.etag}}})
	if errors.Is(err, connector.ErrNotFound) {
		err = nil // the read below says whether it is gone
	}
	if err != nil {
		return err
	}
	list, err := c.permissions(ctx, r.Drive, r.Item)
	if err != nil || slices.ContainsFunc(list, func(p permission) bool { return p.ID == st.perm.ID }) {
		return fmt.Errorf("%w: the deletion was accepted and the permission is still listed or cannot be read", connector.ErrUncertain)
	}
	return nil
}

type grantBack struct {
	Roles      []string `json:"roles"`
	Recipients []string `json:"recipients"`
}

func invitation(roles, recipients []string) []byte {
	type recipient struct {
		ObjectID string `json:"objectId"`
	}
	body := struct {
		Recipients []recipient `json:"recipients"`
		Roles      []string    `json:"roles"`
		SignIn     bool        `json:"requireSignIn"`
		Send       bool        `json:"sendInvitation"`
		Retain     bool        `json:"retainInheritedPermissions"`
	}{Roles: roles, SignIn: true, Retain: true}
	for _, id := range recipients {
		body.Recipients = append(body.Recipients, recipient{id})
	}
	b, _ := json.Marshal(body)
	return b
}

// Revert gives a direct grant back with invite, without sending mail. A link
// cannot come back.
func (c *changer) Revert(ctx context.Context, ref string, was connector.Target) error {
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	var back grantBack
	if why := was.Detail[connector.NoWayBack]; why != "" {
		return fmt.Errorf("%w: %s", connector.ErrImpossible, why)
	}
	if json.Unmarshal([]byte(was.Detail["grant"]), &back) != nil || len(back.Recipients) == 0 || len(back.Roles) == 0 {
		return fmt.Errorf("%w: the earlier grant is not known", connector.ErrImpossible)
	}
	list, err := c.permissions(ctx, r.Drive, r.Item)
	if err != nil {
		return err
	}
	for _, p := range list {
		if p.Link != nil {
			continue
		}
		g, _ := p.grantees("")
		if slices.ContainsFunc(g, func(x grantee) bool { return slices.Contains(back.Recipients, x.id) }) {
			return fmt.Errorf("%w: somebody was given access to it again meanwhile", connector.ErrConflict)
		}
	}
	return c.write(ctx, "invite", request{method: http.MethodPost, url: c.s.url(nil, "drives", r.Drive, "items", r.Item, "invite"), body: invitation(back.Roles, back.Recipients)})
}
