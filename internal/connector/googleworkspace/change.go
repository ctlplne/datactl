package googleworkspace

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/crypto"
)

// OpenChanger opens a session with the service account that makes approved
// changes. It is never the one that scans and it is delegated the drive scope
// only.
func (c *conn) OpenChanger(ctx context.Context, cfg connector.Config) (connector.Changer, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil || set.changeUser == "" {
		return nil, errors.New("googleworkspace: the source has no account for changes")
	}
	s := newSession(cfg, set, "change_service_account_key")
	s.changer = true
	k, err := s.serviceKey(ctx)
	if err != nil {
		return nil, err
	}
	var scanEmail string
	if set.mode == ModeFederation {
		scanEmail = set.fed.email
	} else {
		r := newSession(cfg, set, "service_account_key")
		scan, err := r.serviceKey(ctx)
		_ = r.Close()
		if err != nil {
			return nil, err
		}
		scanEmail = scan.ClientEmail
	}
	if strings.EqualFold(k.ClientEmail, scanEmail) {
		return nil, fmt.Errorf("googleworkspace: the account for changes is the account that scans: %w", connector.ErrImpossible)
	}
	if set.allUsers {
		// The scope is decided with the directory, which is read with the
		// scanning account.
		r := newSession(cfg, set, "service_account_key")
		p, err := r.directoryUsers(ctx)
		_ = r.Close()
		if err != nil {
			return nil, err
		}
		s.people = p
	}
	return &changer{s: s, email: k.ClientEmail}, nil
}

type changer struct {
	s     *session
	email string
}

func (c *changer) Close() error { return c.s.Close() }

func (c *changer) Identity(context.Context) (string, error) { return c.email, nil }

func parseRef(ref string) (changeRef, error) {
	var r changeRef
	if json.Unmarshal([]byte(ref), &r) != nil || r.V != 1 || r.File == "" || r.Perm == "" || r.Op != "remove" && r.Op != "expire" || r.Op == "expire" && parseTime(r.Until).IsZero() {
		return r, fmt.Errorf("%w: the change reference is not valid", connector.ErrImpossible)
	}
	return r, nil
}

// call builds a request about one permission. Membership of a shared drive is
// administered by the administrator for changes; a file is changed as the
// person in scope that the reference names.
func (c *changer) call(r changeRef, method, permID string, q url.Values, body []byte) call {
	if q == nil {
		q = url.Values{}
	}
	q.Set("supportsAllDrives", "true")
	path := "/drive/v3/files/" + url.PathEscape(r.File) + "/permissions"
	if permID != "" {
		path += "/" + url.PathEscape(permID)
	}
	subject := r.Subject
	if r.Drive {
		subject = c.s.set.changeUser
		q.Set("useDomainAdminAccess", "true")
	}
	return call{method: method, base: apiBases.drive, path: path, query: q, body: body, subject: subject, scope: scopeDriveWrite, why: forChange}
}

func version(p permission) string {
	b, _ := json.Marshal([]any{p.Type, p.Role, strings.ToLower(p.EmailAddress), strings.ToLower(p.Domain), p.AllowFileDiscovery, p.ExpirationTime})
	return crypto.Digest(b)
}

func describe(p permission) string {
	who := p.EmailAddress
	switch p.Type {
	case "domain":
		who = "domain " + p.Domain
	case "anyone":
		who = "anyone with the link"
		if p.AllowFileDiscovery {
			who = "anyone, discoverable"
		}
	}
	return p.Role + " permission of " + who
}

func createBody(p permission) []byte {
	m := map[string]any{"type": p.Type, "role": p.Role}
	switch p.Type {
	case "user", "group":
		m["emailAddress"] = p.EmailAddress
	case "domain":
		m["domain"], m["allowFileDiscovery"] = p.Domain, p.AllowFileDiscovery
	case "anyone":
		m["allowFileDiscovery"] = p.AllowFileDiscovery
	}
	if p.ExpirationTime != "" {
		m["expirationTime"] = p.ExpirationTime
	}
	b, _ := json.Marshal(m)
	return b
}

func (c *changer) get(ctx context.Context, r changeRef) (permission, bool, error) {
	var p permission
	err := c.s.getJSON(ctx, "GetPermission", c.call(r, http.MethodGet, r.Perm, url.Values{"fields": {permissionFields}}, nil), &p)
	if errors.Is(err, connector.ErrNotFound) {
		return p, false, nil
	}
	return p, err == nil, err
}

func (c *changer) Inspect(ctx context.Context, ref string) (connector.Target, error) {
	r, err := parseRef(ref)
	if err != nil {
		return connector.Target{}, err
	}
	p, found, err := c.get(ctx, r)
	if err != nil {
		return connector.Target{}, err
	}
	if !found {
		// Gone: for a removal the change is in effect, for an expiry there is
		// nothing left to expire.
		return connector.Target{Applied: true, Text: "permission " + r.Perm + " of item " + r.File + " (not there)"}, nil
	}
	path := "/drive/v3/files/" + r.File + "/permissions/" + r.Perm
	t := connector.Target{Version: version(p), Text: describe(p) + " on item " + r.File,
		Detail: map[string]string{"type": p.Type, "role": p.Role, "email": p.EmailAddress, "domain": p.Domain, "discovery": fmt.Sprint(p.AllowFileDiscovery), "expires": p.ExpirationTime}}
	if e := parseTime(p.ExpirationTime); !e.IsZero() {
		t.Expires = &e
	}
	switch r.Op {
	case "remove":
		t.Statement = "DELETE " + path
		t.Undo = "POST /drive/v3/files/" + r.File + "/permissions " + string(createBody(p)) + " (no notification e-mail; access lost in between stays lost)"
	case "expire":
		t.Applied = !parseTime(p.ExpirationTime).IsZero() && parseTime(p.ExpirationTime).Equal(parseTime(r.Until))
		t.Statement = "PATCH " + path + " {\"expirationTime\":\"" + r.Until + "\"}"
		if p.ExpirationTime == "" {
			t.Undo = "PATCH " + path + "?removeExpiration=true"
		} else {
			t.Undo = "PATCH " + path + " {\"expirationTime\":\"" + p.ExpirationTime + "\"}"
		}
	}
	return t, nil
}

// send makes one mutating request. A failure after it left is uncertain.
func (c *changer) send(ctx context.Context, k call) error {
	// A refusal of the credential happens before anything is sent.
	if _, err := c.s.token(ctx, k.subject, k.scope, k.why); err != nil {
		return err
	}
	resp, err := c.s.do(ctx, k) //nolint:bodyclose // closed below
	if err != nil {
		return fmt.Errorf("googleworkspace: %w: %w", connector.ErrUncertain, cloudhttp.Scrub(err))
	}
	if resp.StatusCode/100 == 2 {
		cloudhttp.Drain(resp)
		return nil
	}
	e := readError(resp)
	switch {
	case e.status >= 500 && e.status != http.StatusServiceUnavailable:
		return fmt.Errorf("googleworkspace: %w (http %d)", connector.ErrUncertain, e.status)
	case e.status == http.StatusBadRequest, e.reason == "cannotDeletePermission", e.reason == "cannotRemoveOwner", e.reason == "cannotModifyInheritedPermission", e.reason == "cannotModifyInheritedTeamDrivePermission", e.reason == "cannotShareTeamDriveWithNonGoogleAccounts":
		return fmt.Errorf("googleworkspace: %w: %w", connector.ErrImpossible, e.wrap("change permission"))
	}
	return e.wrap("change permission")
}

func (c *changer) Apply(ctx context.Context, ref string, expect connector.Target) error {
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	// Drive has no conditional delete, so the state is compared right before.
	p, found, err := c.get(ctx, r)
	if err != nil {
		return err
	}
	if !found || version(p) != expect.Version {
		return connector.ErrConflict
	}
	if p.Role == "owner" {
		return fmt.Errorf("%w: an owner cannot be removed", connector.ErrImpossible)
	}
	if r.Op == "expire" {
		if p.Type != "user" && p.Type != "group" {
			return fmt.Errorf("%w: only permissions of users and groups can expire", connector.ErrImpossible)
		}
		until := parseTime(r.Until)
		if !until.After(time.Now()) || until.After(time.Now().AddDate(1, 0, 0)) {
			return fmt.Errorf("%w: an expiry has to lie within the next year", connector.ErrImpossible)
		}
		body, _ := json.Marshal(map[string]string{"expirationTime": r.Until})
		return c.send(ctx, c.call(r, http.MethodPatch, r.Perm, nil, body))
	}
	return c.send(ctx, c.call(r, http.MethodDelete, r.Perm, nil, nil))
}

// Revert puts back what Apply took, when nothing took its place meanwhile.
func (c *changer) Revert(ctx context.Context, ref string, was connector.Target) error {
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	if was.Expires != nil && !was.Expires.After(time.Now()) {
		return fmt.Errorf("%w: the permission was to end already and is not put back", connector.ErrImpossible)
	}
	before := permission{Type: was.Detail["type"], Role: was.Detail["role"], EmailAddress: was.Detail["email"], Domain: was.Detail["domain"],
		AllowFileDiscovery: was.Detail["discovery"] == "true", ExpirationTime: was.Detail["expires"]}
	p, found, err := c.get(ctx, r)
	if err != nil {
		return err
	}
	if r.Op == "expire" {
		if !found || !parseTime(p.ExpirationTime).Equal(parseTime(r.Until)) || p.Role != before.Role {
			return connector.ErrConflict
		}
		q, body := url.Values{}, []byte("{}")
		if before.ExpirationTime == "" {
			q.Set("removeExpiration", "true")
		} else {
			body, _ = json.Marshal(map[string]string{"expirationTime": before.ExpirationTime})
		}
		return c.send(ctx, c.call(r, http.MethodPatch, r.Perm, q, body))
	}
	if found {
		return connector.ErrConflict
	}
	q := url.Values{}
	if before.Type == "user" || before.Type == "group" {
		q.Set("sendNotificationEmail", "false") // not allowed for other grantees
	}
	return c.send(ctx, c.call(r, http.MethodPost, "", q, createBody(before)))
}
