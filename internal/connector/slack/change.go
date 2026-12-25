package slack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
)

const (
	linkIsFinal = "datactl does not share files publicly. Somebody who may can create a public link again in Slack; do not expect the same address."
	kickIsFinal = "datactl adds nobody to a channel. A member of the channel can invite the guest again in Slack."
)

type changer struct{ s *session }

// OpenChanger implements connector.ChangeOpener. The account for changes is
// never the one that scans.
func (*conn) OpenChanger(_ context.Context, cfg connector.Config) (connector.Changer, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if set.changeUser == "" {
		return nil, errors.New("slack: no account for changes is configured")
	}
	if cfg.Net == nil {
		return nil, errors.New("slack: no network policy; refusing to connect")
	}
	return &changer{s: newSession(cfg, set, "change_token")}, nil
}

func (c *changer) Close() error { return c.s.Close() }

func containsWord(err error, word string) bool { return strings.Contains(err.Error(), "("+word) }

// Identity proves that the token for changes is the configured account and not
// the account that scans.
func (c *changer) Identity(ctx context.Context) (string, error) {
	who, err := c.s.identify(ctx)
	if err != nil {
		return "", fmt.Errorf("%w: the token for changes does not sign in: %w", connector.ErrDenied, err)
	}
	if who.User != c.s.set.changeUser {
		return "", fmt.Errorf("%w: the token for changes belongs to %s, not to %s", connector.ErrDenied, who.User, c.s.set.changeUser)
	}
	scan := newSession(c.s.cfg, c.s.set, "token")
	defer func() { _ = scan.Close() }()
	scanner, err := scan.identify(ctx)
	if err != nil {
		return "", err
	}
	if scanner.User == who.User {
		return "", fmt.Errorf("%w: the account for changes is the one that scans", connector.ErrDenied)
	}
	return "member " + who.User + " in workspace " + who.Team, nil
}

// whole reports a reference that names what its operation needs.
func (r changeRef) whole() bool {
	return r.Op == "unshare" && r.File != "" || r.Op == "kick" && r.Channel != "" && r.User != ""
}

func parseRef(v string) (changeRef, error) {
	var r changeRef
	if len(v) > 1024 || json.Unmarshal([]byte(v), &r) != nil || r.Version != 1 || !r.whole() {
		return r, fmt.Errorf("%w: the change reference is not valid", connector.ErrImpossible)
	}
	return r, nil
}

func (c *changer) Inspect(ctx context.Context, ref string) (connector.Target, error) {
	if _, err := c.Identity(ctx); err != nil {
		return connector.Target{}, err
	}
	r, err := parseRef(ref)
	if err != nil {
		return connector.Target{}, err
	}
	if r.Op == "unshare" {
		return c.inspectLink(ctx, r)
	}
	return c.inspectGuest(ctx, r)
}

func (c *changer) inspectLink(ctx context.Context, r changeRef) (connector.Target, error) {
	t := connector.Target{Text: "public link of the file " + r.File, Statement: "files.revokePublicURL file=" + r.File,
		Undo: "Nothing by datactl. " + linkIsFinal, Detail: map[string]string{connector.NoWayBack: linkIsFinal}}
	f, err := c.s.info(ctx, r.File)
	if errors.Is(err, connector.ErrNotFound) {
		return t, fmt.Errorf("%w: the file no longer exists, or the account for changes cannot see it", connector.ErrImpossible)
	}
	if err != nil {
		return t, err
	}
	t.Text = "public link of the file " + label(f.Name)
	if !f.PublicURL {
		t.Applied = true
		return t, nil
	}
	t.Version = crypto.Digest([]byte(f.ID + "|public"))
	return t, nil
}

// isGuest looks the member up in users.list, the documented listing.
func (c *changer) isGuest(ctx context.Context, userID string) (bool, error) {
	// Read again each time: the answer decides a removal.
	c.s.mu.Lock()
	c.s.cache = nil
	c.s.mu.Unlock()
	d, err := c.s.directory(ctx)
	if err != nil {
		return false, err
	}
	return d.guests[userID], nil
}

// inChannel says whether a member and the account for changes are in a channel.
func (c *changer) inChannel(ctx context.Context, channelID, userID string) (found, mine bool, err error) {
	err = paged(ctx, c.s, c.s.pages("conversations.members", tier4, url.Values{"channel": {channelID}, "limit": {"200"}}), "members", func(u string) error {
		found = found || u == userID
		mine = mine || u == c.s.set.changeUser
		return nil
	})
	return found, mine, err
}

func (c *changer) inspectGuest(ctx context.Context, r changeRef) (connector.Target, error) {
	t := connector.Target{Text: "membership of the guest " + r.User + " in the channel " + r.Channel, Statement: "conversations.kick channel=" + r.Channel + " user=" + r.User,
		Undo: "Nothing by datactl. " + kickIsFinal, Detail: map[string]string{connector.NoWayBack: kickIsFinal}}
	in, mine, err := c.inChannel(ctx, r.Channel, r.User)
	if errors.Is(err, connector.ErrNotFound) {
		return t, fmt.Errorf("%w: the channel no longer exists, or the account for changes is not in it", connector.ErrImpossible)
	}
	if err != nil {
		return t, err
	}
	if !in {
		t.Applied = true
		return t, nil
	}
	if !mine {
		return t, fmt.Errorf("%w: the account for changes is not in the channel %s; add it first", connector.ErrImpossible, r.Channel)
	}
	guest, err := c.isGuest(ctx, r.User)
	if err != nil {
		return t, err
	}
	if !guest {
		return t, fmt.Errorf("%w: %s is not a guest any more; datactl removes guests only", connector.ErrImpossible, r.User)
	}
	t.Version = crypto.Digest([]byte(r.Channel + "|" + r.User + "|guest"))
	return t, nil
}

// Apply reads the target again, sends one write and looks once more. Slack has
// no conditional writes.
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
	req := request{method: "files.revokePublicURL", verb: "POST", tier: tier3, params: url.Values{"file": {r.File}}}
	if r.Op == "kick" {
		req = request{method: "conversations.kick", verb: "POST", tier: tier3, params: url.Values{"channel": {r.Channel}, "user": {r.User}}}
	}
	if err := c.s.call(ctx, req, nil, false); err != nil {
		if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrUncertain) || errors.Is(err, ErrThrottled) {
			return err
		}
		if errors.Is(err, connector.ErrNotFound) {
			return fmt.Errorf("%w: %w", connector.ErrConflict, err)
		}
		// cant_kick_from_general, cant_kick_self and their like will not
		// change by trying again.
		if slices.ContainsFunc([]string{"cant_kick", "not_supported", "leave_failed"}, func(s string) bool { return containsWord(err, s) }) {
			return fmt.Errorf("%w: %w", connector.ErrImpossible, err)
		}
		return err
	}
	after, err := c.Inspect(ctx, ref)
	if err != nil || !after.Applied {
		return fmt.Errorf("%w: Slack accepted the request and the permission is still there or cannot be read", connector.ErrUncertain)
	}
	return nil
}

// Revert puts nothing back: see linkIsFinal and kickIsFinal.
func (c *changer) Revert(_ context.Context, ref string, _ connector.Target) error {
	r, err := parseRef(ref)
	if err != nil {
		return err
	}
	why := linkIsFinal
	if r.Op == "kick" {
		why = kickIsFinal
	}
	return fmt.Errorf("%w: %s", connector.ErrImpossible, why)
}
