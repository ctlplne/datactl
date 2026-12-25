package slack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// changeRef names what a change removes: a public link of a file, or one guest
// from one channel.
type changeRef struct {
	Version int    `json:"v"`
	Op      string `json:"op"` // unshare or kick
	File    string `json:"f,omitempty"`
	Channel string `json:"c,omitempty"`
	User    string `json:"u,omitempty"`
}

func (r changeRef) String() string {
	b, _ := json.Marshal(r)
	return string(b)
}

const anyone = "slack:anyone"

func userID(v string) string    { return "slack:user:" + v }
func membersID(v string) string { return "slack:members:" + v }
func groupID(v string) string   { return "slack:channel:" + v }

// directory is what the workspaces say about people.
type directory struct {
	users  map[string]connector.Principal // by Slack user ID
	guests map[string]bool
	// full are the full members of each workspace, who may join its public
	// channels.
	full map[string][]string
}

func (s *session) directory(ctx context.Context) (*directory, error) {
	s.mu.Lock()
	cached := s.cache
	s.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	all, err := s.workspaces(ctx)
	if err != nil {
		return nil, err
	}
	d := &directory{users: map[string]connector.Principal{}, guests: map[string]bool{}, full: map[string][]string{}}
	for _, ws := range all {
		err := paged(ctx, s, s.pages("users.list", tier2, s.teamParams(ws.ID, url.Values{"limit": {"200"}})), "members", func(u user) error {
			attrs := map[string]string{}
			kind := "user"
			if u.Bot {
				kind = "application"
			}
			outside := u.Stranger || !s.set.enterprise && u.Team != "" && u.Team != ws.ID
			if outside {
				attrs["outside"] = "true"
			}
			switch {
			case u.SingleGuest:
				attrs["guest"] = "single channel"
			case u.Guest:
				attrs["guest"] = "multi channel"
			}
			name := u.RealName
			if name == "" {
				name = u.Name
			}
			enabled := !u.Deleted
			d.users[u.ID] = connector.Principal{Ref: connector.Ref{ID: userID(u.ID)}, Kind: kind, Name: name, Email: u.Profile.Email, Enabled: &enabled, Attributes: attrs}
			if u.Guest || u.SingleGuest {
				d.guests[u.ID] = true
			} else if !u.Deleted && !u.Bot && !outside {
				d.full[ws.ID] = append(d.full[ws.ID], u.ID)
			}
			if len(d.users) > defaultMaxObjects {
				return errors.New("slack: more users than this connector holds")
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	s.cache = d
	s.mu.Unlock()
	return d, nil
}

type collector struct {
	s        *session
	ctx      context.Context
	emit     func(connector.AccessFact) error
	account  string
	dir      *directory
	seen     map[string]bool
	channels map[string]listed
	broken   []string
}

func (c *collector) principal(p connector.Principal) error {
	if c.seen[p.Ref.ID] {
		return nil
	}
	c.seen[p.Ref.ID] = true
	p.Ref.Account = c.account
	return c.emit(connector.AccessFact{Principal: &p})
}

func (c *collector) membership(m connector.Membership) error {
	key := "m|" + m.Member + "|" + m.Group
	if c.seen[key] {
		return nil
	}
	c.seen[key] = true
	m.Inherits = true
	return c.emit(connector.AccessFact{Membership: &m})
}

func (c *collector) grant(g connector.Grant) error {
	g.Effect = "allow"
	return c.emit(connector.AccessFact{Grant: &g})
}

// person emits the principal of a Slack user ID. Somebody the directory does
// not have belongs to another organisation.
func (c *collector) person(id string) (string, error) {
	p, ok := c.dir.users[id]
	if !ok {
		p = connector.Principal{Ref: connector.Ref{ID: userID(id)}, Kind: "external", Name: id, Attributes: map[string]string{"outside": "true"}}
	}
	return p.Ref.ID, c.principal(p)
}

// members emits the group of the full members of a workspace.
func (c *collector) members(ws workspace) (string, error) {
	id := membersID(ws.ID)
	if c.seen[id] {
		return id, nil
	}
	if err := c.principal(connector.Principal{Ref: connector.Ref{ID: id}, Kind: "group", Name: "Full members of " + ws.Name}); err != nil {
		return "", err
	}
	for _, u := range c.dir.full[ws.ID] {
		who, err := c.person(u)
		if err != nil {
			return "", err
		}
		if err := c.membership(connector.Membership{Member: who, Group: id}); err != nil {
			return "", err
		}
	}
	return id, nil
}

// channelGroup emits the group of the members of a channel. A channel that the
// token cannot ask about has unknown members.
func (c *collector) channelGroup(channelID string) (string, error) {
	id := groupID(channelID)
	if c.seen[id] {
		return id, nil
	}
	ch, known := c.channels[channelID]
	name := "Members of a conversation that the token cannot see"
	if known {
		name = "Members of " + channelName(ch.channel)
	}
	p := connector.Principal{Ref: connector.Ref{ID: id}, Kind: "group", Name: name, Attributes: map[string]string{}}
	var list []string
	var err error
	if known && !ch.hidden {
		err = paged(c.ctx, c.s, c.s.pages("conversations.members", tier4, url.Values{"channel": {channelID}, "limit": {"200"}}), "members", func(u string) error {
			list = append(list, u)
			return nil
		})
		if err != nil {
			if _, _, err := refused(err); err != nil {
				return "", err
			}
		}
	}
	unread := !known || ch.hidden || err != nil
	if unread {
		p.Attributes["members"] = connector.MembersUnknown
	}
	if err := c.principal(p); err != nil {
		return "", err
	}
	if unread {
		if err := c.emit(connector.AccessFact{Gap: &connector.Gap{Group: id, Reason: "the members of the conversation cannot be read with this token"}}); err != nil {
			return "", err
		}
		return id, nil
	}
	for _, u := range list {
		who, err := c.person(u)
		if err != nil {
			return "", err
		}
		m := connector.Membership{Member: who, Group: id}
		// Only a guest can be removed, and only from a channel.
		if c.dir.guests[u] && !ch.IM && !ch.MPIM {
			m.ChangeRef = changeRef{Version: 1, Op: "kick", Channel: channelID, User: u}.String()
		}
		if err := c.membership(m); err != nil {
			return "", err
		}
	}
	return id, nil
}

var (
	channelActions = []string{"list", "read", "write"}
	readActions    = []string{"list", "read"}
)

// channel grants a conversation to its members, and a public channel to the
// full members of its workspace, who can find, read and join it.
func (c *collector) channel(ch listed) error {
	object := id(c.account, "channel", ch.ID)
	group, err := c.channelGroup(ch.ID)
	if err != nil {
		return err
	}
	tree := map[string]string{"scope": "tree"}
	if err := c.grant(connector.Grant{Resource: object, Principal: group, Actions: channelActions, Native: "channel member", Attributes: tree}); err != nil {
		return err
	}
	if !ch.public() {
		return nil
	}
	return c.everybody(ch, object, "public channel", map[string]string{"scope": "tree"})
}

// everybody grants reading to the full members of every workspace that a public
// channel is in.
func (c *collector) everybody(ch listed, object, why string, attrs map[string]string) error {
	for _, ws := range append([]workspace{ch.ws}, ch.also...) {
		all, err := c.members(ws)
		if err != nil {
			return err
		}
		if err := c.grant(connector.Grant{Resource: object, Principal: all, Actions: readActions, Native: why, Attributes: attrs}); err != nil {
			return err
		}
	}
	return nil
}

// file grants a file to its uploader, to the members of the conversations it is
// shared in and, with a public link, to anyone.
func (c *collector) file(f file) error {
	object := id(c.account, "file", f.ID)
	if f.User != "" {
		who, err := c.person(f.User)
		if err != nil {
			return err
		}
		if err := c.grant(connector.Grant{Resource: object, Principal: who, Actions: []string{"delete", "list", "read", "share", "write"}, Native: "uploaded it"}); err != nil {
			return err
		}
	}
	shared := map[string]bool{}
	for _, l := range [][]string{f.Channels, f.Groups, f.IMs, slices.Collect(maps.Keys(f.Shares.Public)), slices.Collect(maps.Keys(f.Shares.Private))} {
		for _, x := range l {
			shared[x] = true
		}
	}
	for _, channelID := range slices.Sorted(maps.Keys(shared)) {
		ch, known := c.channels[channelID]
		group, err := c.channelGroup(channelID)
		if err != nil {
			return err
		}
		where := "a conversation"
		if known {
			where = channelName(ch.channel)
		}
		if err := c.grant(connector.Grant{Resource: object, Principal: group, Actions: readActions, Native: "shared in " + where}); err != nil {
			return err
		}
		if _, public := f.Shares.Public[channelID]; known && (public || ch.public()) {
			if err := c.everybody(ch, object, "shared in the public channel "+where, nil); err != nil {
				return err
			}
		}
	}
	if !f.PublicURL {
		return nil
	}
	if err := c.principal(connector.Principal{Ref: connector.Ref{ID: anyone}, Kind: "anonymous", Name: "Anyone with the public link", Attributes: map[string]string{"outside": "true"}}); err != nil {
		return err
	}
	return c.grant(connector.Grant{Resource: object, Principal: anyone, Actions: []string{"read"}, Native: "public file link", ChangeRef: changeRef{Version: 1, Op: "unshare", File: f.ID}.String()})
}

func (s *session) collector(ctx context.Context, emit func(connector.AccessFact) error) (*collector, error) {
	account, err := s.account(ctx)
	if err != nil {
		return nil, err
	}
	dir, err := s.directory(ctx)
	if err != nil {
		return nil, err
	}
	channels, err := s.channels(ctx)
	if err != nil {
		return nil, err
	}
	c := &collector{s: s, ctx: ctx, emit: emit, account: account, dir: dir, seen: map[string]bool{}, channels: map[string]listed{}}
	for _, ch := range channels {
		c.channels[ch.ID] = ch
	}
	return c, nil
}

// ReadAccess emits people, user groups, and who can reach channels and files.
// A conversation whose members cannot be read is a gap.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	c, err := s.collector(ctx, emit)
	if err != nil {
		return err
	}
	for _, u := range slices.Sorted(maps.Keys(c.dir.users)) {
		if err := c.principal(c.dir.users[u]); err != nil {
			return err
		}
	}
	all, err := s.workspaces(ctx)
	if err != nil {
		return err
	}
	if s.set.enterprise {
		if err := c.apps(); err != nil {
			return err
		}
	}
	for _, ws := range all {
		if _, err := c.members(ws); err != nil {
			return err
		}
		if err := c.userGroups(ws); err != nil {
			return err
		}
	}
	for _, key := range slices.Sorted(maps.Keys(c.channels)) {
		ch := c.channels[key]
		if !scope.MayContain(channelPath(ch)) {
			continue
		}
		if ch.hidden {
			if err := c.emit(connector.AccessFact{Gap: &connector.Gap{Object: id(c.account, "channel", ch.ID), Reason: "the token's account is not in the channel"}}); err != nil {
				return err
			}
		}
		if err := c.channel(ch); err != nil {
			return err
		}
	}
	if s.set.files {
		names := home(all)
		err := s.fileList(ctx, url.Values{}, 1, func(f file) error {
			if !inScope(scope, s.fileObject(c.account, names, f)) {
				return nil
			}
			return c.file(f)
		}, nil)
		if err != nil {
			if !errors.Is(err, connector.ErrDenied) {
				return err
			}
			c.broken = append(c.broken, "the files could not be listed")
		}
	}
	if len(c.broken) > 0 {
		return fmt.Errorf("%w: %s", connector.ErrIncomplete, strings.Join(c.broken, "; "))
	}
	return nil
}

// userGroups emits user groups with their members. A user group gives no access
// by itself; it shows who is addressed together.
func (c *collector) userGroups(ws workspace) error {
	var a struct {
		Groups []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"usergroups"`
	}
	err := c.s.get(c.ctx, "usergroups.list", tier2, c.s.teamParams(ws.ID, url.Values{}), &a)
	if errors.Is(err, ErrPlan) {
		return nil // the plan has no user groups
	}
	if errors.Is(err, connector.ErrDenied) {
		// User groups give nobody access, so the rest of the read is complete.
		c.s.note("user groups were not read (the scope usergroups:read is missing): none are shown, also none that were read before")
		return nil
	}
	if err != nil {
		return err
	}
	for _, g := range a.Groups {
		gid := "slack:usergroup:" + g.ID
		var members struct {
			Users []string `json:"users"`
		}
		err := c.s.get(c.ctx, "usergroups.users.list", tier2, c.s.teamParams(ws.ID, url.Values{"usergroup": {g.ID}}), &members)
		p := connector.Principal{Ref: connector.Ref{ID: gid}, Kind: "group", Name: "@" + g.Name, Attributes: map[string]string{}}
		unread := false
		if err != nil {
			if _, _, err := refused(err); err != nil {
				return err
			}
			p.Attributes["members"], unread = connector.MembersUnknown, true
		}
		if err := c.principal(p); err != nil {
			return err
		}
		if unread {
			if err := c.emit(connector.AccessFact{Gap: &connector.Gap{Group: gid, Reason: "the members of the user group could not be read"}}); err != nil {
				return err
			}
			continue
		}
		for _, u := range members.Users {
			who, err := c.person(u)
			if err != nil {
				return err
			}
			if err := c.membership(connector.Membership{Member: who, Group: gid}); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReadObjectAccess reports every permission that is set on the channels and
// files that a scan of changes named. Days of messages have none of their own.
func (s *session) ReadObjectAccess(ctx context.Context, refs []connector.Ref, emit func(connector.AccessFact) error) error {
	c, err := s.collector(ctx, emit)
	if err != nil {
		return err
	}
	for _, r := range refs {
		parts, ok := parseID(c.account, r.ID)
		if !ok || len(parts) != 2 {
			continue
		}
		switch parts[0] {
		case "channel":
			if ch, known := c.channels[parts[1]]; known {
				if err := c.channel(ch); err != nil {
					return err
				}
			}
		case "file":
			f, err := s.info(ctx, parts[1])
			switch {
			case errors.Is(err, connector.ErrNotFound): // gone: nothing is set on it
			case err != nil:
				if _, _, err := refused(err); err != nil {
					return err
				}
				if err := emit(connector.AccessFact{Gap: &connector.Gap{Object: r.ID, Reason: "the file could not be read"}}); err != nil {
					return err
				}
			default:
				if err := c.file(f); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
