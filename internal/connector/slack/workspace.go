package slack

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// workspace is one workspace of the organisation.
type workspace struct{ ID, Name string }

func (s *session) identify(ctx context.Context) (identity, error) {
	s.mu.Lock()
	cached := s.who
	s.mu.Unlock()
	if cached != nil {
		return *cached, nil
	}
	var who identity
	if err := s.call(ctx, request{method: "auth.test", verb: "POST", tier: tierA}, &who, true); err != nil {
		return identity{}, err
	}
	if who.Team == "" || who.User == "" {
		return identity{}, errors.New("slack auth.test: the answer names no workspace or user")
	}
	s.mu.Lock()
	s.who = &who
	s.mu.Unlock()
	return who, nil
}

// account is the organisation on Enterprise Grid, otherwise the workspace.
func (s *session) account(ctx context.Context) (string, error) {
	who, err := s.identify(ctx)
	if err != nil {
		return "", err
	}
	if s.set.enterprise && who.Enterprise != "" {
		return who.Enterprise, nil
	}
	return who.Team, nil
}

func (s *session) workspaces(ctx context.Context) ([]workspace, error) {
	who, err := s.identify(ctx)
	if err != nil {
		return nil, err
	}
	if !s.set.enterprise {
		return []workspace{{who.Team, who.TeamName}}, nil
	}
	var out []workspace
	err = paged(ctx, s, request{method: "admin.teams.list", verb: "POST", tier: tier3, params: url.Values{"limit": {"100"}}}, "teams", func(t struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}) error {
		out = append(out, workspace{t.ID, t.Name})
		return nil
	})
	slices.SortFunc(out, func(a, b workspace) int { return strings.Compare(a.ID, b.ID) })
	return out, err
}

// teamParams adds the workspace to a call made with an organisation token.
func (s *session) teamParams(ws string, v url.Values) url.Values {
	if s.set.enterprise {
		v.Set("team_id", ws)
	}
	return v
}

type listed struct {
	channel
	ws workspace
	// also are the other workspaces that a channel of the organisation is in.
	also []workspace
	// hidden is a channel of the organisation that the token cannot read.
	hidden bool
}

// channels lists every conversation in the scope of the settings, each once, in
// ID order. On Enterprise Grid it also lists what the token cannot read.
func (s *session) channels(ctx context.Context) ([]listed, error) {
	all, err := s.workspaces(ctx)
	if err != nil {
		return nil, err
	}
	types := "public_channel,private_channel"
	if s.set.direct {
		types += ",mpim,im"
	}
	seen := map[string]int{} // channel ID to its place in out
	var out []listed
	for _, ws := range all {
		params := s.teamParams(ws.ID, url.Values{"types": {types}, "exclude_archived": {"false"}, "limit": {"200"}})
		err := paged(ctx, s, s.pages("conversations.list", tier2, params), "channels", func(c channel) error {
			if i, ok := seen[c.ID]; ok {
				if out[i].ws != ws && !slices.Contains(out[i].also, ws) {
					out[i].also = append(out[i].also, ws)
				}
			} else if len(out) < defaultMaxObjects {
				seen[c.ID] = len(out)
				out = append(out, listed{channel: c, ws: ws})
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if s.set.enterprise {
		for _, ws := range all {
			r := request{method: "admin.conversations.search", verb: "POST", tier: tier2, params: url.Values{"team_ids": {ws.ID}, "limit": {"20"}}}
			err := paged(ctx, s, r, "conversations", func(c channel) error {
				if _, ok := seen[c.ID]; !ok && len(out) < defaultMaxObjects {
					seen[c.ID] = len(out)
					out = append(out, listed{channel: c, ws: ws, hidden: true})
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
	}
	slices.SortFunc(out, func(a, b listed) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// id builds an object ID from Slack's own IDs.
func id(account string, parts ...string) string {
	var b strings.Builder
	b.WriteString("slack://" + url.PathEscape(account))
	for _, p := range parts {
		b.WriteString("/" + url.PathEscape(p))
	}
	return b.String()
}

// parseID returns the parts of an object ID of an account.
func parseID(account, v string) ([]string, bool) {
	rest, ok := strings.CutPrefix(v, "slack://"+url.PathEscape(account)+"/")
	if !ok || len(v) > 2048 {
		return nil, false
	}
	parts := strings.Split(rest, "/")
	for i, p := range parts {
		x, err := url.PathUnescape(p)
		if err != nil || x == "" || x == "." || x == ".." {
			return nil, false
		}
		parts[i] = x
	}
	return parts, true
}

func label(name string) string {
	if name = strings.ReplaceAll(strings.TrimSpace(name), "/", "_"); name == "" {
		return "_"
	}
	return name
}

// channelName names a conversation without using anybody's name.
func channelName(c channel) string {
	switch {
	case c.IM:
		return "direct-" + c.ID
	case c.MPIM:
		return "group-" + c.ID
	case c.Name == "":
		return c.ID
	}
	return label(c.Name)
}

func channelPath(c listed) string {
	return "slack/" + label(c.ws.Name) + "/" + channelName(c.channel)
}

// refused turns a refusal of one thing into its state.
func refused(err error) (connector.ObjectState, string, error) {
	switch {
	case errors.Is(err, connector.ErrDenied):
		return connector.StateDenied, "the token may not read it; add the account to the channel", nil
	case errors.Is(err, connector.ErrNotFound):
		return connector.StateDenied, "not found: it is gone, or the token may not see it", nil
	case errors.Is(err, ErrThrottled):
		return connector.StateThrottled, "Slack kept answering that there were too many requests", nil
	}
	return "", "", err
}
