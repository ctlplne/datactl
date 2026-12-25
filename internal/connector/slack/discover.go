package slack

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
)

const cursorPrefix = "slk:1:"

// position is the resume point: the last channel that is done, or the next page
// of files. Slack's own cursors are not kept, since they do not last.
type position struct {
	Channel string `json:"c,omitempty"`
	Files   int    `json:"f,omitempty"`
}

func parseCursor(c string) (position, error) {
	var p position
	if c == "" {
		return p, nil
	}
	body, ok := strings.CutPrefix(c, cursorPrefix)
	b, err := base64.RawURLEncoding.DecodeString(body)
	if !ok || len(c) > 4096 || err != nil || json.Unmarshal(b, &p) != nil {
		return position{}, errors.New("slack: unreadable discovery cursor; start a full listing")
	}
	return p, nil
}

func (p position) String() string {
	b, _ := json.Marshal(p)
	return cursorPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// now is replaceable for tests.
var now = time.Now

func (s *session) oldest() time.Time {
	return now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -s.set.historyDays)
}

// history reads the messages of a conversation in a time range.
func (s *session) history(ctx context.Context, channelID string, from, to time.Time, fn func(message) error) error {
	params := url.Values{"channel": {channelID}, "oldest": {ts(from)}, "limit": {"200"}, "inclusive": {"true"}}
	if !to.IsZero() {
		params.Set("latest", strconv.FormatInt(to.Unix()-1, 10)+".999999")
	}
	seen := 0
	return paged(ctx, s, s.pages("conversations.history", tier3, params), "messages", func(m message) error {
		if seen++; seen > defaultMaxObjects {
			return errors.New("slack: a channel has more messages than this connector reads; lower history_days")
		}
		return fn(m)
	})
}

// days groups messages by the day they were posted, and makes a mark of each
// day that changes when a message is added, edited, removed or answered.
type day struct {
	name     string
	marks    []string
	size     int64
	modified time.Time
}

func (s *session) days(ctx context.Context, channelID string, from time.Time) ([]*day, error) {
	byName := map[string]*day{}
	err := s.history(ctx, channelID, from, time.Time{}, func(m message) error {
		at := stamp(m.TS)
		if at.IsZero() {
			return nil
		}
		name := at.Format(time.DateOnly)
		d := byName[name]
		if d == nil {
			d = &day{name: name}
			byName[name] = d
		}
		replies := 0
		if m.Replies != nil {
			replies = *m.Replies
		}
		mark := m.TS + "|" + strconv.Itoa(replies) + "|" + m.Latest
		if m.Edited != nil {
			mark += "|" + m.Edited.TS
			at = stamp(m.Edited.TS)
		}
		d.marks = append(d.marks, mark)
		d.size += int64(len(m.Text))
		if at.After(d.modified) {
			d.modified = at
		}
		return nil
	})
	out := make([]*day, 0, len(byName))
	for _, d := range byName {
		slices.Sort(d.marks)
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b *day) int { return strings.Compare(a.name, b.name) })
	return out, err
}

func (s *session) dayObject(account string, c listed, d *day) connector.Object {
	start, _ := time.Parse(time.DateOnly, d.name)
	return connector.Object{Ref: connector.Ref{Account: account, Namespace: c.ws.ID, ID: id(account, "day", c.ID, d.name), Path: channelPath(c) + "/" + d.name + ".txt",
		Revision: crypto.Digest([]byte(strings.Join(d.marks, "\n")))},
		Parent: id(account, "channel", c.ID), Kind: "message", Name: d.name + ".txt", Size: d.size, MediaType: "text/plain", Created: start, Modified: d.modified, State: connector.StatePresent}
}

func (s *session) channelObject(account string, c listed) connector.Object {
	attrs := map[string]string{"visibility": "private"}
	switch {
	case c.public():
		attrs["visibility"] = "public"
	case c.IM:
		attrs["visibility"] = "direct message"
	case c.MPIM:
		attrs["visibility"] = "group message"
	}
	if c.ExtShared {
		attrs["shared_with_other_organisations"] = strings.Join(c.Connected, ",")
	}
	if c.OrgShared {
		attrs["shared_across_workspaces"] = "true"
	}
	if c.Archived {
		attrs["archived"] = "true"
	}
	return connector.Object{Ref: connector.Ref{Account: account, Namespace: c.ws.ID, ID: id(account, "channel", c.ID), Path: channelPath(c)},
		Parent: id(account, "workspace", c.ws.ID), Kind: "channel", Name: channelName(c.channel), State: connector.StatePresent, Attributes: attrs}
}

func (s *session) workspaceObject(account string, ws workspace) connector.Object {
	return connector.Object{Ref: connector.Ref{Account: account, Namespace: ws.ID, ID: id(account, "workspace", ws.ID), Path: "slack/" + label(ws.Name)},
		Kind: "workspace", Name: label(ws.Name), State: connector.StatePresent}
}

func (s *session) fileObject(account string, names map[string]string, f file) connector.Object {
	ws := names[""]
	name := label(f.Name)
	o := connector.Object{Ref: connector.Ref{Account: account, Namespace: ws, ID: id(account, "file", f.ID), Path: "slack/" + label(names[ws]) + "/files/" + f.ID + "/" + name,
		Revision: fmt.Sprintf("f:%d:%d", f.Created, f.Size)},
		Parent: id(account, "workspace", ws), Kind: "file", Name: name, Size: f.Size, MediaType: f.Mimetype, Created: time.Unix(f.Created, 0).UTC(), Owner: f.User,
		State: connector.StatePresent, Attributes: map[string]string{"filetype": f.Filetype}, Protection: map[string]string{}}
	if f.PublicURL {
		o.Protection["public_link"] = "anyone with the link"
	}
	switch {
	case f.External || f.Mode == "external":
		o.State, o.StateNote = connector.StateUnsupported, "kept outside Slack; read it in the system that holds it"
	case f.Size > s.set.maxFile:
		o.State, o.StateNote = connector.StateUnsupported, "too large: larger than max_file_bytes"
	}
	return o
}

func inScope(scope connector.Scope, o connector.Object) bool {
	if ok, _ := scope.Match(o.Ref.Path); ok {
		return true
	}
	return (o.Kind == "workspace" || o.Kind == "channel") && scope.MayContain(o.Ref.Path)
}

// files walks files.list, which pages by number.
func (s *session) fileList(ctx context.Context, params url.Values, from int, fn func(file) error, done func(next int) error) error {
	for page := max(from, 1); page <= maxPages; page++ {
		p := url.Values{"count": {"100"}, "page": {strconv.Itoa(page)}}
		for k, v := range params {
			p[k] = v
		}
		var a struct {
			Files  []file `json:"files"`
			Paging struct {
				Pages int `json:"pages"`
			} `json:"paging"`
		}
		if err := s.get(ctx, "files.list", tier3, p, &a); err != nil {
			return err
		}
		for _, f := range a.Files {
			if err := fn(f); err != nil {
				return err
			}
		}
		if page >= a.Paging.Pages {
			return nil
		}
		if done != nil {
			if err := done(page + 1); err != nil {
				return err
			}
		}
	}
	return errors.New("slack files.list: too many pages")
}

// home is the workspace under which files are listed: on Grid, files belong to
// the organisation and are listed under its first workspace.
func home(all []workspace) map[string]string {
	names := map[string]string{}
	for i, w := range all {
		if i == 0 {
			names[""] = w.ID
		}
		names[w.ID] = w.Name
	}
	return names
}

// Discover lists workspaces, channels, the days of their messages, and files. A
// channel whose messages the token cannot read is listed as denied.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Object) error, checkpoint func(string) error) error {
	from, err := parseCursor(cursor)
	if err != nil {
		return err
	}
	account, err := s.account(ctx)
	if err != nil {
		return err
	}
	all, err := s.workspaces(ctx)
	if err != nil {
		return err
	}
	send := func(o connector.Object) error {
		if !inScope(scope, o) {
			return nil
		}
		return emit(o)
	}
	if from.Files == 0 {
		if from.Channel == "" {
			for _, ws := range all {
				if err := send(s.workspaceObject(account, ws)); err != nil {
					return err
				}
			}
		}
		channels, err := s.channels(ctx)
		if err != nil {
			return err
		}
		for _, c := range channels {
			if c.ID <= from.Channel || !scope.MayContain(channelPath(c)) {
				continue
			}
			o := s.channelObject(account, c)
			var days []*day
			switch {
			case c.hidden:
				o.State, o.StateNote = connector.StateDenied, "a channel of the organisation that the token's account is not in"
			case s.set.messages:
				if days, err = s.days(ctx, c.ID, s.oldest()); err != nil {
					if o.State, o.StateNote, err = refused(err); err != nil {
						return err
					}
					days = nil
				}
			}
			if err := send(o); err != nil {
				return err
			}
			for _, d := range days {
				if err := send(s.dayObject(account, c, d)); err != nil {
					return err
				}
			}
			if err := checkpoint(position{Channel: c.ID}.String()); err != nil {
				return err
			}
		}
	}
	if !s.set.files {
		return nil
	}
	names := home(all)
	return s.fileList(ctx, url.Values{}, from.Files, func(f file) error {
		return send(s.fileObject(account, names, f))
	}, func(next int) error { return checkpoint(position{Files: next}.String()) })
}

// Estimate counts the channels. Slack has no cheap count of messages.
func (s *session) Estimate(ctx context.Context, _ connector.Scope) (connector.Estimate, error) {
	channels, err := s.channels(ctx)
	if err != nil {
		return connector.Estimate{}, err
	}
	n := int64(len(channels))
	return connector.Estimate{Objects: n, Requests: 2 + 2*n}, nil
}
