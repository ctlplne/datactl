package slack

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const deltaPrefix = "slkd:1:"

type mark struct {
	At       int64    `json:"at"` // unix seconds of the last read
	Channels []string `json:"c"`
}

// ReadDelta reads what changed since a cursor: channels as they are now, the
// days of messages from edit_days before the last read, and files that were
// created since. Slack has no feed of edits or deletions, so those older than
// edit_days, and changes of sharing on older files, wait for a full scan.
func (s *session) ReadDelta(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Change) error) (string, error) {
	var last mark
	if cursor != "" {
		body, ok := strings.CutPrefix(cursor, deltaPrefix)
		b, err := base64.RawURLEncoding.DecodeString(body)
		if !ok || len(cursor) > 4<<20 || err != nil || json.Unmarshal(b, &last) != nil || last.At <= 0 {
			return "", fmt.Errorf("slack: unreadable delta cursor: %w", connector.ErrCursorExpired)
		}
	}
	started := now().UTC()
	channels, err := s.channels(ctx)
	if err != nil {
		return "", err
	}
	next := mark{At: started.Unix()}
	for _, c := range channels {
		next.Channels = append(next.Channels, c.ID)
	}
	encode := func() (string, error) {
		b, err := json.Marshal(next)
		return deltaPrefix + base64.RawURLEncoding.EncodeToString(b), err
	}
	if cursor == "" {
		return encode()
	}
	account, err := s.account(ctx)
	if err != nil {
		return "", err
	}
	from := time.Unix(last.At, 0).UTC().Truncate(24*time.Hour).AddDate(0, 0, -s.set.editDays)
	if oldest := s.oldest(); from.Before(oldest) {
		from = oldest
	}
	upsert := func(o connector.Object) error {
		if !inScope(scope, o) {
			return nil
		}
		return emit(connector.Change{Kind: "upsert", Object: o})
	}
	gone := func(kind, objectID string) error {
		return emit(connector.Change{Kind: kind, Object: connector.Object{Ref: connector.Ref{Account: account, ID: objectID}}})
	}
	known := map[string]bool{}
	for _, x := range last.Channels {
		known[x] = true
	}
	for _, c := range channels {
		if !scope.MayContain(channelPath(c)) {
			continue
		}
		o := s.channelObject(account, c)
		since := from
		if !known[c.ID] {
			since = s.oldest()
		}
		delete(known, c.ID)
		var days []*day
		switch {
		case c.hidden:
			o.State, o.StateNote = connector.StateDenied, "a channel of the organisation that the token's account is not in"
		case s.set.messages:
			if days, err = s.days(ctx, c.ID, since); err != nil {
				if o.State, o.StateNote, err = refused(err); err != nil {
					return "", err
				}
			}
		}
		if err := upsert(o); err != nil {
			return "", err
		}
		there := map[string]bool{}
		for _, d := range days {
			there[d.name] = true
			if err := upsert(s.dayObject(account, c, d)); err != nil {
				return "", err
			}
		}
		// A day of the window without messages has none any more, if it had
		// any. A day that never existed is not on record.
		if s.set.messages && o.State == connector.StatePresent {
			for t := since; !t.After(started); t = t.AddDate(0, 0, 1) {
				if name := t.Format(time.DateOnly); !there[name] {
					if err := gone("delete", id(account, "day", c.ID, name)); err != nil {
						return "", err
					}
				}
			}
		}
	}
	for _, channelID := range slices.Sorted(maps.Keys(known)) {
		if err := gone("missing", id(account, "channel", channelID)); err != nil {
			return "", err
		}
	}
	if s.set.files {
		all, err := s.workspaces(ctx)
		if err != nil {
			return "", err
		}
		names := home(all)
		err = s.fileList(ctx, url.Values{"ts_from": {strconv.FormatInt(last.At, 10)}}, 1, func(f file) error {
			return upsert(s.fileObject(account, names, f))
		}, nil)
		if err != nil && !errors.Is(err, connector.ErrDenied) {
			return "", err
		}
	}
	return encode()
}
