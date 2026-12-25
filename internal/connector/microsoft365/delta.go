package microsoft365

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const deltaPrefix = "m365d:1:"

// ReadDelta reads what changed in the drives since a cursor. An empty cursor
// enumerates everything and gives the cursor for the next time. Deleted items
// arrive with their ID only. A token that Graph no longer accepts (410) is
// connector.ErrCursorExpired: the caller reconciles with a full listing.
// Lists, messages and mail have no delta here.
func (s *session) ReadDelta(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Change) error) (string, error) {
	links := map[string]string{} // drive ID to delta link
	if cursor != "" {
		body, ok := strings.CutPrefix(cursor, deltaPrefix)
		b, err := base64.RawURLEncoding.DecodeString(body)
		if !ok || len(cursor) > 4<<20 || err != nil || json.Unmarshal(b, &links) != nil {
			return "", fmt.Errorf("microsoft365: unreadable delta cursor: %w", connector.ErrCursorExpired)
		}
	}
	type target struct {
		d            drive
		siteID, path string
	}
	var targets []target
	if s.set.sharepoint {
		sites, err := s.siteList(ctx)
		if err != nil {
			return "", err
		}
		for _, x := range sites {
			if x.state != "" {
				continue // keeps its tokens; nothing is taken for deleted
			}
			drives, err := all[drive](ctx, s, "list drives", s.url(nil, "sites", x.ID, "drives"))
			if err != nil {
				if _, _, err := refused(err); err != nil {
					return "", err
				}
				continue
			}
			for _, d := range drives {
				targets = append(targets, target{d, x.ID, s.sitePath(x.site) + "/" + label(d.Name)})
			}
		}
	}
	if s.set.onedrive {
		people, err := s.people(ctx)
		if err != nil {
			return "", err
		}
		for _, u := range people {
			drives, err := all[drive](ctx, s, "list drives", s.url(nil, "users", u.ID, "drives"))
			if err != nil {
				if _, _, err := refused(err); err != nil {
					return "", err
				}
				continue
			}
			for _, d := range drives {
				targets = append(targets, target{d, "user-" + u.ID, "onedrive/" + label(u.UPN)})
			}
		}
	}
	next := maps.Clone(links)
	w := &walk{s: s, ctx: ctx}
	for _, t := range targets {
		if !scope.MayContain(t.path) {
			continue
		}
		address := links[t.d.ID]
		if address == "" {
			address = s.url(url.Values{"$select": {itemSelect}}, "drives", t.d.ID, "root", "delta")
		}
		address, err := s.link(address)
		if err != nil {
			return "", err
		}
		tree := newTree(s, t.d.ID, t.siteID, t.path)
		for pages := 0; ; pages++ {
			if pages > maxPages {
				return "", errors.New("microsoft365 delta: too many pages")
			}
			var pg page[driveItem]
			if err := s.call(ctx, "delta", request{method: http.MethodGet, url: address}, &pg); err != nil {
				if errors.Is(err, connector.ErrCursorExpired) {
					return "", err
				}
				if _, _, err := refused(err); err != nil {
					return "", err
				}
				break // denied: the old token stays, nothing is reported
			}
			items, err := tree.order(ctx, pg.Value)
			if err != nil {
				return "", err
			}
			for _, it := range items {
				c := connector.Change{Kind: "upsert"}
				switch {
				case it.item.Root != nil:
					continue
				case it.item.Deleted != nil:
					c = connector.Change{Kind: "delete", Object: connector.Object{Ref: connector.Ref{Namespace: t.d.ID, ID: s.id("item", t.siteID, t.d.ID, it.item.ID)}, State: connector.StateDeleted}}
				default:
					if ok, _ := scope.Match(it.path); !ok {
						continue
					}
					if c.Object, err = w.object(&it.item, t.d.ID, t.siteID, it.path, t.path); err != nil {
						return "", err
					}
					if c.Object.State == "" {
						c.Object.State = connector.StatePresent
					}
				}
				c.Object.Ref.Account = s.set.tenant
				if err := emit(c); err != nil {
					return "", err
				}
			}
			if pg.Next == "" {
				if pg.Delta == "" {
					return "", errors.New("microsoft365 delta: the last page has no delta link")
				}
				next[t.d.ID] = pg.Delta
				break
			}
			if address, err = s.link(pg.Next); err != nil {
				return "", err
			}
		}
	}
	// A drive that is no longer listed keeps no token.
	for id := range next {
		if !slices.ContainsFunc(targets, func(t target) bool { return t.d.ID == id }) && len(s.set.sites) == 0 {
			delete(next, id)
		}
	}
	b, err := json.Marshal(next)
	if err != nil {
		return "", err
	}
	return deltaPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}
