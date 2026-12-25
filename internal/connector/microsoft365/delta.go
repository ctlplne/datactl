package microsoft365

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const deltaPrefix = "m365d:1:"

// target is one drive that is read.
type target struct {
	d                 drive
	siteID, path, web string
}

// targets lists the drives of the sites and of the people in scope of the
// settings. A container that refuses is left out; its content waits for a
// complete listing.
func (s *session) targets(ctx context.Context) ([]target, error) {
	var out []target
	add := func(address, siteID, path, web string) error {
		drives, err := all[drive](ctx, s, "list drives", address)
		if err != nil {
			_, _, err = refused(err)
			return err
		}
		for _, d := range drives {
			out = append(out, target{d: d, siteID: siteID, path: path + "/" + label(d.Name), web: web})
		}
		return nil
	}
	if s.set.sharepoint {
		sites, err := s.siteList(ctx)
		if err != nil {
			return nil, err
		}
		for _, x := range sites {
			if x.state != "" {
				continue
			}
			if err := add(s.url(nil, "sites", x.ID, "drives"), x.ID, s.sitePath(x.site), x.WebURL); err != nil {
				return nil, err
			}
		}
	}
	if s.set.onedrive {
		people, err := s.people(ctx)
		if err != nil {
			return nil, err
		}
		for _, u := range people {
			if err := add(s.url(nil, "users", u.ID, "drives"), "user-"+u.ID, "onedrive/"+label(u.UPN), ""); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// excludeParents keeps the folders above a changed item out of the answer.
var excludeParents = http.Header{"deltaExcludeParent": {"true"}}

// ReadDelta follows the delta query of the drives. An empty cursor takes a
// position (token=latest) and reports nothing. Later reads report items that
// changed; for a changed folder everything inside it is reported too, because
// its permissions and its path apply to what is in it and the documentation
// does not say that the feed names it. Deleted items arrive with their ID only.
// A token that Graph no longer accepts (410), a drive that is new and a drive
// that can be read again are connector.ErrCursorExpired: a complete listing
// tells what is there. Lists, messages, mail and permissions set on the root of
// a library have no feed here and wait for a complete read.
func (s *session) ReadDelta(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Change) error) (string, error) {
	links := map[string]string{} // drive ID to delta link; "" for a drive that refused
	if cursor != "" {
		body, ok := strings.CutPrefix(cursor, deltaPrefix)
		b, err := base64.RawURLEncoding.DecodeString(body)
		if !ok || len(cursor) > 4<<20 || err != nil || json.Unmarshal(b, &links) != nil {
			return "", fmt.Errorf("microsoft365: unreadable delta cursor: %w", connector.ErrCursorExpired)
		}
	}
	targets, err := s.targets(ctx)
	if err != nil {
		return "", err
	}
	next := map[string]string{}
	w := &walk{s: s, ctx: ctx}
	seen := 0
	for _, t := range targets {
		if !scope.MayContain(t.path) {
			continue
		}
		token, known := links[t.d.ID]
		if cursor != "" && !known {
			return "", fmt.Errorf("microsoft365: a drive is new: %w", connector.ErrCursorExpired)
		}
		if token == "" {
			latest, err := s.latest(ctx, t.d.ID)
			if err != nil {
				return "", err
			}
			if cursor != "" && latest != "" {
				return "", fmt.Errorf("microsoft365: a drive can be read again: %w", connector.ErrCursorExpired)
			}
			next[t.d.ID] = latest
			continue
		}
		address, err := s.link(token)
		if err != nil {
			return "", err
		}
		tree := newTree(s, t.d.ID, t.siteID, t.path)
		send := func(it *driveItem, path string) error {
			if seen++; seen > s.set.maxItems {
				return fmt.Errorf("microsoft365: more than %d changes: %w", s.set.maxItems, connector.ErrCursorExpired)
			}
			if ok, _ := scope.Match(path); !ok {
				return nil
			}
			o, err := w.object(it, t.d.ID, t.siteID, path, t.path)
			if err != nil {
				return err
			}
			if o.State == "" {
				o.State = connector.StatePresent
			}
			o.Ref.Account = s.set.tenant
			return emit(connector.Change{Kind: "upsert", Object: o})
		}
		for pages := 0; ; pages++ {
			if pages > maxPages {
				return "", errors.New("microsoft365 delta: too many pages")
			}
			var pg page[driveItem]
			if err := s.call(ctx, "delta", request{method: http.MethodGet, url: address, header: excludeParents}, &pg); err != nil {
				if errors.Is(err, connector.ErrCursorExpired) {
					return "", err
				}
				if _, _, err := refused(err); err != nil {
					return "", err
				}
				next[t.d.ID] = token // the old token stays, nothing is reported
				break
			}
			items, err := tree.order(ctx, pg.Value)
			if err != nil {
				return "", err
			}
			for _, it := range items {
				switch {
				case it.item.Root != nil:
				case it.item.Deleted != nil:
					gone := connector.Object{Ref: connector.Ref{Namespace: t.d.ID, ID: s.id("item", t.siteID, t.d.ID, it.item.ID), Account: s.set.tenant}, State: connector.StateDeleted}
					if err := emit(connector.Change{Kind: "delete", Object: gone}); err != nil {
						return "", err
					}
				default:
					if err := send(&it.item, it.path); err != nil {
						return "", err
					}
					if it.item.Folder != nil {
						if err := s.below(ctx, t.d.ID, it.item.ID, it.path, 0, send); err != nil {
							return "", err
						}
					}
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
	b, err := json.Marshal(next)
	if err != nil {
		return "", err
	}
	return deltaPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// latest takes a position in the feed of a drive, or "" when it refuses.
func (s *session) latest(ctx context.Context, driveID string) (string, error) {
	var pg page[driveItem]
	if err := s.get(ctx, "delta", s.url(url.Values{"token": {"latest"}, "$select": {itemSelect}}, "drives", driveID, "root", "delta"), &pg); err != nil {
		_, _, err = refused(err)
		return "", err
	}
	if pg.Delta == "" {
		return "", errors.New("microsoft365 delta: no delta link for the latest position")
	}
	return pg.Delta, nil
}

// below reports everything inside a folder.
// https://learn.microsoft.com/en-us/graph/api/driveitem-list-children
func (s *session) below(ctx context.Context, driveID, folderID, path string, depth int, send func(*driveItem, string) error) error {
	if depth > maxDepth {
		return errors.New("microsoft365: folders are nested too deeply")
	}
	_, err := each(ctx, s, "list children", s.url(url.Values{"$select": {itemSelect}, "$top": {"200"}}, "drives", driveID, "items", folderID, "children"), nil, func(it driveItem) error {
		p := path + "/" + label(it.Name)
		if err := send(&it, p); err != nil {
			return err
		}
		if it.Folder != nil {
			return s.below(ctx, driveID, it.ID, p, depth+1, send)
		}
		return nil
	})
	if err != nil {
		_, _, err = refused(err)
	}
	return err
}
