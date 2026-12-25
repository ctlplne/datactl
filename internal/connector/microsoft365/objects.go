package microsoft365

import (
	"context"
	"errors"
	"net/url"
	"slices"

	"github.com/ctlplne/datactl/internal/connector"
)

// ReadObjectAccess reports every permission that is set on the items of drives
// that a change feed named, with their holders and groups, in the same form as
// ReadAccess does, so that what it does not report has ended. Other objects
// have no feed here and are not asked about. An item that cannot be read is a
// gap.
func (s *session) ReadObjectAccess(ctx context.Context, refs []connector.Ref, emit func(connector.AccessFact) error) error {
	c, err := s.collector(ctx, emit)
	if err != nil {
		return err
	}
	targets, err := s.targets(ctx)
	if err != nil {
		return err
	}
	for _, t := range targets {
		if t.web != "" {
			c.webs[t.siteID] = t.web
		}
	}
	items := map[string]*driveItem{}
	perms := map[string][]permission{}
	for _, r := range refs {
		parts, ok := s.parseID(r.ID)
		if !ok || parts[0] != "item" || len(parts) != 4 {
			continue
		}
		siteID, driveID, itemID := parts[1], parts[2], parts[3]
		i := slices.IndexFunc(targets, func(t target) bool { return t.d.ID == driveID })
		if i < 0 {
			if err := c.unreadable(r.ID); err != nil {
				return err
			}
			continue
		}
		err := c.object(targets[i], siteID, itemID, r.ID, items, perms)
		switch {
		case errors.Is(err, connector.ErrNotFound):
			// Gone: nothing is set on it any more.
		case err != nil:
			if _, _, err := refused(err); err != nil {
				return err
			}
			if err := c.unreadable(r.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// object reads one item with the folders above it, which decide what it
// inherits, and emits its permissions.
func (c *collector) object(t target, siteID, itemID, objectID string, items map[string]*driveItem, perms map[string][]permission) error {
	s := c.s
	var chain []*driveItem // from the item to the root
	for id := itemID; id != ""; {
		it := items[t.d.ID+"/"+id]
		if it == nil {
			it = &driveItem{}
			if err := s.get(c.ctx, "get item", s.url(url.Values{"$select": {"id,name,root,folder,parentReference"}}, "drives", t.d.ID, "items", id), it); err != nil {
				return err
			}
			items[t.d.ID+"/"+id] = it
		}
		if chain = append(chain, it); len(chain) > maxDepth {
			return errors.New("microsoft365: folders are nested too deeply")
		}
		id = ""
		if it.Root == nil && it.Parent != nil {
			id = it.Parent.ID
		}
	}
	var up held
	path := t.path
	for i := len(chain) - 1; i >= 0; i-- {
		it := chain[i]
		if it.Root == nil {
			path += "/" + label(it.Name)
		}
		list, ok := perms[t.d.ID+"/"+it.ID]
		if !ok {
			var err error
			if list, err = all[permission](c.ctx, s, "list permissions", s.url(nil, "drives", t.d.ID, "items", it.ID, "permissions")); err != nil {
				return err
			}
			perms[t.d.ID+"/"+it.ID] = list
		}
		if len(list) == 0 {
			return c.unreadable(objectID)
		}
		n := node{id: it.ID, path: path, folder: it.Folder != nil, root: it.Root != nil}
		object := ""
		if i == 0 {
			object = objectID
		}
		var err error
		if up, err = c.node(t.d.ID, siteID, n, up, list, object); err != nil {
			return err
		}
	}
	return nil
}
