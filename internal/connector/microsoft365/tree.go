package microsoft365

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// tree turns the items of a delta feed into paths. Delta results carry no
// parentReference.path, so paths are built from the IDs of the parents, and a
// parent that is not known, for example after a resume, is read once.
type tree struct {
	s       *session
	driveID string
	siteID  string
	root    string            // path of the drive
	folders map[string]string // item ID to path
}

func newTree(s *session, driveID, siteID, root string) *tree {
	return &tree{s: s, driveID: driveID, siteID: siteID, root: root, folders: map[string]string{}}
}

type placed struct {
	item driveItem
	path string
}

// order returns a page with parents before children and only the last
// occurrence of each item, as the delta documentation asks.
func (t *tree) order(ctx context.Context, items []driveItem) ([]placed, error) {
	last := map[string]int{}
	for i, it := range items {
		last[it.ID] = i
	}
	out := make([]placed, 0, len(last))
	done := map[string]bool{}
	var visit func(i, depth int) error
	visit = func(i, depth int) error {
		it := items[i]
		if done[it.ID] {
			return nil
		}
		done[it.ID] = true
		p := t.root
		switch {
		case it.Deleted != nil:
		case it.Root != nil:
			t.folders[it.ID] = t.root
		case it.Parent != nil && it.Parent.ID != "":
			if j, ok := last[it.Parent.ID]; ok && depth < maxDepth {
				if err := visit(j, depth+1); err != nil {
					return err
				}
			}
			parent, err := t.path(ctx, it.Parent.ID, 0)
			if err != nil {
				return err
			}
			p = parent + "/" + label(it.Name)
		default:
			p = t.root + "/" + label(it.Name)
		}
		if it.Folder != nil && it.Root == nil && it.Deleted == nil {
			t.folders[it.ID] = p
		}
		out = append(out, placed{it, p})
		return nil
	}
	for i, it := range items {
		if last[it.ID] != i {
			continue
		}
		if err := visit(i, 0); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// path returns the path of a folder, reading it when the feed has not named it.
func (t *tree) path(ctx context.Context, id string, depth int) (string, error) {
	if p, ok := t.folders[id]; ok {
		return p, nil
	}
	var it driveItem
	err := t.s.get(ctx, "get parent folder", t.s.url(url.Values{"$select": {"id,name,root,parentReference"}}, "drives", t.driveID, "items", id), &it)
	if errors.Is(err, connector.ErrNotFound) {
		// It moved or went while the listing ran; the next one settles it.
		return t.root + "/_", nil
	}
	if err != nil {
		return "", err
	}
	p := t.root
	if it.Root == nil && it.Parent != nil && it.Parent.ID != "" {
		if depth >= maxDepth {
			return "", errors.New("microsoft365: folders are nested too deeply")
		}
		parent, err := t.path(ctx, it.Parent.ID, depth+1)
		if err != nil {
			return "", err
		}
		p = parent + "/" + label(strings.TrimSpace(it.Name))
	}
	t.folders[id] = p
	return p, nil
}
