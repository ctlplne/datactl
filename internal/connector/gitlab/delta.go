package gitlab

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const deltaPrefix = "gl:1:"

type mark struct {
	At       int64   `json:"at"`
	Projects []int64 `json:"p"`
}

// ReadDelta lists every project as it is now and, for those with activity since
// the last read, what is in them. Removed files are found by the commits since.
// Changes of membership wait for a full scan.
func (s *session) ReadDelta(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Change) error) (string, error) {
	var last mark
	if cursor != "" {
		body, ok := strings.CutPrefix(cursor, deltaPrefix)
		b, err := base64.RawURLEncoding.DecodeString(body)
		if !ok || len(cursor) > 4<<20 || err != nil || json.Unmarshal(b, &last) != nil || last.At <= 0 {
			return "", fmt.Errorf("gitlab: unreadable delta cursor: %w", connector.ErrCursorExpired)
		}
	}
	started := now().UTC()
	t, err := s.read(ctx, scope)
	if err != nil {
		return "", err
	}
	next := mark{At: started.Unix()}
	for _, p := range t.projects {
		next.Projects = append(next.Projects, p.ID)
	}
	encode := func() (string, error) {
		b, err := json.Marshal(next)
		return deltaPrefix + base64.RawURLEncoding.EncodeToString(b), err
	}
	if cursor == "" {
		return encode()
	}
	since := time.Unix(last.At, 0).UTC().Add(-time.Hour)
	gone := map[int64]bool{}
	for _, id := range last.Projects {
		gone[id] = true
	}
	upsert := func(o connector.Object) error {
		if ok, _ := scope.Match(o.Ref.Path); ok || (o.Kind == "repository" || o.Kind == "feature") && scope.MayContain(o.Ref.Path) {
			return emit(connector.Change{Kind: "upsert", Object: o})
		}
		return nil
	}
	for _, p := range t.projects {
		known := gone[p.ID]
		delete(gone, p.ID)
		if err := upsert(s.projectObject(p)); err != nil {
			return "", err
		}
		at, err := time.Parse(time.RFC3339, p.Activity)
		if known && err == nil && at.Before(since) {
			continue
		}
		if err := s.content(ctx, p, time.Time{}, upsert); err != nil {
			return "", err
		}
		if err := s.removed(ctx, p, since, emit); err != nil {
			return "", err
		}
	}
	for _, id := range slices.Sorted(maps.Keys(gone)) {
		if err := emit(connector.Change{Kind: "missing", Object: connector.Object{Ref: connector.Ref{Account: s.set.group, ID: s.id("project", strconv.FormatInt(id, 10))}}}); err != nil {
			return "", err
		}
	}
	return encode()
}

// removed reports the files that commits since a time deleted or renamed away.
func (s *session) removed(ctx context.Context, p project, since time.Time, emit func(connector.Change) error) error {
	if p.Repository == "disabled" || p.Branch == "" {
		return nil
	}
	for _, branch := range s.branches(p) {
		commits, err := s.commits(ctx, p, branch, since)
		if err != nil {
			s.note("files removed from " + label(last(p.Path)) + " may still be listed until the next full scan")
			continue
		}
		there := map[string]bool{}
		if err := s.files(ctx, p, branch, func(o connector.Object) error { there[o.Ref.ID] = true; return nil }); err != nil {
			continue
		}
		for _, c := range commits {
			err := s.diffs(ctx, p, c.ID, func(d diff) error {
				if !d.Deleted && !d.Renamed || d.Old == "" {
					return nil
				}
				id := s.id("project", pid(p.ID), "file", branch, d.Old)
				if there[id] {
					return nil
				}
				return emit(connector.Change{Kind: "delete", Object: connector.Object{Ref: connector.Ref{Account: s.set.group, ID: id}}})
			})
			if err != nil {
				return err
			}
		}
	}
	return nil
}
