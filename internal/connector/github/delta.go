package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const deltaPrefix = "gh:1:"

type mark struct {
	At    int64    `json:"at"`
	Repos []string `json:"repos"` // IDs that were listed
}

// ReadDelta reads what changed: every repository as it is now, and for those
// pushed to or edited since the last read their files, the history since then
// and what was removed, plus issues updated since. Releases are listed again.
// Changes of who is in a team or the organisation wait for a full scan.
func (s *session) ReadDelta(ctx context.Context, scope connector.Scope, cursor string, emit func(connector.Change) error) (string, error) {
	var last mark
	if cursor != "" {
		body, ok := strings.CutPrefix(cursor, deltaPrefix)
		b, err := base64.RawURLEncoding.DecodeString(body)
		if !ok || len(cursor) > 4<<20 || err != nil || json.Unmarshal(b, &last) != nil || last.At <= 0 {
			return "", fmt.Errorf("github: unreadable delta cursor: %w", connector.ErrCursorExpired)
		}
	}
	started := now().UTC()
	repos, err := s.repositories(ctx, scope)
	if err != nil {
		return "", err
	}
	next := mark{At: started.Unix()}
	for _, r := range repos {
		next.Repos = append(next.Repos, rid(r))
	}
	encode := func() (string, error) {
		b, err := json.Marshal(next)
		return deltaPrefix + base64.RawURLEncoding.EncodeToString(b), err
	}
	if cursor == "" {
		return encode()
	}
	// An hour of overlap covers clocks that differ.
	since := time.Unix(last.At, 0).UTC().Add(-time.Hour)
	gone := map[string]bool{}
	for _, id := range last.Repos {
		gone[id] = true
	}
	upsert := func(o connector.Object) error {
		if ok, _ := scope.Match(o.Ref.Path); ok || o.Kind == "repository" && scope.MayContain(o.Ref.Path) {
			return emit(connector.Change{Kind: "upsert", Object: o})
		}
		return nil
	}
	for _, r := range repos {
		known := gone[rid(r)]
		delete(gone, rid(r))
		if err := upsert(s.repoObject(r)); err != nil {
			return "", err
		}
		touched := !known
		for _, v := range []string{r.Pushed, r.Updated} {
			at, err := time.Parse(time.RFC3339, v)
			touched = touched || err != nil || !at.Before(since)
		}
		if touched {
			if err := s.repository(ctx, r, upsert); err != nil {
				return "", err
			}
			if err := s.removedFiles(ctx, r, since, emit); err != nil {
				return "", err
			}
			continue
		}
		if s.set.issues {
			if err := s.issues(ctx, r, since, upsert); err != nil && !errors.Is(err, connector.ErrDenied) && !errors.Is(err, connector.ErrNotFound) {
				return "", err
			}
		}
		if s.set.releases {
			if err := s.releases(ctx, r, upsert); err != nil && !errors.Is(err, connector.ErrDenied) && !errors.Is(err, connector.ErrNotFound) {
				return "", err
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(gone)) {
		if err := emit(connector.Change{Kind: "missing", Object: connector.Object{Ref: connector.Ref{Account: s.set.org, ID: s.id("repo", id)}}}); err != nil {
			return "", err
		}
	}
	return encode()
}

// removedFiles reports the files that commits since a time removed or renamed
// away from the default and named branches.
func (s *session) removedFiles(ctx context.Context, r repo, since time.Time, emit func(connector.Change) error) error {
	for _, branch := range s.branches(r) {
		there := map[string]bool{}
		depth, count := 0, 0
		if err := s.files(ctx, r.FullName, branch, "", &depth, &count, func(e entry) error { there[e.Path] = true; return nil }); err != nil {
			continue // said by the listing
		}
		var shas []string
		err := list(ctx, s, api(r.FullName)+"/commits", map[string][]string{"sha": {branch}, "since": {since.Format("2006-01-02T15:04:05Z")}}, "", func(c commit) error {
			if len(shas) >= s.set.historyCommits {
				return errEnough
			}
			shas = append(shas, c.SHA)
			return nil
		})
		if err != nil {
			s.note("files removed from " + label(r.Name) + " may still be listed until the next full scan")
			continue
		}
		for _, sha := range shas {
			changes, err := s.changesOf(ctx, r.FullName, sha)
			if err != nil {
				return err
			}
			for _, c := range changes {
				path := ""
				switch c.Status {
				case "removed":
					path = c.Filename
				case "renamed":
					path = c.Previous
				}
				if path == "" || there[path] {
					continue
				}
				if err := emit(connector.Change{Kind: "delete", Object: connector.Object{Ref: connector.Ref{Account: s.set.org, ID: s.id("repo", rid(r), "file", branch, path)}}}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
