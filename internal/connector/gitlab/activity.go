package gitlab

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// audited are events that say something about use or exposure. Their names were
// not confirmed in the pages read.
var audited = map[string]string{
	"repository_download_operation": "read", "repository_git_operation": "read",
	"user_added": "share", "user_removed": "share", "project_group_link_created": "share", "project_group_link_destroyed": "share",
	"project_visibility_level_updated": "share", "deploy_key_added": "share", "deploy_key_removed": "share",
}

// ReadActivity reports audit events of the projects, which Premium and Ultimate
// record. Reads in the web interface and most API reads are not recorded.
func (s *session) ReadActivity(ctx context.Context, since time.Time, emit func(connector.Activity) error) (time.Time, error) {
	if !s.set.activity {
		return since, fmt.Errorf("%w: audit events are not switched on; they need Premium or Ultimate", connector.ErrDenied)
	}
	t, err := s.read(ctx, connector.Scope{})
	if err != nil {
		return since, err
	}
	s.note("audit events do not record most reads: who viewed a file or an issue is not known")
	q := url.Values{}
	if !since.IsZero() {
		q.Set("created_after", since.UTC().Format("2006-01-02T15:04:05Z"))
	}
	through := since
	for _, p := range t.projects {
		err := list(ctx, s, api(p)+"/audit_events", q, func(e struct {
			Author  int64     `json:"author_id"`
			Name    *string   `json:"event_name"`
			Created time.Time `json:"created_at"`
		}) error {
			if e.Created.IsZero() {
				return fmt.Errorf("%w (audit event)", errShape)
			}
			if !e.Created.After(since) {
				return nil
			}
			if e.Created.After(through) {
				through = e.Created.UTC()
			}
			if e.Name == nil || audited[*e.Name] == "" || e.Author <= 0 {
				return nil
			}
			return emit(connector.Activity{At: e.Created.UTC(), Principal: userID(e.Author), Resource: s.id("project", pid(p.ID)), Action: audited[*e.Name], Outcome: "success", Native: *e.Name})
		})
		if err != nil {
			return since, err
		}
	}
	return through, nil
}
