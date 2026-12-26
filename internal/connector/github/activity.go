package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// audited are the actions of the audit log that say something about use or
// exposure. Their names were not confirmed in the pages read.
var audited = map[string]string{
	"git.clone": "read", "git.fetch": "read", "git.push": "write",
	"repo.access": "share", "repo.add_member": "share", "repo.remove_member": "share",
	"team.add_repository": "share", "team.remove_repository": "share",
	"public_key.create": "share", "public_key.delete": "share",
}

const gitGap = "GitHub keeps git events (clone, fetch, push) in the audit log for seven days only: collect activity at least that often, or they are lost"

// ReadActivity reports who cloned, fetched, pushed or changed access, from the
// audit log of GitHub Enterprise Cloud.
func (s *session) ReadActivity(ctx context.Context, since time.Time, emit func(connector.Activity) error) (time.Time, error) {
	if !s.set.activity {
		return since, fmt.Errorf("%w: the audit log is not switched on; it needs GitHub Enterprise Cloud", connector.ErrDenied)
	}
	repos, err := s.repositories(ctx, connector.Scope{})
	if err != nil {
		return since, err
	}
	ids := map[string]string{}
	for _, r := range repos {
		ids[strings.ToLower(r.FullName)] = s.id("repo", rid(r))
	}
	a := newSession(s.cfg, s.set, credential{token: "audit_token"})
	defer func() { _ = a.Close() }()
	s.note(gitGap)
	address := a.address("/orgs/"+url.PathEscape(s.set.org)+"/audit-log", url.Values{"include": {"all"}, "order": {"desc"}, "per_page": {"100"}})
	through := since
	for range maxPages {
		b, next, _, err := a.fetch(ctx, http.MethodGet, address, nil)
		if errors.Is(err, connector.ErrNotFound) {
			return since, fmt.Errorf("%w: this organisation has no audit log API", connector.ErrDenied)
		}
		if err != nil {
			return since, err
		}
		var entries []struct {
			At      int64  `json:"@timestamp"` // milliseconds
			Created int64  `json:"created_at"`
			Action  string `json:"action"`
			Actor   string `json:"actor"`
			ActorID int64  `json:"actor_id"`
			Repo    string `json:"repo"`
		}
		if json.Unmarshal(b, &entries) != nil {
			return since, fmt.Errorf("%w (audit log)", errShape)
		}
		old := false
		for _, e := range entries {
			ms := e.At
			if ms == 0 {
				ms = e.Created
			}
			if ms == 0 || e.Action == "" {
				return since, fmt.Errorf("%w (audit entry)", errShape)
			}
			at := time.UnixMilli(ms).UTC()
			if !at.After(since) {
				old = true
				continue
			}
			if at.After(through) {
				through = at
			}
			what := audited[e.Action]
			resource := ids[strings.ToLower(e.Repo)]
			if what == "" || resource == "" {
				continue
			}
			who := e.Actor
			if e.ActorID != 0 {
				who = "gh:user:" + strconv.FormatInt(e.ActorID, 10)
			}
			if who == "" {
				continue
			}
			if err := emit(connector.Activity{At: at, Principal: who, Resource: resource, Action: what, Outcome: "success", Native: e.Action}); err != nil {
				return since, err
			}
		}
		if next == "" || old {
			return through, nil
		}
		if next == "elsewhere" {
			return since, errors.New("github: the audit log did not say how to go on within the configured API")
		}
		address = next
	}
	return since, errors.New("github: the audit log has too many pages")
}
