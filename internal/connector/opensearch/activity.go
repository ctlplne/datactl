package opensearch

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// Bounds of one read of the audit log.
const (
	auditWindow = 24 * time.Hour
	auditLate   = time.Minute
	auditPage   = 10000
)

// ReadActivity implements connector.ActivityReader from an audit log that is
// kept in an index.
func (s *session) ReadActivity(ctx context.Context, since time.Time, emit func(connector.Activity) error) (time.Time, error) {
	if s.set.auditIndex == "" {
		s.note("no audit log index is configured, so no activity is read")
		return since, nil
	}
	from, to, more := connector.ActivitySpan(since, time.Now(), auditLate, auditWindow)
	if !from.Before(to) {
		return since, nil
	}
	var out struct {
		Hits struct {
			Hits []struct {
				Index  string         `json:"_index"`
				ID     string         `json:"_id"`
				Source map[string]any `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	err := s.c.do(ctx, "POST", "/"+url.PathEscape(s.set.auditIndex)+"/_search", nil, map[string]any{
		"size": auditPage, "sort": []any{map[string]any{"@timestamp": "asc"}},
		"query": map[string]any{"range": map[string]any{"@timestamp": map[string]any{"gte": from.Format(time.RFC3339Nano), "lt": to.Format(time.RFC3339Nano)}}},
	}, &out)
	if errors.Is(err, connector.ErrNotFound) {
		s.note("the audit log index does not exist, so no activity is read")
		return since, nil
	}
	if err != nil {
		return since, err
	}
	// Names resolve to data streams where they are backing indices.
	inv, err := s.listInventory(ctx, connector.Scope{})
	if err != nil {
		return since, err
	}
	resource := map[string]string{}
	for _, i := range inv.indices {
		resource[i.name] = i.id
		for _, b := range i.backing {
			resource[b] = i.id
		}
	}
	for _, h := range out.Hits.Hits {
		values := map[string]any{}
		flatten("", h.Source, values, 0)
		str := func(k string) string { v, _ := values[k].(string); return v }
		all := func(k string) []any {
			if m, ok := values[k].(many); ok {
				return m
			}
			return []any{values[k]}
		}
		at, err := time.Parse(time.RFC3339Nano, str("@timestamp"))
		if err != nil {
			continue
		}
		user, native, indices, outcome := str("audit_request_effective_user"), str("audit_request_privilege"), all("audit_trace_indices"), "success"
		switch c := str("audit_category"); {
		case c == "MISSING_PRIVILEGES":
			outcome = "denied"
		case s.elastic:
			user, native, indices = str("user.name"), str("action"), all("indices")
			switch str("event.action") {
			case "access_granted":
			case "access_denied":
				outcome = "denied"
			default:
				continue
			}
		}
		actions := fromActions(native)
		if user == "" || len(actions) == 0 || !strings.HasPrefix(native, "indices:") {
			continue
		}
		for _, x := range indices {
			name, _ := x.(string)
			id, ok := resource[name]
			if !ok {
				continue
			}
			if err := emit(connector.Activity{At: at.UTC(), Principal: userID(user), Resource: id, Action: actions[0], Outcome: outcome, Native: native,
				Attributes: map[string]string{"event_id": h.Index + "/" + h.ID + "/" + name}}); err != nil {
				return since, err
			}
		}
	}
	if n := len(out.Hits.Hits); n == auditPage {
		last, _ := out.Hits.Hits[n-1].Source["@timestamp"].(string)
		at, err := time.Parse(time.RFC3339Nano, last)
		if err != nil || !at.After(from) {
			s.note("more events in one moment than one read takes; some are left out")
			return to, connector.ErrIncomplete
		}
		return at.UTC(), connector.ErrIncomplete
	}
	if more {
		return to, connector.ErrIncomplete
	}
	return to, nil
}
