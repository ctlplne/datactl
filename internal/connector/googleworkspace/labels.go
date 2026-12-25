package googleworkspace

import (
	"context"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// maxLabels is how many label IDs one files.list asks about.
const maxLabels = 100

// labelNames reads the published Drive labels of the customer as the
// administrator: ID to title.
func (s *session) labelNames(ctx context.Context) (map[string]string, error) {
	out := map[string]string{}
	q := url.Values{"publishedOnly": {"true"}, "useAdminAccess": {"true"}, "view": {"LABEL_VIEW_BASIC"}, "pageSize": {"200"}}
	err := pages(ctx, "ListDriveLabels", q, func(q url.Values) (string, error) {
		var page struct {
			Labels []struct {
				ID         string `json:"id"`
				Properties struct {
					Title string `json:"title"`
				} `json:"properties"`
			} `json:"labels"`
			Next string `json:"nextPageToken"`
		}
		if err := s.getJSON(ctx, "ListDriveLabels", s.adminCall(apiBases.labels, "/v2/labels", scopeLabels, q), &page); err != nil {
			return "", err
		}
		for _, l := range page.Labels {
			out[l.ID] = l.Properties.Title
		}
		return page.Next, nil
	})
	return out, err
}

// labelIDs is what files.list is asked to report. Failure to read the labels
// shows up in ReadLabels; discovery goes on without them.
func (s *session) labelIDs(ctx context.Context, _ unit) string {
	if !s.set.labels {
		return ""
	}
	names, err := s.labelNames(ctx)
	if err != nil {
		return ""
	}
	ids := make([]string, 0, len(names))
	for id := range names {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return strings.Join(ids[:min(len(ids), maxLabels)], ",")
}

// ReadLabels reports the Drive labels on files as provider labels.
func (s *session) ReadLabels(ctx context.Context, scope connector.Scope, emit func(connector.ObjectLabel) error) error {
	if !s.set.labels {
		return nil
	}
	names, err := s.labelNames(ctx)
	if err != nil {
		return err
	}
	var emitErr error
	err = s.Discover(ctx, scope, "", func(o connector.Object) error {
		for _, id := range strings.Split(o.Attributes["drive_labels"], ",") {
			if id == "" {
				continue
			}
			if emitErr = emit(connector.ObjectLabel{Resource: o.Ref.ID, LabelID: id, Name: names[id], Source: "google_drive"}); emitErr != nil {
				return emitErr
			}
		}
		return nil
	}, func(string) error { return nil })
	if err != nil {
		return err
	}
	if len(names) > maxLabels {
		return connector.ErrIncomplete
	}
	return nil
}
