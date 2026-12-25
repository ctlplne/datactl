package microsoft365

import (
	"context"
	"errors"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// labelled are the extensions whose sensitivity labels are asked for. The
// documentation says that only supported file types can be asked and does not
// list them; these are the Office and PDF types that carry labels.
var labelled = []string{".docx", ".docm", ".xlsx", ".xlsm", ".xlsb", ".pptx", ".pptm", ".ppsx", ".pdf"}

// labels reads the labels of a file when the settings ask for them. Both calls
// need Files.Read.All. Neither is on the list of metered APIs, unlike
// assignSensitivityLabel, which writes and is not used. Display names of
// labels are not read: the v1.0 documentation offers no way for an application.
func (s *session) labels(ctx context.Context, o *connector.Object, driveID, itemID string) error {
	if s.set.sens && slices.Contains(labelled, strings.ToLower(path.Ext(o.Name))) {
		var a struct {
			Labels []struct {
				ID string `json:"sensitivityLabelId"`
			} `json:"labels"`
		}
		err := s.call(ctx, "extract sensitivity labels", request{method: http.MethodPost, url: s.url(nil, "drives", driveID, "items", itemID, "extractSensitivityLabels")}, &a)
		switch {
		case errors.Is(err, ErrEncrypted):
			o.State, o.StateNote = connector.StateEncrypted, "protected in a way that SharePoint cannot open, for example double key encryption"
			o.Protection["sensitivity_label"] = "unknown: the file cannot be opened"
		case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrCredential):
			return err
		case err != nil:
			o.Protection["sensitivity_label"] = "unknown: " + unread(err)
		default:
			var ids []string
			for _, l := range a.Labels {
				ids = append(ids, l.ID)
			}
			slices.Sort(ids)
			if o.Protection["sensitivity_label"] = strings.Join(ids, ","); len(ids) == 0 {
				o.Protection["sensitivity_label"] = "none"
			}
		}
	}
	if s.set.ret {
		var a struct {
			Name string `json:"name"`
		}
		err := s.get(ctx, "get retention label", s.url(nil, "drives", driveID, "items", itemID, "retentionLabel"), &a)
		switch {
		case errors.Is(err, connector.ErrNotFound) || err == nil && a.Name == "":
			o.Protection["retention_label"] = "none"
		case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrCredential):
			return err
		case err != nil:
			o.Protection["retention_label"] = "unknown: " + unread(err)
		default:
			o.Protection["retention_label"] = a.Name
		}
	}
	return nil
}

func unread(err error) string {
	switch {
	case errors.Is(err, connector.ErrDenied):
		return "not permitted"
	case errors.Is(err, ErrThrottled):
		return "throttled"
	}
	return "the request failed"
}

// ReadLabels implements connector.LabelReader. It lists again with the label
// requests on. Sensitivity labels are reported by ID, retention labels by name.
func (s *session) ReadLabels(ctx context.Context, scope connector.Scope, emit func(connector.ObjectLabel) error) error {
	set := *s.set
	set.sens, set.ret, set.mail, set.messages, set.teams, set.lists = true, true, false, false, false, false
	with := &session{cfg: s.cfg, set: &set, cred: s.cred, hc: s.hc}
	with.tok.Fetch = with.fetchToken
	return with.Discover(ctx, scope, "", func(o connector.Object) error {
		for _, k := range []string{"sensitivity_label", "retention_label"} {
			v := o.Protection[k]
			if v == "" || v == "none" || strings.HasPrefix(v, "unknown:") {
				continue
			}
			for _, one := range strings.Split(v, ",") {
				if err := emit(connector.ObjectLabel{Resource: o.Ref.ID, LabelID: one, Name: one, Source: "microsoft365 " + strings.TrimSuffix(k, "_label")}); err != nil {
					return err
				}
			}
		}
		return nil
	}, func(string) error { return nil })
}
