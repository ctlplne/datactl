package activity

import (
	"context"
	"net/http"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/ids"
)

type body[T any] struct{ Body T }

const tag = "Activity"

// SignatureHeader carries the signature of a push, as
// "t=<unix>,v1=<hex HMAC-SHA256 of t.body with the secret of the feed>".
const SignatureHeader = "X-Datactl-Signature"

func optional(prefix, v string) (ids.UUID, error) {
	if v == "" {
		return ids.Nil, nil
	}
	return ids.Parse(prefix, v)
}

type period struct {
	From string `query:"from" maxLength:"35" doc:"RFC 3339; 30 days before to when empty"`
	To   string `query:"to" maxLength:"35" doc:"RFC 3339; now when empty"`
}

func (w period) times() (from, to time.Time, err error) {
	for _, x := range []struct {
		in  string
		out *time.Time
	}{{w.From, &from}, {w.To, &to}} {
		if x.in == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, x.in)
		if err != nil {
			return from, to, api.Fail(http.StatusBadRequest, "invalid_request", "Give times as RFC 3339, such as 2026-01-02T15:04:05Z.")
		}
		*x.out = t.UTC()
	}
	return from, to, nil
}

type page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next,omitempty"`
}

// Register adds the activity operations to the API.
func (s *Service) Register(a *api.API) {
	type timelineIn struct {
		period
		api.Limit
		After     string `query:"after" maxLength:"100"`
		Object    string `query:"object_id" maxLength:"40" doc:"Who used this object"`
		Principal string `query:"principal_id" maxLength:"40" doc:"What this account did"`
		Identity  string `query:"identity_id" maxLength:"40" doc:"What this person, service or agent did, in every source and at gateways"`
		Source    string `query:"source_id" maxLength:"40"`
		Actor     string `query:"actor" maxLength:"800" doc:"An actor that the inventory does not know, as the source names it"`
		Action    string `query:"action" maxLength:"40"`
		Outcome   string `query:"outcome" enum:"success,denied,unknown,"`
	}
	timeline := func(ctx context.Context, p *authn.Principal, in *timelineIn, gateway bool) (*body[Answer], error) {
		from, to, err := in.times()
		if err != nil {
			return nil, err
		}
		q := Query{Actor: in.Actor, Action: in.Action, Outcome: in.Outcome, From: from, To: to, Cursor: in.After, Limit: in.Limit.Limit, Gateway: gateway}
		for _, x := range []struct {
			to           *ids.UUID
			prefix, from string
		}{{&q.Object, "obj", in.Object}, {&q.Principal, "prn", in.Principal}, {&q.Identity, "idn", in.Identity}, {&q.Source, "src", in.Source}} {
			if *x.to, err = optional(x.prefix, x.from); err != nil {
				return nil, err
			}
		}
		out, err := s.Timeline(ctx, p, q)
		if err != nil {
			return nil, err
		}
		return &body[Answer]{*out}, nil
	}
	api.Register(a, api.Op{ID: "list-activity", Method: http.MethodGet, Path: "/api/v1/activity", Tag: tag, Permission: authz.ActivityRead, Scoped: true,
		Summary:     "Show who used what, and where there is no evidence",
		Description: "Newest first by the time at the source. Coverage says which part of the window has no evidence: an empty list means that nothing happened only where coverage is complete. Looking is recorded in the audit log."},
		func(ctx context.Context, p *authn.Principal, in *timelineIn) (*body[Answer], error) {
			return timeline(ctx, p, in, false)
		})
	api.Register(a, api.Op{ID: "list-gateway-transfers", Method: http.MethodGet, Path: "/api/v1/activity/gateway", Tag: tag, Permission: authz.DecisionsRead,
		Summary: "Show what left through the gateways", Description: "Requests that a gateway released, with their destination and size. No source is consulted and nothing is copied."},
		func(ctx context.Context, p *authn.Principal, in *timelineIn) (*body[Answer], error) {
			return timeline(ctx, p, in, true)
		})

	type feedsOut struct {
		Items []Feed `json:"items"`
	}
	type sourceIn struct{ api.PathID }
	withSource := func(v string) (ids.UUID, error) { return ids.Parse("src", v) }
	api.Register(a, api.Op{ID: "list-activity-feeds", Method: http.MethodGet, Path: "/api/v1/sources/{id}/activity-feeds", Tag: tag, Permission: authz.SourcesRead, Scoped: true,
		Summary: "List where activity of a source is read, with how far it is known"},
		func(ctx context.Context, p *authn.Principal, in *sourceIn) (*body[feedsOut], error) {
			id, err := withSource(in.ID)
			if err != nil {
				return nil, err
			}
			list, err := s.Feeds(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[feedsOut]{feedsOut{list}}, nil
		})
	type createIn struct {
		api.PathID
		Body FeedInput
	}
	api.Register(a, api.Op{ID: "create-activity-feed", Method: http.MethodPost, Path: "/api/v1/sources/{id}/activity-feeds", Tag: tag, Permission: authz.SourcesManage, Scoped: true, Status: http.StatusCreated, Secret: true,
		Summary: "Add a feed of activity to a source", Description: "A push feed answers with its signing secret, which is shown only once. Folders have to be among those that the operator of the server lends."},
		func(ctx context.Context, p *authn.Principal, in *createIn) (*body[Feed], error) {
			id, err := withSource(in.ID)
			if err != nil {
				return nil, err
			}
			f, err := s.CreateFeed(ctx, p, id, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Feed]{*f}, nil
		})
	withFeed := func(v string) (ids.UUID, error) { return ids.Parse("afd", v) }
	type updateIn struct {
		api.PathID
		Body FeedInput
	}
	api.Register(a, api.Op{ID: "update-activity-feed", Method: http.MethodPut, Path: "/api/v1/activity-feeds/{id}", Tag: tag, Permission: authz.SourcesManage, Scoped: true,
		Summary: "Change a feed, or turn it on or off", Description: "The kind stays. Reading from another place starts over."},
		func(ctx context.Context, p *authn.Principal, in *updateIn) (*body[Feed], error) {
			id, err := withFeed(in.ID)
			if err != nil {
				return nil, err
			}
			f, err := s.UpdateFeed(ctx, p, id, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Feed]{*f}, nil
		})
	type feedIn struct{ api.PathID }
	api.Register(a, api.Op{ID: "delete-activity-feed", Method: http.MethodDelete, Path: "/api/v1/activity-feeds/{id}", Tag: tag, Permission: authz.SourcesManage, Scoped: true, Status: http.StatusNoContent,
		Summary: "Remove a feed", Description: "Activity that was collected stays."},
		func(ctx context.Context, p *authn.Principal, in *feedIn) (*struct{}, error) {
			id, err := withFeed(in.ID)
			if err != nil {
				return nil, err
			}
			return nil, s.DeleteFeed(ctx, p, id)
		})
	api.Register(a, api.Op{ID: "collect-activity", Method: http.MethodPost, Path: "/api/v1/activity-feeds/{id}/collect", Tag: tag, Permission: authz.SourcesScan, Scoped: true, Status: http.StatusAccepted,
		Summary: "Read a feed now"},
		func(ctx context.Context, p *authn.Principal, in *feedIn) (*struct{}, error) {
			id, err := withFeed(in.ID)
			if err != nil {
				return nil, err
			}
			return nil, s.CollectNow(ctx, p, id)
		})
	type gapsOut struct {
		Items []Gap `json:"items"`
	}
	api.Register(a, api.Op{ID: "list-activity-gaps", Method: http.MethodGet, Path: "/api/v1/activity-feeds/{id}/gaps", Tag: tag, Permission: authz.SourcesRead, Scoped: true,
		Summary: "List the times for which a feed has no or weak evidence"},
		func(ctx context.Context, p *authn.Principal, in *feedIn) (*body[gapsOut], error) {
			id, err := withFeed(in.ID)
			if err != nil {
				return nil, err
			}
			list, err := s.Gaps(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[gapsOut]{gapsOut{list}}, nil
		})

	type pushIn struct {
		api.PathID
		Signature string `header:"X-Datactl-Signature" required:"true" maxLength:"200"`
		RawBody   []byte `contentType:"application/octet-stream"`
	}
	api.Register(a, api.Op{ID: "push-activity", Method: http.MethodPost, Path: "/api/v1/activity/ingest/{id}", Tag: tag, Services: []string{"integration"}, MaxBody: maxPushBytes,
		Summary: "Send events to a push feed", Description: "The body is {\"through\": time, \"events\": [...]} in the schema of the feed, signed in X-Datactl-Signature. Events that were sent before are not stored again."},
		func(ctx context.Context, p *authn.Principal, in *pushIn) (*body[Pushed], error) {
			id, err := withFeed(in.ID)
			if err != nil {
				return nil, err
			}
			out, err := s.Push(ctx, p, id, in.Signature, in.RawBody)
			if err != nil {
				return nil, err
			}
			return &body[Pushed]{*out}, nil
		})

	type alertsIn struct {
		api.Limit
		After     string `query:"after" maxLength:"100"`
		Source    string `query:"source_id" maxLength:"40"`
		Principal string `query:"principal_id" maxLength:"40"`
		Rule      string `query:"rule" maxLength:"60"`
	}
	api.Register(a, api.Op{ID: "list-activity-alerts", Method: http.MethodGet, Path: "/api/v1/activity/alerts", Tag: tag, Permission: authz.ActivityRead, Scoped: true,
		Summary: "List detections with the numbers behind them"},
		func(ctx context.Context, p *authn.Principal, in *alertsIn) (*body[page[AlertRecord]], error) {
			source, err := optional("src", in.Source)
			if err != nil {
				return nil, err
			}
			principal, err := optional("prn", in.Principal)
			if err != nil {
				return nil, err
			}
			list, next, err := s.Alerts(ctx, p, source, principal, in.Rule, in.After, in.Limit.Limit)
			if err != nil {
				return nil, err
			}
			return &body[page[AlertRecord]]{page[AlertRecord]{list, next}}, nil
		})
	type baselineIn struct{ api.PathID }
	api.Register(a, api.Op{ID: "get-activity-baseline", Method: http.MethodGet, Path: "/api/v1/principals/{id}/activity-baseline", Tag: tag, Permission: authz.ActivityRead, Scoped: true,
		Summary: "Show what is normal for an account, or that there is not enough history"},
		func(ctx context.Context, p *authn.Principal, in *baselineIn) (*body[Baseline], error) {
			id, err := ids.Parse("prn", in.ID)
			if err != nil {
				return nil, err
			}
			out, err := s.Baseline(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[Baseline]{*out}, nil
		})
	api.Register(a, api.Op{ID: "get-activity-settings", Method: http.MethodGet, Path: "/api/v1/activity/settings", Tag: tag, Permission: authz.ActivityRead,
		Summary: "Show detection thresholds and retention"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[Settings], error) {
			out, err := s.GetSettings(ctx, p)
			if err != nil {
				return nil, err
			}
			return &body[Settings]{out}, nil
		})
	type settingsIn struct{ Body Settings }
	api.Register(a, api.Op{ID: "set-activity-settings", Method: http.MethodPut, Path: "/api/v1/activity/settings", Tag: tag, Permission: authz.ActivityManage,
		Summary: "Change detection thresholds and retention", Description: "A field that is absent or zero takes the default. The retention has a floor. Every change is recorded with the old and new values."},
		func(ctx context.Context, p *authn.Principal, in *settingsIn) (*body[Settings], error) {
			out, err := s.SetSettings(ctx, p, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Settings]{out}, nil
		})
	type windowsOut struct {
		Items []Window `json:"items"`
	}
	api.Register(a, api.Op{ID: "list-activity-windows", Method: http.MethodGet, Path: "/api/v1/sources/{id}/activity-windows", Tag: tag, Permission: authz.SourcesRead, Scoped: true,
		Summary: "List the maintenance windows of a source"},
		func(ctx context.Context, p *authn.Principal, in *sourceIn) (*body[windowsOut], error) {
			id, err := withSource(in.ID)
			if err != nil {
				return nil, err
			}
			list, err := s.Windows(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[windowsOut]{windowsOut{list}}, nil
		})
	type windowIn struct {
		api.PathID
		Body WindowInput
	}
	api.Register(a, api.Op{ID: "create-activity-window", Method: http.MethodPost, Path: "/api/v1/sources/{id}/activity-windows", Tag: tag, Permission: authz.ActivityManage, Scoped: true, Status: http.StatusCreated,
		Summary: "Say when a service identity is expected to work"},
		func(ctx context.Context, p *authn.Principal, in *windowIn) (*body[Window], error) {
			id, err := withSource(in.ID)
			if err != nil {
				return nil, err
			}
			out, err := s.AddWindow(ctx, p, id, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Window]{*out}, nil
		})
	api.Register(a, api.Op{ID: "delete-activity-window", Method: http.MethodDelete, Path: "/api/v1/activity-windows/{id}", Tag: tag, Permission: authz.ActivityManage, Scoped: true, Status: http.StatusNoContent,
		Summary: "Remove a maintenance window"},
		func(ctx context.Context, p *authn.Principal, in *feedIn) (*struct{}, error) {
			id, err := ids.Parse("win", in.ID)
			if err != nil {
				return nil, err
			}
			return nil, s.RemoveWindow(ctx, p, id)
		})
}
