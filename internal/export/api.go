package export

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

func one(x *Stream, err error) (*body[Stream], error) {
	if err != nil {
		return nil, err
	}
	return &body[Stream]{*x}, nil
}

// Register adds the export operations to the API.
func (s *Service) Register(a *api.API) {
	const tag = "Export"
	api.Register(a, api.Op{ID: "list-export-streams", Method: http.MethodGet, Path: "/api/v1/export-streams", Tag: tag, SignedIn: true, Summary: "List the systems that events are sent to, and how far each got",
		Description: "For administrators of the export and for auditors."},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Stream]], error) {
			list, err := s.List(ctx, p)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Stream]]{api.Page[Stream]{Items: list}}, nil
		})
	api.Register(a, api.Op{ID: "get-export-stream", Method: http.MethodGet, Path: "/api/v1/export-streams/{id}", Tag: tag, SignedIn: true, Summary: "Show one export stream and its lag"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Stream], error) {
			id, err := ids.Parse("exs", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Get(ctx, p, id))
		})
	type createIn struct{ Body Input }
	api.Register(a, api.Op{ID: "create-export-stream", Method: http.MethodPost, Path: "/api/v1/export-streams", Tag: tag, Permission: authz.ExportManage, StepUp: true, Status: http.StatusCreated, Summary: "Send events to another system"},
		func(ctx context.Context, p *authn.Principal, in *createIn) (*body[Stream], error) {
			return one(s.Create(ctx, p, in.Body))
		})
	type updateIn struct {
		api.PathID
		Body Input
	}
	api.Register(a, api.Op{ID: "update-export-stream", Method: http.MethodPut, Path: "/api/v1/export-streams/{id}", Tag: tag, Permission: authz.ExportManage, StepUp: true, Summary: "Change an export stream"},
		func(ctx context.Context, p *authn.Principal, in *updateIn) (*body[Stream], error) {
			id, err := ids.Parse("exs", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Update(ctx, p, id, in.Body))
		})
	api.Register(a, api.Op{ID: "delete-export-stream", Method: http.MethodDelete, Path: "/api/v1/export-streams/{id}", Tag: tag, Permission: authz.ExportManage, StepUp: true, Summary: "Stop sending to a system"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*struct{}, error) {
			id, err := ids.Parse("exs", in.ID)
			if err != nil {
				return nil, err
			}
			return &struct{}{}, s.Delete(ctx, p, id)
		})
	type replayIn struct {
		api.PathID
		Body struct {
			From time.Time `json:"from"`
		}
	}
	api.Register(a, api.Op{ID: "replay-export-stream", Method: http.MethodPost, Path: "/api/v1/export-streams/{id}/replay", Tag: tag, Permission: authz.ExportManage, StepUp: true, Summary: "Send again what was written from a time on"},
		func(ctx context.Context, p *authn.Principal, in *replayIn) (*body[Stream], error) {
			id, err := ids.Parse("exs", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Replay(ctx, p, id, in.Body.From))
		})
}
