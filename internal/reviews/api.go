package reviews

import (
	"context"
	"net/http"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/ids"
)

type body[T any] struct{ Body T }

func one[T any](x *T, err error) (*body[T], error) {
	if err != nil {
		return nil, err
	}
	return &body[T]{*x}, nil
}

func opt(prefix, v string) (ids.UUID, error) {
	if v == "" {
		return ids.Nil, nil
	}
	return ids.Parse(prefix, v)
}

// Register adds the access review operations to the API.
func (s *Service) Register(a *api.API) {
	const tag = "Access reviews"
	type createIn struct{ Body Input }
	api.Register(a, api.Op{ID: "create-access-review", Method: http.MethodPost, Path: "/api/v1/reviews", Tag: tag, Permission: authz.ReviewsManage, StepUp: true, Status: http.StatusCreated,
		Summary: "Start an access review campaign"},
		func(ctx context.Context, p *authn.Principal, in *createIn) (*body[Campaign], error) {
			return one(s.Create(ctx, p, in.Body))
		})
	type listIn struct {
		api.Limit
		After string `query:"after" maxLength:"40"`
	}
	api.Register(a, api.Op{ID: "list-access-reviews", Method: http.MethodGet, Path: "/api/v1/reviews", Tag: tag, SignedIn: true, Summary: "List campaigns", Description: "For those who run campaigns and for auditors."},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*body[api.Page[Campaign]], error) {
			after, err := opt("rvc", in.After)
			if err != nil {
				return nil, err
			}
			list, err := s.List(ctx, p, after, in.Limit.Limit+1)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Campaign]]{api.PageOf(list, in.Limit.Limit, func(x Campaign) string { return x.ID })}, nil
		})
	api.Register(a, api.Op{ID: "get-access-review", Method: http.MethodGet, Path: "/api/v1/reviews/{id}", Tag: tag, SignedIn: true, Summary: "Show a campaign and how far it is"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Campaign], error) {
			id, err := ids.Parse("rvc", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Get(ctx, p, id))
		})
	type itemsIn struct {
		api.PathID
		api.Limit
		After string `query:"after" maxLength:"40"`
		State string `query:"state" enum:"open,keep,remove,gone,"`
	}
	items := func(ctx context.Context, p *authn.Principal, f ItemFilter) (*body[api.Page[Item]], error) {
		list, err := s.Items(ctx, p, f)
		if err != nil {
			return nil, err
		}
		return &body[api.Page[Item]]{api.PageOf(list, f.Limit-1, func(x Item) string { return x.ID })}, nil
	}
	api.Register(a, api.Op{ID: "list-access-review-items", Method: http.MethodGet, Path: "/api/v1/reviews/{id}/items", Tag: tag, SignedIn: true, Summary: "List the accesses of a campaign"},
		func(ctx context.Context, p *authn.Principal, in *itemsIn) (*body[api.Page[Item]], error) {
			id, err := ids.Parse("rvc", in.ID)
			if err != nil {
				return nil, err
			}
			after, err := opt("rvi", in.After)
			if err != nil {
				return nil, err
			}
			return items(ctx, p, ItemFilter{Campaign: id, After: after, State: in.State, Limit: in.Limit.Limit + 1})
		})
	type mineIn struct {
		api.Limit
		After string `query:"after" maxLength:"40"`
		State string `query:"state" enum:"open,keep,remove,gone,"`
	}
	api.Register(a, api.Op{ID: "list-my-review-items", Method: http.MethodGet, Path: "/api/v1/review-items", Tag: tag, SignedIn: true, Summary: "List the accesses that you are asked about"},
		func(ctx context.Context, p *authn.Principal, in *mineIn) (*body[api.Page[Item]], error) {
			after, err := opt("rvi", in.After)
			if err != nil {
				return nil, err
			}
			return items(ctx, p, ItemFilter{Mine: true, After: after, State: in.State, Limit: in.Limit.Limit + 1})
		})
	api.Register(a, api.Op{ID: "get-review-item", Method: http.MethodGet, Path: "/api/v1/review-items/{id}", Tag: tag, SignedIn: true, Summary: "Show one access and what a removal would take away"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Item], error) {
			id, err := ids.Parse("rvi", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Item(ctx, p, id))
		})
	type decideIn struct {
		api.PathID
		Body Decision
	}
	api.Register(a, api.Op{ID: "decide-review-item", Method: http.MethodPost, Path: "/api/v1/review-items/{id}/decision", Tag: tag, SignedIn: true, Summary: "Say whether an access stays"},
		func(ctx context.Context, p *authn.Principal, in *decideIn) (*body[Item], error) {
			id, err := ids.Parse("rvi", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Decide(ctx, p, id, in.Body))
		})
	end := func(cancel bool) func(context.Context, *authn.Principal, *api.PathID) (*body[Campaign], error) {
		return func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Campaign], error) {
			id, err := ids.Parse("rvc", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Close(ctx, p, id, cancel))
		}
	}
	api.Register(a, api.Op{ID: "close-access-review", Method: http.MethodPost, Path: "/api/v1/reviews/{id}/close", Tag: tag, Permission: authz.ReviewsManage, Summary: "End the decisions of a campaign"}, end(false))
	api.Register(a, api.Op{ID: "cancel-access-review", Method: http.MethodPost, Path: "/api/v1/reviews/{id}/cancel", Tag: tag, Permission: authz.ReviewsManage, Summary: "Cancel a campaign"}, end(true))
	type reviewChanges struct {
		Items []Applied `json:"items"`
	}
	api.Register(a, api.Op{ID: "apply-access-review", Method: http.MethodPost, Path: "/api/v1/reviews/{id}/changes", Tag: tag, Permission: authz.ReviewsManage, Summary: "Propose the removals as changes, one for each source",
		Description: "Nothing changes at a source until another person approves each change."},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[reviewChanges], error) {
			id, err := ids.Parse("rvc", in.ID)
			if err != nil {
				return nil, err
			}
			list, err := s.Apply(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[reviewChanges]{reviewChanges{list}}, nil
		})
}
