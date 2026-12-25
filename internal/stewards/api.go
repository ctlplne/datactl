package stewards

import (
	"context"
	"net/http"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

type body[T any] struct{ Body T }

// Register adds the ownership operations to the API.
func (s *Service) Register(a *api.API) {
	const tag = "Ownership"
	one := func(w *Stewardship, err error) (*body[Stewardship], error) {
		if err != nil {
			return nil, err
		}
		return &body[Stewardship]{*w}, nil
	}
	type listIn struct {
		api.Limit
		After  string `query:"after" maxLength:"40"`
		User   string `query:"user" maxLength:"40" doc:"A person, or me"`
		Status string `query:"status" enum:"proposed,accepted,declined,ended,open,late,"`
		Type   string `query:"target_type" enum:"source,object,agent,destination,ai,"`
		Target string `query:"target_id" maxLength:"40"`
	}
	// Signed-in people without any role still see what they were asked.
	api.Register(a, api.Op{ID: "list-stewardships", Method: http.MethodGet, Path: "/api/v1/stewardships", Tag: tag, SignedIn: true, Summary: "List who answers for what", Description: "Everybody sees their own responsibilities. Others are listed within the caller's scope."},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*body[api.Page[Stewardship]], error) {
			f := Filter{Status: in.Status, Type: in.Type, Target: in.Target, Limit: in.Limit.Limit + 1, OnlyOwn: in.User == "me"}
			var err error
			if in.User != "" && in.User != "me" {
				if f.User, err = ids.Parse("usr", in.User); err != nil {
					return nil, err
				}
			}
			if in.After != "" {
				if f.After, err = ids.Parse("stw", in.After); err != nil {
					return nil, err
				}
			}
			list, err := s.List(ctx, p, f)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Stewardship]]{api.PageOf(list, in.Limit.Limit, func(w Stewardship) string { return w.ID })}, nil
		})
	type proposeIn struct{ Body Proposal }
	api.Register(a, api.Op{ID: "propose-steward", Method: http.MethodPost, Path: "/api/v1/stewardships", Tag: tag, SignedIn: true, Status: http.StatusCreated, Summary: "Ask a person to take on a responsibility",
		Description: "Needs the right to manage ownership. An accepted owner can also ask a deputy, custodian or responder for what they own. Whoever holds the role now keeps it until the new person accepts."},
		func(ctx context.Context, p *authn.Principal, in *proposeIn) (*body[Stewardship], error) {
			return one(s.Propose(ctx, p, in.Body))
		})
	type answerIn struct {
		api.PathID
		Body struct {
			Accept bool   `json:"accept"`
			Note   string `json:"note" maxLength:"1000" doc:"Needed when declining"`
		}
	}
	api.Register(a, api.Op{ID: "answer-stewardship", Method: http.MethodPost, Path: "/api/v1/stewardships/{id}/answer", Tag: tag, SignedIn: true, Summary: "Accept or decline a responsibility",
		Description: "Only the person who was asked can answer, signed in themselves. Accepting gives nobody new rights."},
		func(ctx context.Context, p *authn.Principal, in *answerIn) (*body[Stewardship], error) {
			id, err := ids.Parse("stw", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Respond(ctx, p, id, in.Body.Accept, in.Body.Note))
		})
	api.Register(a, api.Op{ID: "confirm-stewardship", Method: http.MethodPost, Path: "/api/v1/stewardships/{id}/confirm", Tag: tag, SignedIn: true, Summary: "Confirm that you still answer for something"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Stewardship], error) {
			id, err := ids.Parse("stw", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Confirm(ctx, p, id))
		})
	type endIn struct {
		api.PathID
		Body struct {
			Note string `json:"note" minLength:"3" maxLength:"1000"`
		}
	}
	api.Register(a, api.Op{ID: "end-stewardship", Method: http.MethodPost, Path: "/api/v1/stewardships/{id}/end", Tag: tag, SignedIn: true, Summary: "Give a responsibility back or take it away"},
		func(ctx context.Context, p *authn.Principal, in *endIn) (*body[Stewardship], error) {
			id, err := ids.Parse("stw", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.End(ctx, p, id, in.Body.Note))
		})
	type targetIn struct {
		Type   string `query:"target_type" enum:"source,object,agent,destination,ai" required:"true"`
		Target string `query:"target_id" maxLength:"40" required:"true"`
	}
	api.Register(a, api.Op{ID: "suggest-stewards", Method: http.MethodGet, Path: "/api/v1/stewardships/suggestions", Tag: tag, Permission: authz.InventoryRead, Scoped: true, Summary: "Suggest owners from evidence at the source"},
		func(ctx context.Context, p *authn.Principal, in *targetIn) (*body[api.Page[Suggestion]], error) {
			list, err := s.Suggest(ctx, p, in.Type, in.Target)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Suggestion]]{api.PageOf(list, 10, func(Suggestion) string { return "" })}, nil
		})
	api.Register(a, api.Op{ID: "get-route", Method: http.MethodGet, Path: "/api/v1/stewardships/route", Tag: tag, Permission: authz.InventoryRead, Scoped: true, Summary: "Show who is asked about a target, in order"},
		func(ctx context.Context, p *authn.Principal, in *targetIn) (*body[Route], error) {
			var out Route
			err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
				t, err := resolve(ctx, tx, in.Type, in.Target)
				if err != nil {
					return err
				}
				if !t.allows(p, authz.InventoryRead) {
					return ErrNotFound
				}
				out, err = s.Route(ctx, tx, t.Type, t.id)
				return err
			})
			if err != nil {
				return nil, err
			}
			return &body[Route]{out}, nil
		})
	api.Register(a, api.Op{ID: "list-unowned", Method: http.MethodGet, Path: "/api/v1/stewardships/unowned", Tag: tag, Permission: authz.InventoryRead, Scoped: true, Summary: "List sources with sensitive data that nobody answers for"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Unowned]], error) {
			list, err := s.UnownedSources(ctx, p)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Unowned]]{api.PageOf(list, 500, func(Unowned) string { return "" })}, nil
		})
	type awayIn struct {
		Body struct {
			Until *time.Time `json:"until" doc:"Empty means you are back"`
		}
	}
	api.Register(a, api.Op{ID: "set-away", Method: http.MethodPut, Path: "/api/v1/me/away", Tag: tag, SignedIn: true, Summary: "Say until when your deputies answer for you"},
		func(ctx context.Context, p *authn.Principal, in *awayIn) (*struct{}, error) {
			return nil, s.SetAway(ctx, p, in.Body.Until)
		})
}
