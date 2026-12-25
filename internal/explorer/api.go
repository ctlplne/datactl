package explorer

import (
	"context"
	"net/http"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/ids"
)

type body[T any] struct{ Body T }

func optional(prefix, v string) (ids.UUID, error) {
	if v == "" {
		return ids.Nil, nil
	}
	return ids.Parse(prefix, v)
}

// Register adds the explorer operations to the API.
func (s *Service) Register(a *api.API) {
	const tag = "Explorer"
	api.Register(a, api.Op{ID: "get-overview", Method: http.MethodGet, Path: "/api/v1/overview", Tag: tag, SignedIn: true,
		Summary: "Show what needs attention, what is known and what is not", Description: "Numbers cover only what the signed-in person may see."},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[Overview], error) {
			o, err := s.Overview(ctx, p)
			if err != nil {
				return nil, err
			}
			return &body[Overview]{*o}, nil
		})
	type objectsIn struct {
		api.Limit
		After      string `query:"after" maxLength:"40"`
		Source     string `query:"source" maxLength:"40"`
		Parent     string `query:"parent" maxLength:"40"`
		Kind       string `query:"kind" maxLength:"60"`
		Tier       string `query:"tier" enum:"public,internal,confidential,restricted,sensitive," doc:"sensitive means confidential or restricted"`
		Class      string `query:"class" maxLength:"96" doc:"A class or a family such as personal.gov_id"`
		Inspection string `query:"inspection" maxLength:"30"`
		Unowned    bool   `query:"unowned" doc:"Only sensitive objects without an accepted owner"`
		Stale      bool   `query:"stale"`
		Removed    bool   `query:"removed" doc:"Include removed objects"`
		Query      string `query:"q" maxLength:"200"`
	}
	api.Register(a, api.Op{ID: "list-objects", Method: http.MethodGet, Path: "/api/v1/objects", Tag: tag, Permission: authz.InventoryRead, Scoped: true, Summary: "Search the inventory"},
		func(ctx context.Context, p *authn.Principal, in *objectsIn) (*body[api.Page[Object]], error) {
			f := ObjectFilter{Kind: in.Kind, Tier: in.Tier, Class: in.Class, Inspection: in.Inspection, Unowned: in.Unowned, Stale: in.Stale, Removed: in.Removed, Query: in.Query, Limit: in.Limit.Limit + 1}
			var err error
			if f.Source, err = optional("src", in.Source); err != nil {
				return nil, err
			}
			if f.Parent, err = optional("obj", in.Parent); err != nil {
				return nil, err
			}
			if f.After, err = optional("obj", in.After); err != nil {
				return nil, err
			}
			list, err := s.Objects(ctx, p, f)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Object]]{api.PageOf(list, in.Limit.Limit, func(o Object) string { return o.ID })}, nil
		})
	api.Register(a, api.Op{ID: "get-object", Method: http.MethodGet, Path: "/api/v1/objects/{id}", Tag: tag, Permission: authz.InventoryRead, Scoped: true,
		Summary: "Show one object with columns, findings, copies and coverage"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[ObjectDetail], error) {
			id, err := ids.Parse("obj", in.ID)
			if err != nil {
				return nil, err
			}
			o, err := s.Object(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[ObjectDetail]{*o}, nil
		})
	type findingsIn struct {
		api.Limit
		After         string  `query:"after" maxLength:"40"`
		Object        string  `query:"object" maxLength:"40"`
		Source        string  `query:"source" maxLength:"40"`
		Class         string  `query:"class" maxLength:"96"`
		Tier          string  `query:"tier" enum:"public,internal,confidential,restricted,"`
		Status        string  `query:"status" enum:"open,confirmed,dismissed,corrected,resolved,"`
		MinConfidence float64 `query:"min_confidence" minimum:"0" maximum:"1"`
	}
	api.Register(a, api.Op{ID: "list-findings", Method: http.MethodGet, Path: "/api/v1/findings", Tag: tag, Permission: authz.InventoryRead, Scoped: true,
		Summary: "List findings", Description: "Without a status, lists open and confirmed findings. Values are never included."},
		func(ctx context.Context, p *authn.Principal, in *findingsIn) (*body[api.Page[Finding]], error) {
			f := FindingFilter{Class: in.Class, Tier: in.Tier, Status: in.Status, MinConfidence: in.MinConfidence, Limit: in.Limit.Limit + 1}
			var err error
			if f.Object, err = optional("obj", in.Object); err != nil {
				return nil, err
			}
			if f.Source, err = optional("src", in.Source); err != nil {
				return nil, err
			}
			if f.After, err = optional("fnd", in.After); err != nil {
				return nil, err
			}
			list, err := s.Findings(ctx, p, f)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Finding]]{api.PageOf(list, in.Limit.Limit, func(x Finding) string { return x.ID })}, nil
		})
	api.Register(a, api.Op{ID: "get-finding", Method: http.MethodGet, Path: "/api/v1/findings/{id}", Tag: tag, Permission: authz.InventoryRead, Scoped: true, Summary: "Show one finding with its explanation and reviews"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Finding], error) {
			id, err := ids.Parse("fnd", in.ID)
			if err != nil {
				return nil, err
			}
			f, err := s.Finding(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[Finding]{*f}, nil
		})
	type reviewIn struct {
		api.PathID
		Body ReviewInput
	}
	type reviewOut struct {
		Finding Finding           `json:"finding"`
		Rule    *classifiers.Rule `json:"rule,omitempty" doc:"A drafted rule when the review applies to more than this finding"`
	}
	api.Register(a, api.Op{ID: "review-finding", Method: http.MethodPost, Path: "/api/v1/findings/{id}/review", Tag: tag, Permission: authz.FindingsReview, Scoped: true,
		Summary: "Confirm, dismiss, correct, appeal or reopen a finding"},
		func(ctx context.Context, p *authn.Principal, in *reviewIn) (*body[reviewOut], error) {
			id, err := ids.Parse("fnd", in.ID)
			if err != nil {
				return nil, err
			}
			f, r, err := s.Review(ctx, p, id, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[reviewOut]{reviewOut{Finding: *f, Rule: r}}, nil
		})
}
