package exposure

import (
	"context"
	"net/http"
	"strconv"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/ids"
)

type body[T any] struct{ Body T }

func opt(prefix, v string) (ids.UUID, error) {
	if v == "" {
		return ids.Nil, nil
	}
	return ids.Parse(prefix, v)
}

func one[T any](x *T, err error) (*body[T], error) {
	if err != nil {
		return nil, err
	}
	return &body[T]{*x}, nil
}

// Register adds the exposure operations to the API.
func (s *Service) Register(a *api.API) {
	const tag = "Exposure"
	type listIn struct {
		api.Limit
		After  string `query:"after" maxLength:"60"`
		Source string `query:"source" maxLength:"40"`
		Tier   string `query:"tier" enum:"public,internal,confidential,restricted,"`
		Sure   bool   `query:"certain" doc:"Leave out objects with unknown factors"`
	}
	api.Register(a, api.Op{ID: "list-exposure", Method: http.MethodGet, Path: "/api/v1/exposure", Tag: tag, Permission: authz.AccessRead, Scoped: true,
		Summary: "List data objects, the most exposed first"},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*body[api.Page[Item]], error) {
			src, err := opt("src", in.Source)
			if err != nil {
				return nil, err
			}
			list, next, err := s.List(ctx, p, Filter{Source: src, Tier: in.Tier, Sure: in.Sure, After: in.After, Limit: in.Limit.Limit})
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Item]]{api.Page[Item]{Items: list, Next: next}}, nil
		})
	api.Register(a, api.Op{ID: "get-exposure", Method: http.MethodGet, Path: "/api/v1/exposure/{id}", Tag: tag, Permission: authz.AccessRead, Scoped: true,
		Summary: "Explain the rank of one object", Description: "Every factor with its value, weight and points, what is unknown, challenges, and why the rank moved."},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Detail], error) {
			id, err := ids.Parse("obj", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Get(ctx, p, id))
		})
	api.Register(a, api.Op{ID: "list-exposure-status", Method: http.MethodGet, Path: "/api/v1/exposure-status", Tag: tag, Permission: authz.AccessRead, Scoped: true, Summary: "Show how current the ranks of each source are"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[SourceStatus]], error) {
			list, err := s.Status(ctx, p)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[SourceStatus]]{api.Page[SourceStatus]{Items: list}}, nil
		})

	api.Register(a, api.Op{ID: "list-exposure-weights", Method: http.MethodGet, Path: "/api/v1/exposure-weights", Tag: tag, Permission: authz.AccessRead, Summary: "List the weights and their versions"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Version]], error) {
			list, err := s.Versions(ctx, p)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Version]]{api.Page[Version]{Items: list}}, nil
		})
	type versionIn struct {
		Version string `path:"id" maxLength:"10"`
	}
	number := func(v string) (int, error) {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return 0, ErrNotFound
		}
		return n, nil
	}
	api.Register(a, api.Op{ID: "get-exposure-weights", Method: http.MethodGet, Path: "/api/v1/exposure-weights/{id}", Tag: tag, Permission: authz.AccessRead, Summary: "Show one version of the weights with its preview"},
		func(ctx context.Context, p *authn.Principal, in *versionIn) (*body[Version], error) {
			n, err := number(in.Version)
			if err != nil {
				return nil, err
			}
			return one(s.WeightsVersion(ctx, p, n))
		})
	type draftIn struct{ Body NewWeights }
	api.Register(a, api.Op{ID: "draft-exposure-weights", Method: http.MethodPost, Path: "/api/v1/exposure-weights", Tag: tag, Permission: authz.ExposureWeights, StepUp: true, Status: http.StatusCreated,
		Summary: "Save other weights and preview what they change", Description: "Nothing counts until the version is activated."},
		func(ctx context.Context, p *authn.Principal, in *draftIn) (*body[Version], error) {
			return one(s.Draft(ctx, p, in.Body))
		})
	api.Register(a, api.Op{ID: "activate-exposure-weights", Method: http.MethodPost, Path: "/api/v1/exposure-weights/{id}/activate", Tag: tag, Permission: authz.ExposureWeights, StepUp: true,
		Summary: "Make previewed weights count"},
		func(ctx context.Context, p *authn.Principal, in *versionIn) (*body[Version], error) {
			n, err := number(in.Version)
			if err != nil {
				return nil, err
			}
			return one(s.Activate(ctx, p, n))
		})

	type challengesIn struct {
		api.Limit
		After  string `query:"after" maxLength:"40"`
		State  string `query:"state" enum:"asked,confirmed,refused,ended,expired,"`
		Object string `query:"object" maxLength:"40"`
	}
	api.Register(a, api.Op{ID: "list-exposure-challenges", Method: http.MethodGet, Path: "/api/v1/exposure-challenges", Tag: tag, Permission: authz.AccessRead, Scoped: true, Summary: "List challenges of factors"},
		func(ctx context.Context, p *authn.Principal, in *challengesIn) (*body[api.Page[Challenge]], error) {
			object, err := opt("obj", in.Object)
			if err != nil {
				return nil, err
			}
			after, err := opt("xch", in.After)
			if err != nil {
				return nil, err
			}
			list, err := s.Challenges(ctx, p, in.State, object, after, in.Limit.Limit+1)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Challenge]]{api.PageOf(list, in.Limit.Limit, func(x Challenge) string { return x.ID })}, nil
		})
	type askIn struct {
		api.PathID
		Body AskChallenge
	}
	api.Register(a, api.Op{ID: "challenge-exposure-factor", Method: http.MethodPost, Path: "/api/v1/exposure/{id}/challenges", Tag: tag, Permission: authz.ExposureChallenge, Scoped: true, Status: http.StatusCreated,
		Summary: "Say that one factor of one object should not count"},
		func(ctx context.Context, p *authn.Principal, in *askIn) (*body[Challenge], error) {
			id, err := ids.Parse("obj", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Ask(ctx, p, id, in.Body))
		})
	type decideIn struct {
		api.PathID
		Body struct {
			Confirm bool   `json:"confirm"`
			Note    string `json:"note" maxLength:"2000"`
		}
	}
	api.Register(a, api.Op{ID: "decide-exposure-challenge", Method: http.MethodPost, Path: "/api/v1/exposure-challenges/{id}/decision", Tag: tag, Permission: authz.ExposureConfirm, Scoped: true, StepUp: true,
		Summary: "Confirm or refuse a challenge of somebody else"},
		func(ctx context.Context, p *authn.Principal, in *decideIn) (*body[Challenge], error) {
			id, err := ids.Parse("xch", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Decide(ctx, p, id, in.Body.Confirm, in.Body.Note))
		})
	api.Register(a, api.Op{ID: "end-exposure-challenge", Method: http.MethodPost, Path: "/api/v1/exposure-challenges/{id}/end", Tag: tag, Permission: authz.AccessRead, Scoped: true, Summary: "Take a challenge back"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Challenge], error) {
			id, err := ids.Parse("xch", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.End(ctx, p, id))
		})

	type casesIn struct{ Body ToCases }
	type openedCases struct {
		Items []OpenedCase `json:"items"`
	}
	api.Register(a, api.Op{ID: "open-exposure-cases", Method: http.MethodPost, Path: "/api/v1/exposure-cases", Tag: tag, Permission: authz.CasesWork, Scoped: true, Status: http.StatusCreated,
		Summary: "Open cases for objects of the list"},
		func(ctx context.Context, p *authn.Principal, in *casesIn) (*body[openedCases], error) {
			list, err := s.OpenCases(ctx, p, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[openedCases]{openedCases{list}}, nil
		})
	type changeIn struct {
		api.PathID
		Body ToChange
	}
	api.Register(a, api.Op{ID: "propose-exposure-change", Method: http.MethodPost, Path: "/api/v1/exposure/{id}/change", Tag: tag, Permission: authz.ChangesPropose, Scoped: true, Status: http.StatusCreated,
		Summary: "Propose to remove access to an object of the list", Description: "Creates a reviewed change that another person has to approve."},
		func(ctx context.Context, p *authn.Principal, in *changeIn) (*body[changes.Change], error) {
			id, err := ids.Parse("obj", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.ProposeChange(ctx, p, id, in.Body))
		})
}
