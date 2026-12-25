package ai

import (
	"context"
	"net/http"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/ids"
)

type body[T any] struct{ Body T }

func optional(prefix, v string) (ids.UUID, error) {
	if v == "" {
		return ids.Nil, nil
	}
	return ids.Parse(prefix, v)
}

func wrap[T any](v *T, err error) (*body[T], error) {
	if err != nil {
		return nil, err
	}
	return &body[T]{*v}, nil
}

// Register adds the AI inventory to the API.
func (s *Service) Register(a *api.API) {
	const tag = "AI inventory"
	const base = "/api/v1/ai"

	type listIn struct {
		api.Limit
		After  string `query:"after" maxLength:"40"`
		Kind   string `query:"kind" enum:"application,assistant,agent,model,model_runtime,model_gateway,mcp_server,mcp_tool,mcp_resource,mcp_prompt,vector_store,retrieval_index,knowledge_source,training_dataset,evaluation_dataset,framework,model_file,"`
		Status string `query:"status" enum:"discovered,under_review,approved,restricted,prohibited,retired,"`
		Query  string `query:"q" maxLength:"100" doc:"Part of the name"`
		Parent string `query:"parent_id" maxLength:"40"`
	}
	api.Register(a, api.Op{ID: "list-ai-assets", Method: http.MethodGet, Path: base + "/assets", Tag: tag, Permission: authz.AIRead, Summary: "List AI systems"},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*body[api.Page[Asset]], error) {
			f := Filter{Kind: in.Kind, Status: in.Status, Query: in.Query, Limit: in.Limit.Limit + 1}
			var err error
			if f.After, err = optional("ais", in.After); err != nil {
				return nil, err
			}
			if f.Parent, err = optional("ais", in.Parent); err != nil {
				return nil, err
			}
			list, err := s.List(ctx, p, f)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Asset]]{api.PageOf(list, in.Limit.Limit, func(x Asset) string { return x.ID })}, nil
		})
	api.Register(a, api.Op{ID: "get-ai-asset", Method: http.MethodGet, Path: base + "/assets/{id}", Tag: tag, Permission: authz.AIRead, Summary: "Show one AI system with its facts and links"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Detail], error) {
			id, err := resolveID(in.ID)
			if err != nil {
				return nil, err
			}
			return wrap(s.Get(ctx, p, id))
		})
	type declareIn struct{ Body Entry }
	api.Register(a, api.Op{ID: "register-ai-asset", Method: http.MethodPost, Path: base + "/assets", Tag: tag, Permission: authz.AIManage, Status: http.StatusCreated, Summary: "Declare an AI system"},
		func(ctx context.Context, p *authn.Principal, in *declareIn) (*body[Detail], error) {
			return wrap(s.Declare(ctx, p, in.Body))
		})
	type editIn struct {
		api.PathID
		Body Edit
	}
	api.Register(a, api.Op{ID: "update-ai-asset", Method: http.MethodPut, Path: base + "/assets/{id}", Tag: tag, Permission: authz.AIManage, Summary: "Change what is declared about an AI system"},
		func(ctx context.Context, p *authn.Principal, in *editIn) (*body[Detail], error) {
			id, err := resolveID(in.ID)
			if err != nil {
				return nil, err
			}
			return wrap(s.Update(ctx, p, id, in.Body))
		})
	type statusIn struct {
		api.PathID
		Body Decision
	}
	api.Register(a, api.Op{ID: "set-ai-asset-status", Method: http.MethodPost, Path: base + "/assets/{id}/status", Tag: tag, Permission: authz.AIManage, StepUp: true, Summary: "Record the review of an AI system",
		Description: "Approving, restricting, prohibiting and retiring also need ai.approve."},
		func(ctx context.Context, p *authn.Principal, in *statusIn) (*body[Detail], error) {
			id, err := resolveID(in.ID)
			if err != nil {
				return nil, err
			}
			return wrap(s.SetStatus(ctx, p, id, in.Body))
		})
	// An approver does not need the right to edit entries.
	api.Register(a, api.Op{ID: "approve-ai-asset", Method: http.MethodPost, Path: base + "/assets/{id}/approval", Tag: tag, Permission: authz.AIApprove, StepUp: true, Summary: "Approve, restrict, prohibit or retire an AI system"},
		func(ctx context.Context, p *authn.Principal, in *statusIn) (*body[Detail], error) {
			id, err := resolveID(in.ID)
			if err != nil {
				return nil, err
			}
			return wrap(s.SetStatus(ctx, p, id, in.Body))
		})
	type mergeIn struct {
		api.PathID
		Body struct {
			Into string `json:"into_id" maxLength:"40" doc:"The entry that stays"`
		}
	}
	api.Register(a, api.Op{ID: "merge-ai-assets", Method: http.MethodPost, Path: base + "/assets/{id}/merge", Tag: tag, Permission: authz.AIManage, StepUp: true, Summary: "Say that two entries are one"},
		func(ctx context.Context, p *authn.Principal, in *mergeIn) (*body[Detail], error) {
			from, err := resolveID(in.ID)
			if err != nil {
				return nil, err
			}
			into, err := resolveID(in.Body.Into)
			if err != nil {
				return nil, err
			}
			return wrap(s.Merge(ctx, p, from, into))
		})
	type distinctIn struct {
		api.PathID
		Body struct {
			Other string `json:"other_id" maxLength:"40"`
		}
	}
	api.Register(a, api.Op{ID: "keep-ai-assets-apart", Method: http.MethodPost, Path: base + "/assets/{id}/distinct", Tag: tag, Permission: authz.AIManage, Summary: "Say that two entries are not one"},
		func(ctx context.Context, p *authn.Principal, in *distinctIn) (*struct{}, error) {
			x, err := resolveID(in.ID)
			if err != nil {
				return nil, err
			}
			y, err := resolveID(in.Body.Other)
			if err != nil {
				return nil, err
			}
			return nil, s.Distinct(ctx, p, x, y)
		})
	type reachIn struct {
		api.PathID
		Overshared bool `query:"overshared" doc:"Only data that everybody or anybody can read too"`
	}
	api.Register(a, api.Op{ID: "get-ai-asset-reach", Method: http.MethodGet, Path: base + "/assets/{id}/reach", Tag: tag, Permission: authz.AIRead, Summary: "Show what an AI system can reach",
		Description: "Also needs access.read on the sources concerned. What cannot be known is listed."},
		func(ctx context.Context, p *authn.Principal, in *reachIn) (*body[Reach], error) {
			id, err := resolveID(in.ID)
			if err != nil {
				return nil, err
			}
			return wrap(s.Reach(ctx, p, id, in.Overshared))
		})
	api.Register(a, api.Op{ID: "get-ai-reconciliation", Method: http.MethodGet, Path: base + "/reconciliation", Tag: tag, Permission: authz.AIRead, Summary: "Compare what runs with what was approved"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[Reconciliation], error) {
			return wrap(s.Reconcile(ctx, p))
		})

	type reviewsIn struct {
		api.Limit
		After string `query:"after" maxLength:"40"`
		State string `query:"state" enum:"open,accepted,rejected,superseded,"`
		Asset string `query:"asset_id" maxLength:"40"`
	}
	api.Register(a, api.Op{ID: "list-ai-reviews", Method: http.MethodGet, Path: base + "/reviews", Tag: tag, Permission: authz.AIRead, Summary: "List changes of AI systems"},
		func(ctx context.Context, p *authn.Principal, in *reviewsIn) (*body[api.Page[Review]], error) {
			f := ReviewFilter{State: in.State, Limit: in.Limit.Limit + 1}
			var err error
			if f.After, err = optional("air", in.After); err != nil {
				return nil, err
			}
			if f.Asset, err = optional("ais", in.Asset); err != nil {
				return nil, err
			}
			list, err := s.Reviews(ctx, p, f)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Review]]{api.PageOf(list, in.Limit.Limit, func(x Review) string { return x.ID })}, nil
		})
	type decideIn struct {
		api.PathID
		Body struct {
			Accept bool   `json:"accept"`
			Note   string `json:"note" maxLength:"2000"`
		}
	}
	api.Register(a, api.Op{ID: "decide-ai-review", Method: http.MethodPost, Path: base + "/reviews/{id}/decision", Tag: tag, Permission: authz.AIApprove, StepUp: true, Summary: "Accept or reject a change"},
		func(ctx context.Context, p *authn.Principal, in *decideIn) (*body[Review], error) {
			id, err := ids.Parse("air", in.ID)
			if err != nil {
				return nil, err
			}
			return wrap(s.Decide(ctx, p, id, in.Body.Accept, in.Body.Note))
		})

	type importIn struct{ Body ImportRequest }
	api.Register(a, api.Op{ID: "import-ai-assets", Method: http.MethodPost, Path: base + "/import", Tag: tag, Permission: authz.AIManage, MaxBody: 3 << 20, Summary: "Preview or import a registry of AI systems"},
		func(ctx context.Context, p *authn.Principal, in *importIn) (*body[ImportResult], error) {
			return wrap(s.Import(ctx, p, in.Body))
		})

	type sourcesIn struct {
		api.Limit
		After string `query:"after" maxLength:"40"`
	}
	api.Register(a, api.Op{ID: "list-ai-discovery-sources", Method: http.MethodGet, Path: base + "/discovery", Tag: tag, Permission: authz.AIRead, Summary: "List where discovery looks and how that went"},
		func(ctx context.Context, p *authn.Principal, in *sourcesIn) (*body[api.Page[DiscoverySource]], error) {
			after, err := optional("aid", in.After)
			if err != nil {
				return nil, err
			}
			list, err := s.Sources(ctx, p, after, in.Limit.Limit+1)
			if err != nil {
				return nil, err
			}
			// Who may not configure discovery does not need to know which
			// secret it uses.
			if !p.Access.Can(authz.AIDiscover) {
				for i := range list {
					list[i].Credential = ""
				}
			}
			return &body[api.Page[DiscoverySource]]{api.PageOf(list, in.Limit.Limit, func(x DiscoverySource) string { return x.ID })}, nil
		})
	type createIn struct{ Body SourceInput }
	api.Register(a, api.Op{ID: "create-ai-discovery-source", Method: http.MethodPost, Path: base + "/discovery", Tag: tag, Permission: authz.AIDiscover, StepUp: true, Status: http.StatusCreated, Summary: "Name a place for discovery to read"},
		func(ctx context.Context, p *authn.Principal, in *createIn) (*body[DiscoverySource], error) {
			return wrap(s.SaveSource(ctx, p, ids.Nil, in.Body))
		})
	type replaceIn struct {
		api.PathID
		Body SourceInput
	}
	api.Register(a, api.Op{ID: "update-ai-discovery-source", Method: http.MethodPut, Path: base + "/discovery/{id}", Tag: tag, Permission: authz.AIDiscover, StepUp: true, Summary: "Change a discovery source"},
		func(ctx context.Context, p *authn.Principal, in *replaceIn) (*body[DiscoverySource], error) {
			id, err := ids.Parse("aid", in.ID)
			if err != nil {
				return nil, err
			}
			return wrap(s.SaveSource(ctx, p, id, in.Body))
		})
	api.Register(a, api.Op{ID: "delete-ai-discovery-source", Method: http.MethodDelete, Path: base + "/discovery/{id}", Tag: tag, Permission: authz.AIDiscover, Summary: "Stop looking at a place"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*struct{}, error) {
			id, err := ids.Parse("aid", in.ID)
			if err != nil {
				return nil, err
			}
			return nil, s.DeleteSource(ctx, p, id)
		})
	api.Register(a, api.Op{ID: "run-ai-discovery-source", Method: http.MethodPost, Path: base + "/discovery/{id}/run", Tag: tag, Permission: authz.AIDiscover, Status: http.StatusAccepted, Summary: "Look now"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*struct{}, error) {
			id, err := ids.Parse("aid", in.ID)
			if err != nil {
				return nil, err
			}
			return nil, s.Start(ctx, p, id)
		})
}
