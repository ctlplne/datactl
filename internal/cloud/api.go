package cloud

import (
	"context"
	"net/http"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/ids"
)

func init() {
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrTooMany, http.StatusUnprocessableEntity, "too_many_stores")
}

const tag = "Cloud accounts"

type body[T any] struct{ Body T }

func sourceID(v string) (ids.UUID, error) {
	if v == "" {
		return ids.Nil, nil
	}
	return ids.Parse("src", v)
}

// Register adds the operations on the stores of cloud accounts.
func (s *Service) Register(a *api.API) {
	type listIn struct {
		api.Limit
		After    string `query:"after" maxLength:"80"`
		Source   string `query:"source" maxLength:"40" doc:"One cloud account source"`
		Coverage string `query:"coverage" enum:"covered,partly,not_covered,"`
		Fact     string `query:"fact" enum:"public,public_unknown,shared_outside,unencrypted,no_backup,unused,unread,unknown,"`
		Type     string `query:"type" maxLength:"60"`
		Query    string `query:"q" maxLength:"200"`
	}
	api.Register(a, api.Op{ID: "list-cloud-stores", Method: http.MethodGet, Path: "/api/v1/cloud/stores", Tag: tag, Permission: authz.SourcesRead, Scoped: true,
		Summary: "List the data stores found in cloud accounts, with their coverage", Description: "The stores that matter most come first. A store that no source reads carries a proposal; nothing is added until you create the source."},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*body[api.Page[Store]], error) {
			source, err := sourceID(in.Source)
			if err != nil {
				return nil, err
			}
			items, next, err := s.Stores(ctx, p, Filter{Source: source, Coverage: in.Coverage, Fact: in.Fact, Type: in.Type, After: in.After, Query: in.Query, Limit: in.Limit.Limit})
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Store]]{api.Page[Store]{Items: items, Next: next}}, nil
		})
	type sumIn struct {
		Source string `query:"source" maxLength:"40"`
	}
	api.Register(a, api.Op{ID: "get-cloud-summary", Method: http.MethodGet, Path: "/api/v1/cloud/summary", Tag: tag, Permission: authz.SourcesRead, Scoped: true,
		Summary: "Count the stores of cloud accounts and name what could not be looked at"},
		func(ctx context.Context, p *authn.Principal, in *sumIn) (*body[Summary], error) {
			source, err := sourceID(in.Source)
			if err != nil {
				return nil, err
			}
			out, err := s.Summarise(ctx, p, source)
			if err != nil {
				return nil, err
			}
			return &body[Summary]{*out}, nil
		})
	type changesIn struct {
		Source string    `query:"source" maxLength:"40"`
		Since  time.Time `query:"since" doc:"Empty compares with the listing before the latest one"`
	}
	api.Register(a, api.Op{ID: "list-cloud-changes", Method: http.MethodGet, Path: "/api/v1/cloud/changes", Tag: tag, Permission: authz.SourcesRead, Scoped: true,
		Summary: "Show new, vanished and newly public stores since the last look"},
		func(ctx context.Context, p *authn.Principal, in *changesIn) (*body[Changes], error) {
			source, err := sourceID(in.Source)
			if err != nil {
				return nil, err
			}
			out, err := s.Since(ctx, p, source, in.Since)
			if err != nil {
				return nil, err
			}
			return &body[Changes]{*out}, nil
		})
}
