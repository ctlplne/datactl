package sources

import (
	"context"
	"net/http"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

func init() {
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrVersion, http.StatusConflict, "version_conflict")
	api.MapError(ErrBusy, http.StatusConflict, "scan_running")
	api.MapError(ErrCredential, http.StatusConflict, "credential_required")
	api.MapError(ErrConflict, http.StatusConflict, "conflict")
}

const tag = "Sources"

type body[T any] struct{ Body T }

// Register adds the source operations to the API.
func (s *Service) Register(a *api.API) {
	api.Register(a, api.Op{ID: "list-connectors", Method: http.MethodGet, Path: "/api/v1/connectors", Tag: tag, Permission: authz.SourcesRead, Scoped: true,
		Summary: "List connectors with settings, least privileges and supported operations"},
		func(context.Context, *authn.Principal, *struct{}) (*body[api.Page[connector.Descriptor]], error) {
			return &body[api.Page[connector.Descriptor]]{api.PageOf(connector.Descriptors(), 1000, func(connector.Descriptor) string { return "" })}, nil
		})
	type listIn struct {
		api.Limit
		After  string `query:"after" maxLength:"40"`
		Query  string `query:"q" maxLength:"200"`
		Kind   string `query:"kind" maxLength:"60"`
		Status string `query:"status" enum:"draft,active,paused,retired,"`
	}
	api.Register(a, api.Op{ID: "list-sources", Method: http.MethodGet, Path: "/api/v1/sources", Tag: tag, Permission: authz.SourcesRead, Scoped: true,
		Summary: "List sources with coverage", Description: "Retired sources appear only when asked for by status."},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*body[api.Page[Source]], error) {
			f := ListFilter{Query: in.Query, Kind: in.Kind, Status: in.Status, Limit: in.Limit.Limit + 1}
			var err error
			if in.After != "" {
				if f.After, err = ids.Parse("src", in.After); err != nil {
					return nil, err
				}
			}
			list, err := s.List(ctx, p, f)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Source]]{api.PageOf(list, in.Limit.Limit, func(x Source) string { return x.ID })}, nil
		})
	type createIn struct{ Body Input }
	api.Register(a, api.Op{ID: "create-source", Method: http.MethodPost, Path: "/api/v1/sources", Tag: tag, Permission: authz.SourcesManage, Scoped: true, Status: http.StatusCreated,
		Summary: "Add a source as a draft", Description: "Secrets may be plain values, which are sealed, or references such as env:DATACTL_SECRET_NAME or file:/path, which stay on the worker host."},
		func(ctx context.Context, p *authn.Principal, in *createIn) (*body[Source], error) {
			src, err := s.Create(ctx, p, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Source]{*src}, nil
		})
	withID := func(id string) (ids.UUID, error) { return ids.Parse("src", id) }
	api.Register(a, api.Op{ID: "get-source", Method: http.MethodGet, Path: "/api/v1/sources/{id}", Tag: tag, Permission: authz.SourcesRead, Scoped: true, Summary: "Show one source with coverage"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Source], error) {
			id, err := withID(in.ID)
			if err != nil {
				return nil, err
			}
			src, err := s.Get(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[Source]{*src}, nil
		})
	type updateIn struct {
		api.PathID
		Body Input
	}
	api.Register(a, api.Op{ID: "update-source", Method: http.MethodPut, Path: "/api/v1/sources/{id}", Tag: tag, Permission: authz.SourcesManage, Scoped: true,
		Summary: "Replace the configuration of a source", Description: "Send the version you read. Secrets you do not mention stay as they are; an empty value removes one."},
		func(ctx context.Context, p *authn.Principal, in *updateIn) (*body[Source], error) {
			id, err := withID(in.ID)
			if err != nil {
				return nil, err
			}
			src, err := s.Update(ctx, p, id, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Source]{*src}, nil
		})
	type statusIn struct {
		api.PathID
		Body struct {
			Status string `json:"status" enum:"active,paused,retired"`
			Reason string `json:"reason" minLength:"1" maxLength:"200"`
		}
	}
	api.Register(a, api.Op{ID: "set-source-status", Method: http.MethodPost, Path: "/api/v1/sources/{id}/status", Tag: tag, Permission: authz.SourcesManage, Scoped: true,
		Summary: "Activate, pause or retire a source", Description: "Activation needs a successful check. Retiring removes the stored credential and keeps the history."},
		func(ctx context.Context, p *authn.Principal, in *statusIn) (*body[Source], error) {
			id, err := withID(in.ID)
			if err != nil {
				return nil, err
			}
			src, err := s.SetStatus(ctx, p, id, in.Body.Status, in.Body.Reason)
			if err != nil {
				return nil, err
			}
			return &body[Source]{*src}, nil
		})
	api.Register(a, api.Op{ID: "check-source", Method: http.MethodPost, Path: "/api/v1/sources/{id}/check", Tag: tag, Permission: authz.SourcesManage, Scoped: true,
		Summary: "Test the connection and privileges without changing the source", Description: "Shows the exact read performed, missing and excess privileges, an estimate of the scan and what leaves the source."},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[CheckResult], error) {
			id, err := withID(in.ID)
			if err != nil {
				return nil, err
			}
			r, err := s.Check(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[CheckResult]{*r}, nil
		})
	type removalIn struct {
		api.PathID
		Body struct {
			Reason string `json:"reason" minLength:"10" maxLength:"200" doc:"How you verified that the objects were deleted on purpose"`
		}
	}
	type removed struct {
		Objects int64 `json:"objects"`
	}
	api.Register(a, api.Op{ID: "confirm-removal", Method: http.MethodPost, Path: "/api/v1/sources/{id}/confirm-removal", Tag: tag, Permission: authz.SourcesManage, Scoped: true,
		Summary: "Confirm that many objects were deleted on purpose"},
		func(ctx context.Context, p *authn.Principal, in *removalIn) (*body[removed], error) {
			id, err := withID(in.ID)
			if err != nil {
				return nil, err
			}
			n, err := s.ConfirmRemoval(ctx, p, id, in.Body.Reason)
			if err != nil {
				return nil, err
			}
			return &body[removed]{removed{n}}, nil
		})
	type scansIn struct {
		api.PathID
		api.Limit
		After string `query:"after" maxLength:"40"`
	}
	api.Register(a, api.Op{ID: "list-scans", Method: http.MethodGet, Path: "/api/v1/sources/{id}/scans", Tag: tag, Permission: authz.SourcesRead, Scoped: true, Summary: "List scans of a source"},
		func(ctx context.Context, p *authn.Principal, in *scansIn) (*body[api.Page[Scan]], error) {
			id, err := withID(in.ID)
			if err != nil {
				return nil, err
			}
			var after ids.UUID
			if in.After != "" {
				if after, err = ids.Parse("scn", in.After); err != nil {
					return nil, err
				}
			}
			list, err := s.Scans(ctx, p, id, after, in.Limit.Limit+1)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Scan]]{api.PageOf(list, in.Limit.Limit, func(x Scan) string { return x.ID })}, nil
		})
	type startIn struct {
		api.PathID
		Body struct {
			Kind string `json:"kind" enum:"discovery,content,access,full,changes" doc:"full lists, reads permissions and inspects content; changes does that for what the provider's feed of changes names, and lists everything when there is no feed or its position is lost"`
		}
	}
	api.Register(a, api.Op{ID: "start-scan", Method: http.MethodPost, Path: "/api/v1/sources/{id}/scans", Tag: tag, Permission: authz.SourcesScan, Scoped: true, Status: http.StatusAccepted,
		Summary: "Start a scan", Description: "One scan per source runs at a time. Follow progress with get-scan."},
		func(ctx context.Context, p *authn.Principal, in *startIn) (*body[Scan], error) {
			id, err := withID(in.ID)
			if err != nil {
				return nil, err
			}
			sc, err := s.StartScan(ctx, p, id, in.Body.Kind)
			if err != nil {
				return nil, err
			}
			return &body[Scan]{*sc}, nil
		})
	api.Register(a, api.Op{ID: "get-scan", Method: http.MethodGet, Path: "/api/v1/scans/{id}", Tag: tag, Permission: authz.SourcesRead, Scoped: true, Summary: "Show the progress or result of a scan"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Scan], error) {
			id, err := ids.Parse("scn", in.ID)
			if err != nil {
				return nil, err
			}
			sc, err := s.GetScan(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[Scan]{*sc}, nil
		})
	api.Register(a, api.Op{ID: "cancel-scan", Method: http.MethodPost, Path: "/api/v1/scans/{id}/cancel", Tag: tag, Permission: authz.SourcesScan, Scoped: true, Status: http.StatusNoContent,
		Summary: "Stop a queued or running scan", Description: "Results already stored stay. Objects that were not reached keep their earlier state."},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*struct{}, error) {
			id, err := ids.Parse("scn", in.ID)
			if err != nil {
				return nil, err
			}
			return nil, s.CancelScan(ctx, p, id)
		})
	s.registerSites(a)
}

// Site groups sources, workers and gateways of one location.
type Site struct {
	Revision  string     `json:"revision" doc:"Configuration revision for if_revision. Worker status and source counts do not affect it."`
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Region    string     `json:"region"`
	ReadBy    string     `json:"read_by" enum:"server,workers" doc:"Who reads the sources of the site"`
	Detail    string     `json:"detail" enum:"full,opaque_names" doc:"What workers tell about names of objects, fields and accounts"`
	Sources   int64      `json:"sources"`
	Workers   int64      `json:"workers" doc:"Workers that are connected now"`
	HeardAt   *time.Time `json:"heard_at,omitempty" doc:"Last sign of a worker"`
	CreatedAt time.Time  `json:"created_at"`
}
