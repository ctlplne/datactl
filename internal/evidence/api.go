package evidence

import (
	"context"
	"net/http"
	"strconv"

	"github.com/danielgtaylor/huma/v2"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/ids"
)

func init() {
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrState, http.StatusConflict, "wrong_state")
	api.MapError(ErrBusy, http.StatusTooManyRequests, "too_many_exports")
	api.MapError(ErrNames, http.StatusForbidden, "names_not_permitted")
	SetRequestID(api.RequestID)
}

type body[T any] struct{ Body T }

// Register adds the evidence operations to the API.
func (s *Service) Register(a *api.API) {
	const tag = "Evidence"
	type requestIn struct{ Body RequestIn }
	api.Register(a, api.Op{ID: "request-evidence-export", Method: http.MethodPost, Path: "/api/v1/evidence/exports", Tag: tag, Permission: authz.EvidenceExport, Scoped: true, Status: http.StatusAccepted,
		Summary: "Ask for an evidence bundle",
		Description: "Builds a signed ZIP in the background from a time range or from a set of changes. People appear only as opaque references unless include_names is set. " +
			"Asking twice gives two bundles. What the requester may not see is left out and declared in the bundle. Check the bundle offline with datactl-verify and the public key from /api/v1/audit/keys."},
		func(ctx context.Context, p *authn.Principal, in *requestIn) (*body[Export], error) {
			e, err := s.Request(ctx, p, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Export]{*e}, nil
		})
	type listIn struct {
		api.Limit
		After string `query:"after" maxLength:"40"`
	}
	api.Register(a, api.Op{ID: "list-evidence-exports", Method: http.MethodGet, Path: "/api/v1/evidence/exports", Tag: tag, Permission: authz.EvidenceExport, Scoped: true,
		Summary: "List evidence bundles, newest first", Description: "A person with a tenant-wide permission sees every bundle; with a scoped permission, only the ones they asked for."},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*body[api.Page[Export]], error) {
			var after ids.UUID
			if in.After != "" {
				var err error
				if after, err = ids.Parse("evd", in.After); err != nil {
					return nil, err
				}
			}
			list, err := s.List(ctx, p, after, in.Limit.Limit+1)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Export]]{api.PageOf(list, in.Limit.Limit, func(e Export) string { return e.ID })}, nil
		})
	api.Register(a, api.Op{ID: "get-evidence-export", Method: http.MethodGet, Path: "/api/v1/evidence/exports/{id}", Tag: tag, Permission: authz.EvidenceExport, Scoped: true,
		Summary: "Show a bundle with its files and declared gaps"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Export], error) {
			id, err := ids.Parse("evd", in.ID)
			if err != nil {
				return nil, err
			}
			e, err := s.Get(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[Export]{*e}, nil
		})
	api.Register(a, api.Op{ID: "download-evidence-export", Method: http.MethodGet, Path: "/api/v1/evidence/exports/{id}/download", Tag: tag, Permission: authz.EvidenceExport, Scoped: true,
		Summary: "Download a built bundle", Description: "Streams the ZIP file. The download is recorded in the audit log. The X-Evidence-Digest header holds the SHA-256 of the file, to detect a cut transfer."},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*huma.StreamResponse, error) {
			id, err := ids.Parse("evd", in.ID)
			if err != nil {
				return nil, err
			}
			d, err := s.Open(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &huma.StreamResponse{Body: func(hc huma.Context) {
				hc.SetHeader("Content-Type", "application/zip")
				hc.SetHeader("Content-Disposition", `attachment; filename="`+ids.Format("evd", id)+`.zip"`)
				hc.SetHeader("Content-Length", strconv.FormatInt(d.Size, 10))
				hc.SetHeader("X-Evidence-Digest", d.Digest)
				hc.SetHeader("Cache-Control", "no-store")
				hc.SetStatus(http.StatusOK)
				_ = s.Stream(hc.Context(), d, hc.BodyWriter())
			}}, nil
		})
}
