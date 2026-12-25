package leaving

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
)

// ErrBusy means that the server already writes as many exports as it may.
var ErrBusy = errors.New("leaving: another export is being written; try again when it is done")

func init() { api.MapError(ErrBusy, http.StatusTooManyRequests, "too_many_exports") }

type body[T any] struct{ Body T }

// writing bounds the exports of a server. Each one holds a connection and a
// snapshot of the database for as long as the reader takes.
var writing = make(chan struct{}, 2)

// Register adds the operations to the API.
func (s *Service) Register(a *api.API) {
	const tag = "Leaving"
	api.Register(a, api.Op{ID: "get-leaving-report", Method: http.MethodGet, Path: "/api/v1/leaving", Tag: tag, Permission: authz.TenantExport,
		Summary:     "Show what datactl leaves behind at other systems and how to remove it",
		Description: "Lists unfinished work, permissions that datactl took away with the statement that brings each back, accounts and helpers at every source with the statements that remove them, applications that go through a gateway, and connections to other systems. datactl does not run any of these statements."},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[Report], error) {
			r, err := s.Report(ctx, p)
			if err != nil {
				return nil, err
			}
			return &body[Report]{*r}, nil
		})
	const export = "download-complete-export"
	api.Register(a, api.Op{ID: export, Method: http.MethodGet, Path: "/api/v1/leaving/export", Tag: tag, Permission: authz.TenantExport, StepUp: true,
		Summary: "Download everything datactl holds for this tenant",
		Description: "Streams a signed ZIP file with every table as JSON Lines, the audit trail and the leaving report, from one moment. Credentials and hashes of tokens stay out, and the file says so. " +
			"It has names and texts in it, so it needs a person who confirms with a second factor. Check and read it with datactl-verify. A download that ends early has no manifest, and the check fails."},
		func(_ context.Context, p *authn.Principal, _ *struct{}) (*huma.StreamResponse, error) {
			select {
			case writing <- struct{}{}:
			default:
				return nil, ErrBusy
			}
			name := "datactl-export-" + s.now().Format("20060102-150405") + ".zip"
			res := a.Stream(export, map[string]string{"Content-Type": "application/zip", "Content-Disposition": `attachment; filename="` + name + `"`, "Cache-Control": "no-store"},
				func(ctx context.Context, w io.Writer) error { return s.Export(ctx, p, w) })
			write := res.Body
			res.Body = func(hc huma.Context) {
				defer func() { <-writing }()
				write(hc)
			}
			return res, nil
		})
}
