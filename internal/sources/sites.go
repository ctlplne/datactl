package sources

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

func (s *Service) registerSites(a *api.API) {
	api.Register(a, api.Op{ID: "list-sites", Method: http.MethodGet, Path: "/api/v1/sites", Tag: tag, SignedIn: true, Summary: "List sites"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Site]], error) {
			var out []Site
			err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
				rows, err := tx.Query(ctx, "SELECT id::text, name, region, detail, created_at FROM sites ORDER BY name LIMIT 1000")
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					var x Site
					var id string
					if err := rows.Scan(&id, &x.Name, &x.Region, &x.Detail, &x.CreatedAt); err != nil {
						return err
					}
					u, err := ids.ParseUUID(id)
					if err != nil {
						return err
					}
					x.ID = ids.Format("sit", u)
					out = append(out, x)
				}
				return rows.Err()
			})
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Site]]{api.PageOf(out, 1000, func(Site) string { return "" })}, nil
		})
	type in struct {
		Body struct {
			Name   string `json:"name" minLength:"1" maxLength:"120"`
			Region string `json:"region" maxLength:"60"`
			Detail string `json:"detail" enum:"full,opaque_names,summary_only" default:"full"`
		}
	}
	api.Register(a, api.Op{ID: "create-site", Method: http.MethodPost, Path: "/api/v1/sites", Tag: tag, Permission: authz.SettingsManage, Status: http.StatusCreated, Summary: "Add a site"},
		func(ctx context.Context, p *authn.Principal, in *in) (*body[Site], error) {
			id := ids.New()
			out := Site{ID: ids.Format("sit", id), Name: strings.TrimSpace(in.Body.Name), Region: in.Body.Region, Detail: in.Body.Detail}
			err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
				if err := tx.QueryRow(ctx, "INSERT INTO sites (tenant_id, id, name, region, detail) VALUES ($1,$2,$3,$4,$5) RETURNING created_at",
					p.Tenant.String(), id.String(), out.Name, out.Region, out.Detail).Scan(&out.CreatedAt); err != nil {
					if _, dup := db.IsUnique(err); dup {
						return fmt.Errorf("%w: a site named %q already exists", ErrConflict, out.Name)
					}
					return err
				}
				return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "site.create", Outcome: audit.Success, Target: audit.Target{Type: "site", ID: out.ID}, Detail: map[string]any{"region": out.Region, "detail": out.Detail}})
			})
			if err != nil {
				return nil, err
			}
			return &body[Site]{out}, nil
		})
}
