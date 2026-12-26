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
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

const siteColumns = `s.id::text, s.name, s.region, s.read_by, s.detail, s.created_at, (SELECT count(*) FROM sources x WHERE x.site_id = s.id AND x.status <> 'retired'),
	(SELECT count(*) FROM workers w WHERE w.site_id = s.id AND w.stopped_at IS NULL AND w.seen_at > clock_timestamp() - interval '45 seconds'), (SELECT max(w.seen_at) FROM workers w WHERE w.site_id = s.id)`

// Only administrator-controlled fields belong in the revision. These
// PostgreSQL text values cannot contain the zero-byte separator.
func siteRevision(id, name, region, reader, detail string) string {
	return crypto.Digest([]byte(strings.Join([]string{"site/v1", id, name, region, reader, detail}, "\x00")))
}

func scanSite(row interface{ Scan(...any) error }) (Site, error) {
	var x Site
	var id string
	if err := row.Scan(&id, &x.Name, &x.Region, &x.ReadBy, &x.Detail, &x.CreatedAt, &x.Sources, &x.Workers, &x.HeardAt); err != nil {
		return x, err
	}
	u, err := ids.ParseUUID(id)
	x.ID = ids.Format("sit", u)
	x.Revision = siteRevision(id, x.Name, x.Region, x.ReadBy, x.Detail)
	return x, err
}

// SiteInput describes a site.
type SiteInput struct {
	IfRevision *string `json:"if_revision,omitempty" minLength:"1" maxLength:"100" doc:"On update, require the configuration revision returned for the current site. A stale update returns 409 conflict."`
	Name       string  `json:"name" minLength:"1" maxLength:"120"`
	Region     string  `json:"region" maxLength:"60"`
	ReadBy     string  `json:"read_by,omitempty" enum:"server,workers" default:"server" doc:"Who reads the sources of the site: the server itself, or workers that run at the site and connect to the server"`
	Detail     string  `json:"detail,omitempty" enum:"full,opaque_names" default:"full" doc:"What workers tell about names of objects, columns and people: opaque_names seals them with a key that only the site has"`
}

func (in *SiteInput) check() error {
	in.Name, in.Region = strings.TrimSpace(in.Name), strings.TrimSpace(in.Region)
	if in.ReadBy == "" {
		in.ReadBy = "server"
	}
	if in.Detail == "" {
		in.Detail = "full"
	}
	if in.Name == "" {
		return fmt.Errorf("%w: a site needs a name", ErrInvalid)
	}
	if in.ReadBy == "server" && in.Detail != "full" {
		return fmt.Errorf("%w: names can only stay at a site that workers read; the server sees the names of what it reads itself", ErrInvalid)
	}
	return nil
}

func (s *Service) registerSites(a *api.API) {
	api.Register(a, api.Op{ID: "list-sites", Method: http.MethodGet, Path: "/api/v1/sites", Tag: tag, SignedIn: true, Summary: "List sites"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Site]], error) {
			var out []Site
			err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
				out = nil
				rows, err := tx.Query(ctx, "SELECT "+siteColumns+" FROM sites s ORDER BY s.name LIMIT 1000")
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					x, err := scanSite(rows)
					if err != nil {
						return err
					}
					out = append(out, x)
				}
				return rows.Err()
			})
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Site]]{api.PageOf(out, 1000, func(Site) string { return "" })}, nil
		})
	api.Register(a, api.Op{ID: "create-site", Method: http.MethodPost, Path: "/api/v1/sites", Tag: tag, Permission: authz.SettingsManage, Status: http.StatusCreated, Summary: "Add a site"},
		func(ctx context.Context, p *authn.Principal, in *struct{ Body SiteInput }) (*body[Site], error) {
			x, err := s.saveSite(ctx, p, ids.New(), in.Body, true)
			if err != nil {
				return nil, err
			}
			return &body[Site]{*x}, nil
		})
	type updateIn struct {
		api.PathID
		Body SiteInput
	}
	api.Register(a, api.Op{ID: "update-site", Method: http.MethodPut, Path: "/api/v1/sites/{id}", Tag: tag, Permission: authz.SettingsManage, StepUp: true, Summary: "Change a site and who reads its sources",
		Description: "When workers begin to read a site, the server stops connecting to its sources at once. Credentials that are kept in datactl then travel to these workers when they are needed."},
		func(ctx context.Context, p *authn.Principal, in *updateIn) (*body[Site], error) {
			id, err := ids.Parse("sit", in.ID)
			if err != nil {
				return nil, err
			}
			x, err := s.saveSite(ctx, p, id, in.Body, false)
			if err != nil {
				return nil, err
			}
			return &body[Site]{*x}, nil
		})
}

func (s *Service) saveSite(ctx context.Context, p *authn.Principal, id ids.UUID, in SiteInput, create bool) (*Site, error) {
	if err := in.check(); err != nil {
		return nil, err
	}
	var out Site
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		action := "site.create"
		detail := map[string]any{"region": in.Region, "read_by": in.ReadBy, "detail": in.Detail}
		if create {
			if in.IfRevision != nil {
				return fmt.Errorf("%w: if_revision only applies to updates", ErrInvalid)
			}
			if _, err := tx.Exec(ctx, "INSERT INTO sites (tenant_id, id, name, region, read_by, detail) VALUES ($1,$2,$3,$4,$5,$6)",
				p.Tenant.String(), id.String(), in.Name, in.Region, in.ReadBy, in.Detail); err != nil {
				return s.siteError(err, in.Name)
			}
		} else {
			action = "site.update"
			var name, region, readBy, names string
			if err := tx.QueryRow(ctx, "SELECT name, region, read_by, detail FROM sites WHERE id = $1 FOR UPDATE", id.String()).Scan(&name, &region, &readBy, &names); err != nil {
				if db.IsNoRows(err) {
					return ErrNotFound
				}
				return err
			}
			if in.IfRevision != nil && *in.IfRevision != siteRevision(id.String(), name, region, readBy, names) {
				return fmt.Errorf("%w: the site changed, reload it before saving", ErrConflict)
			}
			// The same object would come back under another name, and everything
			// that is known about it would look deleted.
			if names != in.Detail {
				var n int
				if err := tx.QueryRow(ctx, "SELECT count(*) FROM sources WHERE site_id = $1 AND discovered_at IS NOT NULL AND status <> 'retired'", id.String()).Scan(&n); err != nil {
					return err
				}
				if n > 0 {
					return fmt.Errorf("%w: sources of this site were listed already, %d in all, and would come back as different objects; make a new site for them", ErrConflict, n)
				}
			}
			if _, err := tx.Exec(ctx, "UPDATE sites SET name = $2, region = $3, read_by = $4, detail = $5 WHERE id = $1", id.String(), in.Name, in.Region, in.ReadBy, in.Detail); err != nil {
				return s.siteError(err, in.Name)
			}
			detail["was_read_by"] = readBy
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: action, Outcome: audit.Success, Target: audit.Target{Type: "site", ID: ids.Format("sit", id)}, Detail: detail}); err != nil {
			return err
		}
		var err error
		out, err = scanSite(tx.QueryRow(ctx, "SELECT "+siteColumns+" FROM sites s WHERE s.id = $1", id.String()))
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Service) siteError(err error, name string) error {
	if _, dup := db.IsUnique(err); dup {
		return fmt.Errorf("%w: a site named %q already exists", ErrConflict, name)
	}
	return err
}
