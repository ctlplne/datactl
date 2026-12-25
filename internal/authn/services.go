package authn

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// ServiceKinds lists the kinds of non-human identities datactl enrols itself.
var ServiceKinds = []string{"worker", "gateway", "agent", "application", "integration", "endpoint"}

// ServiceIdentity is an enrolled worker, gateway, agent or application.
type ServiceIdentity struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind"`
	Name       string            `json:"name"`
	Status     string            `json:"status"`
	SiteID     string            `json:"site_id,omitempty"`
	OwnerID    string            `json:"owner_id,omitempty"`
	Attributes map[string]string `json:"attributes"`
	CreatedAt  time.Time         `json:"created_at"`
	ExpiresAt  *time.Time        `json:"expires_at,omitempty"`
	LastSeenAt *time.Time        `json:"last_seen_at,omitempty"`
}

// ServiceInput creates a service identity.
type ServiceInput struct {
	Kind       string
	Name       string
	Site       ids.UUID
	Owner      ids.UUID
	Attributes map[string]string
	ExpiresAt  *time.Time
}

// CreateService enrols a service and returns its token once.
func (s *Service) CreateService(ctx context.Context, p *Principal, in ServiceInput) (*ServiceIdentity, string, error) {
	if !slices.Contains(ServiceKinds, in.Kind) {
		return nil, "", fmt.Errorf("%w: kind %q", ErrInvalid, in.Kind)
	}
	name, err := validName("name", in.Name)
	if err != nil {
		return nil, "", err
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(s.now()) {
		return nil, "", fmt.Errorf("%w: the end time is in the past", ErrInvalid)
	}
	attrs, err := json.Marshal(in.Attributes)
	if err != nil {
		return nil, "", err
	}
	if in.Attributes == nil {
		attrs = []byte("{}")
	}
	token := crypto.NewToken(TokenService)
	id := ids.New()
	var out *ServiceIdentity
	err = s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if !in.Site.IsNil() {
			if err := scopeExists(ctx, tx, "site", in.Site); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO service_identities (tenant_id, id, kind, name, site_id, owner_user_id, token_hash, attributes, created_by, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, p.Tenant.String(), id.String(), in.Kind, name, nilText(in.Site), nilText(in.Owner), crypto.HashToken(token), attrs, p.ID.String(), in.ExpiresAt); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: a %s named %q already exists", ErrConflict, in.Kind, name)
			}
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "service.create", Outcome: audit.Success,
			Target: audit.Target{Type: "service", ID: ids.Format("svc", id)}, Detail: map[string]any{"kind": in.Kind, "name": name}}); err != nil {
			return err
		}
		list, err := listServices(ctx, tx, "", id.String())
		if err == nil && len(list) == 1 {
			out = &list[0]
		}
		return err
	})
	if err != nil {
		return nil, "", err
	}
	return out, token, nil
}

// Services lists enrolled services of one kind or all.
func (s *Service) Services(ctx context.Context, p *Principal, kind string) ([]ServiceIdentity, error) {
	var out []ServiceIdentity
	err := s.db.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = listServices(ctx, tx, kind, "")
		return err
	})
	return out, err
}

func listServices(ctx context.Context, tx db.Tx, kind, one string) ([]ServiceIdentity, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, kind, name, status, COALESCE(site_id::text,''), COALESCE(owner_user_id::text,''), attributes, created_at, expires_at, last_seen_at
		FROM service_identities WHERE ($1 = '' OR kind = $1) AND ($2 = '' OR id::text = $2) ORDER BY kind, name LIMIT 1000`, kind, one)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ServiceIdentity{}
	for rows.Next() {
		var v ServiceIdentity
		var id, site, owner string
		if err := rows.Scan(&id, &v.Kind, &v.Name, &v.Status, &site, &owner, &v.Attributes, &v.CreatedAt, &v.ExpiresAt, &v.LastSeenAt); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		v.ID = ids.Format("svc", u)
		if site != "" {
			if u, err = ids.ParseUUID(site); err != nil {
				return nil, err
			}
			v.SiteID = ids.Format("sit", u)
		}
		if owner != "" {
			if u, err = ids.ParseUUID(owner); err != nil {
				return nil, err
			}
			v.OwnerID = ids.Format("usr", u)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// SetServiceStatus suspends, reactivates or revokes a service. A revoked
// service never comes back; enrol a new one.
func (s *Service) SetServiceStatus(ctx context.Context, p *Principal, id ids.UUID, status, reason string) error {
	if !slices.Contains([]string{"active", "suspended", "revoked"}, status) {
		return fmt.Errorf("%w: status %q", ErrInvalid, status)
	}
	return s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE service_identities SET status = $1, revoked_at = CASE WHEN $1 = 'revoked' THEN $2::timestamptz END,
			token_hash = CASE WHEN $1 = 'revoked' THEN NULL ELSE token_hash END WHERE id = $3 AND status <> 'revoked'`, status, s.now(), id.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "service.status", Outcome: audit.Success,
			Target: audit.Target{Type: "service", ID: ids.Format("svc", id)}, Reason: clip(reason, 200), Detail: map[string]any{"to": status}}); err != nil {
			return err
		}
		return s.notifyService(ctx, tx, p.Tenant, id)
	})
}

// RotateServiceToken replaces the token. The old one stops at once.
func (s *Service) RotateServiceToken(ctx context.Context, p *Principal, id ids.UUID) (string, error) {
	token := crypto.NewToken(TokenService)
	err := s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE service_identities SET token_hash = $1 WHERE id = $2 AND status = 'active'", crypto.HashToken(token), id.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "service.rotate", Outcome: audit.Success, Target: audit.Target{Type: "service", ID: ids.Format("svc", id)}}); err != nil {
			return err
		}
		return s.notifyService(ctx, tx, p.Tenant, id)
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (s *Service) service(ctx context.Context, token string) (*Principal, error) {
	tenant, id, err := s.find(ctx, "find_service", token)
	if err != nil {
		return nil, err
	}
	p := &Principal{Kind: "service", Tenant: tenant, ID: id, Method: "service_token"}
	err = s.inTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var site *string
		var seen *time.Time
		if err := tx.QueryRow(ctx, `SELECT s.kind, s.name, s.site_id::text, s.last_seen_at, t.slug, t.name, t.is_platform FROM service_identities s JOIN tenants t ON t.id = s.tenant_id
			WHERE s.id = $1 AND s.status = 'active'`, id.String()).Scan(&p.ServiceKind, &p.Name, &site, &seen, &p.TenantSlug, &p.TenantName, &p.PlatformTenant); err != nil {
			if db.IsNoRows(err) {
				return ErrUnauthorized
			}
			return err
		}
		if site != nil {
			if p.Site, err = ids.ParseUUID(*site); err != nil {
				return err
			}
		}
		bindings, err := bindingsFor(ctx, tx, "service", id)
		if err != nil {
			return err
		}
		p.Access = authz.Resolve(bindings, false, s.now())
		if seen == nil || s.now().Sub(*seen) > 30*time.Second {
			_, err = tx.Exec(ctx, "UPDATE service_identities SET last_seen_at = $1 WHERE id = $2", s.now(), id.String())
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return p, nil
}
