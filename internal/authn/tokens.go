package authn

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// APIToken is a personal access token for automation.
type APIToken struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Permissions []authz.Permission `json:"permissions"`
	CreatedAt   time.Time          `json:"created_at"`
	ExpiresAt   time.Time          `json:"expires_at"`
	LastUsedAt  *time.Time         `json:"last_used_at,omitempty"`
}

// CreateAPIToken returns the token value once. Its access is the intersection
// of its list and the owner's current access at every use.
func (s *Service) CreateAPIToken(ctx context.Context, p *Principal, name string, permissions []authz.Permission, lifetime time.Duration) (*APIToken, string, error) {
	if p.Kind != "user" || p.Session.IsNil() {
		return nil, "", fmt.Errorf("%w: create tokens from a signed-in session", ErrForbidden)
	}
	name, err := validName("token name", name, 200)
	if err != nil {
		return nil, "", err
	}
	if lifetime < time.Hour || lifetime > 366*24*time.Hour {
		return nil, "", ErrTokenLifetime
	}
	if len(permissions) == 0 {
		return nil, "", fmt.Errorf("%w: choose at least one permission", ErrInvalid)
	}
	for _, perm := range permissions {
		if !p.Access.CanSomewhere(perm) {
			return nil, "", fmt.Errorf("%w: %s", ErrTokenAuthority, perm)
		}
	}
	slices.Sort(permissions)
	permissions = slices.Compact(permissions)
	token := crypto.NewToken(TokenAPI)
	id := ids.New()
	t := &APIToken{ID: ids.Format("tok", id), Name: name, Permissions: permissions, CreatedAt: s.now(), ExpiresAt: s.now().Add(lifetime)}
	texts := make([]string, len(permissions))
	for i, x := range permissions {
		texts[i] = string(x)
	}
	err = s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO api_tokens (tenant_id, id, name, token_hash, user_id, permissions, created_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
			p.Tenant.String(), id.String(), name, crypto.HashToken(token), p.ID.String(), texts, t.CreatedAt, t.ExpiresAt); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "token.create", Outcome: audit.Success,
			Target: audit.Target{Type: "api_token", ID: t.ID}, Detail: map[string]any{"permissions": texts, "expires_at": t.ExpiresAt.UTC().Format(time.RFC3339)}})
	})
	if err != nil {
		return nil, "", err
	}
	return t, token, nil
}

// APITokens lists the caller's own tokens.
func (s *Service) APITokens(ctx context.Context, p *Principal) ([]APIToken, error) {
	out := []APIToken{}
	err := s.db.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id::text, name, permissions, created_at, expires_at, last_used_at FROM api_tokens WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 200", p.ID.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t APIToken
			var id string
			var perms []string
			if err := rows.Scan(&id, &t.Name, &perms, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt); err != nil {
				return err
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			t.ID = ids.Format("tok", u)
			for _, x := range perms {
				t.Permissions = append(t.Permissions, authz.Permission(x))
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// RevokeAPIToken ends one of the caller's tokens.
func (s *Service) RevokeAPIToken(ctx context.Context, p *Principal, id ids.UUID) error {
	return s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE api_tokens SET revoked_at = $1 WHERE id = $2 AND user_id = $3 AND revoked_at IS NULL", s.now(), id.String(), p.ID.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "token.revoke", Outcome: audit.Success, Target: audit.Target{Type: "api_token", ID: ids.Format("tok", id)}})
	})
}

func (s *Service) apiToken(ctx context.Context, token string) (*Principal, error) {
	tenant, id, err := s.find(ctx, "find_api_token", token)
	if err != nil {
		return nil, err
	}
	p := &Principal{Tenant: tenant, Token: id, Method: "api_token"}
	err = s.inTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var user string
		var perms []string
		var used *time.Time
		if err := tx.QueryRow(ctx, "SELECT user_id::text, permissions, last_used_at FROM api_tokens WHERE id = $1 AND revoked_at IS NULL", id.String()).Scan(&user, &perms, &used); err != nil {
			if db.IsNoRows(err) {
				return ErrUnauthorized
			}
			return err
		}
		var err error
		if p.ID, err = ids.ParseUUID(user); err != nil {
			return err
		}
		if err := s.loadUser(ctx, tx, p); err != nil {
			return err
		}
		allowed := make([]authz.Permission, len(perms))
		for i, x := range perms {
			allowed[i] = authz.Permission(x)
		}
		p.Access = p.Access.Restrict(allowed)
		if used == nil || s.now().Sub(*used) > time.Minute {
			_, err = tx.Exec(ctx, "UPDATE api_tokens SET last_used_at = $1 WHERE id = $2", s.now(), id.String())
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return p, nil
}
