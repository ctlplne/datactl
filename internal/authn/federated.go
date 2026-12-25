package authn

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// ErrSingleSignOn means the person must sign in through their identity
// provider; the password of this account is not accepted here.
var ErrSingleSignOn = fmt.Errorf("authn: sign in through your identity provider")

// Federation is what a session that came from an identity provider carries.
type Federation struct {
	Provider ids.UUID   // the provider; also the method of the session
	Kind     string     // oidc or saml
	Session  string     // the provider's own session identifier, for back-channel logout
	MFAAt    *time.Time // set only when the provider proved a second factor in a way that the tenant trusts
}

// StartFederatedSession signs a person in whose identity the provider has
// vouched for. The caller has already matched the person to an account and
// checked that the account is active.
func (s *Service) StartFederatedSession(ctx context.Context, tx db.Tx, tenant, user ids.UUID, f Federation, remote, agent string) (*SignedIn, error) {
	out, err := s.startSession(ctx, tx, tenant, user, "sso:"+f.Kind, remote, agent)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, "UPDATE sessions SET provider_id = $1, idp_sid = NULLIF($2,''), mfa_at = $3 WHERE id = $4", f.Provider.String(), f.Session, f.MFAAt, out.Principal.Session.String()); err != nil {
		return nil, err
	}
	out.Principal.MFAAt = f.MFAAt
	return out, nil
}

// OnEmergencySignIn installs the hook that tells every administrator when an
// emergency account signed in with a password.
func (s *Service) OnEmergencySignIn(fn func(ctx context.Context, tx db.Tx, tenant, admin ids.UUID, subject, text string) error) {
	s.emergency = fn
}

// enforcedFor reports whether password sign-in is switched off for an account
// because an active provider that enforces sign-in covers its address, and
// whether the account is an emergency account.
func enforcedFor(ctx context.Context, tx db.Tx, user ids.UUID) (enforced, emergency bool, err error) {
	err = tx.QueryRow(ctx, `
		SELECT u.emergency_access,
		       EXISTS (SELECT 1 FROM identity_domains d JOIN identity_providers p ON p.tenant_id = d.tenant_id AND p.id = d.provider_id
		               WHERE d.tenant_id = u.tenant_id AND p.status = 'active' AND p.enforce
		                 AND d.domain = lower(split_part(u.email, '@', 2)))
		FROM users u WHERE u.id = $1`, user.String()).Scan(&emergency, &enforced)
	return enforced, emergency, err
}

// announceEmergency records that an emergency account was used and tells every
// administrator. It runs in the transaction of the sign-in.
func (s *Service) announceEmergency(ctx context.Context, tx db.Tx, tenant, user ids.UUID, email string) error {
	if err := audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.Actor{Type: "user", ID: ids.Format("usr", user)}, Action: "session.emergency_access", Outcome: audit.Success,
		Target: audit.Target{Type: "user", ID: ids.Format("usr", user)}, Reason: "provider_enforced"}); err != nil {
		return err
	}
	if s.emergency == nil {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT u.id::text FROM users u
		WHERE u.status = 'active' AND u.id <> $1 AND EXISTS (SELECT 1 FROM role_bindings b WHERE b.principal_type = 'user' AND b.principal_id = u.id AND b.role = 'tenant_admin'
		   AND (b.expires_at IS NULL OR b.expires_at > now())) LIMIT 50`, user.String())
	if err != nil {
		return err
	}
	var admins []ids.UUID
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			rows.Close()
			return err
		}
		u, err := ids.ParseUUID(t)
		if err != nil {
			rows.Close()
			return err
		}
		admins = append(admins, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, a := range admins {
		if err := s.emergency(ctx, tx, tenant, a, "An emergency account signed in with a password",
			"The account "+email+" signed in with a password while single sign-on is enforced. If this was not planned, end its sessions and review the audit log."); err != nil {
			return err
		}
	}
	return nil
}

// SetEmergencyAccess names or releases an emergency account. Only an account
// that has a password and a second factor can be named, and a tenant has at
// most five.
func (s *Service) SetEmergencyAccess(ctx context.Context, p *Principal, user ids.UUID, on bool) (*User, error) {
	var out *User
	err := s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := s.getUser(ctx, tx, user); err != nil {
			return err
		}
		if !on {
			if last, err := lastWayBack(ctx, tx, user); err != nil {
				return err
			} else if last {
				return fmt.Errorf("%w: a provider that enforces single sign-on is active, and this is the last administrator who can still sign in with a password", ErrLastAdmin)
			}
		}
		if on {
			var admin bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM role_bindings b WHERE b.principal_type = 'user' AND b.principal_id = $1 AND b.role = 'tenant_admin' AND b.scope_type = 'tenant'
				AND (b.expires_at IS NULL OR b.expires_at > now()))`, user.String()).Scan(&admin); err != nil {
				return err
			}
			if !admin {
				return fmt.Errorf("%w: an emergency account has to be a tenant administrator, because it is the way back when the provider is down", ErrConflict)
			}
			var hasPassword, factor bool
			var n int
			if err := tx.QueryRow(ctx, `SELECT u.password_hash IS NOT NULL AND u.status = 'active', EXISTS (SELECT 1 FROM user_totp m WHERE m.user_id = u.id AND m.confirmed_at IS NOT NULL),
				(SELECT count(*) FROM users WHERE emergency_access AND id <> u.id) FROM users u WHERE u.id = $1`, user.String()).Scan(&hasPassword, &factor, &n); err != nil {
				return err
			}
			switch {
			case !hasPassword:
				return fmt.Errorf("%w: an emergency account needs an active account with a password", ErrConflict)
			case !factor:
				return fmt.Errorf("%w: an emergency account needs an authenticator, because the password alone must not open it", ErrConflict)
			case n >= 5:
				return fmt.Errorf("%w: a tenant may name at most five emergency accounts", ErrConflict)
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE users SET emergency_access = $1, updated_at = $2 WHERE id = $3", on, s.now(), user.String()); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "user.emergency_access", Outcome: audit.Success,
			Target: audit.Target{Type: "user", ID: ids.Format("usr", user)}, Detail: map[string]any{"enabled": on}}); err != nil {
			return err
		}
		var err error
		out, err = s.getUser(ctx, tx, user)
		return err
	})
	return out, err
}

// EndAccess ends the access of a person at once: sessions, tokens and, for
// departure, roles and groups, and it starts the departure path for what the
// person owns. It returns facts for the audit record.
func (s *Service) EndAccess(ctx context.Context, tx db.Tx, tenant, user ids.UUID, status string) (map[string]any, error) {
	detail := map[string]any{}
	if status == "active" {
		return detail, nil
	}
	n, err := revokeSessions(ctx, tx, user, ids.Nil, ids.Nil, "account_"+status, s.now())
	if err != nil {
		return nil, err
	}
	tag, err := tx.Exec(ctx, "UPDATE api_tokens SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL", s.now(), user.String())
	if err != nil {
		return nil, err
	}
	detail["sessions_ended"], detail["tokens_revoked"] = n, tag.RowsAffected()
	if status != "departed" {
		return detail, nil
	}
	tag, err = tx.Exec(ctx, "DELETE FROM role_bindings WHERE principal_type = 'user' AND principal_id = $1", user.String())
	if err != nil {
		return nil, err
	}
	detail["roles_removed"] = tag.RowsAffected()
	for _, q := range []string{"DELETE FROM group_members WHERE user_id = $1", "DELETE FROM idp_role_grants WHERE user_id = $1", "DELETE FROM scim_group_members WHERE user_id = $1", "DELETE FROM identity_link_offers WHERE user_id = $1"} {
		if _, err := tx.Exec(ctx, q, user.String()); err != nil {
			return nil, err
		}
	}
	// Work owned by the person is reported for reassignment by the ownership
	// module, which listens to this event.
	if _, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, id, topic, subject, payload) VALUES ($1,$2,'user.departed',$3,'{}')`,
		tenant.String(), ids.New().String(), ids.Format("usr", user)); err != nil {
		return nil, err
	}
	return detail, nil
}

// RequireAdministrator refuses a change that would leave no active
// administrator, counting roles from groups too.
func (s *Service) RequireAdministrator(ctx context.Context, tx db.Tx) error {
	return s.requireAdmin(ctx, tx)
}

// Now is the service clock.
func (s *Service) Now() time.Time { return s.now() }

// RevokeProviderSessions ends the sessions that came from a provider, for one
// person when user is not nil.
func (s *Service) RevokeProviderSessions(ctx context.Context, tx db.Tx, provider, user ids.UUID, idpSession, reason string) (int64, error) {
	tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = $1, revoke_reason = $2 WHERE provider_id = $3 AND revoked_at IS NULL
		AND ($4::uuid IS NULL OR user_id = $4) AND ($5 = '' OR idp_sid = $5)`, s.now(), reason, provider.String(), nilText(user), idpSession)
	return tag.RowsAffected(), err
}

// Throttle counts a failure against a key such as a source address and reports
// whether the key is locked.
func (s *Service) Throttle(ctx context.Context, failure bool, parts ...string) error {
	key := s.throttleKey(parts...)
	if err := s.locked(ctx, key); err != nil {
		return err
	}
	if failure {
		return s.attempt(ctx, key, true)
	}
	return nil
}

// NormalizeEmail lower-cases an address for comparison.
func NormalizeEmail(v string) string { return strings.ToLower(strings.TrimSpace(v)) }

// EmailDomain returns the domain part of an address.
func EmailDomain(v string) string {
	_, d, _ := strings.Cut(NormalizeEmail(v), "@")
	return d
}

// lastWayBack reports whether closing the emergency standing of a person, or the
// person, would leave an active provider that enforces single sign-on with no
// administrator who can still sign in with a password and an authenticator.
func lastWayBack(ctx context.Context, tx db.Tx, user ids.UUID) (bool, error) {
	var last bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM identity_providers WHERE status = 'active' AND enforce)
		AND EXISTS (SELECT 1 FROM users WHERE id = $1 AND emergency_access)
		AND NOT EXISTS (SELECT 1 FROM users u WHERE u.emergency_access AND u.status = 'active' AND u.id <> $1 AND u.password_hash IS NOT NULL
			AND EXISTS (SELECT 1 FROM role_bindings b WHERE b.principal_type = 'user' AND b.principal_id = u.id AND b.role = 'tenant_admin' AND b.scope_type = 'tenant' AND (b.expires_at IS NULL OR b.expires_at > now())))`,
		user.String()).Scan(&last)
	return last, err
}
