// Package authn signs people and services in, keeps sessions, second factors
// and API tokens, and turns a presented credential into a principal.
package authn

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
)

// Token kinds.
const (
	TokenSession = "ses"
	TokenAPI     = "api"
	TokenService = "svc"
	TokenInvite  = "inv"
	TokenClaim   = "clm"
)

// Config sets session limits.
type Config struct {
	Issuer          string        // shown in authenticator apps
	SessionLifetime time.Duration // absolute
	SessionIdle     time.Duration
	StepUpWindow    time.Duration // how long a second factor stays fresh for sensitive actions
}

// DefaultConfig follows common enterprise expectations for a security console.
func DefaultConfig() Config {
	return Config{Issuer: "datactl", SessionLifetime: 12 * time.Hour, SessionIdle: 30 * time.Minute, StepUpWindow: 10 * time.Minute}
}

// Service implements authentication.
type Service struct {
	db   *db.DB
	keys *keys.Manager
	cfg  Config
	now  func() time.Time
	// serviceChanged runs in the transaction that changes a service identity,
	// so that dependent state such as gateway bundles commits with it.
	serviceChanged func(ctx context.Context, tx db.Tx, tenant ids.UUID, kind string) error
	emergency      func(ctx context.Context, tx db.Tx, tenant, admin ids.UUID, subject, text string) error
	ended          []AccessEnded
}

// AccessEnded runs in the transaction that suspends a person or records that
// they left. What acts or speaks for the person ends with it. It returns what it
// ended, for the audit record.
type AccessEnded func(ctx context.Context, tx db.Tx, tenant, user ids.UUID, departed bool) (map[string]any, error)

// OnAccessEnded adds a hook for the end of a person's access.
func (s *Service) OnAccessEnded(fn AccessEnded) { s.ended = append(s.ended, fn) }

// OnServiceChange installs the hook that runs when a service identity is
// suspended, revoked or given a new token.
func (s *Service) OnServiceChange(fn func(ctx context.Context, tx db.Tx, tenant ids.UUID, kind string) error) {
	s.serviceChanged = fn
}

func (s *Service) notifyService(ctx context.Context, tx db.Tx, tenant, id ids.UUID) error {
	if s.serviceChanged == nil {
		return nil
	}
	var kind string
	if err := tx.QueryRow(ctx, "SELECT kind FROM service_identities WHERE id = $1", id.String()).Scan(&kind); err != nil {
		return err
	}
	return s.serviceChanged(ctx, tx, tenant, kind)
}

// New returns a service. A nil clock uses the system clock.
func New(d *db.DB, k *keys.Manager, cfg Config, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{db: d, keys: k, cfg: cfg, now: now}
}

// Errors that callers map to responses. None says whether an account exists.
var (
	ErrCredentials    = errors.New("authn: the email, password or code is not correct")
	ErrLocked         = errors.New("authn: too many failed attempts; try again later")
	ErrUnauthorized   = errors.New("authn: sign in is required")
	ErrMFARequired    = errors.New("authn: a second factor is required")
	ErrMFAEnrollment  = errors.New("authn: a second factor must be set up before continuing")
	ErrStepUp         = errors.New("authn: confirm with your second factor to continue")
	ErrClaim          = errors.New("authn: the setup code is not valid; ask for a new one on the host")
	ErrClaimed        = errors.New("authn: this installation already has an administrator")
	ErrInvite         = errors.New("authn: the invitation is not valid or has expired")
	ErrForbidden      = errors.New("authn: not permitted")
	ErrConflict       = errors.New("authn: conflicts with the current state")
	ErrInvalid        = errors.New("authn: invalid input")
	ErrNotFound       = errors.New("authn: not found")
	ErrLastAdmin      = errors.New("authn: the tenant must keep at least one active administrator")
	ErrOwnPrivileges  = errors.New("authn: you cannot change your own roles")
	ErrPlatformScope  = errors.New("authn: platform roles can be granted only by a platform administrator in the platform tenant")
	ErrTokenLifetime  = errors.New("authn: token lifetime must be between one hour and 366 days")
	ErrTokenAuthority = errors.New("authn: a token cannot have permissions its owner lacks")
)

// Principal is an authenticated caller.
type Principal struct {
	Kind           string // user or service
	Tenant         ids.UUID
	TenantSlug     string
	TenantName     string
	PlatformTenant bool
	ID             ids.UUID
	Name           string
	Email          string
	TimeZone       string
	AwayUntil      *time.Time // when the person is back; only while it lies ahead
	ServiceKind    string     // worker, gateway, agent, application, integration or endpoint
	Site           ids.UUID

	Session     ids.UUID // set for cookie sessions
	CSRF        string   // for a session; what its unsafe requests have to carry
	Token       ids.UUID // set for API tokens
	Method      string
	MFAAt       *time.Time
	MFAEnrolled bool

	Access *authz.Access
}

// Actor returns the audit actor.
func (p *Principal) Actor() audit.Actor {
	if p == nil {
		return audit.Actor{Type: "anonymous", ID: "anonymous"}
	}
	if p.ID.IsNil() {
		return audit.System // work that datactl does for itself
	}
	if p.Kind == "service" {
		return audit.Actor{Type: "service", ID: ids.Format("svc", p.ID)}
	}
	return audit.Actor{Type: "user", ID: ids.Format("usr", p.ID)}
}

// MFAState says what the session still needs.
func (p *Principal) MFAState() string {
	switch {
	case p.Kind != "user" || p.Session.IsNil():
		return "not_applicable"
	case p.MFAAt != nil:
		return "verified"
	case p.MFAEnrolled:
		return "required"
	case p.Access.Privileged():
		return "enrollment_required"
	default:
		return "optional"
	}
}

// Ready reports whether the principal may use the product, or which step is
// missing.
func (p *Principal) Ready() error {
	switch p.MFAState() {
	case "required":
		return ErrMFARequired
	case "enrollment_required":
		return ErrMFAEnrollment
	}
	return nil
}

// Fresh reports whether the second factor was confirmed recently enough for a
// sensitive action. API tokens and services never satisfy step-up.
func (s *Service) Fresh(p *Principal) bool {
	return p.Kind == "user" && !p.Session.IsNil() && p.MFAAt != nil && s.now().Sub(*p.MFAAt) <= s.cfg.StepUpWindow
}

func (s *Service) inTenant(ctx context.Context, tenant ids.UUID, fn func(ctx context.Context, tx db.Tx) error) error {
	return s.db.InTenant(ctx, tenant, fn)
}

func (s *Service) throttleKey(parts ...string) []byte {
	return crypto.HashToken("throttle\x00" + strings.Join(parts, "\x00"))
}

func (s *Service) locked(ctx context.Context, key []byte) error {
	return s.db.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		var until *time.Time
		if err := tx.QueryRow(ctx, "SELECT datactl.throttle_check($1)", key).Scan(&until); err != nil {
			return err
		}
		if until != nil {
			return ErrLocked
		}
		return nil
	})
}

func (s *Service) attempt(ctx context.Context, key []byte, failure bool) error {
	return s.db.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "SELECT datactl.throttle_record($1, $2)", key, failure)
		return err
	})
}

// loadUser fills a principal for a user inside a tenant transaction.
func (s *Service) loadUser(ctx context.Context, tx db.Tx, p *Principal) error {
	var status string
	err := tx.QueryRow(ctx, `
		SELECT t.slug, t.name, t.is_platform, u.display_name, u.email, u.time_zone, u.status, u.away_until,
		       EXISTS (SELECT 1 FROM user_totp m WHERE m.user_id = u.id AND m.confirmed_at IS NOT NULL)
		FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = $1`, p.ID.String()).
		Scan(&p.TenantSlug, &p.TenantName, &p.PlatformTenant, &p.Name, &p.Email, &p.TimeZone, &status, &p.AwayUntil, &p.MFAEnrolled)
	if db.IsNoRows(err) || err == nil && status != "active" {
		return ErrUnauthorized
	}
	if p.AwayUntil != nil && !p.AwayUntil.After(time.Now()) {
		p.AwayUntil = nil
	}
	if err != nil {
		return err
	}
	bindings, err := bindingsFor(ctx, tx, "user", p.ID)
	if err != nil {
		return err
	}
	p.Kind = "user"
	p.Access = authz.Resolve(bindings, p.PlatformTenant, s.now())
	return nil
}

func bindingsFor(ctx context.Context, tx db.Tx, kind string, id ids.UUID) ([]authz.Binding, error) {
	rows, err := tx.Query(ctx, `
		SELECT role, scope_type, scope_id::text, expires_at FROM role_bindings
		WHERE (principal_type = $1 AND principal_id = $2)
		   OR (principal_type = 'group' AND $1 = 'user' AND principal_id IN (SELECT group_id FROM group_members WHERE user_id = $2))
		UNION ALL
		SELECT role, 'tenant', NULL, NULL FROM idp_role_grants WHERE $1 = 'user' AND user_id = $2`,
		kind, id.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []authz.Binding
	for rows.Next() {
		var b authz.Binding
		var scopeID *string
		if err := rows.Scan(&b.Role, &b.Scope.Type, &scopeID, &b.ExpiresAt); err != nil {
			return nil, err
		}
		if scopeID != nil {
			if b.Scope.ID, err = ids.ParseUUID(*scopeID); err != nil {
				return nil, err
			}
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func validName(field, v string) (string, error) {
	const limit = 200
	v = strings.TrimSpace(v)
	if v == "" || len(v) > limit || strings.ContainsAny(v, "\x00\r\n") {
		return "", fmt.Errorf("%w: %s must have between 1 and %d characters on one line", ErrInvalid, field, limit)
	}
	return v, nil
}

func validEmail(v string) (string, error) {
	v = strings.TrimSpace(v)
	local, domain, ok := strings.Cut(v, "@")
	if !ok || local == "" || domain == "" || len(v) > 320 || strings.ContainsAny(v, " \t\r\n<>\"") || strings.Contains(domain, "@") {
		return "", fmt.Errorf("%w: enter a valid email address", ErrInvalid)
	}
	return v, nil
}

// AccessOf returns the present authority of an active user, or ErrUnauthorized
// when the account is no longer active. Work that somebody approved earlier
// asks again before it acts.
func AccessOf(ctx context.Context, tx db.Tx, user ids.UUID, now time.Time) (*authz.Access, error) {
	var status string
	var platform bool
	err := tx.QueryRow(ctx, "SELECT u.status, t.is_platform FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = $1", user.String()).Scan(&status, &platform)
	if db.IsNoRows(err) || err == nil && status != "active" {
		return nil, ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	bindings, err := bindingsFor(ctx, tx, "user", user)
	if err != nil {
		return nil, err
	}
	return authz.Resolve(bindings, platform, now), nil
}
