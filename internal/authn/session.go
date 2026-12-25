package authn

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
)

// Installation describes whether the first administrator exists.
type Installation struct {
	InstanceID   string     `json:"instance_id"`
	Claimed      bool       `json:"claimed"`
	ClaimOpen    bool       `json:"claim_open"`
	Held         bool       `json:"held" doc:"It was restored from a backup, and only platform administrators can work until one of them releases it"`
	RestoredFrom *time.Time `json:"restored_from,omitempty" doc:"The backup knows nothing after this moment"`
}

// Installation reads the state.
func (s *Service) Installation(ctx context.Context) (Installation, error) {
	var in Installation
	err := s.db.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, "SELECT instance_id::text, claimed, claim_open, held, restored_from FROM datactl.installation_state()").Scan(&id, &in.Claimed, &in.ClaimOpen, &in.Held, &in.RestoredFrom); err != nil {
			return err
		}
		if !in.Held {
			in.RestoredFrom = nil
		}
		u, err := ids.ParseUUID(id)
		in.InstanceID = ids.Format("ins", u)
		return err
	})
	return in, err
}

// OpenClaim creates a new one-time setup code valid for a day. Only a process
// on the host can call it, which ties the first administrator to host access.
func (s *Service) OpenClaim(ctx context.Context) (string, error) {
	code := crypto.NewToken(TokenClaim)
	var ok bool
	err := s.db.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT datactl.installation_open_claim($1, $2)", crypto.HashToken(code), s.now().Add(24*time.Hour)).Scan(&ok)
	})
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrClaimed
	}
	return code, nil
}

// ClaimInput creates the first tenant and administrator.
type ClaimInput struct {
	Code       string
	Company    string
	Slug       string
	Name       string
	Email      string
	Password   string
	RemoteAddr string
	UserAgent  string
}

// SignedIn is a new session. Token goes into the cookie and is not stored.
type SignedIn struct {
	Token     string
	ExpiresAt time.Time
	Principal *Principal
}

// Claim finishes the installation.
func (s *Service) Claim(ctx context.Context, in ClaimInput) (*SignedIn, error) {
	company, err := validName("company name", in.Company)
	if err != nil {
		return nil, err
	}
	name, err := validName("your name", in.Name)
	if err != nil {
		return nil, err
	}
	email, err := validEmail(in.Email)
	if err != nil {
		return nil, err
	}
	if err := crypto.PasswordPolicy(in.Password, email); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if in.Slug == "" {
		in.Slug = Slugify(company)
	}
	if !crypto.ValidToken(TokenClaim, in.Code) {
		return nil, ErrClaim
	}
	hash, err := crypto.HashPassword(ctx, in.Password)
	if err != nil {
		return nil, err
	}
	tenant, user := ids.New(), ids.New()
	var ok bool
	err = s.db.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT datactl.installation_claim($1,$2,$3,$4)", crypto.HashToken(in.Code), tenant.String(), in.Slug, company).Scan(&ok)
	})
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrClaim
	}
	var out *SignedIn
	err = s.inTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO users (tenant_id, id, email, display_name, password_hash, password_changed_at) VALUES ($1,$2,$3,$4,$5,now())`,
			tenant.String(), user.String(), email, name, hash); err != nil {
			return err
		}
		for _, role := range []string{"platform_admin", "tenant_admin"} {
			if _, err := tx.Exec(ctx, `INSERT INTO role_bindings (tenant_id, id, principal_type, principal_id, role, granted_by, reason) VALUES ($1,$2,'user',$3,$4,$3,'first administrator')`,
				tenant.String(), ids.New().String(), user.String(), role); err != nil {
				return err
			}
		}
		if err := audit.Append(ctx, tx, tenant,
			audit.Event{Actor: audit.Actor{Type: "user", ID: ids.Format("usr", user)}, Action: "installation.claim", Outcome: audit.Success,
				Target: audit.Target{Type: "tenant", ID: ids.Format("ten", tenant)}},
			audit.Event{Actor: audit.Actor{Type: "user", ID: ids.Format("usr", user)}, Action: "role.grant", Outcome: audit.Success,
				Target: audit.Target{Type: "user", ID: ids.Format("usr", user)}, Detail: map[string]any{"roles": []string{"platform_admin", "tenant_admin"}}}); err != nil {
			return err
		}
		out, err = s.startSession(ctx, tx, tenant, user, "password", in.RemoteAddr, in.UserAgent)
		return err
	})
	return out, err
}

// SignInInput is a password sign-in.
type SignInInput struct {
	Email      string
	Password   string
	Tenant     string // slug, only needed when the same person has several accounts
	RemoteAddr string
	UserAgent  string
}

// TenantChoice lets a person with accounts in several tenants pick one.
type TenantChoice struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// ChooseTenant is returned as an error when the credentials are right in more
// than one tenant.
type ChooseTenant struct{ Tenants []TenantChoice }

func (c *ChooseTenant) Error() string { return "authn: choose which tenant to sign in to" }

// SignIn checks a password. All failures look the same to the caller and take
// similar time.
func (s *Service) SignIn(ctx context.Context, in SignInInput) (*SignedIn, error) {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	accountKey := s.throttleKey("password", email)
	sourceKey := s.throttleKey("source", hostOnly(in.RemoteAddr))
	for _, k := range [][]byte{accountKey, sourceKey} {
		if err := s.locked(ctx, k); err != nil {
			return nil, err
		}
	}
	type candidate struct {
		tenant, user ids.UUID
		choice       TenantChoice
	}
	var candidates []candidate
	err := s.db.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT tenant_id::text, tenant_slug, tenant_name, user_id::text FROM datactl.find_sign_in($1, $2)", email, strings.TrimSpace(in.Tenant))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c candidate
			var t, u string
			if err := rows.Scan(&t, &c.choice.Slug, &c.choice.Name, &u); err != nil {
				return err
			}
			if c.tenant, err = ids.ParseUUID(t); err != nil {
				return err
			}
			if c.user, err = ids.ParseUUID(u); err != nil {
				return err
			}
			candidates = append(candidates, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	var matched []candidate
	for _, c := range candidates {
		var stored *string
		err := s.db.ReadTenant(ctx, c.tenant, func(ctx context.Context, tx db.Tx) error {
			return tx.QueryRow(ctx, "SELECT password_hash FROM users WHERE id = $1", c.user.String()).Scan(&stored)
		})
		if err != nil {
			return nil, err
		}
		if stored == nil {
			continue
		}
		ok, upgrade, err := crypto.VerifyPassword(ctx, in.Password, *stored)
		if err != nil {
			return nil, err
		}
		if ok {
			matched = append(matched, c)
			if upgrade {
				if h, err := crypto.HashPassword(ctx, in.Password); err == nil {
					_ = s.inTenant(ctx, c.tenant, func(ctx context.Context, tx db.Tx) error {
						_, err := tx.Exec(ctx, "UPDATE users SET password_hash = $1 WHERE id = $2 AND password_hash = $3", h, c.user.String(), *stored)
						return err
					})
				}
			}
		}
	}
	if len(candidates) == 0 {
		if err := crypto.VerifyAbsentPassword(ctx, in.Password); err != nil {
			return nil, err
		}
	}
	if len(matched) == 0 {
		if err := errors.Join(s.attempt(ctx, accountKey, true), s.attempt(ctx, sourceKey, true)); err != nil {
			return nil, err
		}
		for _, c := range candidates {
			if err := s.auditEvent(ctx, c.tenant, audit.Event{Actor: audit.Actor{Type: "user", ID: ids.Format("usr", c.user)}, Action: "session.create",
				Outcome: audit.Denied, Reason: "wrong_password"}); err != nil {
				return nil, err
			}
		}
		return nil, ErrCredentials
	}
	if len(matched) > 1 {
		c := &ChooseTenant{}
		for _, m := range matched {
			c.Tenants = append(c.Tenants, m.choice)
		}
		return nil, c
	}
	if err := s.attempt(ctx, accountKey, false); err != nil {
		return nil, err
	}
	var out *SignedIn
	err = s.inTenant(ctx, matched[0].tenant, func(ctx context.Context, tx db.Tx) error {
		enforced, emergency, err := enforcedFor(ctx, tx, matched[0].user)
		if err != nil {
			return err
		}
		if enforced && !emergency {
			return ErrSingleSignOn
		}
		if out, err = s.startSession(ctx, tx, matched[0].tenant, matched[0].user, "password", in.RemoteAddr, in.UserAgent); err != nil {
			return err
		}
		if enforced {
			return s.announceEmergency(ctx, tx, matched[0].tenant, matched[0].user, out.Principal.Email)
		}
		return nil
	})
	return out, err
}

func (s *Service) auditEvent(ctx context.Context, tenant ids.UUID, e audit.Event) error {
	return s.inTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error { return audit.Append(ctx, tx, tenant, e) })
}

// startSession creates a session after a successful first factor.
func (s *Service) startSession(ctx context.Context, tx db.Tx, tenant, user ids.UUID, method, remote, agent string) (*SignedIn, error) {
	p := &Principal{Tenant: tenant, ID: user, Session: ids.New(), Method: method}
	if err := s.loadUser(ctx, tx, p); err != nil {
		return nil, err
	}
	token := crypto.NewToken(TokenSession)
	now := s.now()
	expires := now.Add(s.cfg.SessionLifetime)
	p.CSRF = csrfOf(token)
	if _, err := tx.Exec(ctx, `INSERT INTO sessions (tenant_id, id, user_id, token_hash, method, created_at, last_seen_at, expires_at, idle_until, ip, user_agent)
		VALUES ($1,$2,$3,$4,$5,$6,$6,$7,$8,$9,$10)`, tenant.String(), p.Session.String(), user.String(), crypto.HashToken(token), method,
		now, expires, now.Add(s.cfg.SessionIdle), clip(hostOnly(remote), 100), clip(agent, 300)); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, "UPDATE users SET last_sign_in_at = $1 WHERE id = $2", now, user.String()); err != nil {
		return nil, err
	}
	if err := audit.Append(ctx, tx, tenant, audit.Event{Actor: p.Actor(), Action: "session.create", Outcome: audit.Success,
		Target: audit.Target{Type: "session", ID: ids.Format("ses", p.Session)}, Detail: map[string]any{"method": method, "second_factor": p.MFAState()}}); err != nil {
		return nil, err
	}
	return &SignedIn{Token: token, ExpiresAt: expires, Principal: p}, nil
}

// Authenticate resolves a bearer or cookie token.
func (s *Service) Authenticate(ctx context.Context, token string) (*Principal, error) {
	switch {
	case crypto.ValidToken(TokenSession, token):
		return s.session(ctx, token)
	case crypto.ValidToken(TokenAPI, token):
		return s.apiToken(ctx, token)
	case crypto.ValidToken(TokenService, token):
		return s.service(ctx, token)
	}
	return nil, ErrUnauthorized
}

func (s *Service) find(ctx context.Context, fn, token string) (tenant, id ids.UUID, err error) {
	var t, i string
	err = s.db.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT * FROM datactl."+fn+"($1)", crypto.HashToken(token)).Scan(&t, &i)
	})
	if db.IsNoRows(err) {
		return tenant, id, ErrUnauthorized
	}
	if err != nil {
		return tenant, id, err
	}
	if tenant, err = ids.ParseUUID(t); err != nil {
		return tenant, id, err
	}
	id, err = ids.ParseUUID(i)
	return tenant, id, err
}

func (s *Service) session(ctx context.Context, token string) (*Principal, error) {
	tenant, sid, err := s.find(ctx, "find_session", token)
	if err != nil {
		return nil, err
	}
	p := &Principal{Tenant: tenant, Session: sid, CSRF: csrfOf(token)}
	err = s.inTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var user string
		var idle, seen time.Time
		err := tx.QueryRow(ctx, "SELECT user_id::text, method, mfa_at, idle_until, last_seen_at FROM sessions WHERE id = $1 AND revoked_at IS NULL", sid.String()).
			Scan(&user, &p.Method, &p.MFAAt, &idle, &seen)
		if db.IsNoRows(err) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		now := s.now()
		if !idle.After(now) {
			return errIdle
		}
		if p.ID, err = ids.ParseUUID(user); err != nil {
			return err
		}
		if now.Sub(seen) > time.Minute {
			if _, err := tx.Exec(ctx, "UPDATE sessions SET last_seen_at = $1, idle_until = $2 WHERE id = $3", now, now.Add(s.cfg.SessionIdle), sid.String()); err != nil {
				return err
			}
		}
		return s.loadUser(ctx, tx, p)
	})
	if errors.Is(err, errIdle) {
		// Recorded separately because returning an error rolls back.
		_ = s.inTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			_, err := tx.Exec(ctx, "UPDATE sessions SET revoked_at = $1, revoke_reason = 'idle' WHERE id = $2 AND revoked_at IS NULL", s.now(), sid.String())
			return err
		})
		return nil, ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

var errIdle = errors.New("authn: session idle")

// csrfOf is the token that a page has to send with unsafe requests. It follows
// from the session token, which a page cannot read, so a page that was loaded
// again can ask for it instead of keeping it where scripts find it later.
func csrfOf(token string) string { return crypto.SubToken(token, "csrf") }

// CheckCSRF compares the header value with the session.
func (p *Principal) CheckCSRF(header string) bool {
	return p.Session.IsNil() || p.CSRF != "" && crypto.EqualHash([]byte(header), []byte(p.CSRF))
}

// VerifyFactor completes or refreshes the second factor with a code from an
// authenticator or a recovery code.
func (s *Service) VerifyFactor(ctx context.Context, p *Principal, code string) error {
	if p.Session.IsNil() {
		return ErrForbidden
	}
	key := s.throttleKey("factor", p.ID.String())
	if err := s.locked(ctx, key); err != nil {
		return err
	}
	var used string
	err := s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		used = ""
		secrets, err := s.keys.Data(ctx, tx, p.Tenant, keys.Secrets)
		if err != nil {
			return err
		}
		var sealed []byte
		var lastStep int64
		err = tx.QueryRow(ctx, "SELECT secret, last_step FROM user_totp WHERE user_id = $1 AND confirmed_at IS NOT NULL FOR UPDATE", p.ID.String()).Scan(&sealed, &lastStep)
		if db.IsNoRows(err) {
			return ErrMFAEnrollment
		}
		if err != nil {
			return err
		}
		secret, err := secrets.Open(sealed, totpBinding(p.Tenant, p.ID))
		if err != nil {
			return err
		}
		if step, ok := crypto.VerifyTOTP(string(secret), code, s.now()); ok && step > lastStep {
			used = "authenticator"
			if _, err := tx.Exec(ctx, "UPDATE user_totp SET last_step = $1 WHERE user_id = $2", step, p.ID.String()); err != nil {
				return err
			}
		} else {
			tag, err := tx.Exec(ctx, "UPDATE recovery_codes SET used_at = $1 WHERE user_id = $2 AND code_hash = $3 AND used_at IS NULL",
				s.now(), p.ID.String(), recoveryHash(p.Tenant, p.ID, code))
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				used = "recovery_code"
			}
		}
		if used == "" {
			return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "session.second_factor", Outcome: audit.Denied, Reason: "wrong_code"})
		}
		now := s.now()
		p.MFAAt = &now
		if _, err := tx.Exec(ctx, "UPDATE sessions SET mfa_at = $1 WHERE id = $2", now, p.Session.String()); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "session.second_factor", Outcome: audit.Success, Detail: map[string]any{"factor": used}})
	})
	if err != nil {
		return err
	}
	if used == "" {
		if err := s.attempt(ctx, key, true); err != nil {
			return err
		}
		return ErrCredentials
	}
	return s.attempt(ctx, key, false)
}

// Enrollment is a pending authenticator.
type Enrollment struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

// StartFactor creates a pending authenticator secret. Replacing a confirmed
// authenticator needs a fresh second factor.
func (s *Service) StartFactor(ctx context.Context, p *Principal) (*Enrollment, error) {
	if p.Session.IsNil() {
		return nil, ErrForbidden
	}
	if p.MFAEnrolled && !s.Fresh(p) {
		return nil, ErrStepUp
	}
	secret := crypto.NewTOTPSecret()
	err := s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		k, err := s.keys.Data(ctx, tx, p.Tenant, keys.Secrets)
		if err != nil {
			return err
		}
		sealed, err := k.Seal([]byte(secret), totpBinding(p.Tenant, p.ID))
		if err != nil {
			return err
		}
		// A pending secret replaces a pending secret. A confirmed one stays
		// active until the new one is confirmed.
		_, err = tx.Exec(ctx, `INSERT INTO user_totp_pending (tenant_id, user_id, secret) VALUES ($1,$2,$3)
			ON CONFLICT (tenant_id, user_id) DO UPDATE SET secret = EXCLUDED.secret, created_at = now()`, p.Tenant.String(), p.ID.String(), sealed)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &Enrollment{Secret: secret, URI: crypto.TOTPURI(s.cfg.Issuer+" "+p.TenantName, p.Email, secret)}, nil
}

// ConfirmFactor activates the pending authenticator and returns new recovery
// codes, which are shown once.
func (s *Service) ConfirmFactor(ctx context.Context, p *Principal, code string) ([]string, error) {
	if p.Session.IsNil() {
		return nil, ErrForbidden
	}
	key := s.throttleKey("factor", p.ID.String())
	if err := s.locked(ctx, key); err != nil {
		return nil, err
	}
	var codes []string
	wrong := false
	err := s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		codes, wrong = nil, false
		k, err := s.keys.Data(ctx, tx, p.Tenant, keys.Secrets)
		if err != nil {
			return err
		}
		var sealed []byte
		err = tx.QueryRow(ctx, "SELECT secret FROM user_totp_pending WHERE user_id = $1 AND created_at > now() - interval '30 minutes' FOR UPDATE", p.ID.String()).Scan(&sealed)
		if db.IsNoRows(err) {
			return fmt.Errorf("%w: start the authenticator setup again", ErrConflict)
		}
		if err != nil {
			return err
		}
		secret, err := k.Open(sealed, totpBinding(p.Tenant, p.ID))
		if err != nil {
			return err
		}
		step, ok := crypto.VerifyTOTP(string(secret), code, s.now())
		if !ok {
			wrong = true
			return nil
		}
		now := s.now()
		if _, err := tx.Exec(ctx, `INSERT INTO user_totp (tenant_id, user_id, secret, confirmed_at, last_step) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (tenant_id, user_id) DO UPDATE SET secret = EXCLUDED.secret, confirmed_at = EXCLUDED.confirmed_at, last_step = EXCLUDED.last_step`,
			p.Tenant.String(), p.ID.String(), sealed, now, step); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM user_totp_pending WHERE user_id = $1", p.ID.String()); err != nil {
			return err
		}
		if codes, err = s.newRecoveryCodes(ctx, tx, p); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE sessions SET mfa_at = $1 WHERE id = $2", now, p.Session.String()); err != nil {
			return err
		}
		p.MFAAt, p.MFAEnrolled = &now, true
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "user.second_factor.enroll", Outcome: audit.Success})
	})
	if err != nil {
		return nil, err
	}
	if wrong {
		if err := s.attempt(ctx, key, true); err != nil {
			return nil, err
		}
		return nil, ErrCredentials
	}
	return codes, s.attempt(ctx, key, false)
}

func (s *Service) newRecoveryCodes(ctx context.Context, tx db.Tx, p *Principal) ([]string, error) {
	if _, err := tx.Exec(ctx, "DELETE FROM recovery_codes WHERE user_id = $1", p.ID.String()); err != nil {
		return nil, err
	}
	var codes []string
	for range 10 {
		c := crypto.RecoveryCode()
		if _, err := tx.Exec(ctx, "INSERT INTO recovery_codes (tenant_id, user_id, code_hash) VALUES ($1,$2,$3)", p.Tenant.String(), p.ID.String(), recoveryHash(p.Tenant, p.ID, c)); err != nil {
			return nil, err
		}
		codes = append(codes, c)
	}
	return codes, nil
}

func totpBinding(tenant, user ids.UUID) string {
	return "totp/" + tenant.String() + "/" + user.String()
}

func recoveryHash(tenant, user ids.UUID, code string) []byte {
	norm := strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(code))
	return crypto.HashToken("recovery\x00" + tenant.String() + "\x00" + user.String() + "\x00" + norm)
}

// Session describes one active session for the profile page.
type Session struct {
	ID         string     `json:"id"`
	Method     string     `json:"method"`
	CreatedAt  time.Time  `json:"created_at"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	MFAAt      *time.Time `json:"second_factor_at,omitempty"`
	Address    string     `json:"address"`
	UserAgent  string     `json:"user_agent"`
	Current    bool       `json:"current"`
}

// Sessions lists active sessions of a user.
func (s *Service) Sessions(ctx context.Context, p *Principal, user ids.UUID) ([]Session, error) {
	var out []Session
	err := s.db.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, method, created_at, last_seen_at, expires_at, mfa_at, COALESCE(ip,''), COALESCE(user_agent,'')
			FROM sessions WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2 AND idle_until > $2 ORDER BY last_seen_at DESC LIMIT 100`, user.String(), s.now())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x Session
			var id string
			if err := rows.Scan(&id, &x.Method, &x.CreatedAt, &x.LastSeenAt, &x.ExpiresAt, &x.MFAAt, &x.Address, &x.UserAgent); err != nil {
				return err
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			x.ID, x.Current = ids.Format("ses", u), u == p.Session
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

// RevokeSessions ends sessions of a user. An empty session ID ends all of them
// except keep.
func (s *Service) RevokeSessions(ctx context.Context, p *Principal, user ids.UUID, session, keep ids.UUID, reason string) (int64, error) {
	var n int64
	err := s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var err error
		n, err = revokeSessions(ctx, tx, user, session, keep, reason, s.now())
		if err != nil || n == 0 {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "session.revoke", Outcome: audit.Success,
			Target: audit.Target{Type: "user", ID: ids.Format("usr", user)}, Reason: reason, Detail: map[string]any{"count": n}})
	})
	return n, err
}

func revokeSessions(ctx context.Context, tx db.Tx, user, session, keep ids.UUID, reason string, now time.Time) (int64, error) {
	tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = $1, revoke_reason = $2
		WHERE user_id = $3 AND revoked_at IS NULL AND ($4::uuid IS NULL OR id = $4) AND ($5::uuid IS NULL OR id <> $5)`,
		now, reason, user.String(), nilText(session), nilText(keep))
	return tag.RowsAffected(), err
}

func nilText(u ids.UUID) *string {
	if u.IsNil() {
		return nil
	}
	s := u.String()
	return &s
}

func hostOnly(addr string) string {
	if i := strings.LastIndex(addr, ":"); i > 0 && strings.Count(addr, ":") == 1 {
		return addr[:i]
	}
	if strings.HasPrefix(addr, "[") {
		if i := strings.Index(addr, "]"); i > 0 {
			return addr[1:i]
		}
	}
	return addr
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// Slugify proposes a tenant slug from a company name.
func Slugify(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
		default:
			dash = true
		}
		if b.Len() >= 40 {
			break
		}
	}
	if b.Len() < 2 {
		return "company-" + strings.ToLower(crypto.RecoveryCode()[:4])
	}
	return b.String()
}
