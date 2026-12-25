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

// RoleGrant is one role with its scope for input and output.
type RoleGrant struct {
	ID        string     `json:"id,omitempty"`
	Role      string     `json:"role"`
	ScopeType string     `json:"scope_type"` // tenant, site or source
	ScopeID   string     `json:"scope_id,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	GrantedAt time.Time  `json:"granted_at,omitzero"`
}

// User is an account as shown to administrators.
type User struct {
	ID           string      `json:"id"`
	Email        string      `json:"email"`
	Name         string      `json:"name"`
	Status       string      `json:"status"`
	Source       string      `json:"source"`
	TimeZone     string      `json:"time_zone"`
	SecondFactor bool        `json:"second_factor"`
	CreatedAt    time.Time   `json:"created_at"`
	LastSignInAt *time.Time  `json:"last_sign_in_at,omitempty"`
	Roles        []RoleGrant `json:"roles"`
}

// InviteInput creates an account that the person activates.
type InviteInput struct {
	Email string
	Name  string
	Roles []RoleGrant
}

// Invited holds the one-time link token, shown once to the inviter.
type Invited struct {
	User      User      `json:"user"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Invite creates an account in the invited state with roles.
func (s *Service) Invite(ctx context.Context, p *Principal, in InviteInput) (*Invited, error) {
	email, err := validEmail(in.Email)
	if err != nil {
		return nil, err
	}
	name, err := validName("name", in.Name, 200)
	if err != nil {
		return nil, err
	}
	token := crypto.NewToken(TokenInvite)
	user := ids.New()
	expires := s.now().Add(7 * 24 * time.Hour)
	out := &Invited{Token: token, ExpiresAt: expires}
	err = s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO users (tenant_id, id, email, display_name, status) VALUES ($1,$2,$3,$4,'invited')", p.Tenant.String(), user.String(), email, name); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: an account with this email already exists", ErrConflict)
			}
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO invites (tenant_id, id, user_id, token_hash, created_by, expires_at) VALUES ($1,$2,$3,$4,$5,$6)",
			p.Tenant.String(), ids.New().String(), user.String(), crypto.HashToken(token), p.ID.String(), expires); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "user.invite", Outcome: audit.Success,
			Target: audit.Target{Type: "user", ID: ids.Format("usr", user)}}); err != nil {
			return err
		}
		if err := s.setRoles(ctx, tx, p, "user", user, in.Roles); err != nil {
			return err
		}
		u, err := s.getUser(ctx, tx, user)
		if err == nil {
			out.User = *u
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AcceptInvite activates an account and signs it in.
func (s *Service) AcceptInvite(ctx context.Context, token, password, remote, agent string) (*SignedIn, error) {
	if !crypto.ValidToken(TokenInvite, token) {
		return nil, ErrInvite
	}
	tenant, invite, err := s.find(ctx, "find_invite", token)
	if err != nil {
		return nil, ErrInvite
	}
	var out *SignedIn
	err = s.inTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var userText, email string
		err := tx.QueryRow(ctx, `SELECT i.user_id::text, u.email FROM invites i JOIN users u ON u.tenant_id = i.tenant_id AND u.id = i.user_id
			WHERE i.id = $1 AND i.accepted_at IS NULL AND i.expires_at > $2 AND u.status = 'invited' FOR UPDATE OF i, u`, invite.String(), s.now()).Scan(&userText, &email)
		if db.IsNoRows(err) {
			return ErrInvite
		}
		if err != nil {
			return err
		}
		if err := crypto.PasswordPolicy(password, email); err != nil {
			return fmt.Errorf("%w: %s", ErrInvalid, err)
		}
		hash, err := crypto.HashPassword(ctx, password)
		if err != nil {
			return err
		}
		user, err := ids.ParseUUID(userText)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE users SET status = 'active', password_hash = $1, password_changed_at = $2, updated_at = $2 WHERE id = $3", hash, s.now(), userText); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE invites SET accepted_at = $1 WHERE id = $2", s.now(), invite.String()); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.Actor{Type: "user", ID: ids.Format("usr", user)}, Action: "user.activate", Outcome: audit.Success}); err != nil {
			return err
		}
		out, err = s.startSession(ctx, tx, tenant, user, "invite", remote, agent)
		return err
	})
	return out, err
}

func (s *Service) getUser(ctx context.Context, tx db.Tx, id ids.UUID) (*User, error) {
	us, err := listUsers(ctx, tx, id.String(), "", "", 1)
	if err != nil {
		return nil, err
	}
	if len(us) == 0 {
		return nil, ErrNotFound
	}
	return &us[0], nil
}

// Users lists accounts after a cursor user ID, ordered by creation.
func (s *Service) Users(ctx context.Context, p *Principal, query, after string, limit int) ([]User, error) {
	var out []User
	err := s.db.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		cursor := ""
		if after != "" {
			u, err := ids.Parse("usr", after)
			if err != nil {
				return fmt.Errorf("%w: cursor", ErrInvalid)
			}
			cursor = u.String()
		}
		var err error
		out, err = listUsers(ctx, tx, "", query, cursor, limit)
		return err
	})
	return out, err
}

func listUsers(ctx context.Context, tx db.Tx, one, query, after string, limit int) ([]User, error) {
	rows, err := tx.Query(ctx, `
		SELECT u.id::text, u.email, u.display_name, u.status, u.source, u.time_zone, u.created_at, u.last_sign_in_at,
		       EXISTS (SELECT 1 FROM user_totp m WHERE m.user_id = u.id)
		FROM users u
		WHERE ($1 = '' OR u.id::text = $1) AND ($2 = '' OR u.email_norm LIKE '%' || lower($2) || '%' OR lower(u.display_name) LIKE '%' || lower($2) || '%')
		  AND ($3 = '' OR u.id > $3::uuid)
		ORDER BY u.id LIMIT $4`, one, escapeLike(query), after, limit)
	if err != nil {
		return nil, err
	}
	var out []User
	var raw []string
	for rows.Next() {
		var u User
		var id string
		if err := rows.Scan(&id, &u.Email, &u.Name, &u.Status, &u.Source, &u.TimeZone, &u.CreatedAt, &u.LastSignInAt, &u.SecondFactor); err != nil {
			rows.Close()
			return nil, err
		}
		x, err := ids.ParseUUID(id)
		if err != nil {
			rows.Close()
			return nil, err
		}
		u.ID, u.Roles = ids.Format("usr", x), []RoleGrant{}
		raw = append(raw, id)
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	roles, err := rolesFor(ctx, tx, "user", raw)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Roles = append(out[i].Roles, roles[raw[i]]...)
	}
	return out, nil
}

func escapeLike(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' || s[i] == '_' || s[i] == '\\' {
			out = append(out, '\\')
		}
		out = append(out, s[i])
	}
	return string(out)
}

func rolesFor(ctx context.Context, tx db.Tx, kind string, principals []string) (map[string][]RoleGrant, error) {
	out := map[string][]RoleGrant{}
	if len(principals) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `SELECT id::text, principal_id::text, role, scope_type, COALESCE(scope_id::text, ''), expires_at, reason, granted_at
		FROM role_bindings WHERE principal_type = $1 AND principal_id = ANY($2::uuid[]) ORDER BY granted_at, id`, kind, principals)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var g RoleGrant
		var id, principal, scope string
		if err := rows.Scan(&id, &principal, &g.Role, &g.ScopeType, &scope, &g.ExpiresAt, &g.Reason, &g.GrantedAt); err != nil {
			return nil, err
		}
		b, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		g.ID = ids.Format("rbd", b)
		if scope != "" {
			sid, err := ids.ParseUUID(scope)
			if err != nil {
				return nil, err
			}
			g.ScopeID = ids.Format(scopePrefix(g.ScopeType), sid)
		}
		out[principal] = append(out[principal], g)
	}
	return out, rows.Err()
}

func scopePrefix(kind string) string {
	if kind == "site" {
		return "sit"
	}
	return "src"
}

// SetRoles replaces the direct roles of a user.
func (s *Service) SetRoles(ctx context.Context, p *Principal, user ids.UUID, roles []RoleGrant) (*User, error) {
	if user == p.ID {
		return nil, ErrOwnPrivileges
	}
	var out *User
	err := s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := s.getUser(ctx, tx, user); err != nil {
			return err
		}
		if err := s.setRoles(ctx, tx, p, "user", user, roles); err != nil {
			return err
		}
		if err := s.requireAdmin(ctx, tx); err != nil {
			return err
		}
		var err error
		out, err = s.getUser(ctx, tx, user)
		return err
	})
	return out, err
}

func (s *Service) setRoles(ctx context.Context, tx db.Tx, p *Principal, kind string, id ids.UUID, want []RoleGrant) error {
	if len(want) > 50 {
		return fmt.Errorf("%w: at most 50 roles", ErrInvalid)
	}
	have, err := rolesFor(ctx, tx, kind, []string{id.String()})
	if err != nil {
		return err
	}
	key := func(g RoleGrant) string {
		exp := ""
		if g.ExpiresAt != nil {
			exp = g.ExpiresAt.UTC().Format(time.RFC3339)
		}
		return g.Role + "|" + g.ScopeType + "|" + g.ScopeID + "|" + exp
	}
	current := map[string]RoleGrant{}
	for _, g := range have[id.String()] {
		current[key(g)] = g
	}
	var added, removed []string
	for i := range want {
		g := &want[i]
		if g.ScopeType == "" {
			g.ScopeType = "tenant"
		}
		r, ok := authz.LookupRole(g.Role)
		if !ok {
			return fmt.Errorf("%w: unknown role %q", ErrInvalid, g.Role)
		}
		if r.Platform && (!p.PlatformTenant || !p.Access.Can(authz.PlatformTenants)) {
			return ErrPlatformScope
		}
		if r.Platform && g.ScopeType != "tenant" {
			return fmt.Errorf("%w: a platform role cannot be limited to a site or source", ErrInvalid)
		}
		if g.ExpiresAt != nil && !g.ExpiresAt.After(s.now()) {
			return fmt.Errorf("%w: the role end time is in the past", ErrInvalid)
		}
		var scope *string
		switch g.ScopeType {
		case "tenant":
			if g.ScopeID != "" {
				return fmt.Errorf("%w: a tenant-wide role has no scope id", ErrInvalid)
			}
		case "site", "source":
			sid, err := ids.Parse(scopePrefix(g.ScopeType), g.ScopeID)
			if err != nil {
				return fmt.Errorf("%w: scope id %q", ErrInvalid, g.ScopeID)
			}
			if err := scopeExists(ctx, tx, g.ScopeType, sid); err != nil {
				return err
			}
			t := sid.String()
			scope = &t
		default:
			return fmt.Errorf("%w: scope type %q", ErrInvalid, g.ScopeType)
		}
		k := key(*g)
		if _, same := current[k]; same {
			delete(current, k)
			continue
		}
		if len(g.Reason) > 500 {
			return fmt.Errorf("%w: reason is too long", ErrInvalid)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO role_bindings (tenant_id, id, principal_type, principal_id, role, scope_type, scope_id, granted_by, expires_at, reason)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			ON CONFLICT (tenant_id, principal_type, principal_id, role, scope_type, COALESCE(scope_id, '00000000-0000-0000-0000-000000000000'))
			DO UPDATE SET expires_at = EXCLUDED.expires_at, granted_by = EXCLUDED.granted_by, granted_at = now(), reason = EXCLUDED.reason`,
			p.Tenant.String(), ids.New().String(), kind, id.String(), g.Role, g.ScopeType, scope, p.ID.String(), g.ExpiresAt, g.Reason); err != nil {
			return err
		}
		added = append(added, g.Role+"@"+g.ScopeType)
	}
	for k, g := range current {
		bid, err := ids.Parse("rbd", g.ID)
		if err != nil {
			return err
		}
		// An updated end time replaced the row above; delete only true removals.
		if slices.ContainsFunc(want, func(w RoleGrant) bool {
			return w.Role == g.Role && w.ScopeType == g.ScopeType && w.ScopeID == g.ScopeID
		}) {
			continue
		}
		if r, ok := authz.LookupRole(g.Role); ok && r.Platform && !p.Access.Can(authz.PlatformTenants) {
			return ErrPlatformScope
		}
		if _, err := tx.Exec(ctx, "DELETE FROM role_bindings WHERE id = $1", bid.String()); err != nil {
			return err
		}
		removed = append(removed, g.Role+"@"+g.ScopeType)
		_ = k
	}
	if len(added)+len(removed) == 0 {
		return nil
	}
	slices.Sort(added)
	slices.Sort(removed)
	return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "role.change", Outcome: audit.Success,
		Target: audit.Target{Type: kind, ID: ids.Format(principalPrefix(kind), id)}, Detail: map[string]any{"added": added, "removed": removed}})
}

func principalPrefix(kind string) string {
	switch kind {
	case "service":
		return "svc"
	case "group":
		return "grp"
	}
	return "usr"
}

func scopeExists(ctx context.Context, tx db.Tx, kind string, id ids.UUID) error {
	table := "sites"
	if kind == "source" {
		table = "sources"
	}
	var ok bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM "+table+" WHERE id = $1)", id.String()).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: the %s does not exist", ErrInvalid, kind)
	}
	return nil
}

// requireAdmin refuses a change that would lock everyone out.
func (s *Service) requireAdmin(ctx context.Context, tx db.Tx) error {
	var n int
	err := tx.QueryRow(ctx, `SELECT count(DISTINCT u.id) FROM users u JOIN role_bindings b ON b.principal_type = 'user' AND b.principal_id = u.id
		WHERE u.status = 'active' AND b.role = 'tenant_admin' AND b.scope_type = 'tenant' AND (b.expires_at IS NULL OR b.expires_at > $1)`, s.now()).Scan(&n)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrLastAdmin
	}
	return nil
}

// SetStatus suspends, reactivates or offboards a user. Suspension and
// departure end every session and token at once.
func (s *Service) SetStatus(ctx context.Context, p *Principal, user ids.UUID, status, reason string) (*User, error) {
	if user == p.ID {
		return nil, ErrOwnPrivileges
	}
	if !slices.Contains([]string{"active", "suspended", "departed"}, status) {
		return nil, fmt.Errorf("%w: status %q", ErrInvalid, status)
	}
	var out *User
	err := s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		cur, err := s.getUser(ctx, tx, user)
		if err != nil {
			return err
		}
		if cur.Status == "invited" && status == "active" {
			return fmt.Errorf("%w: the person must accept the invitation first", ErrConflict)
		}
		if cur.Status == "departed" && status != "departed" {
			return fmt.Errorf("%w: a departed account stays closed; invite the person again", ErrConflict)
		}
		if _, err := tx.Exec(ctx, "UPDATE users SET status = $1, updated_at = $2 WHERE id = $3", status, s.now(), user.String()); err != nil {
			return err
		}
		detail := map[string]any{"from": cur.Status, "to": status}
		if status != "active" {
			n, err := revokeSessions(ctx, tx, user, ids.Nil, ids.Nil, "account_"+status, s.now())
			if err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, "UPDATE api_tokens SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL", s.now(), user.String())
			if err != nil {
				return err
			}
			detail["sessions_ended"], detail["tokens_revoked"] = n, tag.RowsAffected()
		}
		if status == "departed" {
			tag, err := tx.Exec(ctx, "DELETE FROM role_bindings WHERE principal_type = 'user' AND principal_id = $1", user.String())
			if err != nil {
				return err
			}
			detail["roles_removed"] = tag.RowsAffected()
			if _, err := tx.Exec(ctx, "DELETE FROM group_members WHERE user_id = $1", user.String()); err != nil {
				return err
			}
			// Work owned by the person is reported for reassignment by the
			// ownership module, which listens to this event.
			if _, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, id, topic, subject, payload) VALUES ($1,$2,'user.departed',$3,'{}')`,
				p.Tenant.String(), ids.New().String(), ids.Format("usr", user)); err != nil {
				return err
			}
		}
		if err := s.requireAdmin(ctx, tx); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "user.status", Outcome: audit.Success,
			Target: audit.Target{Type: "user", ID: ids.Format("usr", user)}, Reason: clip(reason, 200), Detail: detail}); err != nil {
			return err
		}
		out, err = s.getUser(ctx, tx, user)
		return err
	})
	return out, err
}

// ChangePassword replaces the caller's password and ends other sessions.
func (s *Service) ChangePassword(ctx context.Context, p *Principal, current, next string) error {
	if p.Kind != "user" || p.Session.IsNil() {
		return ErrForbidden
	}
	if err := crypto.PasswordPolicy(next, p.Email); err != nil {
		return fmt.Errorf("%w: %s", ErrInvalid, err)
	}
	key := s.throttleKey("password", p.Email)
	if err := s.locked(ctx, key); err != nil {
		return err
	}
	var stored *string
	if err := s.db.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT password_hash FROM users WHERE id = $1", p.ID.String()).Scan(&stored)
	}); err != nil {
		return err
	}
	if stored == nil {
		return fmt.Errorf("%w: this account signs in through your identity provider", ErrConflict)
	}
	ok, _, err := crypto.VerifyPassword(ctx, current, *stored)
	if err != nil {
		return err
	}
	if !ok {
		if err := s.attempt(ctx, key, true); err != nil {
			return err
		}
		return ErrCredentials
	}
	hash, err := crypto.HashPassword(ctx, next)
	if err != nil {
		return err
	}
	return s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE users SET password_hash = $1, password_changed_at = $2, updated_at = $2 WHERE id = $3", hash, s.now(), p.ID.String()); err != nil {
			return err
		}
		n, err := revokeSessions(ctx, tx, p.ID, ids.Nil, p.Session, "password_changed", s.now())
		if err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "user.password", Outcome: audit.Success, Detail: map[string]any{"sessions_ended": n}})
	})
}

// UpdateProfile changes the caller's own display settings.
func (s *Service) UpdateProfile(ctx context.Context, p *Principal, name, zone string) error {
	name, err := validName("name", name, 200)
	if err != nil {
		return err
	}
	if _, err := time.LoadLocation(zone); err != nil || zone == "Local" {
		return fmt.Errorf("%w: unknown time zone %q", ErrInvalid, zone)
	}
	return s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE users SET display_name = $1, time_zone = $2, updated_at = $3 WHERE id = $4", name, zone, s.now(), p.ID.String()); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "user.profile", Outcome: audit.Success, Detail: map[string]any{"time_zone": zone}})
	})
}

// ResetFactor removes a person's authenticator after an administrator confirmed
// their identity outside datactl. The person enrols again at the next sign-in.
func (s *Service) ResetFactor(ctx context.Context, p *Principal, user ids.UUID, reason string) error {
	if user == p.ID {
		return ErrOwnPrivileges
	}
	if reason == "" {
		return fmt.Errorf("%w: say how you confirmed the person's identity", ErrInvalid)
	}
	return s.inTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := s.getUser(ctx, tx, user); err != nil {
			return err
		}
		for _, q := range []string{"DELETE FROM user_totp WHERE user_id = $1", "DELETE FROM recovery_codes WHERE user_id = $1", "DELETE FROM user_totp_pending WHERE user_id = $1"} {
			if _, err := tx.Exec(ctx, q, user.String()); err != nil {
				return err
			}
		}
		n, err := revokeSessions(ctx, tx, user, ids.Nil, ids.Nil, "second_factor_reset", s.now())
		if err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "user.second_factor.reset", Outcome: audit.Success,
			Target: audit.Target{Type: "user", ID: ids.Format("usr", user)}, Reason: clip(reason, 200), Detail: map[string]any{"sessions_ended": n}})
	})
}

// RecoverAdministrator issues a new invitation for an existing administrator.
// It runs only from the host with the owner database credential, for the case
// that every administrator lost access. The action is audited.
func (s *Service) RecoverAdministrator(ctx context.Context, tenantSlug, email string) (token string, expires time.Time, err error) {
	var tenantText string
	if err := s.db.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text FROM datactl.tenant_list() WHERE slug = $1", tenantSlug).Scan(&tenantText)
	}); err != nil {
		if db.IsNoRows(err) {
			return "", expires, fmt.Errorf("%w: no tenant %q", ErrNotFound, tenantSlug)
		}
		return "", expires, err
	}
	tenant, err := ids.ParseUUID(tenantText)
	if err != nil {
		return "", expires, err
	}
	token, expires = crypto.NewToken(TokenInvite), s.now().Add(time.Hour)
	err = s.inTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var user string
		err := tx.QueryRow(ctx, `SELECT u.id::text FROM users u JOIN role_bindings b ON b.principal_type = 'user' AND b.principal_id = u.id
			WHERE u.email_norm = lower($1) AND u.status IN ('active','invited') AND b.role IN ('tenant_admin','platform_admin') LIMIT 1`, email).Scan(&user)
		if db.IsNoRows(err) {
			return fmt.Errorf("%w: no administrator with that email in tenant %q", ErrNotFound, tenantSlug)
		}
		if err != nil {
			return err
		}
		uid, err := ids.ParseUUID(user)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE users SET status = 'invited', updated_at = $1 WHERE id = $2", s.now(), user); err != nil {
			return err
		}
		for _, q := range []string{"DELETE FROM user_totp WHERE user_id = $1", "DELETE FROM recovery_codes WHERE user_id = $1", "UPDATE invites SET accepted_at = now() WHERE user_id = $1 AND accepted_at IS NULL"} {
			if _, err := tx.Exec(ctx, q, user); err != nil {
				return err
			}
		}
		if _, err := revokeSessions(ctx, tx, uid, ids.Nil, ids.Nil, "administrator_recovery", s.now()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO invites (tenant_id, id, user_id, token_hash, created_by, expires_at) VALUES ($1,$2,$3,$4,$3,$5)",
			tenant.String(), ids.New().String(), user, crypto.HashToken(token), expires); err != nil {
			return err
		}
		return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.Actor{Type: "system", ID: "host_recovery"}, Action: "user.recover", Outcome: audit.Success,
			Target: audit.Target{Type: "user", ID: ids.Format("usr", uid)}, Reason: "host_command"})
	})
	if err != nil {
		return "", expires, err
	}
	return token, expires, nil
}
