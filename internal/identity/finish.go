package identity

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// TestResult is what a test sign-in showed. It lives in memory of the node
// that received it, for five minutes and one reading, and is never stored.
type TestResult struct {
	Provider      string              `json:"provider"`
	Issuer        string              `json:"issuer"`
	Subject       string              `json:"subject"`
	Email         string              `json:"email,omitempty"`
	EmailVerified bool                `json:"email_verified"`
	Groups        []string            `json:"groups"`
	Claims        map[string][]string `json:"claims" doc:"Every claim or attribute that arrived, with short values"`
	SecondFactor  bool                `json:"second_factor" doc:"The provider's authentication would count as a second factor with the current settings"`
	Roles         []string            `json:"roles_from_groups" doc:"The roles that the current mapping gives these groups"`
	Resolves      string              `json:"resolves" enum:"known_identity,provisioned_person,offer,just_in_time,nobody,account_exists" doc:"What a real sign-in with these claims would do"`
	Problems      []string            `json:"problems" doc:"Things that would stop a real sign-in"`
}

type testResult struct {
	user    ids.UUID
	expires time.Time
	result  TestResult
}

// TakeTest returns a test result once, to the administrator who ran it.
func (s *Service) TakeTest(p *authn.Principal, attempt ids.UUID) (*TestResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tests[attempt]
	if !ok || t.user != p.ID || !t.expires.After(s.now()) {
		return nil, ErrNotFound
	}
	delete(s.tests, attempt)
	return &t.result, nil
}

func (s *Service) keepTest(attempt, user ids.UUID, r TestResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tests == nil {
		s.tests = map[ids.UUID]testResult{}
	}
	for k, v := range s.tests {
		if !v.expires.After(s.now()) {
			delete(s.tests, k)
		}
	}
	if len(s.tests) < 100 {
		s.tests[attempt] = testResult{user, s.now().Add(5 * time.Minute), r}
	}
}

// resolution is how a sign-in found its person.
type resolution struct {
	user   ids.UUID
	how    string // known_identity, provisioned_person, offer, just_in_time
	status string
}

// resolve finds the account for an identity. It never matches on an address
// alone: an identity is known, matched to a provisioned person by the provider's
// own identifier, claimed by an explicit offer of an administrator, or created
// when the tenant allows it.
func (s *Service) resolve(ctx context.Context, tx db.Tx, tenant ids.UUID, x *row, id *Identity, write bool) (*resolution, error) {
	var u, status string
	err := tx.QueryRow(ctx, `SELECT e.user_id::text, usr.status FROM external_identities e JOIN users usr ON usr.id = e.user_id WHERE e.issuer = $1 AND e.subject = $2`, id.Issuer, id.Subject).Scan(&u, &status)
	if err == nil {
		uu, err := ids.ParseUUID(u)
		return &resolution{uu, "known_identity", status}, err
	}
	if !db.IsNoRows(err) {
		return nil, err
	}
	if id.Match != "" && x.cfg.SCIMMatch {
		err = tx.QueryRow(ctx, `SELECT id::text, status FROM users WHERE source = 'scim' AND external_id = $1
			AND NOT EXISTS (SELECT 1 FROM external_identities e WHERE e.user_id = users.id AND e.issuer = $2)`, id.Match, id.Issuer).Scan(&u, &status)
		if err == nil {
			uu, err := ids.ParseUUID(u)
			return &resolution{uu, "provisioned_person", status}, err
		}
		if !db.IsNoRows(err) {
			return nil, err
		}
	}
	if id.Email != "" && id.EmailVerified {
		err = tx.QueryRow(ctx, `SELECT usr.id::text, usr.status FROM identity_link_offers o JOIN users usr ON usr.id = o.user_id
			WHERE o.provider_id = $1 AND o.expires_at > $2 AND usr.email_norm = $3`, x.id.String(), s.now(), id.Email).Scan(&u, &status)
		if err == nil {
			uu, err := ids.ParseUUID(u)
			return &resolution{uu, "offer", status}, err
		}
		if !db.IsNoRows(err) {
			return nil, err
		}
	}
	if id.Email == "" || !id.EmailVerified {
		return nil, errCode("not_provisioned")
	}
	var exists bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM users WHERE email_norm = $1)", id.Email).Scan(&exists); err != nil {
		return nil, err
	}
	if exists {
		return nil, errCode("account_exists")
	}
	if !x.jit {
		return nil, errCode("not_provisioned")
	}
	var covered bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM identity_domains WHERE provider_id = $1 AND domain = $2 AND verified_at IS NOT NULL)", x.id.String(), authn.EmailDomain(id.Email)).Scan(&covered); err != nil {
		return nil, err
	}
	if !covered {
		return nil, errCode("domain_not_covered")
	}
	r := &resolution{how: "just_in_time", status: "active"}
	if !write {
		return r, nil
	}
	r.user = ids.New()
	name := id.Name
	if name == "" || len(name) > 200 {
		name, _, _ = strings.Cut(id.Email, "@")
	}
	if _, err := tx.Exec(ctx, "INSERT INTO users (tenant_id, id, email, display_name, source) VALUES ($1,$2,$3,$4,$5)", tenant.String(), r.user.String(), id.Email, name, x.kind); err != nil {
		return nil, err
	}
	return r, audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "user.create", Outcome: audit.Success, Reason: "just_in_time",
		Target: audit.Target{Type: "user", ID: ids.Format("usr", r.user)}, Detail: map[string]any{"provider": ids.Format("idp", x.id)}})
}

// finish ends a flow that the provider vouched for.
func (s *Service) finish(ctx context.Context, tenant ids.UUID, cb Callback, a *attemptRow, id *Identity) (*Outcome, error) {
	x := a.row
	out := &Outcome{}
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		// A refusal rolls back everything that this sign-in wrote, such as a person created just in time.
		fail := func(code string) error { return errCode(code) }
		// The provider may have been changed, disabled or replaced while we waited for it.
		if cur, err := s.load(ctx, tx, x.id); err != nil || !cur.updated.Equal(x.updated) || !usable(cur.status, a.purpose) {
			if err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
			return fail("provider_changed")
		}
		switch a.purpose {
		case "test":
			return s.finishTest(ctx, tx, tenant, a, id, out)
		case "link":
			return s.finishLink(ctx, tx, tenant, a, id, out, fail)
		}
		res, err := s.resolve(ctx, tx, tenant, x, id, a.purpose == "login")
		if err != nil {
			if code, ok := codeOf(err); ok {
				return fail(code)
			}
			return err
		}
		if res.status != "active" {
			return fail("account_inactive")
		}
		// A restored installation waits for a platform administrator: nobody else signs in.
		if s.Held != nil && s.Held() {
			if acc, err := authn.AccessOf(ctx, tx, res.user, s.now()); err != nil || !acc.Can(authz.PlatformSettings) {
				if err != nil && !errors.Is(err, authn.ErrUnauthorized) {
					return err
				}
				return fail("installation_held")
			}
		}
		if a.purpose == "step_up" {
			if res.how != "known_identity" || res.user != a.user {
				return fail("identity_mismatch")
			}
			if !id.SecondFactor {
				return fail("second_factor_not_proven")
			}
			now := s.now()
			tag, err := tx.Exec(ctx, "UPDATE sessions SET mfa_at = $1 WHERE id = $2 AND user_id = $3 AND revoked_at IS NULL", now, a.session.String(), a.user.String())
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return fail("session_ended")
			}
			out.Redirect = SafeNext(a.next)
			return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.Actor{Type: "user", ID: ids.Format("usr", a.user)}, Action: "session.second_factor", Outcome: audit.Success,
				Detail: map[string]any{"factor": "identity_provider", "provider": ids.Format("idp", x.id)}})
		}
		// Sign-in.
		if res.how != "known_identity" {
			if _, err := tx.Exec(ctx, "INSERT INTO external_identities (tenant_id, issuer, subject, provider_id, user_id) VALUES ($1,$2,$3,$4,$5)",
				tenant.String(), id.Issuer, id.Subject, x.id.String(), res.user.String()); err != nil {
				return err
			}
			if res.how == "offer" {
				if _, err := tx.Exec(ctx, "DELETE FROM identity_link_offers WHERE user_id = $1 AND provider_id = $2", res.user.String(), x.id.String()); err != nil {
					return err
				}
			}
			if err := audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "identity.link", Outcome: audit.Success, Reason: res.how,
				Target: audit.Target{Type: "user", ID: ids.Format("usr", res.user)}, Detail: map[string]any{"provider": ids.Format("idp", x.id)}}); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE external_identities SET groups = $1, last_seen_at = $2, provider_id = $3 WHERE issuer = $4 AND subject = $5",
			orEmpty(id.Groups), s.now(), x.id.String(), id.Issuer, id.Subject); err != nil {
			return err
		}
		if err := s.reconcileUser(ctx, tx, tenant, res.user); err != nil {
			return err
		}
		f := authn.Federation{Provider: x.id, Kind: x.kind, Session: id.Session}
		if id.SecondFactor {
			t := id.AuthTime
			if t.IsZero() || t.After(s.now()) {
				t = s.now()
			}
			f.MFAAt = &t
		}
		si, err := s.Authn.StartFederatedSession(ctx, tx, tenant, res.user, f, cb.Remote, cb.Agent)
		if err != nil {
			return err
		}
		out.SignedIn, out.Redirect = si, SafeNext(a.next)
		return nil
	})
	if code, ok := codeOf(err); ok {
		return s.refusal(ctx, tenant, cb, a, errCode(code))
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) finishTest(ctx context.Context, tx db.Tx, tenant ids.UUID, a *attemptRow, id *Identity, out *Outcome) error {
	r := TestResult{Provider: ids.Format("idp", a.row.id), Issuer: id.Issuer, Subject: id.Subject, Email: id.Email, EmailVerified: id.EmailVerified, Groups: orEmpty(id.Groups),
		Claims: id.Claims, SecondFactor: id.SecondFactor, Problems: []string{}, Roles: []string{}}
	res, err := s.resolve(ctx, tx, tenant, a.row, id, false)
	switch code, _ := codeOf(err); {
	case err == nil:
		r.Resolves = res.how
		if res.status != "active" {
			r.Problems = append(r.Problems, "The person this identity belongs to is not active.")
		}
	case code == "account_exists":
		r.Resolves = "account_exists"
		r.Problems = append(r.Problems, "A local account with this address exists and is not linked. An administrator has to allow the link, or the person links it while signed in; until then the sign-in is refused.")
	case code != "":
		r.Resolves = "nobody"
		r.Problems = append(r.Problems, "Nobody would be signed in: "+code+".")
	default:
		return err
	}
	if id.Subject == "" {
		r.Problems = append(r.Problems, "The provider sent no subject.")
	}
	if !id.EmailVerified {
		r.Problems = append(r.Problems, "The provider did not say that the address is verified, so it is not used to find or create people.")
	}
	rows, err := tx.Query(ctx, "SELECT DISTINCT role FROM idp_role_mappings WHERE provider_id = $1 AND group_value = ANY($2) ORDER BY role", a.row.id.String(), orEmpty(id.Groups))
	if err != nil {
		return err
	}
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			rows.Close()
			return err
		}
		r.Roles = append(r.Roles, role)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE identity_providers SET tested_at = $1 WHERE id = $2 AND updated_at <= $1", s.now(), a.row.id.String()); err != nil {
		return err
	}
	s.keepTest(a.id, a.user, r)
	out.Redirect = "/settings/sign-in?test=" + url.QueryEscape(ids.Format("sso", a.id))
	return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.Actor{Type: "user", ID: ids.Format("usr", a.user)}, Action: "identity_provider.test", Outcome: audit.Success,
		Target: audit.Target{Type: "identity_provider", ID: ids.Format("idp", a.row.id)}, Detail: map[string]any{"claims": len(id.Claims), "problems": len(r.Problems)}})
}

func (s *Service) finishLink(ctx context.Context, tx db.Tx, tenant ids.UUID, a *attemptRow, id *Identity, out *Outcome, fail func(string) error) error {
	var live bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM sessions WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > $3)", a.session.String(), a.user.String(), s.now()).Scan(&live); err != nil {
		return err
	}
	if !live {
		return fail("session_ended")
	}
	tag, err := tx.Exec(ctx, `INSERT INTO external_identities (tenant_id, issuer, subject, provider_id, user_id, groups) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`,
		tenant.String(), id.Issuer, id.Subject, a.row.id.String(), a.user.String(), orEmpty(id.Groups))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		var same bool
		if err := tx.QueryRow(ctx, "SELECT user_id = $3 FROM external_identities WHERE issuer = $1 AND subject = $2", id.Issuer, id.Subject, a.user.String()).Scan(&same); err != nil {
			return err
		}
		if !same {
			return fail("identity_in_use")
		}
	}
	if err := s.reconcileUser(ctx, tx, tenant, a.user); err != nil {
		return err
	}
	out.Redirect = SafeNext(a.next)
	return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.Actor{Type: "user", ID: ids.Format("usr", a.user)}, Action: "identity.link", Outcome: audit.Success, Reason: "proof_by_person",
		Target: audit.Target{Type: "user", ID: ids.Format("usr", a.user)}, Detail: map[string]any{"provider": ids.Format("idp", a.row.id)}})
}

// Offer lets the next sign-in at a provider take over a local account whose
// verified address matches. It is the administrator's explicit act.
func (s *Service) OfferLink(ctx context.Context, p *authn.Principal, user, provider ids.UUID) error {
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		x, err := s.load(ctx, tx, provider)
		if err != nil {
			return err
		}
		var status string
		if err := tx.QueryRow(ctx, "SELECT status FROM users WHERE id = $1", user.String()).Scan(&status); db.IsNoRows(err) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if status != "active" {
			return fmt.Errorf("%w: only an active account can be linked", ErrState)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO identity_link_offers (tenant_id, user_id, provider_id, created_by, expires_at) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (tenant_id, user_id, provider_id) DO UPDATE SET created_by = EXCLUDED.created_by, created_at = now(), expires_at = EXCLUDED.expires_at`,
			p.Tenant.String(), user.String(), x.id.String(), p.ID.String(), s.now().Add(7*24*time.Hour)); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "identity.link_offer", Outcome: audit.Success,
			Target: audit.Target{Type: "user", ID: ids.Format("usr", user)}, Detail: map[string]any{"provider": ids.Format("idp", x.id)}})
	})
}

// BackchannelLogout ends the sessions that a provider names.
func (s *Service) BackchannelLogout(ctx context.Context, provider ids.UUID, token string) error {
	tenant, kind, err := s.tenantOf(ctx, provider)
	if err != nil || kind != "oidc" {
		return ErrNotFound
	}
	if s.Held != nil && s.Held() {
		return ErrNotFound // a restored installation contacts nobody and takes no orders from a provider
	}
	pr, err := s.prepare(ctx, tenant, provider)
	if err != nil {
		return err
	}
	x := pr.row
	if x.status != "active" {
		return ErrNotFound
	}
	var lc *logoutClaims
	if err := s.callout(ctx, provider, func(ctx context.Context) error {
		l, err := pr.oidc.VerifyLogout(ctx, token)
		if err != nil {
			return err
		}
		lc = &logoutClaims{Subject: l.Subject, Session: l.Session, ID: l.ID, Expires: l.Expires}
		return nil
	}); err != nil {
		return err
	}
	return s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		if cur, err := s.load(ctx, tx, provider); err != nil || !cur.updated.Equal(x.updated) || cur.status != "active" {
			return ErrNotFound
		}
		tag, err := tx.Exec(ctx, "INSERT INTO sso_seen (tenant_id, provider_id, key_hash, seen_until) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
			tenant.String(), provider.String(), crypto.HashToken("logout\x00"+lc.ID), lc.Expires.Add(5*time.Minute))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errCode("token_replayed")
		}
		var n int64
		if lc.Session != "" {
			n, err = s.Authn.RevokeProviderSessions(ctx, tx, provider, ids.Nil, lc.Session, "provider_logout")
		} else {
			var u string
			switch qerr := tx.QueryRow(ctx, "SELECT user_id::text FROM external_identities WHERE issuer = $1 AND subject = $2", x.cfg.OIDC.Issuer, lc.Subject).Scan(&u); {
			case qerr == nil:
				uu, _ := ids.ParseUUID(u)
				n, err = s.Authn.RevokeProviderSessions(ctx, tx, provider, uu, "", "provider_logout")
			case !db.IsNoRows(qerr):
				return qerr
			}
		}
		if err != nil {
			return err
		}
		return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.Actor{Type: "service", ID: ids.Format("idp", provider)}, Action: "session.provider_logout", Outcome: audit.Success,
			Detail: map[string]any{"sessions_ended": n}})
	})
}

type logoutClaims struct {
	Subject, Session, ID string
	Expires              time.Time
}

// LogoutURL is where the browser goes to end the provider's own session, or
// empty when there is none to end. It reads what it needs, then asks the
// provider for its address without holding a transaction.
func (s *Service) LogoutURL(ctx context.Context, p *authn.Principal) string {
	var provider string
	_ = s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT COALESCE(provider_id::text, '') FROM sessions WHERE id = $1", p.Session.String()).Scan(&provider)
	})
	id, err := ids.ParseUUID(provider)
	if provider == "" || err != nil {
		return ""
	}
	pr, err := s.prepare(ctx, p.Tenant, id)
	if err != nil || pr.row.kind != "oidc" || pr.row.status != "active" || s.Held != nil && s.Held() {
		return ""
	}
	var out string
	_ = s.callout(ctx, id, func(ctx context.Context) error {
		out = pr.oidc.EndSessionURL(ctx, "", s.base()+"/signin")
		return nil
	})
	return out
}

// SessionProvider returns the provider that a session came from.
func (s *Service) SessionProvider(ctx context.Context, p *authn.Principal) (ids.UUID, error) {
	var provider *string
	if err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT provider_id::text FROM sessions WHERE id = $1", p.Session.String()).Scan(&provider)
	}); err != nil {
		return ids.Nil, err
	}
	if provider == nil {
		return ids.Nil, fmt.Errorf("%w: this session did not come from an identity provider", ErrState)
	}
	return ids.ParseUUID(*provider)
}
