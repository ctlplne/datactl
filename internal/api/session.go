package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/ids"
)

// Agent binds the User-Agent header. Embed it in an input type.
type Agent struct {
	Agent string `header:"User-Agent"`
}

// SessionBody describes the signed-in person and what they may do.
type SessionBody struct {
	User         MeUser             `json:"user"`
	Tenant       MeTenant           `json:"tenant"`
	Roles        []string           `json:"roles"`
	Permissions  []authz.Permission `json:"permissions" doc:"Permissions for the whole tenant"`
	Scoped       []authz.Permission `json:"scoped_permissions" doc:"Permissions limited to some sites or sources"`
	SecondFactor string             `json:"second_factor" enum:"verified,required,enrollment_required,optional,not_applicable" doc:"What the session still needs"`
	StepUpFresh  bool               `json:"step_up_fresh" doc:"The second factor was confirmed recently enough for sensitive actions"`
	CSRF         string             `json:"csrf,omitempty" doc:"Send as X-CSRF-Token with unsafe requests of this session; absent for tokens"`
}

// MeUser is the caller.
type MeUser struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Email     string     `json:"email"`
	TimeZone  string     `json:"time_zone"`
	AwayUntil *time.Time `json:"away_until,omitempty" doc:"Until when deputies answer for the person; absent when not away"`
}

// MeTenant is the tenant of the session.
type MeTenant struct {
	ID       string `json:"id"`
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	Platform bool   `json:"platform" doc:"This tenant holds the platform administrators"`
}

func (a *API) sessionBody(p *authn.Principal) SessionBody {
	b := SessionBody{
		User:   MeUser{ID: ids.Format("usr", p.ID), Name: p.Name, Email: p.Email, TimeZone: p.TimeZone, AwayUntil: p.AwayUntil},
		Tenant: MeTenant{ID: ids.Format("ten", p.Tenant), Slug: p.TenantSlug, Name: p.TenantName, Platform: p.PlatformTenant},
		Roles:  p.Access.Roles(), SecondFactor: p.MFAState(), StepUpFresh: a.deps.Authn.Fresh(p), CSRF: p.CSRF,
	}
	b.Permissions = p.Access.Permissions()
	b.Scoped = p.Access.ScopedPermissions()
	if p.Ready() != nil {
		b.Permissions, b.Scoped = nil, nil
	}
	if b.Permissions == nil {
		b.Permissions = []authz.Permission{}
	}
	if b.Scoped == nil {
		b.Scoped = []authz.Permission{}
	}
	if b.Roles == nil {
		b.Roles = []string{}
	}
	return b
}

type sessionOut struct {
	SetCookie http.Cookie `header:"Set-Cookie"`
	Body      SessionBody
}

func (a *API) signedIn(in *authn.SignedIn) *sessionOut {
	return &sessionOut{SetCookie: a.cookie(in.Token, in.ExpiresAt), Body: a.sessionBody(in.Principal)}
}

func (a *API) cookie(value string, expires time.Time) http.Cookie {
	c := http.Cookie{Name: a.CookieName(), Value: value, Path: "/", HttpOnly: true, Secure: a.deps.SecureCookies, SameSite: http.SameSiteStrictMode} //nolint:gosec // Secure is off only for loopback evaluation without TLS
	if value == "" {
		c.MaxAge = -1
	} else {
		c.Expires = expires
	}
	return c
}

type empty struct{}

func (a *API) registerInstallation() {
	Register(a, Op{ID: "get-installation", Method: http.MethodGet, Path: "/api/v1/installation", Tag: "Installation", Public: true,
		Summary: "Check whether the first administrator exists"},
		func(ctx context.Context, _ *authn.Principal, _ *empty) (*struct{ Body authn.Installation }, error) {
			in, err := a.deps.Authn.Installation(ctx)
			if err != nil {
				return nil, err
			}
			return &struct{ Body authn.Installation }{in}, nil
		})
	type claimIn struct {
		Agent
		Body struct {
			Code     string `json:"code" doc:"One-time setup code read privately on the server host"`
			Company  string `json:"company" minLength:"1" maxLength:"200"`
			Slug     string `json:"slug,omitempty" pattern:"^[a-z0-9][a-z0-9-]{1,62}$" doc:"Short tenant name used in links; derived from the company name when empty"`
			Name     string `json:"name" minLength:"1" maxLength:"200"`
			Email    string `json:"email" format:"email" maxLength:"320"`
			Password string `json:"password" minLength:"12" maxLength:"1024"`
		}
	}
	Register(a, Op{ID: "claim-installation", Method: http.MethodPost, Path: "/api/v1/installation/claim", Tag: "Installation", Public: true,
		Summary: "Create the first tenant and administrator with the setup code"},
		func(ctx context.Context, _ *authn.Principal, in *claimIn) (*sessionOut, error) {
			b := in.Body
			out, err := a.deps.Authn.Claim(ctx, authn.ClaimInput{Code: b.Code, Company: b.Company, Slug: b.Slug, Name: b.Name, Email: b.Email,
				Password: b.Password, RemoteAddr: RemoteAddr(ctx), UserAgent: in.Agent.Agent})
			if err != nil {
				return nil, err
			}
			return a.signedIn(out), nil
		})
}

func (a *API) registerSession() {
	type signInIn struct {
		Agent
		Body struct {
			Email    string `json:"email" maxLength:"320"`
			Password string `json:"password" maxLength:"1024"`
			Tenant   string `json:"tenant,omitempty" maxLength:"64" doc:"Tenant slug, when the person has accounts in more than one tenant"`
		}
	}
	Register(a, Op{ID: "sign-in", Method: http.MethodPost, Path: "/api/v1/session", Tag: "Session", Public: true,
		Summary: "Sign in with email and password", Description: "Answers 409 with code choose_tenant and the tenant list when the credentials match more than one tenant."},
		func(ctx context.Context, _ *authn.Principal, in *signInIn) (*sessionOut, error) {
			out, err := a.deps.Authn.SignIn(ctx, authn.SignInInput{Email: in.Body.Email, Password: in.Body.Password, Tenant: in.Body.Tenant,
				RemoteAddr: RemoteAddr(ctx), UserAgent: in.Agent.Agent})
			var choose *authn.ChooseTenant
			if errors.As(err, &choose) {
				return nil, &ChooseTenantProblem{Problem: *Fail(http.StatusConflict, "choose_tenant", "Choose which tenant to sign in to."), Tenants: choose.Tenants}
			}
			if err != nil {
				return nil, err
			}
			return a.signedIn(out), nil
		})
	Register(a, Op{ID: "get-session", Method: http.MethodGet, Path: "/api/v1/session", Tag: "Session", SignedIn: true, PendingMFA: true,
		Summary: "Show who is signed in and what they may do"},
		func(_ context.Context, p *authn.Principal, _ *empty) (*struct{ Body SessionBody }, error) {
			return &struct{ Body SessionBody }{a.sessionBody(p)}, nil
		})
	Register(a, Op{ID: "sign-out", Method: http.MethodDelete, Path: "/api/v1/session", Tag: "Session", SignedIn: true, PendingMFA: true,
		Summary: "Sign out", Status: http.StatusNoContent},
		func(ctx context.Context, p *authn.Principal, _ *empty) (*struct {
			SetCookie http.Cookie `header:"Set-Cookie"`
		}, error) {
			if _, err := a.deps.Authn.RevokeSessions(ctx, p, p.ID, p.Session, ids.Nil, "signed_out"); err != nil {
				return nil, err
			}
			return &struct {
				SetCookie http.Cookie `header:"Set-Cookie"`
			}{a.cookie("", time.Time{})}, nil
		})
	type codeIn struct {
		Body struct {
			Code string `json:"code" minLength:"6" maxLength:"20" doc:"Authenticator code or a recovery code"`
		}
	}
	Register(a, Op{ID: "verify-second-factor", Method: http.MethodPost, Path: "/api/v1/session/factor", Tag: "Session", SignedIn: true, PendingMFA: true,
		Summary: "Confirm the second factor for this session or a sensitive action"},
		func(ctx context.Context, p *authn.Principal, in *codeIn) (*struct{ Body SessionBody }, error) {
			if err := a.deps.Authn.VerifyFactor(ctx, p, in.Body.Code); err != nil {
				return nil, err
			}
			return &struct{ Body SessionBody }{a.sessionBody(p)}, nil
		})
	Register(a, Op{ID: "start-second-factor", Method: http.MethodPost, Path: "/api/v1/session/factor/enroll", Tag: "Session", SignedIn: true, PendingMFA: true,
		Summary: "Create a pending authenticator secret"},
		func(ctx context.Context, p *authn.Principal, _ *empty) (*struct{ Body authn.Enrollment }, error) {
			e, err := a.deps.Authn.StartFactor(ctx, p)
			if err != nil {
				return nil, err
			}
			return &struct{ Body authn.Enrollment }{*e}, nil
		})
	Register(a, Op{ID: "confirm-second-factor", Method: http.MethodPost, Path: "/api/v1/session/factor/confirm", Tag: "Session", SignedIn: true, PendingMFA: true,
		Summary: "Activate the pending authenticator and receive recovery codes"},
		func(ctx context.Context, p *authn.Principal, in *codeIn) (*struct{ Body RecoveryCodes }, error) {
			codes, err := a.deps.Authn.ConfirmFactor(ctx, p, in.Body.Code)
			if err != nil {
				return nil, err
			}
			return &struct{ Body RecoveryCodes }{RecoveryCodes{Codes: codes}}, nil
		})
	type profileIn struct {
		Body struct {
			Name     string `json:"name" minLength:"1" maxLength:"200"`
			TimeZone string `json:"time_zone" maxLength:"64" doc:"IANA time zone, for example Europe/Berlin"`
		}
	}
	Register(a, Op{ID: "update-profile", Method: http.MethodPatch, Path: "/api/v1/me", Tag: "Session", SignedIn: true,
		Summary: "Change your name or time zone", Status: http.StatusNoContent},
		func(ctx context.Context, p *authn.Principal, in *profileIn) (*empty, error) {
			return nil, a.deps.Authn.UpdateProfile(ctx, p, in.Body.Name, in.Body.TimeZone)
		})
	type passwordIn struct {
		Body struct {
			Current string `json:"current" maxLength:"1024"`
			New     string `json:"new" minLength:"12" maxLength:"1024"`
		}
	}
	Register(a, Op{ID: "change-password", Method: http.MethodPost, Path: "/api/v1/me/password", Tag: "Session", SignedIn: true,
		Summary: "Change your password and end your other sessions", Status: http.StatusNoContent},
		func(ctx context.Context, p *authn.Principal, in *passwordIn) (*empty, error) {
			return nil, a.deps.Authn.ChangePassword(ctx, p, in.Body.Current, in.Body.New)
		})
	Register(a, Op{ID: "list-my-sessions", Method: http.MethodGet, Path: "/api/v1/me/sessions", Tag: "Session", SignedIn: true, Summary: "List your active sessions"},
		func(ctx context.Context, p *authn.Principal, _ *empty) (*struct{ Body Page[authn.Session] }, error) {
			ss, err := a.deps.Authn.Sessions(ctx, p, p.ID)
			if err != nil {
				return nil, err
			}
			return &struct{ Body Page[authn.Session] }{PageOf(ss, 500, func(authn.Session) string { return "" })}, nil
		})
	Register(a, Op{ID: "end-my-session", Method: http.MethodDelete, Path: "/api/v1/me/sessions/{id}", Tag: "Session", SignedIn: true,
		Summary: "End one of your sessions", Status: http.StatusNoContent},
		func(ctx context.Context, p *authn.Principal, in *PathID) (*empty, error) {
			id, err := ids.Parse("ses", in.ID)
			if err != nil {
				return nil, err
			}
			n, err := a.deps.Authn.RevokeSessions(ctx, p, p.ID, id, ids.Nil, "ended_by_user")
			if err == nil && n == 0 {
				err = authn.ErrNotFound
			}
			return nil, err
		})
	Register(a, Op{ID: "list-my-tokens", Method: http.MethodGet, Path: "/api/v1/me/tokens", Tag: "Session", SignedIn: true, Summary: "List your API tokens"},
		func(ctx context.Context, p *authn.Principal, _ *empty) (*struct{ Body Page[authn.APIToken] }, error) {
			ts, err := a.deps.Authn.APITokens(ctx, p)
			if err != nil {
				return nil, err
			}
			return &struct{ Body Page[authn.APIToken] }{PageOf(ts, 500, func(authn.APIToken) string { return "" })}, nil
		})
	type tokenIn struct {
		Body struct {
			Name        string             `json:"name" minLength:"1" maxLength:"200"`
			Permissions []authz.Permission `json:"permissions" minItems:"1" maxItems:"100"`
			Days        int                `json:"days" minimum:"1" maximum:"366" doc:"Lifetime in days"`
		}
	}
	Register(a, Op{ID: "create-my-token", Secret: true, Method: http.MethodPost, Path: "/api/v1/me/tokens", Tag: "Session", SignedIn: true, StepUp: true,
		Summary: "Create an API token; its value is shown once", Status: http.StatusCreated},
		func(ctx context.Context, p *authn.Principal, in *tokenIn) (*struct{ Body NewToken }, error) {
			t, value, err := a.deps.Authn.CreateAPIToken(ctx, p, in.Body.Name, in.Body.Permissions, time.Duration(in.Body.Days)*24*time.Hour)
			if err != nil {
				return nil, err
			}
			return &struct{ Body NewToken }{NewToken{APIToken: *t, Value: value}}, nil
		})
	Register(a, Op{ID: "revoke-my-token", Method: http.MethodDelete, Path: "/api/v1/me/tokens/{id}", Tag: "Session", SignedIn: true,
		Summary: "Revoke one of your API tokens", Status: http.StatusNoContent},
		func(ctx context.Context, p *authn.Principal, in *PathID) (*empty, error) {
			id, err := ids.Parse("tok", in.ID)
			if err != nil {
				return nil, err
			}
			return nil, a.deps.Authn.RevokeAPIToken(ctx, p, id)
		})
}

// ChooseTenantProblem extends the problem document with the choices.
type ChooseTenantProblem struct {
	Problem
	Tenants []authn.TenantChoice `json:"tenants"`
}

func (p *ChooseTenantProblem) Error() string { return p.Problem.Error() }

// RecoveryCodes are shown once.
type RecoveryCodes struct {
	Codes []string `json:"codes" doc:"Each code works once. Store them where you keep other emergency credentials."`
}

// NewToken is a created token with its value.
type NewToken struct {
	authn.APIToken
	Value string `json:"value" doc:"Shown only once"`
}
