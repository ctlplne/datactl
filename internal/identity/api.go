package identity

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

type body[T any] struct{ Body T }

type redirectBody struct {
	RedirectURL string `json:"redirect_url" doc:"Send the browser here"`
}

type cookieOut struct {
	SetCookie []string `header:"Set-Cookie"`
	Body      redirectBody
}

func init() {
	for _, e := range []struct {
		err    error
		status int
		code   string
	}{{ErrInvalid, http.StatusBadRequest, "invalid_request"}, {ErrNotFound, http.StatusNotFound, "not_found"}, {ErrConflict, http.StatusConflict, "conflict"},
		{ErrState, http.StatusConflict, "state"}, {ErrCredential, http.StatusConflict, "credential_required"}, {ErrProvider, http.StatusBadGateway, "provider_unavailable"}, {ErrBusy, http.StatusTooManyRequests, "busy"}} {
		api.MapError(e.err, e.status, e.code)
	}
}

func (s *Service) ssoCookie(a *api.API, value string, kind string, clear bool) string {
	name, sameSite := "datactl_sso", http.SameSiteLaxMode
	secure := a.Secure()
	if secure {
		name = "__Host-datactl-sso"
		if kind == "saml" {
			sameSite = http.SameSiteNoneMode // the provider posts the response from another site
		}
	}
	c := http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: secure, SameSite: sameSite, MaxAge: int(attemptLifetime.Seconds())} //nolint:gosec // Secure is off only for loopback evaluation without TLS
	if clear {
		c.MaxAge = -1
	}
	return c.String()
}

func cookieValue(header, name string) string {
	for part := range strings.SplitSeq(header, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		if k == name {
			return v
		}
	}
	return ""
}

// Register adds the operations of this package.
func (s *Service) Register(a *api.API) {
	const tag = "Single sign-on"
	parseID := func(id string) (ids.UUID, error) { return ids.Parse("idp", id) }
	cookieName := func() string {
		if a.Secure() {
			return "__Host-datactl-sso"
		}
		return "datactl_sso"
	}

	// The sign-in page asks which providers to offer for an address.
	type offersIn struct {
		Email string `query:"email" maxLength:"320"`
	}
	api.Register(a, api.Op{ID: "list-sso-offers", Method: http.MethodGet, Path: "/api/v1/sso/offers", Tag: tag, Public: true,
		Summary: "List the providers to offer for an email address", Description: "Answers from the mail domain only, so that an address that nobody has gets the same answer as one that somebody has."},
		func(ctx context.Context, _ *authn.Principal, in *offersIn) (*body[struct {
			Providers []Offer `json:"providers"`
		}], error) {
			o, err := s.Offers(ctx, in.Email)
			return &body[struct {
				Providers []Offer `json:"providers"`
			}]{struct {
				Providers []Offer `json:"providers"`
			}{o}}, err
		})
	type startIn struct {
		Body struct {
			Provider string `json:"provider" maxLength:"40" doc:"idp_…"`
			Next     string `json:"next,omitempty" maxLength:"500" doc:"A path in the console to return to"`
			Hint     string `json:"login_hint,omitempty" maxLength:"320"`
		}
	}
	api.Register(a, api.Op{ID: "start-sso", Method: http.MethodPost, Path: "/api/v1/sso/start", Tag: tag, Public: true,
		Summary: "Start signing in at a provider", Description: "Sets a cookie that ties the sign-in to this browser and returns the address to send the browser to."},
		func(ctx context.Context, _ *authn.Principal, in *startIn) (*cookieOut, error) {
			id, err := parseID(in.Body.Provider)
			if err != nil {
				return nil, err
			}
			st, err := s.Start(ctx, StartInput{Provider: id, Purpose: "login", Next: in.Body.Next, Hint: in.Body.Hint, Remote: api.RemoteAddr(ctx)})
			if err != nil {
				return nil, err
			}
			_, kind, _ := s.tenantOf(ctx, id)
			return &cookieOut{SetCookie: []string{s.ssoCookie(a, st.Binding, kind, false)}, Body: redirectBody{st.Redirect}}, nil
		})

	type redirectOut struct {
		Status    int
		Location  string   `header:"Location"`
		SetCookie []string `header:"Set-Cookie"`
	}
	finishOut := func(o *Outcome, err error, kind string) (*redirectOut, error) {
		if err != nil {
			return nil, err
		}
		r := &redirectOut{Status: http.StatusFound, Location: o.Redirect, SetCookie: []string{s.ssoCookie(a, "", kind, true)}}
		if o.SignedIn != nil {
			c := a.SessionCookie(o.SignedIn.Token, o.SignedIn.ExpiresAt)
			r.SetCookie = append(r.SetCookie, c.String())
		}
		if r.Location == "" {
			r.Location = "/signin?sso_error=" + url.QueryEscape(o.Error)
		}
		return r, nil
	}
	type callbackIn struct {
		api.PathID
		api.Agent
		Code   string `query:"code" maxLength:"2000"`
		State  string `query:"state" maxLength:"200"`
		Error  string `query:"error" maxLength:"200"`
		Cookie string `header:"Cookie"`
	}
	api.Register(a, api.Op{ID: "sso-oidc-callback", Method: http.MethodGet, Path: "/api/v1/sso/oidc/{id}/callback", Tag: tag, Public: true, Status: http.StatusFound,
		Summary: "Receive the browser that returns from an OpenID Connect provider", Description: "Redirects into the console; a failure redirects to the sign-in page with a code."},
		func(ctx context.Context, _ *authn.Principal, in *callbackIn) (*redirectOut, error) {
			id, err := parseID(in.ID)
			if err != nil {
				return &redirectOut{Status: http.StatusFound, Location: "/signin?sso_error=provider_unknown"}, nil //nolint:nilerr // a malformed identifier is a provider that does not exist, and the browser gets a redirect with a code
			}
			v := url.Values{"code": {in.Code}, "state": {in.State}, "error": {in.Error}}
			o, err := s.CompleteOIDC(ctx, Callback{Provider: id, Values: v, Binding: cookieValue(in.Cookie, cookieName()), Remote: api.RemoteAddr(ctx), Agent: in.Agent.Agent})
			return finishOut(o, err, "oidc")
		})
	type acsIn struct {
		api.PathID
		api.Agent
		Cookie  string `header:"Cookie"`
		RawBody []byte
	}
	api.Register(a, api.Op{ID: "sso-saml-acs", Method: http.MethodPost, Path: "/api/v1/sso/saml/{id}/acs", Tag: tag, Public: true, Status: http.StatusFound, MaxBody: 640 << 10,
		Summary: "Receive the SAML response that a provider posts", Description: "The assertion consumer service. The body is the form that the provider's page submits."},
		func(ctx context.Context, _ *authn.Principal, in *acsIn) (*redirectOut, error) {
			id, err := parseID(in.ID)
			if err != nil {
				return &redirectOut{Status: http.StatusFound, Location: "/signin?sso_error=provider_unknown"}, nil //nolint:nilerr // a malformed identifier is a provider that does not exist, and the browser gets a redirect with a code
			}
			v, err := url.ParseQuery(string(in.RawBody))
			if err != nil {
				return &redirectOut{Status: http.StatusFound, Location: "/signin?sso_error=response_invalid"}, nil //nolint:nilerr // a malformed identifier is a provider that does not exist, and the browser gets a redirect with a code
			}
			o, err := s.CompleteSAML(ctx, Callback{Provider: id, Values: v, Binding: cookieValue(in.Cookie, cookieName()), Remote: api.RemoteAddr(ctx), Agent: in.Agent.Agent})
			return finishOut(o, err, "saml")
		})
	type metaOut struct {
		ContentType string `header:"Content-Type"`
		Body        []byte
	}
	api.Register(a, api.Op{ID: "sso-saml-metadata", Method: http.MethodGet, Path: "/api/v1/sso/saml/{id}/metadata", Tag: tag, Public: true,
		Summary: "Our SAML metadata for a provider", Description: "Metadata is public by design; it holds the entity identifier, the endpoint and the public certificate."},
		func(ctx context.Context, _ *authn.Principal, in *api.PathID) (*metaOut, error) {
			id, err := parseID(in.ID)
			if err != nil {
				return nil, ErrNotFound
			}
			md, err := s.SPMetadata(ctx, id)
			if err != nil {
				return nil, err
			}
			return &metaOut{ContentType: "application/samlmetadata+xml", Body: md}, nil
		})
	type jwksOut struct {
		Body struct {
			Keys []map[string]string `json:"keys"`
		}
	}
	api.Register(a, api.Op{ID: "sso-oidc-jwks", Method: http.MethodGet, Path: "/api/v1/sso/oidc/{id}/jwks", Tag: tag, Public: true,
		Summary: "The public key of an OpenID Connect client that signs its requests", Description: "Only providers that use private-key client authentication have one."},
		func(ctx context.Context, _ *authn.Principal, in *api.PathID) (*jwksOut, error) {
			id, err := parseID(in.ID)
			if err != nil {
				return nil, ErrNotFound
			}
			k, err := s.ClientKey(ctx, id)
			if err != nil {
				return nil, err
			}
			o := &jwksOut{}
			o.Body.Keys = []map[string]string{k}
			return o, nil
		})
	type logoutIn struct {
		api.PathID
		RawBody []byte
	}
	api.Register(a, api.Op{ID: "sso-oidc-backchannel-logout", Method: http.MethodPost, Path: "/api/v1/sso/oidc/{id}/backchannel-logout", Tag: tag, Public: true, Status: http.StatusOK, MaxBody: 32 << 10,
		Summary: "Receive a back-channel logout token from an OpenID Connect provider", Description: "Ends the sessions that the token names. Anything but a valid token of the provider is refused."},
		func(ctx context.Context, _ *authn.Principal, in *logoutIn) (*struct {
			CacheControl string `header:"Cache-Control"`
		}, error) {
			id, err := parseID(in.ID)
			if err != nil {
				return nil, ErrNotFound
			}
			v, err := url.ParseQuery(string(in.RawBody))
			if err != nil {
				return nil, api.Fail(http.StatusBadRequest, "invalid_request", "The body is not a form.")
			}
			if err := s.BackchannelLogout(ctx, id, v.Get("logout_token")); err != nil {
				if code, ok := codeOf(err); ok {
					return nil, api.Fail(http.StatusBadRequest, "logout_refused", "The logout token was not accepted ("+code+").")
				}
				return nil, err
			}
			return &struct {
				CacheControl string `header:"Cache-Control"`
			}{"no-store"}, nil
		})

	// People who are signed in.
	api.Register(a, api.Op{ID: "sso-logout", Method: http.MethodPost, Path: "/api/v1/sso/logout", Tag: tag, SignedIn: true, PendingMFA: true,
		Summary: "Sign out and learn where to end the provider's session", Description: "Ends this session. When it came from an OpenID Connect provider that has a logout address, the answer names it."},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*struct {
			SetCookie string `header:"Set-Cookie"`
			Body      struct {
				RedirectURL string `json:"redirect_url,omitempty"`
			}
		}, error) {
			out := &struct {
				SetCookie string `header:"Set-Cookie"`
				Body      struct {
					RedirectURL string `json:"redirect_url,omitempty"`
				}
			}{}
			out.Body.RedirectURL = s.LogoutURL(ctx, p)
			if _, err := s.Authn.RevokeSessions(ctx, p, p.ID, p.Session, ids.Nil, "signed_out"); err != nil {
				return nil, err
			}
			c := a.SessionCookie("", time.Time{})
			out.SetCookie = c.String()
			return out, nil
		})
	api.Register(a, api.Op{ID: "start-sso-step-up", Method: http.MethodPost, Path: "/api/v1/session/step-up/sso", Tag: tag, SignedIn: true, PendingMFA: true,
		Summary: "Confirm a sensitive action with the identity provider that signed you in", Description: "The provider asks you to authenticate again. It counts as a second factor only when the tenant says that the provider's authentication does."},
		func(ctx context.Context, p *authn.Principal, in *struct {
			Body struct {
				Next string `json:"next,omitempty" maxLength:"500"`
			}
		}) (*cookieOut, error) {
			prov, err := s.SessionProvider(ctx, p)
			if err != nil {
				return nil, err
			}
			st, err := s.Start(ctx, StartInput{Provider: prov, Purpose: "step_up", Next: in.Body.Next, Principal: p})
			if err != nil {
				return nil, err
			}
			_, kind, _ := s.tenantOf(ctx, prov)
			return &cookieOut{SetCookie: []string{s.ssoCookie(a, st.Binding, kind, false)}, Body: redirectBody{st.Redirect}}, nil
		})
	api.Register(a, api.Op{ID: "link-my-identity", Method: http.MethodPost, Path: "/api/v1/me/identity-links", Tag: tag, SignedIn: true, StepUp: true,
		Summary: "Link your account to an identity provider by signing in there", Description: "Proof by the person: you are signed in here and sign in at the provider, and then the provider's identity belongs to this account."},
		func(ctx context.Context, p *authn.Principal, in *struct {
			Body struct {
				Provider string `json:"provider" maxLength:"40"`
				Next     string `json:"next,omitempty" maxLength:"500"`
			}
		}) (*cookieOut, error) {
			id, err := parseID(in.Body.Provider)
			if err != nil {
				return nil, err
			}
			st, err := s.Start(ctx, StartInput{Provider: id, Purpose: "link", Next: in.Body.Next, Principal: p})
			if err != nil {
				return nil, err
			}
			_, kind, _ := s.tenantOf(ctx, id)
			return &cookieOut{SetCookie: []string{s.ssoCookie(a, st.Binding, kind, false)}, Body: redirectBody{st.Redirect}}, nil
		})

	// Administration.
	const manage = authz.SettingsManage
	api.Register(a, api.Op{ID: "list-identity-providers", Method: http.MethodGet, Path: "/api/v1/identity-providers", Tag: tag, Permission: manage, Summary: "List identity providers"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Provider]], error) {
			l, err := s.Providers(ctx, p)
			return &body[api.Page[Provider]]{api.PageOf(l, 500, func(Provider) string { return "" })}, err
		})
	api.Register(a, api.Op{ID: "create-identity-provider", Method: http.MethodPost, Path: "/api/v1/identity-providers", Tag: tag, Permission: manage, StepUp: true, Status: http.StatusCreated,
		Summary: "Add an identity provider as a draft", Description: "Nothing signs in through it before a test succeeded and an administrator activated it."},
		func(ctx context.Context, p *authn.Principal, in *body[Input]) (*body[Provider], error) {
			v, err := s.Create(ctx, p, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Provider]{*v}, nil
		})
	api.Register(a, api.Op{ID: "get-identity-provider", Method: http.MethodGet, Path: "/api/v1/identity-providers/{id}", Tag: tag, Permission: manage, Summary: "Show an identity provider"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Provider], error) {
			id, err := parseID(in.ID)
			if err != nil {
				return nil, err
			}
			v, err := s.Get(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[Provider]{*v}, nil
		})
	type patchIn struct {
		api.PathID
		Body Input
	}
	api.Register(a, api.Op{ID: "update-identity-provider", Method: http.MethodPatch, Path: "/api/v1/identity-providers/{id}", Tag: tag, Permission: manage, StepUp: true,
		Summary: "Change an identity provider", Description: "An active provider that is changed goes back to draft until it is tested and activated again."},
		func(ctx context.Context, p *authn.Principal, in *patchIn) (*body[Provider], error) {
			id, err := parseID(in.ID)
			if err != nil {
				return nil, err
			}
			v, err := s.Update(ctx, p, id, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Provider]{*v}, nil
		})
	api.Register(a, api.Op{ID: "delete-identity-provider", Method: http.MethodDelete, Path: "/api/v1/identity-providers/{id}", Tag: tag, Permission: manage, StepUp: true, Status: http.StatusNoContent,
		Summary: "Delete an identity provider that is not active"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*struct{}, error) {
			id, err := parseID(in.ID)
			if err != nil {
				return nil, err
			}
			return nil, s.Delete(ctx, p, id)
		})
	api.Register(a, api.Op{ID: "test-identity-provider", Method: http.MethodPost, Path: "/api/v1/identity-providers/{id}/test", Tag: tag, Permission: manage, StepUp: true,
		Summary: "Start a test sign-in that signs nobody in", Description: "A real round trip: the provider authenticates you again and the answer is shown in test-result without being stored. The test also makes the provider eligible for activation."},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*cookieOut, error) {
			id, err := parseID(in.ID)
			if err != nil {
				return nil, err
			}
			st, err := s.Start(ctx, StartInput{Provider: id, Purpose: "test", Principal: p})
			if err != nil {
				return nil, err
			}
			_, kind, _ := s.tenantOf(ctx, id)
			return &cookieOut{SetCookie: []string{s.ssoCookie(a, st.Binding, kind, false)}, Body: redirectBody{st.Redirect}}, nil
		})
	api.Register(a, api.Op{ID: "get-sso-test-result", Method: http.MethodGet, Path: "/api/v1/sso-tests/{id}", Tag: tag, Permission: manage, Secret: true,
		Summary: "Read what a test sign-in showed", Description: "Shown once, to the administrator who ran the test, within five minutes, from the memory of the server that received it."},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[TestResult], error) {
			id, err := ids.Parse("sso", in.ID)
			if err != nil {
				return nil, err
			}
			r, err := s.TakeTest(p, id)
			if err != nil {
				return nil, err
			}
			return &body[TestResult]{*r}, nil
		})
	for _, op := range []struct {
		id, path, sum string
		fn            func(context.Context, *authn.Principal, ids.UUID) (*Provider, error)
	}{
		{"activate-identity-provider", "activate", "Make a tested provider available for sign-in", s.Activate},
		{"disable-identity-provider", "disable", "Stop sign-in through a provider, end its sessions and remove the roles it granted", s.Disable},
	} {
		api.Register(a, api.Op{ID: op.id, Method: http.MethodPost, Path: "/api/v1/identity-providers/{id}/" + op.path, Tag: tag, Permission: manage, StepUp: true, Summary: op.sum},
			func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Provider], error) {
				id, err := parseID(in.ID)
				if err != nil {
					return nil, err
				}
				v, err := op.fn(ctx, p, id)
				if err != nil {
					return nil, err
				}
				return &body[Provider]{*v}, nil
			})
	}
	api.Register(a, api.Op{ID: "rotate-identity-provider", Method: http.MethodPost, Path: "/api/v1/identity-providers/{id}/rotate", Tag: tag, Permission: manage, StepUp: true,
		Summary: "Renew a secret, our signing key or the pinned certificates"},
		func(ctx context.Context, p *authn.Principal, in *struct {
			api.PathID
			Body RotateInput
		}) (*body[Provider], error) {
			id, err := parseID(in.ID)
			if err != nil {
				return nil, err
			}
			v, err := s.Rotate(ctx, p, id, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Provider]{*v}, nil
		})

	// Role mappings.
	type mappingsBody struct {
		Mappings []Mapping `json:"mappings" maxItems:"200"`
	}
	scopeOf := func(id string) (*ids.UUID, error) {
		if id == "scim" {
			return nil, nil
		}
		u, err := parseID(id)
		return &u, err
	}
	api.Register(a, api.Op{ID: "get-role-mappings", Method: http.MethodGet, Path: "/api/v1/identity-mappings/{id}", Tag: tag, Permission: manage,
		Summary: "Show which groups mean which roles", Description: "The id is a provider, or scim for the groups that provisioning sends."},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[mappingsBody], error) {
			sc, err := scopeOf(in.ID)
			if err != nil {
				return nil, err
			}
			m, err := s.Mappings(ctx, p, sc)
			return &body[mappingsBody]{mappingsBody{m}}, err
		})
	api.Register(a, api.Op{ID: "set-role-mappings", Method: http.MethodPut, Path: "/api/v1/identity-mappings/{id}", Tag: tag, Permission: authz.RolesManage, StepUp: true,
		Summary: "Replace the mapping from groups to roles", Description: "Platform roles are refused. The roles of everybody it touches are recomputed in the same step, and a change that would leave no administrator is refused."},
		func(ctx context.Context, p *authn.Principal, in *struct {
			api.PathID
			Body mappingsBody
		}) (*body[mappingsBody], error) {
			sc, err := scopeOf(in.ID)
			if err != nil {
				return nil, err
			}
			m, err := s.SetMappings(ctx, p, sc, in.Body.Mappings)
			return &body[mappingsBody]{mappingsBody{m}}, err
		})
	api.Register(a, api.Op{ID: "preview-role-mappings", Method: http.MethodPost, Path: "/api/v1/identity-mappings/{id}/preview", Tag: tag, Permission: authz.RolesManage,
		Summary: "Show what a mapping would do to the people who exist", Description: "Changes nothing."},
		func(ctx context.Context, p *authn.Principal, in *struct {
			api.PathID
			Body mappingsBody
		}) (*body[Preview], error) {
			sc, err := scopeOf(in.ID)
			if err != nil {
				return nil, err
			}
			v, err := s.PreviewMappings(ctx, p, sc, in.Body.Mappings)
			if err != nil {
				return nil, err
			}
			return &body[Preview]{*v}, nil
		})

	// People and domains.
	api.Register(a, api.Op{ID: "set-emergency-access", Method: http.MethodPut, Path: "/api/v1/users/{id}/emergency-access", Tag: tag, Permission: authz.UsersManage, StepUp: true,
		Summary: "Name or release an emergency account", Description: "An emergency account may sign in with a password while single sign-on is enforced. Every use is announced to every administrator."},
		func(ctx context.Context, p *authn.Principal, in *struct {
			api.PathID
			Body struct {
				Enabled bool `json:"enabled"`
			}
		}) (*body[authn.User], error) {
			id, err := ids.Parse("usr", in.ID)
			if err != nil {
				return nil, err
			}
			u, err := s.Authn.SetEmergencyAccess(ctx, p, id, in.Body.Enabled)
			if err != nil {
				return nil, err
			}
			return &body[authn.User]{*u}, nil
		})
	api.Register(a, api.Op{ID: "offer-identity-link", Method: http.MethodPost, Path: "/api/v1/users/{id}/identity-offers", Tag: tag, Permission: authz.UsersManage, StepUp: true, Status: http.StatusNoContent,
		Summary: "Allow the next sign-in at a provider to take over a local account", Description: "The administrator's explicit act: for seven days, a sign-in at the provider whose verified address equals this account's address is linked to it."},
		func(ctx context.Context, p *authn.Principal, in *struct {
			api.PathID
			Body struct {
				Provider string `json:"provider" maxLength:"40"`
			}
		}) (*struct{}, error) {
			uid, err := ids.Parse("usr", in.ID)
			if err != nil {
				return nil, err
			}
			pid, err := parseID(in.Body.Provider)
			if err != nil {
				return nil, err
			}
			return nil, s.OfferLink(ctx, p, uid, pid)
		})
	api.Register(a, api.Op{ID: "verify-identity-domain", Method: http.MethodPost, Path: "/api/v1/platform/identity-domains/verify", Tag: tag, Permission: authz.PlatformTenants, StepUp: true, Status: http.StatusNoContent,
		Summary: "Confirm that a tenant controls a mail domain", Description: "A domain routes the sign-in page to a provider only after a platform administrator confirmed it, unless a platform administrator added it."},
		func(ctx context.Context, p *authn.Principal, in *struct {
			Body struct {
				Tenant string `json:"tenant" maxLength:"64" doc:"Tenant slug"`
				Domain string `json:"domain" maxLength:"253"`
			}
		}) (*struct{}, error) {
			return nil, s.VerifyDomain(ctx, p, in.Body.Tenant, in.Body.Domain)
		})
	s.registerSCIM(a)
}

// SPMetadata is the SAML metadata that a provider needs from us.
func (s *Service) SPMetadata(ctx context.Context, provider ids.UUID) ([]byte, error) {
	tenant, kind, err := s.tenantOf(ctx, provider)
	if err != nil || kind != "saml" {
		return nil, ErrNotFound
	}
	var out []byte
	err = s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		x, err := s.load(ctx, tx, provider)
		if err != nil {
			return err
		}
		c, err := s.samlConfig(ctx, tx, tenant, x)
		if err != nil {
			return err
		}
		out = c.Metadata()
		return nil
	})
	return out, err
}

// ClientKey is the public key of an OpenID Connect client that signs its requests.
func (s *Service) ClientKey(ctx context.Context, provider ids.UUID) (map[string]string, error) {
	tenant, kind, err := s.tenantOf(ctx, provider)
	if err != nil || kind != "oidc" {
		return nil, ErrNotFound
	}
	var out map[string]string
	err = s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		x, err := s.load(ctx, tx, provider)
		if err != nil {
			return err
		}
		if x.cfg.OIDC == nil || x.cfg.OIDC.AuthMethod != "private_key_jwt" {
			return ErrNotFound
		}
		sec, err := s.openSecrets(ctx, tx, tenant, x)
		if err != nil {
			return err
		}
		k, err := crypto.ParseSPKey(sec.Key)
		if err != nil {
			return err
		}
		out = k.PublicJWK()
		return nil
	})
	return out, err
}
