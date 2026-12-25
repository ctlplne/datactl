package api

import (
	"context"
	"net/http"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/ids"
)

func (a *API) registerUsers() {
	type listIn struct {
		Limit
		After string `query:"after" maxLength:"40"`
		Query string `query:"q" maxLength:"200" doc:"Part of a name or email"`
	}
	Register(a, Op{ID: "list-users", Method: http.MethodGet, Path: "/api/v1/users", Tag: "People and roles", Permission: authz.UsersRead, Summary: "List people"},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*struct{ Body Page[authn.User] }, error) {
			us, err := a.deps.Authn.Users(ctx, p, in.Query, in.After, in.Limit.Limit+1)
			if err != nil {
				return nil, err
			}
			return &struct{ Body Page[authn.User] }{PageOf(us, in.Limit.Limit, func(u authn.User) string { return u.ID })}, nil
		})
	type inviteIn struct {
		Body struct {
			Email string            `json:"email" format:"email" maxLength:"320"`
			Name  string            `json:"name" minLength:"1" maxLength:"200"`
			Roles []authn.RoleGrant `json:"roles" maxItems:"50"`
		}
	}
	Register(a, Op{ID: "invite-user", Method: http.MethodPost, Path: "/api/v1/users", Tag: "People and roles", Permission: authz.UsersManage, StepUp: true,
		Summary: "Invite a person", Description: "Returns a one-time invitation token for the link. It is shown once.", Status: http.StatusCreated},
		func(ctx context.Context, p *authn.Principal, in *inviteIn) (*struct{ Body authn.Invited }, error) {
			if len(in.Body.Roles) > 0 && !p.Access.Can(authz.RolesManage) {
				return nil, Fail(http.StatusForbidden, "forbidden", "You may invite people but not give them roles.")
			}
			out, err := a.deps.Authn.Invite(ctx, p, authn.InviteInput{Email: in.Body.Email, Name: in.Body.Name, Roles: in.Body.Roles})
			if err != nil {
				return nil, err
			}
			return &struct{ Body authn.Invited }{*out}, nil
		})
	type acceptIn struct {
		remote
		Body struct {
			Token    string `json:"token" maxLength:"100"`
			Password string `json:"password" minLength:"12" maxLength:"1024"`
		}
	}
	Register(a, Op{ID: "accept-invite", Method: http.MethodPost, Path: "/api/v1/invites/accept", Tag: "People and roles", Public: true,
		Summary: "Accept an invitation, choose a password and sign in"},
		func(ctx context.Context, _ *authn.Principal, in *acceptIn) (*sessionOut, error) {
			out, err := a.deps.Authn.AcceptInvite(ctx, in.Body.Token, in.Body.Password, RemoteAddr(ctx), in.Agent)
			if err != nil {
				return nil, err
			}
			return a.signedIn(out), nil
		})
	type userID struct {
		ID string `path:"id" maxLength:"40"`
	}
	type rolesIn struct {
		userID
		Body struct {
			Roles []authn.RoleGrant `json:"roles" maxItems:"50"`
		}
	}
	Register(a, Op{ID: "set-user-roles", Method: http.MethodPut, Path: "/api/v1/users/{id}/roles", Tag: "People and roles", Permission: authz.RolesManage, StepUp: true,
		Summary: "Replace a person's direct roles"},
		func(ctx context.Context, p *authn.Principal, in *rolesIn) (*struct{ Body authn.User }, error) {
			id, err := ids.Parse("usr", in.ID)
			if err != nil {
				return nil, err
			}
			u, err := a.deps.Authn.SetRoles(ctx, p, id, in.Body.Roles)
			if err != nil {
				return nil, err
			}
			return &struct{ Body authn.User }{*u}, nil
		})
	type statusIn struct {
		userID
		Body struct {
			Status string `json:"status" enum:"active,suspended,departed"`
			Reason string `json:"reason" minLength:"1" maxLength:"200"`
		}
	}
	Register(a, Op{ID: "set-user-status", Method: http.MethodPost, Path: "/api/v1/users/{id}/status", Tag: "People and roles", Permission: authz.UsersManage, StepUp: true,
		Summary: "Suspend, reactivate or offboard a person", Description: "Suspension and offboarding end every session and API token at once. Offboarding also removes roles and reports owned data for reassignment."},
		func(ctx context.Context, p *authn.Principal, in *statusIn) (*struct{ Body authn.User }, error) {
			id, err := ids.Parse("usr", in.ID)
			if err != nil {
				return nil, err
			}
			u, err := a.deps.Authn.SetStatus(ctx, p, id, in.Body.Status, in.Body.Reason)
			if err != nil {
				return nil, err
			}
			return &struct{ Body authn.User }{*u}, nil
		})
	type resetIn struct {
		userID
		Body struct {
			Reason string `json:"reason" minLength:"10" maxLength:"200" doc:"How you confirmed the person's identity"`
		}
	}
	Register(a, Op{ID: "reset-user-factor", Method: http.MethodPost, Path: "/api/v1/users/{id}/reset-factor", Tag: "People and roles", Permission: authz.UsersManage, StepUp: true,
		Summary: "Remove a person's lost authenticator", Status: http.StatusNoContent},
		func(ctx context.Context, p *authn.Principal, in *resetIn) (*empty, error) {
			id, err := ids.Parse("usr", in.ID)
			if err != nil {
				return nil, err
			}
			return nil, a.deps.Authn.ResetFactor(ctx, p, id, in.Body.Reason)
		})
	Register(a, Op{ID: "list-roles", Method: http.MethodGet, Path: "/api/v1/roles", Tag: "People and roles", SignedIn: true, Summary: "List built-in roles and what they allow"},
		func(context.Context, *authn.Principal, *empty) (*struct{ Body Page[authz.Role] }, error) {
			return &struct{ Body Page[authz.Role] }{PageOf(authz.Roles(), 500, func(authz.Role) string { return "" })}, nil
		})
}

func (a *API) registerServices() {
	type listIn struct {
		Kind string `query:"kind" enum:"worker,gateway,agent,application,integration,endpoint,"`
	}
	Register(a, Op{ID: "list-services", Method: http.MethodGet, Path: "/api/v1/services", Tag: "Services", Permission: authz.ServicesRead, Summary: "List enrolled workers, gateways, agents and applications"},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*struct{ Body Page[authn.ServiceIdentity] }, error) {
			ss, err := a.deps.Authn.Services(ctx, p, in.Kind)
			if err != nil {
				return nil, err
			}
			return &struct{ Body Page[authn.ServiceIdentity] }{PageOf(ss, 1000, func(authn.ServiceIdentity) string { return "" })}, nil
		})
	type createIn struct {
		Body struct {
			Kind       string            `json:"kind" enum:"worker,gateway,agent,application,integration,endpoint"`
			Name       string            `json:"name" minLength:"1" maxLength:"200"`
			SiteID     string            `json:"site_id,omitempty" maxLength:"40"`
			Attributes map[string]string `json:"attributes,omitempty"`
		}
	}
	type created struct {
		authn.ServiceIdentity
		Token string `json:"token" doc:"Shown only once"`
	}
	Register(a, Op{ID: "create-service", Method: http.MethodPost, Path: "/api/v1/services", Tag: "Services", Permission: authz.ServicesManage, StepUp: true,
		Summary: "Enrol a worker, gateway, agent or application", Status: http.StatusCreated},
		func(ctx context.Context, p *authn.Principal, in *createIn) (*struct{ Body created }, error) {
			var site ids.UUID
			if in.Body.SiteID != "" {
				var err error
				if site, err = ids.Parse("sit", in.Body.SiteID); err != nil {
					return nil, err
				}
			}
			s, token, err := a.deps.Authn.CreateService(ctx, p, authn.ServiceInput{Kind: in.Body.Kind, Name: in.Body.Name, Site: site, Attributes: in.Body.Attributes})
			if err != nil {
				return nil, err
			}
			return &struct{ Body created }{created{*s, token}}, nil
		})
	type svcID struct {
		ID string `path:"id" maxLength:"40"`
	}
	type statusIn struct {
		svcID
		Body struct {
			Status string `json:"status" enum:"active,suspended,revoked"`
			Reason string `json:"reason" minLength:"1" maxLength:"200"`
		}
	}
	Register(a, Op{ID: "set-service-status", Method: http.MethodPost, Path: "/api/v1/services/{id}/status", Tag: "Services", Permission: authz.ServicesManage, StepUp: true,
		Summary: "Suspend, reactivate or revoke a service", Status: http.StatusNoContent},
		func(ctx context.Context, p *authn.Principal, in *statusIn) (*empty, error) {
			id, err := ids.Parse("svc", in.ID)
			if err != nil {
				return nil, err
			}
			return nil, a.deps.Authn.SetServiceStatus(ctx, p, id, in.Body.Status, in.Body.Reason)
		})
	Register(a, Op{ID: "rotate-service-token", Method: http.MethodPost, Path: "/api/v1/services/{id}/rotate", Tag: "Services", Permission: authz.ServicesManage, StepUp: true,
		Summary: "Replace a service token; the old one stops at once"},
		func(ctx context.Context, p *authn.Principal, in *svcID) (*struct{ Body ServiceToken }, error) {
			id, err := ids.Parse("svc", in.ID)
			if err != nil {
				return nil, err
			}
			tok, err := a.deps.Authn.RotateServiceToken(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &struct{ Body ServiceToken }{ServiceToken{tok}}, nil
		})
}

// ServiceToken is a rotated token.
type ServiceToken struct {
	Token string `json:"token" doc:"Shown only once"`
}
