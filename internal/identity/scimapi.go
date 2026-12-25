package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

const scimBase = "/api/v1/scim/v2"

type SCIMIn struct {
	Authorization string `header:"Authorization" required:"false"`
	IfMatch       string `header:"If-Match" required:"false"`
	IdempotencyID string `header:"Idempotency-Key" required:"false"`
	RequestID     string `header:"X-Request-Id" required:"false"`
	Date          string `header:"Date" required:"false"`
	Filter        string `query:"filter" maxLength:"500" required:"false"`
	StartIndex    int    `query:"startIndex" maximum:"1000000"`
	Count         int    `query:"count" maximum:"1000"`
}

// The four shapes of input: with or without a path identifier, with or without a body.
type SCIMBodyIn struct {
	SCIMIn
	RawBody []byte
}

type SCIMItemBodyIn struct {
	SCIMIn
	api.PathID
	RawBody []byte
}

// scimItemIn is what the handlers read, whatever shape came in.
type scimItemIn struct {
	SCIMIn
	ID      string
	RawBody []byte
}

type SCIMItemOnly struct {
	SCIMIn
	api.PathID
}

type scimOut struct {
	Status      int
	ContentType string `header:"Content-Type"`
	ETag        string `header:"ETag"`
	Location    string `header:"Location"`
	WWWAuth     string `header:"WWW-Authenticate"`
	Body        []byte
}

func scimReply(status int, v any, etagValue, location string) (*scimOut, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return &scimOut{Status: status, ContentType: "application/scim+json", ETag: etagValue, Location: location, Body: b}, nil
}

func scimErr(f *scimFailure) (*scimOut, error) {
	body := map[string]any{"schemas": []string{scimError}, "status": strconv.Itoa(f.status), "detail": f.detail}
	if f.scimTyp != "" {
		body["scimType"] = f.scimTyp
	}
	o, err := scimReply(f.status, body, "", "")
	if o != nil && f.status == http.StatusUnauthorized {
		o.WWWAuth = `Bearer realm="datactl"`
	}
	return o, err
}

func versionOf(m map[string]any) string {
	meta, _ := m["meta"].(map[string]any)
	v, _ := meta["version"].(string)
	return v
}

func locationOf(m map[string]any) string {
	meta, _ := m["meta"].(map[string]any)
	v, _ := meta["location"].(string)
	return v
}

func (s *Service) registerSCIM(a *api.API) {
	const tag = "Provisioning"
	// call authenticates, runs the handler and turns a SCIM failure into the SCIM error body.
	call := func(ctx context.Context, in *SCIMIn, h func(c *scimCaller, cd conditions) (*scimOut, error)) (*scimOut, error) {
		c, err := s.scimAuth(ctx, in.Authorization, api.RemoteAddr(ctx))
		if err == nil {
			cd := conditions{IfMatch: strings.TrimSpace(in.IfMatch), RequestID: firstOf(in.IdempotencyID, in.RequestID)}
			if len(cd.RequestID) > 200 {
				cd.RequestID = cd.RequestID[:200]
			}
			if in.Date != "" {
				cd.Date, _ = http.ParseTime(in.Date)
			}
			var o *scimOut
			if o, err = h(c, cd); err == nil {
				return o, nil
			}
		}
		var f *scimFailure
		if errors.As(err, &f) {
			return scimErr(f)
		}
		return nil, err
	}
	type handler = func(ctx context.Context, in *scimItemIn, c *scimCaller, cd conditions) (*scimOut, error)
	register := func(id, method, path, summary string, max int64, h handler) {
		op := api.Op{ID: id, Method: method, Path: scimBase + path, Tag: tag, Credential: true, Summary: summary, MaxBody: max,
			Description: "SCIM 2.0 (RFC 7643, RFC 7644). Authenticated by the provisioning bearer credential of one tenant."}
		item, hasBody := strings.Contains(path, "{id}"), method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch
		run := func(ctx context.Context, in scimItemIn) (*scimOut, error) {
			return call(ctx, &in.SCIMIn, func(c *scimCaller, cd conditions) (*scimOut, error) { return h(ctx, &in, c, cd) })
		}
		switch {
		case !item && !hasBody:
			api.Register(a, op, func(ctx context.Context, _ *authn.Principal, in *SCIMIn) (*scimOut, error) {
				return run(ctx, scimItemIn{SCIMIn: *in})
			})
		case !item:
			api.Register(a, op, func(ctx context.Context, _ *authn.Principal, in *SCIMBodyIn) (*scimOut, error) {
				return run(ctx, scimItemIn{SCIMIn: in.SCIMIn, RawBody: in.RawBody})
			})
		case !hasBody:
			api.Register(a, op, func(ctx context.Context, _ *authn.Principal, in *SCIMItemOnly) (*scimOut, error) {
				return run(ctx, scimItemIn{SCIMIn: in.SCIMIn, ID: in.ID})
			})
		default:
			api.Register(a, op, func(ctx context.Context, _ *authn.Principal, in *SCIMItemBodyIn) (*scimOut, error) {
				return run(ctx, scimItemIn{SCIMIn: in.SCIMIn, ID: in.ID, RawBody: in.RawBody})
			})
		}
	}
	register("scim-list-users", http.MethodGet, "/Users", "List provisioned people", 0, func(ctx context.Context, in *scimItemIn, c *scimCaller, _ conditions) (*scimOut, error) {
		r, err := s.scimListUsers(ctx, c, in.Filter, in.StartIndex, in.Count)
		if err != nil {
			return nil, err
		}
		return scimReply(200, r, "", "")
	})
	register("scim-create-user", http.MethodPost, "/Users", "Provision a person", 0, func(ctx context.Context, in *scimItemIn, c *scimCaller, _ conditions) (*scimOut, error) {
		r, created, err := s.scimCreate(ctx, c, in.RawBody)
		if err != nil {
			return nil, err
		}
		status := 201
		if !created {
			status = 200
		}
		return scimReply(status, r, versionOf(r), locationOf(r))
	})
	register("scim-get-user", http.MethodGet, "/Users/{id}", "Show a provisioned person", 0, func(ctx context.Context, in *scimItemIn, c *scimCaller, _ conditions) (*scimOut, error) {
		var r map[string]any
		err := s.DB.ReadTenant(ctx, c.tenant, func(ctx context.Context, tx db.Tx) error {
			u, err := s.scimUser(ctx, tx, in.ID, false)
			if err != nil {
				return err
			}
			r, err = s.userJSON(ctx, tx, u)
			return err
		})
		if err != nil {
			return nil, err
		}
		return scimReply(200, r, versionOf(r), "")
	})
	for _, m := range []string{http.MethodPut, http.MethodPatch} {
		register("scim-"+strings.ToLower(m)+"-user", m, "/Users/{id}", "Change a provisioned person", 0, func(ctx context.Context, in *scimItemIn, c *scimCaller, cd conditions) (*scimOut, error) {
			r, err := s.scimChange(ctx, c, in.ID, m, scimBase+"/Users/"+in.ID, in.RawBody, cd)
			if err != nil {
				return nil, err
			}
			return scimReply(200, r, versionOf(r), "")
		})
	}
	register("scim-delete-user", http.MethodDelete, "/Users/{id}", "Close a provisioned person", 0, func(ctx context.Context, in *scimItemIn, c *scimCaller, cd conditions) (*scimOut, error) {
		if err := s.scimDelete(ctx, c, in.ID, cd); err != nil {
			return nil, err
		}
		return &scimOut{Status: 204}, nil
	})
	register("scim-list-groups", http.MethodGet, "/Groups", "List groups", 0, func(ctx context.Context, in *scimItemIn, c *scimCaller, _ conditions) (*scimOut, error) {
		r, err := s.scimListGroups(ctx, c, in.Filter, in.StartIndex, in.Count)
		if err != nil {
			return nil, err
		}
		return scimReply(200, r, "", "")
	})
	register("scim-create-group", http.MethodPost, "/Groups", "Create a group", 4<<20, func(ctx context.Context, in *scimItemIn, c *scimCaller, _ conditions) (*scimOut, error) {
		r, created, err := s.scimGroupCreate(ctx, c, in.RawBody)
		if err != nil {
			return nil, err
		}
		status := 201
		if !created {
			status = 200
		}
		return scimReply(status, r, versionOf(r), locationOf(r))
	})
	register("scim-get-group", http.MethodGet, "/Groups/{id}", "Show a group", 0, func(ctx context.Context, in *scimItemIn, c *scimCaller, _ conditions) (*scimOut, error) {
		var r map[string]any
		err := s.DB.ReadTenant(ctx, c.tenant, func(ctx context.Context, tx db.Tx) error {
			g, err := s.scimGroup(ctx, tx, in.ID, false)
			if err != nil {
				return err
			}
			r, err = s.groupJSON(ctx, tx, g)
			return err
		})
		if err != nil {
			return nil, err
		}
		return scimReply(200, r, versionOf(r), "")
	})
	for _, m := range []string{http.MethodPut, http.MethodPatch} {
		register("scim-"+strings.ToLower(m)+"-group", m, "/Groups/{id}", "Change a group or its members", 4<<20, func(ctx context.Context, in *scimItemIn, c *scimCaller, cd conditions) (*scimOut, error) {
			r, err := s.scimGroupChange(ctx, c, in.ID, m, scimBase+"/Groups/"+in.ID, in.RawBody, cd)
			if err != nil {
				return nil, err
			}
			return scimReply(200, r, versionOf(r), "")
		})
	}
	register("scim-delete-group", http.MethodDelete, "/Groups/{id}", "Delete a group", 0, func(ctx context.Context, in *scimItemIn, c *scimCaller, cd conditions) (*scimOut, error) {
		if err := s.scimGroupDelete(ctx, c, in.ID, cd); err != nil {
			return nil, err
		}
		return &scimOut{Status: 204}, nil
	})
	static := func(id, path, summary string, doc func() any) {
		register(id, http.MethodGet, path, summary, 0, func(context.Context, *scimItemIn, *scimCaller, conditions) (*scimOut, error) {
			return scimReply(200, doc(), "", "")
		})
	}
	static("scim-service-provider-config", "/ServiceProviderConfig", "Describe what this server supports", func() any {
		return map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"}, "patch": map[string]any{"supported": true},
			"bulk": map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0}, "filter": map[string]any{"supported": true, "maxResults": 200},
			"changePassword": map[string]any{"supported": false}, "sort": map[string]any{"supported": false}, "etag": map[string]any{"supported": true},
			"authenticationSchemes": []map[string]any{{"type": "oauthbearertoken", "name": "Bearer credential", "description": "A provisioning credential of the tenant", "primary": true}}}
	})
	static("scim-resource-types", "/ResourceTypes", "List the resource types", func() any {
		return listJSON([]map[string]any{
			{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "User", "name": "User", "endpoint": "/Users", "schema": scimUser},
			{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": scimGroup}}, 2, 1)
	})
	static("scim-schemas", "/Schemas", "List the schemas", func() any {
		return listJSON([]map[string]any{{"id": scimUser, "name": "User"}, {"id": scimGroup, "name": "Group"}}, 2, 1)
	})

	// Administration of the credential.
	type credIn struct {
		Body struct {
			Name          string `json:"name" minLength:"1" maxLength:"100"`
			Days          int    `json:"days" minimum:"1" maximum:"731" doc:"Lifetime in days"`
			CanReactivate *bool  `json:"can_reactivate,omitempty" doc:"Whether provisioning may reopen a person it closed; true when absent"`
		}
	}
	api.Register(a, api.Op{ID: "create-scim-credential", Secret: true, Method: http.MethodPost, Path: "/api/v1/scim-credentials", Tag: tag, Permission: authz.SettingsManage, StepUp: true, Status: http.StatusCreated,
		Summary: "Create the bearer credential of the identity provider's provisioning", Description: "The value is shown once. It can call the provisioning endpoints of this tenant and nothing else."},
		func(ctx context.Context, p *authn.Principal, in *credIn) (*body[NewCredential], error) {
			re := true
			if in.Body.CanReactivate != nil {
				re = *in.Body.CanReactivate
			}
			c, err := s.CreateCredential(ctx, p, in.Body.Name, in.Body.Days, re)
			if err != nil {
				return nil, err
			}
			return &body[NewCredential]{*c}, nil
		})
	api.Register(a, api.Op{ID: "list-scim-credentials", Method: http.MethodGet, Path: "/api/v1/scim-credentials", Tag: tag, Permission: authz.SettingsManage, Summary: "List provisioning credentials"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Credential]], error) {
			l, err := s.Credentials(ctx, p)
			return &body[api.Page[Credential]]{api.PageOf(l, 500, func(Credential) string { return "" })}, err
		})
	api.Register(a, api.Op{ID: "revoke-scim-credential", Method: http.MethodDelete, Path: "/api/v1/scim-credentials/{id}", Tag: tag, Permission: authz.SettingsManage, StepUp: true, Status: http.StatusNoContent,
		Summary: "Revoke a provisioning credential"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*struct{}, error) {
			id, err := ids.Parse("scm", in.ID)
			if err != nil {
				return nil, err
			}
			return nil, s.RevokeCredential(ctx, p, id)
		})
	_ = time.Now
}

func firstOf(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}
