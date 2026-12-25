package access

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/ids"
)

type body[T any] struct{ Body T }

func optional(prefix, v string) (ids.UUID, error) {
	if v == "" {
		return ids.Nil, nil
	}
	return ids.Parse(prefix, v)
}

// Cursors carry a path and an ID. Encoded, they survive a URL and nobody is
// tempted to build one by hand.
func encodeCursor(s string) string {
	if s == "" {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

func decodeCursor(s string) string {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if s != "" && (err != nil || !utf8.Valid(b) || !strings.Contains(string(b), "\x00")) {
		return "\x00invalid" // refused where the marker is read
	}
	return string(b)
}

// Register adds the access operations to the API.
func (s *Service) Register(a *api.API) {
	s.registerApprovals(a)
	const tag = "Access"
	type readersIn struct {
		api.PathID
		api.Limit
		Action string    `query:"action" enum:"read,write,delete,admin,share,list," doc:"Default read"`
		State  string    `query:"state" enum:"allowed,limited,possible,blocked,"`
		Kind   string    `query:"kind" maxLength:"40"`
		At     time.Time `query:"at" doc:"Answer as of this time"`
		After  string    `query:"after" maxLength:"40"`
	}
	api.Register(a, api.Op{ID: "list-object-access", Method: http.MethodGet, Path: "/api/v1/objects/{id}/access", Tag: tag, Permission: authz.AccessRead, Scoped: true,
		Summary: "Show who can reach an object and how", Description: "Evaluated from the permissions of the source with the rules of its provider. States what the answer cannot see."},
		func(ctx context.Context, p *authn.Principal, in *readersIn) (*body[ObjectAccess], error) {
			id, err := ids.Parse("obj", in.ID)
			if err != nil {
				return nil, err
			}
			o, err := s.Readers(ctx, p, id, Query{Action: in.Action, State: in.State, Kind: in.Kind, At: in.At, After: in.After, Limit: in.Limit.Limit})
			if err != nil {
				return nil, err
			}
			return &body[ObjectAccess]{*o}, nil
		})
	type gapsIn struct {
		api.PathID
		api.Limit
		After string `query:"after" maxLength:"40"`
	}
	api.Register(a, api.Op{ID: "list-source-access-gaps", Method: http.MethodGet, Path: "/api/v1/sources/{id}/access-gaps", Tag: tag, Permission: authz.AccessRead, Scoped: true,
		Summary: "Show what of a source the permission reads cannot look into", Description: "Each entry says what is closed, since when, why, and how many objects it affects. What was known there is kept and shown as unconfirmed."},
		func(ctx context.Context, p *authn.Principal, in *gapsIn) (*body[api.Page[GapInfo]], error) {
			source, err := ids.Parse("src", in.ID)
			if err != nil {
				return nil, err
			}
			after, err := optional("gap", in.After)
			if err != nil {
				return nil, err
			}
			list, err := s.Gaps(ctx, p, source, after, in.Limit.Limit+1)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[GapInfo]]{api.PageOf(list, in.Limit.Limit, func(g GapInfo) string { return g.ID })}, nil
		})
	type explainIn struct {
		api.PathID
		Principal string    `path:"principal" maxLength:"40"`
		Action    string    `query:"action" enum:"read,write,delete,admin,share,list,"`
		At        time.Time `query:"at"`
	}
	api.Register(a, api.Op{ID: "explain-object-access", Method: http.MethodGet, Path: "/api/v1/objects/{id}/access/{principal}", Tag: tag, Permission: authz.AccessRead, Scoped: true,
		Summary: "Explain why an identity can or cannot reach an object", Description: "Names every way, what it depends on, and the single removals that would end the access with what else they would change."},
		func(ctx context.Context, p *authn.Principal, in *explainIn) (*body[Explanation], error) {
			id, err := ids.Parse("obj", in.ID)
			if err != nil {
				return nil, err
			}
			who, err := ids.Parse("prn", in.Principal)
			if err != nil {
				return nil, err
			}
			x, err := s.Explain(ctx, p, id, who, in.Action, in.At)
			if err != nil {
				return nil, err
			}
			return &body[Explanation]{*x}, nil
		})
	type listIn struct {
		api.Limit
		After    string `query:"after" maxLength:"40"`
		Source   string `query:"source" maxLength:"40"`
		Identity string `query:"identity" maxLength:"40"`
		Kind     string `query:"kind" maxLength:"40"`
		Query    string `query:"q" maxLength:"200"`
		Ended    bool   `query:"ended" doc:"Include accounts that no longer exist in their source"`
	}
	api.Register(a, api.Op{ID: "list-principals", Method: http.MethodGet, Path: "/api/v1/principals", Tag: tag, Permission: authz.AccessRead, Scoped: true, Summary: "Search accounts, groups and roles of the sources"},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*body[api.Page[PrincipalSummary]], error) {
			f := PrincipalFilter{Kind: in.Kind, Query: in.Query, Ended: in.Ended, Limit: in.Limit.Limit + 1}
			var err error
			if f.Source, err = optional("src", in.Source); err != nil {
				return nil, err
			}
			if f.Identity, err = optional("idn", in.Identity); err != nil {
				return nil, err
			}
			if f.After, err = optional("prn", in.After); err != nil {
				return nil, err
			}
			list, err := s.Principals(ctx, p, f)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[PrincipalSummary]]{api.PageOf(list, in.Limit.Limit, func(x PrincipalSummary) string { return x.ID })}, nil
		})
	api.Register(a, api.Op{ID: "get-principal", Method: http.MethodGet, Path: "/api/v1/principals/{id}", Tag: tag, Permission: authz.AccessRead, Scoped: true, Summary: "Show an account, group or role with its memberships"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[PrincipalDetail], error) {
			id, err := ids.Parse("prn", in.ID)
			if err != nil {
				return nil, err
			}
			x, err := s.Principal(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[PrincipalDetail]{*x}, nil
		})
	type reachIn struct {
		api.PathID
		api.Limit
		Action string `query:"action" enum:"read,write,delete,admin,share,list,"`
		Tier   string `query:"tier" enum:"sensitive,all,public,internal,confidential,restricted," doc:"Default sensitive: confidential and restricted objects"`
		After  string `query:"after" maxLength:"5000"`
	}
	api.Register(a, api.Op{ID: "list-principal-reach", Method: http.MethodGet, Path: "/api/v1/principals/{id}/objects", Tag: tag, Permission: authz.AccessRead, Scoped: true, Summary: "Show what an identity can reach"},
		func(ctx context.Context, p *authn.Principal, in *reachIn) (*body[Reach], error) {
			id, err := ids.Parse("prn", in.ID)
			if err != nil {
				return nil, err
			}
			x, err := s.Reaches(ctx, p, id, in.Action, in.Tier, decodeCursor(in.After), in.Limit.Limit)
			if err != nil {
				return nil, err
			}
			x.Next = encodeCursor(x.Next)
			return &body[Reach]{*x}, nil
		})
	type linkIn struct {
		api.PathID
		Body LinkInput
	}
	api.Register(a, api.Op{ID: "link-principal", Method: http.MethodPut, Path: "/api/v1/principals/{id}/identity", Tag: tag, Permission: authz.OwnershipManage, Summary: "Say which person, service or agent an account belongs to"},
		func(ctx context.Context, p *authn.Principal, in *linkIn) (*body[PrincipalDetail], error) {
			id, err := ids.Parse("prn", in.ID)
			if err != nil {
				return nil, err
			}
			x, err := s.Link(ctx, p, id, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[PrincipalDetail]{*x}, nil
		})
	type identitiesIn struct {
		api.Limit
		After string `query:"after" maxLength:"40"`
		Kind  string `query:"kind" enum:"person,service,agent,shared,"`
		Query string `query:"q" maxLength:"200"`
	}
	api.Register(a, api.Op{ID: "list-identities", Method: http.MethodGet, Path: "/api/v1/identities", Tag: tag, Permission: authz.AccessRead, Summary: "List people, services and agents with their accounts"},
		func(ctx context.Context, p *authn.Principal, in *identitiesIn) (*body[api.Page[Identity]], error) {
			after, err := optional("idn", in.After)
			if err != nil {
				return nil, err
			}
			list, err := s.Identities(ctx, p, in.Kind, in.Query, after, in.Limit.Limit+1)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Identity]]{api.PageOf(list, in.Limit.Limit, func(x Identity) string { return x.ID })}, nil
		})
}
