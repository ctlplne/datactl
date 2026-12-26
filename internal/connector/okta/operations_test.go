package okta

import (
	"context"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// operation is one request that the connector sends and what it reads of the
// answer. Transcribed on 2026-12-26 by reading the pages named in doc.go; no
// program compared the table with Okta's description. A field with a ? is one
// that was not seen there verbatim.
type operation struct {
	method, path, params, scope, fields string
}

var operations = []operation{
	{"POST", "/oauth2/v1/token", "", "(signed assertion)", "access_token:string expires_in:int"},
	{"GET", "/api/v1/users", "limit after filter", "okta.users.read", "[].id:string [].status?:enum [].profile.login?:string [].profile.email?:string [].profile.firstName?:string [].profile.lastName?:string"},
	{"GET", "/api/v1/users/me", "", "okta.users.read", "id?:string"},
	{"GET", "/api/v1/users/{}/factors", "", "okta.users.read", "[].factorType?:string [].status?:string"},
	{"GET", "/api/v1/groups", "limit after", "okta.groups.read", "[].id:string [].type?:enum [].profile.name?:string"},
	{"GET", "/api/v1/groups/rules", "limit after", "okta.groups.read", "[].status?:enum [].actions.assignUserToGroups.groupIds?:array"},
	{"GET", "/api/v1/groups/{}/users", "limit after", "okta.groups.read", "[].id:string"},
	{"PUT", "/api/v1/groups/{}/users/{}", "", "okta.groups.manage", "(204)"},
	{"DELETE", "/api/v1/groups/{}/users/{}", "", "okta.groups.manage", "(204)"},
	{"GET", "/api/v1/apps", "limit after includeNonDeleted", "okta.apps.read", "[].id:string [].label:string [].status:enum [].signOnMode:enum"},
	{"GET", "/api/v1/apps/{}/users", "limit after", "okta.apps.read", "[].id:string [].scope:USER|GROUP [].status:enum"},
	{"GET", "/api/v1/apps/{}/users/{}", "", "okta.apps.read", "id:string scope:USER|GROUP status:enum"},
	{"DELETE", "/api/v1/apps/{}/users/{}", "", "okta.apps.manage", "(204)"},
	{"GET", "/api/v1/apps/{}/groups", "limit after", "okta.apps.read", "[].id:string"},
	{"GET", "/api/v1/api-tokens", "", "okta.apiTokens.read", "[].id:string [].name:string [].userId:string [].expiresAt:date-time"},
	{"GET", "/api/v1/iam/assignees/users", "limit", "okta.roles.read", "value[].id?:string"},
	{"GET", "/api/v1/logs", "since sortOrder limit after", "okta.logs.read", "[].published?:date-time [].eventType?:string [].actor.id?:string [].target[].id?:string [].outcome.result?:enum"},
}

func operationFor(method, path string) *operation {
	for i, o := range operations {
		pattern := "^" + strings.ReplaceAll(regexp.QuoteMeta(o.path), `\{\}`, `[^/]+`) + "$"
		if o.method == method && regexp.MustCompile(pattern).MatchString(path) {
			return &operations[i]
		}
	}
	return nil
}

// Whatever the connector sends is in the table, with the parameters that the
// table names.
func TestEveryRequestIsOneOfTheDescribedOperations(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	s := open(t, f, map[string]string{"activity": "true", "factors": "true", "change_user": chgClient, "change_key_id": "k2"})
	if _, err := s.Check(ctx); err != nil {
		t.Fatal(err)
	}
	look(t, s)
	if _, err := s.ReadActivity(ctx, time.Time{}, func(connector.Activity) error { return nil }); err != nil {
		t.Fatal(err)
	}
	ch := changerFor(t, f)
	for _, ref := range []changeRef{{Op: "membership", Group: "g1", User: "u2"}, {Op: "assignment", App: "a1", User: "u1"}} {
		was, err := ch.Inspect(ctx, ref.String())
		if err != nil {
			t.Fatal(err)
		}
		if err := ch.Apply(ctx, ref.String(), was); err != nil {
			t.Fatal(err)
		}
		_ = ch.Revert(ctx, ref.String(), was)
	}
	for _, r := range f.Requests {
		o := operationFor(r.Method, r.Path)
		if o == nil {
			t.Errorf("not described: %s %s", r.Method, r.Path)
			continue
		}
		q, err := url.ParseQuery(r.Query)
		if err != nil {
			t.Fatal(err)
		}
		for name := range q {
			if !slices.Contains(strings.Fields(o.params), name) {
				t.Errorf("%s %s sends %s", r.Method, o.path, name)
			}
		}
	}
}
