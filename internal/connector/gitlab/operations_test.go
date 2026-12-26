package gitlab

import (
	"context"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// operation is one request that the connector sends and what it sends and reads
// with it. Transcribed on 2026-12-26 by reading the pages of docs.gitlab.com
// named in doc.go; no program compared the table with GitLab's description. A
// field with a ? is one that those pages did not show.
type operation struct {
	method, path string // {} stands for one segment
	params       string // query parameters, or form attributes of a write
	success      string // the documented answer of a write
	fields       string
}

var operations = []operation{
	{"GET", "/user", "", "", "id:int"},
	{"GET", "/personal_access_tokens/self", "", "", "user_id:int scopes:array expires_at:date"},
	{"GET", "/groups/{}", "", "", "id:int full_path:string parent_id:int shared_with_groups:array ip_restriction_ranges:string"},
	{"GET", "/groups/{}/descendant_groups", "per_page page", "", "[].id:int"},
	{"GET", "/groups/{}/projects", "include_subgroups with_shared per_page page", "", "[].id:int"},
	{"GET", "/groups/{}/members", "per_page page", "", "[].id:int [].username:string [].state:string [].access_level:int [].expires_at:date [].member_role?:object"},
	{"GET", "/groups/{}/members/all", "per_page page", "", "as /members"},
	{"POST", "/groups/{}/members", "user_id access_level expires_at", "a member; may be queued for approval", ""},
	{"DELETE", "/groups/{}/members/{}", "skip_subresources", "not documented", ""},
	{"POST", "/groups/{}/share", "group_id group_access expires_at", "200", ""},
	{"DELETE", "/groups/{}/share/{}", "", "204", ""},
	{"GET", "/groups/{}/access_tokens", "per_page page", "", "[].user_id:int"},
	{"GET", "/groups/{}/deploy_tokens", "per_page page", "", "[].id:int [].name:string [].revoked:bool [].expired:bool [].scopes:array"},
	{"DELETE", "/groups/{}/deploy_tokens/{}", "", "not read", ""},
	{"GET", "/projects/{}", "", "", "id:int path_with_namespace:string visibility:string archived:bool default_branch:string last_activity_at:string shared_with_groups[].group_id:int shared_with_groups[].group_access_level:int shared_with_groups[].expires_at?:date namespace.id:int repository_access_level:string issues_access_level:string merge_requests_access_level:string wiki_access_level:string snippets_access_level:string builds_access_level:string package_registry_access_level:string"},
	{"PUT", "/projects/{}", "visibility", "not documented", ""},
	{"GET", "/projects/{}/members", "per_page page", "", "as /groups/{}/members"},
	{"POST", "/projects/{}/members", "user_id access_level expires_at", "a member; may be queued for approval", ""},
	{"DELETE", "/projects/{}/members/{}", "skip_subresources", "not documented", ""},
	{"POST", "/projects/{}/share", "group_id group_access expires_at", "not documented", ""},
	{"DELETE", "/projects/{}/share/{}", "", "204", ""},
	{"GET", "/projects/{}/access_tokens", "per_page page", "", "[].user_id:int"},
	{"GET", "/projects/{}/deploy_tokens", "per_page page", "", "as /groups/{}/deploy_tokens"},
	{"DELETE", "/projects/{}/deploy_tokens/{}", "", "not read", ""},
	{"GET", "/projects/{}/deploy_keys", "per_page page", "", "[].id:int [].title:string [].key?:string [].can_push:bool [].expires_at:date"},
	{"POST", "/projects/{}/deploy_keys", "title key can_push expires_at", "not read", ""},
	{"DELETE", "/projects/{}/deploy_keys/{}", "", "not read", ""},
	{"GET", "/projects/{}/repository/tree", "ref recursive pagination per_page page", "", "[].id:string [].path:string [].type:string"},
	{"GET", "/projects/{}/repository/blobs/{}", "", "", "content:string encoding:string size:int"},
	{"GET", "/projects/{}/repository/commits", "ref_name since per_page page", "", "[].id:string [].committed_date:date-time"},
	{"GET", "/projects/{}/repository/commits/{}/diff", "per_page page", "", "[].old_path:string [].new_path:string [].diff:string [].deleted_file:bool [].renamed_file:bool [].too_large:bool [].collapsed:bool"},
	{"GET", "/projects/{}/issues", "scope updated_after per_page page", "", "[].iid:int [].title:string [].description:string [].updated_at:string [].confidential:bool"},
	{"GET", "/projects/{}/issues/{}", "", "", "iid?:int title?:string description?:string confidential?:bool"},
	{"GET", "/projects/{}/issues/{}/notes", "per_page page", "", "[].body:string [].internal:bool [].system:bool"},
	{"GET", "/projects/{}/merge_requests", "scope updated_after per_page page", "", "[].iid?:int [].title?:string [].updated_at?:string"},
	{"GET", "/projects/{}/merge_requests/{}", "", "", "iid?:int title?:string description?:string"},
	{"GET", "/projects/{}/merge_requests/{}/notes", "per_page page", "", "[].body:string [].internal:bool"},
	{"GET", "/projects/{}/snippets", "per_page page", "", "[].id:int [].title:string [].file_name:string [].updated_at:string"},
	{"GET", "/projects/{}/snippets/{}/raw", "", "", "text"},
	{"GET", "/projects/{}/wikis", "with_content per_page page", "", "[].slug:string [].title:string [].content:string"},
	{"GET", "/projects/{}/wikis/{}", "", "", "slug?:string title?:string content?:string"},
	{"GET", "/projects/{}/uploads", "per_page page", "", "[].id:int [].filename:string [].size:int"},
	{"GET", "/projects/{}/packages", "per_page page", "", "[].id:int [].name:string [].version:string"},
	{"GET", "/projects/{}/packages/{}/package_files", "per_page page", "", "[].id:int [].file_name:string [].size:int"},
	{"GET", "/projects/{}/jobs", "per_page page", "", "[].id:int [].artifacts_file.filename:string [].artifacts_file.size:int"},
	{"GET", "/projects/{}/audit_events", "created_after per_page page", "", "[].author_id:int [].event_name:string [].created_at:date-time"},
}

func operationFor(method, path string) *operation {
	for i, o := range operations {
		pattern := "^/api/v4" + strings.ReplaceAll(regexp.QuoteMeta(o.path), `\{\}`, `[^/]+`) + "$"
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
	f.Group(10).Shares = []FShare{{Group: 60, Level: 20}}
	s := open(t, f, map[string]string{"activity": "true", "branches": "release", "change_user": "901"})
	if _, err := s.Check(ctx); err != nil {
		t.Fatal(err)
	}
	list, _, _ := discovered(t, s, "")
	for _, o := range list {
		if o.State == connector.StatePresent && (o.Kind == "file" || o.Kind == "document") {
			_, _ = read(t, s, o)
		}
	}
	accessFacts(t, s)
	cursor, _ := s.ReadDelta(ctx, connector.Scope{}, "", nil)
	if _, err := s.ReadDelta(ctx, connector.Scope{}, cursor, func(connector.Change) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadActivity(ctx, march, func(connector.Activity) error { return nil }); err != nil {
		t.Fatal(err)
	}
	ch := changerFor(t, f)
	for _, ref := range []changeRef{{Op: "member", Group: 11, User: 2}, {Op: "member", Project: 100, User: 4}, {Op: "share", Project: 100, Invited: 60},
		{Op: "share", Group: 10, Invited: 60}, {Op: "deploy-key", Project: 100, ID: 400}, {Op: "deploy-token", Project: 100, ID: 71},
		{Op: "deploy-token", Group: 10, ID: 70}, {Op: "private", Project: 101}} {
		was, err := ch.Inspect(ctx, ref.String())
		if err != nil {
			t.Fatal(ref, err)
		}
		if err := ch.Apply(ctx, ref.String(), was); err != nil {
			t.Fatal(ref, err)
		}
		_ = ch.Revert(ctx, ref.String(), was)
	}
	for _, r := range f.Requests {
		path := r.Path
		if strings.HasPrefix(path, "/api/v4/groups/acme") {
			path = "/api/v4/groups/acme"
		}
		o := operationFor(r.Method, path)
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
