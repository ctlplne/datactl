package github

import (
	"context"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// operation is one request that the connector sends and what it reads of the
// answer. Transcribed on 2026-12-26 by reading the pages of docs.github.com
// named in doc.go; no program compared the table with GitHub's description. A
// field with a ? is one that those pages did not show.
type operation struct {
	method, path string // {} stands for one segment, {+} for the rest
	params       string
	permission   string // of a GitHub App
	fields       string
}

var operations = []operation{
	{"GET", "/app", "", "a JSON web token", "id:int client_id:string"},
	{"POST", "/app/installations/{}/access_tokens", "", "a JSON web token", "token:string expires_at:string permissions:object repository_selection:all|selected"},
	{"GET", "/user", "", "(token)", "login?:string"},
	{"GET", "/installation/repositories", "per_page page", "metadata:read", "repositories[].id:int repositories[].name:string repositories[].full_name:string repositories[].visibility:string repositories[].default_branch:string repositories[].pushed_at:string repositories[].has_wiki?:bool"},
	{"GET", "/orgs/{}", "", "organization_administration:read for the base permission (an owner's sight)", "default_repository_permission:string|null"},
	{"GET", "/orgs/{}/repos", "type per_page page", "metadata:read", "as /installation/repositories"},
	{"GET", "/orgs/{}/members", "role per_page page", "members:read", "[].id:int [].login:string [].type:string"},
	{"GET", "/orgs/{}/teams", "per_page page", "members:read", "[].id:int [].slug:string [].name:string"},
	{"GET", "/orgs/{}/teams/{}/members", "per_page page", "members:read", "[].id:int [].login:string"},
	{"PUT", "/orgs/{}/teams/{}/repos/{}/{}", "", "administration:write", "body permission:string"},
	{"DELETE", "/orgs/{}/teams/{}/repos/{}/{}", "", "administration:write", ""},
	{"GET", "/orgs/{}/installations", "per_page page", "organization_administration:read", "installations[].app_id:int installations[].app_slug:string installations[].repository_selection:all|selected installations[].permissions:object"},
	{"GET", "/orgs/{}/audit-log", "include order per_page after", "read:audit_log (which App permission is not stated)", "[].@timestamp:int [].created_at:int [].action:string [].actor:string [].actor_id:int [].repo:string"},
	{"GET", "/repos/{}/{}", "", "metadata:read", "id:int visibility:string"},
	{"PATCH", "/repos/{}/{}", "", "administration:write", "body visibility:public|private"},
	{"GET", "/repos/{}/{}/git/trees/{+}", "recursive", "contents:read", "truncated:bool tree[].path:string tree[].mode:string tree[].type:blob|tree|commit tree[].sha:string tree[].size:int"},
	{"GET", "/repos/{}/{}/git/blobs/{}", "", "contents:read", "content:string encoding:string"},
	{"GET", "/repos/{}/{}/commits", "sha since per_page page", "contents:read", "[].sha:string [].commit.committer.date:date-time"},
	{"GET", "/repos/{}/{}/commits/{}", "per_page page", "contents:read", "files[].filename:string files[].status:string files[].patch:string files[].previous_filename:string"},
	{"GET", "/repos/{}/{}/issues", "state since per_page page", "issues:read", "[].number:int [].title:string [].body:string [].updated_at:string [].pull_request:object"},
	{"GET", "/repos/{}/{}/issues/{}", "", "issues:read", "number?:int title?:string body?:string pull_request?:object"},
	{"GET", "/repos/{}/{}/issues/{}/comments", "per_page page", "issues:read", "[].body?:string"},
	{"GET", "/repos/{}/{}/pulls/comments", "per_page page", "pull_requests:read", "[].body:string"},
	{"GET", "/repos/{}/{}/pulls/{}/comments", "per_page page", "pull_requests:read", "[].body?:string"},
	{"GET", "/repos/{}/{}/releases", "per_page page", "contents:read", "[].id:int [].tag_name:string [].name:string [].body:string [].updated_at:string [].assets[].id:int [].assets[].name:string [].assets[].size:int [].assets[].content_type:string [].assets[].digest:string|null"},
	{"GET", "/repos/{}/{}/releases/{}", "", "contents:read", "name?:string body?:string"},
	{"GET", "/repos/{}/{}/releases/assets/{}", "", "contents:read", "bytes, or 302"},
	{"GET", "/repos/{}/{}/teams", "per_page page", "administration:read", "[].id:int [].slug:string [].name:string [].permissions.{pull,triage,push,maintain,admin}:bool"},
	{"GET", "/repos/{}/{}/collaborators", "affiliation per_page page", "metadata:read (the reference), administration:read (asked for)", "[].id:int [].login:string [].permissions:object"},
	{"DELETE", "/repos/{}/{}/collaborators/{}", "", "administration:write", ""},
	{"GET", "/repos/{}/{}/keys", "per_page page", "administration:read", "[].id:int [].title:string [].key:string [].read_only:bool"},
	{"POST", "/repos/{}/{}/keys", "", "administration:write", "body title key read_only"},
	{"DELETE", "/repos/{}/{}/keys/{}", "", "administration:write", ""},
	{"GET", "/repos/{}/{}/invitations", "per_page page", "administration:read", "[]:object"},
}

func operationFor(method, path string) *operation {
	for i, o := range operations {
		p := strings.ReplaceAll(regexp.QuoteMeta(o.path), `\{\+\}`, `.+`)
		if o.method == method && regexp.MustCompile("^/api/v3"+strings.ReplaceAll(p, `\{\}`, `[^/]+`)+"$").MatchString(path) {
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
	f.Audit = []map[string]any{}
	s := open(t, f, map[string]string{"activity": "true", "branches": "release", "change_user": changeApp, "change_installation_id": chgInstall})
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
	if _, err := s.ReadActivity(ctx, now(), func(connector.Activity) error { return nil }); err != nil {
		t.Fatal(err)
	}
	ch := changerFor(t, f)
	for _, ref := range []string{ofTeam, ofKey, ofPerson, ofPublic} {
		was, err := ch.Inspect(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		if err := ch.Apply(ctx, ref, was); err != nil {
			t.Fatal(err)
		}
		_ = ch.Revert(ctx, ref, was)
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

// The operator page is checked against the code so that it cannot drift.
func TestTheOperatorPageDescribesTheSettingsPermissionsAndErrors(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/github.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, s := range descriptor.Settings {
		if !strings.Contains(page, "`"+s.Key+"`") {
			t.Errorf("the page does not describe the setting %s", s.Key)
		}
	}
	for _, p := range descriptor.Permissions {
		if !strings.Contains(page, "`"+p.Grant+"`") {
			t.Errorf("the page does not mention the permission %s", p.Grant)
		}
	}
	for _, want := range []string{"`ErrCredential`", "`ErrThrottled`", "`ErrLFS`", "`connector.ErrDenied`", "`connector.ErrNotFound`", "`connector.ErrCursorExpired`", "`connector.ErrIncomplete`",
		"## What has been tested", "## Set up", "## What is read", "## Who can read", "## Activity", "## Changes", "## Load", "## Limits", "## Removing access", "Nothing has run against a real GitHub organisation"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}

func TestLeavingNamesWhatWasSetUp(t *testing.T) {
	text := func(set map[string]string) string {
		var out []string
		for _, s := range (&conn{}).Leaving(connector.Config{Settings: set}, "") {
			out = append(out, s.Title)
		}
		return strings.Join(out, "\n")
	}
	if v := text(map[string]string{"app_id": "1"}); !strings.Contains(v, "Uninstall the datactl app") || strings.Contains(v, "changes") || strings.Contains(v, "audit") {
		t.Errorf("%s", v)
	}
	if v := text(map[string]string{"change_user": "2", "activity": "true"}); !strings.Contains(v, "for changes") || !strings.Contains(v, "audit") || !strings.Contains(v, "fine-grained token") {
		t.Errorf("%s", v)
	}
}

// References, identifiers, patches and page links come from outside.
func FuzzOutsideInput(f *testing.F) {
	f.Add(`{"v":1,"op":"team","repo":1,"name":"acme/r","team":"t"}`, "github://github.com/repo/1/file/main/a%2Fb", "@@\n+x\n-y", `<https://api.github.com/x?page=2>; rel="next"`)
	f.Fuzz(func(t *testing.T, ref, id, patch, link string) {
		s := &session{set: &settings{org: "acme", host: "github.com", api: "https://api.github.com"}}
		if r, err := s.parseRef(ref); err == nil && !r.whole() {
			t.Fatal("half a reference")
		}
		if parts, ok := s.parseID(id); ok {
			for _, p := range parts {
				if p == "" || p == "." || p == ".." {
					t.Fatalf("%q", id)
				}
			}
		}
		_ = patch
		if next := s.nextLink(link); next != "" && next != "elsewhere" && !strings.HasPrefix(next, "https://api.github.com/") {
			t.Fatalf("%q leaves the API", next)
		}
	})
}
