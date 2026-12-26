package atlassian

import (
	"context"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// operation is one request that the connector sends and what it reads of the
// answer, as Atlassian's OpenAPI descriptions give them. Read on 2026-12-26
// from, under https://dac-static.atlassian.com/cloud/:
// confluence/openapi-v2.v3.json, confluence/swagger.v3.json and
// jira/platform/swagger-v3.v3.json. The table was transcribed by reading those
// files and was not compared with them by a program. A field with a ? is one
// that the description does not show.
type operation struct {
	method, path string // {} stands for one segment
	params       string // the query parameters that are sent
	scope        string // as the description names it
	fields       string // name:type of what is read
}

const (
	v2 = "/ex/confluence/{}/wiki/api/v2"
	v1 = "/ex/confluence/{}/wiki/rest/api"
	j3 = "/ex/jira/{}/rest/api/3"
)

var operations = []operation{
	// To the site itself, without any credential.
	{"GET", "/_edge/tenant_info", "", "none: a support article names it", "cloudId:string"},
	{"GET", "/wiki/api/v2/spaces/{}", "", "none", "id:string"},
	{"GET", "/wiki/api/v2/pages/{}", "", "none", "id:string"},
	{"GET", "/rest/api/3/project/{}", "", "none", "id:string"},
	{"GET", "/rest/api/3/issue/{}", "fields", "none", "id:string"},
	{"GET", v2 + "/spaces", "limit cursor", "read:space:confluence", "results[].id:string results[].key:string results[].name:string _links.next:string"},
	{"GET", v2 + "/spaces/{}", "", "read:space:confluence", "id?:string (asked without a credential)"},
	{"GET", v2 + "/spaces/{}/permissions", "limit cursor", "read:space:confluence",
		"results[].id:string results[].principal.type:user|group|role results[].principal.id:string results[].operation.key:string results[].operation.targetType:string"},
	{"GET", v2 + "/spaces/{}/pages", "limit cursor depth", "read:page:confluence",
		"results[].id:string results[].title:string results[].spaceId:string results[].parentId:string results[].parentType:page|whiteboard|database|embed|folder results[].version.number:int results[].version.createdAt:date-time"},
	{"GET", v2 + "/blogposts", "space-id limit cursor", "read:page:confluence", "results[].id:string results[].title:string results[].spaceId:string results[].version:Version"},
	{"GET", v2 + "/pages/{}", "body-format", "read:page:confluence", "title:string spaceId:string parentId:string parentType:string version:Version body.storage.value:string"},
	{"GET", v2 + "/blogposts/{}", "body-format", "read:page:confluence", "title:string spaceId:string version:Version body.storage.value:string"},
	{"GET", v2 + "/pages/{}/attachments", "limit cursor", "read:attachment:confluence", "results[].id:string results[].title:string results[].mediaType:string results[].fileSize:int64 results[].version.number:int"},
	{"GET", v2 + "/pages/{}/footer-comments", "body-format limit cursor", "read:comment:confluence", "results[].body.storage.value:string"},
	{"GET", v2 + "/pages/{}/inline-comments", "body-format limit cursor", "read:comment:confluence", "results[].body.storage.value:string"},
	{"GET", v2 + "/blogposts/{}/footer-comments", "body-format limit cursor", "read:comment:confluence", "results[].body.storage.value:string"},
	{"GET", v2 + "/blogposts/{}/inline-comments", "body-format limit cursor", "read:comment:confluence", "results[].body.storage.value:string"},

	{"GET", v1 + "/user/current", "", "read:content-details:confluence", "accountId:string"},
	{"GET", v1 + "/group", "start limit", "read:group:confluence", "results[].id:string results[].name:string"},
	{"GET", v1 + "/group/{}/membersByGroupId", "start limit", "read:group:confluence read:user:confluence",
		"results[].accountId:string results[].accountType:atlassian|app| results[].displayName:string results[].publicName:string results[].email:string"},
	{"GET", v1 + "/content/{}/restriction/byOperation/read", "expand start limit", "read:content-details:confluence",
		"restrictions.user.results[].accountId:string restrictions.user.limit:int restrictions.group.results[].id:string restrictions.group.results[].name:string restrictions.group.limit:int"},
	{"DELETE", v1 + "/content/{}/restriction/byOperation/read/user", "accountId", "write:content.restriction:confluence", ""},
	{"PUT", v1 + "/content/{}/restriction/byOperation/read/user", "accountId", "write:content.restriction:confluence", ""},
	{"DELETE", v1 + "/content/{}/restriction/byOperation/read/byGroupId/{}", "", "write:confluence-content (classic; no granular scope is named)", ""},
	{"PUT", v1 + "/content/{}/restriction/byOperation/read/byGroupId/{}", "", "write:confluence-content (classic; no granular scope is named)", ""},
	{"DELETE", v1 + "/space/{}/permission/{}", "", "write:space.permission:confluence", ""},
	{"GET", v1 + "/search", "cql limit cursor", "read:content-details:confluence", "results[].content.id:string results[].content.type:string _links.next?:string"},
	{"GET", v1 + "/content/{}/child/attachment/{}/download", "", "read:attachment:confluence", ""},

	{"GET", j3 + "/myself", "", "read:jira-user", "accountId:string"},
	{"GET", j3 + "/project/search", "orderBy startAt maxResults", "read:jira-work", "values[].id:string values[].key:string values[].name:string isLast:bool total:int64"},
	{"GET", j3 + "/project/{}", "", "read:jira-work", "lead.accountId:string"},
	{"GET", j3 + "/search/jql", "jql fields maxResults nextPageToken", "read:jira-work",
		"issues[].id:string issues[].key:string issues[].fields:object nextPageToken:string isLast:bool issues[].fields.security.id?:string issues[].fields.updated?:date-time issues[].fields.comment?:PageOfComments"},
	{"GET", j3 + "/issue/{}", "fields", "read:jira-work", "id:string key:string fields:object fields.project?:Project"},
	{"GET", j3 + "/issue/{}/comment", "startAt maxResults", "read:jira-work", "comments[].body:any comments[].visibility.type:group|role comments[].visibility.identifier:string comments[].visibility.value:string total:int64"},
	{"GET", j3 + "/field", "", "read:jira-work", "[].id:string [].name:string"},
	{"GET", j3 + "/attachment/content/{}", "redirect", "read:jira-work", ""},
	{"GET", j3 + "/project/{}/permissionscheme", "", "read:jira-work", "id:int64"},
	{"GET", j3 + "/permissionscheme/{}/permission", "expand", "read:jira-work", "permissions[].permission:string permissions[].holder.type:string permissions[].holder.parameter:string permissions[].holder.value:string"},
	{"GET", j3 + "/project/{}/role/{}", "", "read:jira-work", "name:string actors[].displayName:string actors[].actorUser.accountId:string actors[].actorGroup.groupId:string actors[].actorGroup.name:string"},
	{"GET", j3 + "/issuesecurityschemes/level/member", "levelId startAt maxResults", "manage:jira-configuration", "values[].holder:PermissionHolder total:int64 isLast:bool"},
	{"GET", j3 + "/applicationrole", "", "manage:jira-configuration", "[].key:string [].groupDetails[].groupId:string [].groupDetails[].name:string"},
	{"GET", j3 + "/group/member", "groupId includeInactiveUsers startAt maxResults", "manage:jira-configuration", "values[].accountId:string values[].accountType:string values[].displayName:string values[].active:bool"},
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
// table names, and the descriptors ask for no scope that no operation names.
func TestEveryRequestIsOneOfTheDescribedOperations(t *testing.T) {
	ctx := context.Background()
	f := world(t)
	f.Issues[0].Restricted = []FVisibility{{Type: "group", ID: "hr", Name: "group-hr", Text: "x"}}
	f.Levels["900"] = append(f.Levels["900"], FHolder{Type: "applicationRole", Parameter: "jira-software"})
	f.Apps["jira-software"] = []string{"staff"}
	for _, c := range []connector.Connector{NewConfluence(), NewJira()} {
		s := session(t, f, c, nil)
		if _, err := s.Check(ctx); err != nil {
			t.Fatal(err)
		}
		list, _, _ := discovered(t, s, "")
		for _, o := range list {
			if o.Kind == "document" || o.Kind == "file" {
				read(t, s, o)
			}
		}
		accessFacts(t, s)
		d := s.(connector.DeltaReader)
		cursor, _ := d.ReadDelta(ctx, connector.Scope{}, deltaPrefix+"1", func(connector.Change) error { return nil })
		if cursor == "" {
			t.Fatal("no cursor")
		}
	}
	ch := changerFor(t, f)
	for _, ref := range []string{exception, ofGroup, permitted} {
		was, err := ch.Inspect(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		if err := ch.Apply(ctx, ref, was); err != nil {
			t.Fatal(err)
		}
		if ref != permitted {
			if err := ch.Revert(ctx, ref, was); err != nil {
				t.Fatal(err)
			}
		}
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
	for _, d := range []connector.Descriptor{confluenceDescriptor, jiraDescriptor} {
		for _, p := range d.Permissions {
			if !slices.ContainsFunc(operations, func(o operation) bool { return slices.Contains(strings.Fields(o.scope), p.Grant) }) {
				t.Errorf("%s asks for %s, which no operation names", d.Kind, p.Grant)
			}
		}
	}
}
