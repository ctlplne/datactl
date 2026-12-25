package atlassian

import (
	"context"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// A field that inheritance or readers depend on, taken out of an answer, must
// end in an error, a gap or an object shown as not read: never in an answer
// that looks complete.
func TestAMissingFieldThatReadersDependOnIsNeverSilent(t *testing.T) {
	type c struct {
		kind  connector.Connector
		path  string // the answers it is removed from: a suffix or part of the path
		query string // part of the query, to pick one kind of request
		field string // dotted; * is every element of a list
		setup func(f *Fake)
	}
	cf, jr := NewConfluence(), NewJira()
	reporter := func(f *Fake) { f.Projects[0].Browse = []FHolder{{Type: "reporter"}} }
	assignee := func(f *Fake) { f.Projects[0].Browse = []FHolder{{Type: "assignee"}} }
	custom := func(f *Fake) {
		f.Projects[0].Browse = []FHolder{{Type: "userCustomField", Value: "customfield_10001"}}
	}
	app := func(f *Fake) {
		f.Apps["jira-software"] = []string{"staff"}
		f.Projects[0].Browse = []FHolder{{Type: "applicationRole", Parameter: "jira-software"}}
	}
	user := func(f *Fake) { f.Projects[0].Browse = []FHolder{{Type: "user", Value: "alice"}} }
	cases := []c{
		{kind: cf, path: "/pages", field: "results.*.parentId"},
		{kind: cf, path: "/pages", field: "results.*.parentType"},
		{kind: cf, path: "/restriction/byOperation/read", field: "restrictions"},
		{kind: cf, path: "/restriction/byOperation/read", field: "restrictions.user"},
		{kind: cf, path: "/restriction/byOperation/read", field: "restrictions.group"},
		{kind: cf, path: "/restriction/byOperation/read", field: "restrictions.user.results"},
		{kind: cf, path: "/restriction/byOperation/read", field: "restrictions.group.results"},
		{kind: cf, path: "/restriction/byOperation/read", field: "restrictions.user.results.*.accountId"},
		{kind: cf, path: "/restriction/byOperation/read", field: "restrictions.group.results.*.id"},
		{kind: cf, path: "/permissions", field: "results"},
		{kind: cf, path: "/permissions", field: "results.*.principal"},
		{kind: cf, path: "/permissions", field: "results.*.principal.type"},
		{kind: cf, path: "/permissions", field: "results.*.principal.id"},
		{kind: cf, path: "/permissions", field: "results.*.operation.key"},
		{kind: cf, path: "/permissions", field: "results.*.operation.targetType"},
		{kind: cf, path: "/membersByGroupId", field: "results"},
		{kind: cf, path: "/membersByGroupId", field: "results.*.accountId"},

		{kind: jr, path: "/permission", field: "permissions"},
		{kind: jr, path: "/permission", field: "permissions.*.permission"},
		{kind: jr, path: "/permission", field: "permissions.*.holder"},
		{kind: jr, path: "/permission", field: "permissions.*.holder.type"},
		{kind: jr, path: "/permission", field: "permissions.*.holder.parameter"}, // the project role's ID
		{kind: jr, path: "/permission", field: "permissions.*.holder.value"},     // the group's ID
		{kind: jr, path: "/permission", field: "permissions.*.holder.value", setup: user},
		{kind: jr, path: "/role/10002", field: "actors"},
		{kind: jr, path: "/role/10002", field: "actors.*.actorUser"},
		{kind: jr, path: "/role/10002", field: "actors.*.actorGroup.groupId"},
		{kind: jr, path: "/project/500", field: "lead"},
		{kind: jr, path: "/applicationrole", field: "*.groupDetails", setup: app},
		{kind: jr, path: "/applicationrole", field: "*.key", setup: app},
		{kind: jr, path: "/group/member", field: "values"},
		{kind: jr, path: "/group/member", field: "values.*.accountId"},
		{kind: jr, path: "/search/jql", field: "issues.*.fields.security"},
		{kind: jr, path: "/search/jql", field: "issues.*.fields.security.id"},
		{kind: jr, path: "/search/jql", field: "issues.*.fields.reporter", setup: reporter},
		{kind: jr, path: "/search/jql", field: "issues.*.fields.assignee", setup: assignee},
		{kind: jr, path: "/search/jql", field: "issues.*.fields.customfield_10001", setup: custom},
		{kind: jr, path: "/search/jql", field: "issues.*.fields.comment"},
		{kind: jr, path: "/search/jql", field: "isLast"},
		{kind: jr, path: "/level/member", field: "values"},
		{kind: jr, path: "/level/member", field: "values.*.holder"},
		{kind: jr, path: "/level/member", field: "values.*.holder.type"},
	}
	for _, x := range cases {
		name := x.kind.Descriptor().Kind + " " + x.path + " " + x.field
		f := world(t)
		if x.setup != nil {
			x.setup(f)
		}
		dropped := 0
		f.Drop = func(path, query string) string {
			if strings.HasSuffix(path, x.path) && strings.Contains(query, x.query) {
				return x.field
			}
			return ""
		}
		f.Dropped = func() { dropped++ }
		s := session(t, f, x.kind, nil)
		silent := true
		err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
			if o.State == connector.StateDenied {
				silent = false
			}
			return nil
		}, func(string) error { return nil })
		if err == nil {
			err = s.(connector.AccessReader).ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error {
				if a.Gap != nil {
					silent = false
				}
				return nil
			})
		}
		if dropped == 0 {
			t.Errorf("%s: the field was never in an answer, so nothing is proven", name)
		} else if err == nil && silent {
			t.Errorf("%s: went unnoticed", name)
		}
	}
}
