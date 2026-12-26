package atlassian

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

func TestListingAndReadingBothProducts(t *testing.T) {
	f := world(t)
	s := session(t, f, NewConfluence(), nil)
	list, byPath, cursors := discovered(t, s, "")
	handbook, salaries := byPath["confluence/ENG/100 Handbook"], byPath["confluence/ENG/101 Salaries"]
	if handbook.Kind != "document" || salaries.Parent != handbook.Ref.ID || salaries.Protection["view_restriction"] == "" || handbook.Protection["view_restriction"] != "" {
		t.Fatalf("%+v %+v", handbook, salaries)
	}
	if _, ok := byPath["confluence/ENG/103 Closed"]; ok {
		t.Error("a page restricted against the account was listed")
	}
	if got := read(t, s, handbook); !strings.Contains(got, "Welcome & rules") || !strings.Contains(got, "a remark") || strings.Contains(got, "<p>") {
		t.Errorf("%q", got)
	}
	if got := read(t, s, byPath["confluence/ENG/100 Handbook/att1.txt"]); got != "attached words" {
		t.Errorf("%q", got)
	}
	if got := read(t, s, byPath["confluence/ENG/200 News"]); !strings.Contains(got, "post") {
		t.Errorf("%q", got)
	}
	if _, _, after := discovered(t, s, cursors[0]); len(after) != 0 || len(list) != 7 {
		t.Errorf("%d objects, %v after resuming", len(list), after)
	}
	j := session(t, f, NewJira(), nil)
	list, byPath, cursors = discovered(t, j, "")
	if len(list) != 6 || byPath["jira/PAY/PAY-2"].Protection["security_level"] != "900" {
		t.Fatalf("%d objects", len(list))
	}
	got := read(t, j, byPath["jira/PAY/PAY-1"])
	for _, want := range []string{"open issue", "looks fine", "Summary: Issue PAY-1"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "erin") {
		t.Errorf("people are metadata: %q", got)
	}
	if got := read(t, j, byPath["jira/PAY/PAY-1/9001.txt"]); got != "a file" {
		t.Errorf("%q", got)
	}
	if after, _, _ := discovered(t, j, cursors[len(cursors)-1]); len(after) != 0 {
		t.Errorf("resumed after the last project: %v", after)
	}
}

func TestChangesSinceTheLastScan(t *testing.T) {
	f := world(t)
	for _, c := range []connector.Connector{NewConfluence(), NewJira()} {
		d := session(t, f, c, nil).(connector.DeltaReader)
		var got []string
		emit := func(x connector.Change) error { got = append(got, x.Object.Name); return nil }
		cursor, err := d.ReadDelta(context.Background(), connector.Scope{}, "", emit)
		if err != nil || len(got) != 0 {
			t.Fatal(got, err)
		}
		f.mu.Lock()
		// Shortly before the last scan: the overlap still finds it.
		f.Page("100").Modified = now().Add(-25 * time.Hour)
		f.Issues[2].Updated = now().Add(-25 * time.Hour)
		f.mu.Unlock()
		if _, err := d.ReadDelta(context.Background(), connector.Scope{}, cursor, emit); err != nil {
			t.Fatal(err)
		}
		want := []string{"Handbook.txt", "att1.txt"}
		if c.Descriptor().Kind == Jira {
			want = []string{"PAY-3.txt"}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v", c.Descriptor().Kind, got)
		}
		_, err = d.ReadDelta(context.Background(), connector.Scope{}, "nonsense", emit)
		is(t, err, connector.ErrCursorExpired)
	}
}

func TestAnAnswerWithoutAReliedOnFieldIsAnErrorNotNothing(t *testing.T) {
	f := world(t)
	f.Spaces[0].Perms[0].Key = ""
	err := session(t, f, NewConfluence(), nil).(connector.AccessReader).ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil })
	if !errors.Is(err, errShape) {
		t.Errorf("%v", err)
	}
}

func TestCheckNamesWhatIsMissing(t *testing.T) {
	f := world(t)
	for _, c := range []struct {
		kind         connector.Connector
		refuse, want string
	}{
		{NewConfluence(), "/spaces/10/permissions", "read:space.permission:confluence"},
		{NewConfluence(), "/rest/api/group", "read:group:confluence"},
		{NewConfluence(), "/restriction/", "read:content-details:confluence"},
		{NewConfluence(), "/attachments", "read:attachment:confluence"},
		{NewJira(), "permissionscheme", "manage:jira-configuration"},
		{NewJira(), "/search/jql", "read:jira-work"},
		{NewJira(), "nothing", ""},
		{NewConfluence(), "nothing", ""},
	} {
		f.Refuse = func(path string) int {
			if strings.Contains(path, c.refuse) {
				return 403
			}
			return 0
		}
		r, err := session(t, f, c.kind, nil).Check(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		missing := strings.Join(r.Missing, "\n")
		if c.want == "" && missing != "" || !strings.Contains(missing, c.want) || !r.Reachable {
			t.Errorf("%s refusing %s: %q", c.kind.Descriptor().Kind, c.refuse, missing)
		}
	}
	f.Refuse = func(string) int { return http.StatusUnauthorized }
	_, err := session(t, f, NewJira(), nil).Check(context.Background())
	is(t, err, ErrCredential)
}

// reads are the requests that scanning may send.
var reads = regexp.MustCompile(`^GET /(_edge/tenant_info$|wiki/api/v2/(spaces|pages)/[0-9]+$|rest/api/3/(project|issue)/[0-9]+$)|^GET /ex/(confluence/[^/]+/wiki/(api/v2/|rest/api/(user/current|group|search|content/[0-9]+/(restriction/byOperation/read|child/attachment/[^/]+/download)))|jira/[^/]+/rest/api/3/(myself|project|search/jql|issue/|field|applicationrole|group/member|issuesecurityschemes/level/member|permissionscheme/|attachment/content/))`)

func TestScanningOnlyReadsAndReportsNoContent(t *testing.T) {
	f := world(t)
	var dump []any
	for _, c := range []connector.Connector{NewConfluence(), NewJira()} {
		s := session(t, f, c, nil)
		if _, err := s.Check(context.Background()); err != nil {
			t.Fatal(err)
		}
		list, _, _ := discovered(t, s, "")
		for _, o := range list {
			if o.Kind == "document" || o.Kind == "file" {
				read(t, s, o)
			}
		}
		dump = append(dump, list, accessFacts(t, s))
	}
	for _, r := range f.Requests {
		if line := r.Method + " " + r.Path; !reads.MatchString(line) {
			t.Errorf("unexpected request: %s", line)
		}
	}
	for _, secret := range []string{"MARK-123", "MARK-456", scanToken, "attached words"} {
		if strings.Contains(sprint(dump...), secret) {
			t.Errorf("%q is reported", secret)
		}
	}
}

func TestThrottlingAndRefusalsAreClassified(t *testing.T) {
	f := world(t)
	s := session(t, f, NewJira(), nil)
	for status, want := range map[int]error{401: ErrCredential, 403: connector.ErrDenied, 404: connector.ErrNotFound, 429: ErrThrottled} {
		f.Refuse = func(string) int { return status }
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_, err := s.(connector.DeltaReader).ReadDelta(ctx, connector.Scope{}, deltaPrefix+"1", nil)
		cancel()
		if !errors.Is(err, want) || strings.Contains(err.Error(), scanToken) {
			t.Errorf("%d: %v", status, err)
		}
	}
}

func TestARestrictedCommentIsReadOnlyByItsAudience(t *testing.T) {
	f := world(t)
	f.Issues[0].Restricted = []FVisibility{{Type: "group", ID: "hr", Name: "group-hr", Text: "MARK-789 for HR"}, {Type: "role", ID: "10002", Name: "role 10002", Text: "for the role"}}
	s := session(t, f, NewJira(), nil)
	_, byPath, _ := discovered(t, s, "")
	issue, hr := byPath["jira/PAY/PAY-1"], byPath["jira/PAY/PAY-1/PAY-1 comments for the group group-hr"]
	if hr.Protection["comment_visibility"] != "group:hr" || hr.Parent != issue.Ref.ID {
		t.Fatalf("%+v", hr)
	}
	if got := read(t, s, issue); strings.Contains(got, "for HR") || strings.Contains(got, "for the role") || !strings.Contains(got, "looks fine") {
		t.Errorf("the issue: %q", got)
	}
	if got := read(t, s, hr); !strings.Contains(got, "MARK-789") || strings.Contains(got, "for the role") {
		t.Errorf("the comments for HR: %q", got)
	}
	v := look(t, s, Jira)
	for who, want := range map[string]bool{"bob": true, "alice": false, "dev": false} {
		if got := v.reads(hr.Ref.ID, userID(who), ids.Nil); got != want {
			t.Errorf("%s reads the comments for HR: %t", who, got)
		}
	}
	if !v.reads(issue.Ref.ID, userID("alice"), ids.Nil) {
		t.Error("alice reads the issue")
	}
}
