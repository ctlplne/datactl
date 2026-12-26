package gitlab

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	ac "github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
)

func TestListingAndReading(t *testing.T) {
	f := world(t)
	s := open(t, f, map[string]string{"branches": "release"})
	_, byPath, cursors := discovered(t, s, "")
	const p = "gitlab/acme/team/payments/"
	for path, want := range map[string]string{
		p + "code/README.md": "how it works", p + "code/.branches/release/notes.txt": "release",
		p + "code/.history/c1c1c1c1c1/old.env":    "password = MARK-456\n",
		p + "issues/issue-1":                      "Crash\nit breaks\nme too\n",
		p + "confidential/issue-1-internal-notes": "MARK-789 internal\n",
		p + "confidential/issue-2":                "Secret\nconfidential body\n",
		p + "merge requests/merge-request-1":      "Fix\nthe fix\n",
		p + "snippets/5 snippet.txt":              "snippet text",
		p + "wiki/home":                           "home\nwiki text",
		"gitlab/acme/site/code/index.html":        "hello",
	} {
		o, ok := byPath[path]
		if !ok {
			t.Errorf("not listed: %s", path)
			continue
		}
		if got, err := read(t, s, o); err != nil || got != want {
			t.Errorf("%s: %q %v", path, got, err)
		}
	}
	for _, path := range []string{p + "uploads/1 scan.pdf", p + "packages/lib/1.0/lib.tar.gz", p + "job artifacts/job-8/artifacts.zip", p + "code/.history/c2c2c2c2c2/a.png"} {
		if o := byPath[path]; o.State != connector.StateUnsupported {
			t.Errorf("%s: %q", path, o.State)
		}
	}
	_, err := read(t, s, byPath[p+"code/model.bin"])
	is(t, err, ErrLFS)
	if n := strings.Join(s.Notes(), "\n"); !strings.Contains(n, "30 days") {
		t.Errorf("how far back: %q", n)
	}
	if _, _, after := discovered(t, s, cursors[0]); len(after) != 1 {
		t.Errorf("resumed after the first project: %v", after)
	}
}

func TestInternalNotesAndConfidentialIssuesHaveFewerReaders(t *testing.T) {
	f := world(t)
	s := open(t, f, nil)
	v := look(t, s)
	v.host = s.set.host
	object := func(feature string) string { return s.id("project", "100", feature) }
	for user, want := range map[int64][2]ac.State{3: {ac.Allowed, ac.None}, 4: {ac.Allowed, ac.Allowed}} {
		if got := v.state(object(issues), userID(user), "read", ""); got != want[0] {
			t.Errorf("user %d, issues: %s", user, got)
		}
		if got := v.state(object(confidential), userID(user), "read", ""); got != want[1] {
			t.Errorf("user %d, confidential: %s", user, got)
		}
	}
	// A guest and the code: the documentation does not settle it.
	if got := v.state(object(code), userID(3), "read", ""); got == ac.Allowed || got == ac.None {
		t.Errorf("a guest reading code: %s", got)
	}
	if got := v.state(object(code), userID(7), "read", ""); got != ac.None {
		t.Errorf("a membership that expired: %s", got)
	}
}

func TestAPartThatIsRefusedIsListedAsDenied(t *testing.T) {
	f := world(t)
	f.Refuse = func(path string) int {
		if strings.HasSuffix(path, "/100/wikis") || strings.Contains(path, "/101/repository/tree") {
			return 403
		}
		return 0
	}
	_, byPath, _ := discovered(t, open(t, f, nil), "")
	for _, path := range []string{"gitlab/acme/team/payments/wiki/(wiki)", "gitlab/acme/site/code/(code)"} {
		if byPath[path].State != connector.StateDenied {
			t.Errorf("%s: %+v", path, byPath[path])
		}
	}
}

func TestChangesSinceTheLastScan(t *testing.T) {
	f := world(t)
	s := open(t, f, nil)
	got := map[string]string{}
	emit := func(c connector.Change) error { got[c.Object.Ref.ID] = c.Kind; return nil }
	cursor, err := s.ReadDelta(context.Background(), connector.Scope{}, "", emit)
	if err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	p := f.Project(100)
	delete(p.Branches["main"], "README.md")
	p.Branches["main"]["new.txt"] = "new"
	p.Activity = now()
	p.Commits = append([]FCommit{{ID: "d3d3d3d3d3", At: now(), Diffs: []diff{{Old: "README.md", New: "README.md", Deleted: true}, {New: "new.txt", Old: "new.txt", Diff: "@@\n+new"}}}}, p.Commits...)
	f.Projects = f.Projects[:1]
	if _, err = s.ReadDelta(context.Background(), connector.Scope{}, cursor, emit); err != nil {
		t.Fatal(err)
	}
	for id, kind := range map[string]string{s.id("project", "100", "file", "main", "new.txt"): "upsert", s.id("project", "100", "file", "main", "README.md"): "delete",
		s.id("project", "101"): "missing"} {
		if got[id] != kind {
			t.Errorf("%s: %q, want %s", id, got[id], kind)
		}
	}
	_, err = s.ReadDelta(context.Background(), connector.Scope{}, "nonsense", emit)
	is(t, err, connector.ErrCursorExpired)
}

func TestCheckNamesMissingAndExcess(t *testing.T) {
	f := world(t)
	r, err := open(t, f, map[string]string{"change_user": "901"}).Check(context.Background())
	if err != nil || !r.Reachable || len(r.Missing) != 0 || len(r.Excess) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	f.Scopes = []string{"read_api", "write_repository"}
	f.Refuse = func(path string) int {
		if strings.HasSuffix(path, "/deploy_keys") {
			return 403
		}
		return 0
	}
	r, err = open(t, f, nil).Check(context.Background())
	missing := strings.Join(r.Missing, "\n")
	if err != nil || !strings.Contains(missing, "read_repository") || !strings.Contains(missing, "deploy keys") || !slices.Equal(r.Excess, []string{"scope write_repository"}) {
		t.Errorf("%+v %v", r, err)
	}
}

func TestScanningOnlyReadsAndReportsNoContent(t *testing.T) {
	f := world(t)
	s := open(t, f, nil)
	if _, err := s.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	list, _, _ := discovered(t, s, "")
	for _, o := range list {
		if o.State == connector.StatePresent && (o.Kind == "file" || o.Kind == "document") {
			if _, err := read(t, s, o); err != nil && !errors.Is(err, ErrLFS) {
				t.Fatalf("%s: %v", o.Ref.Path, err)
			}
		}
	}
	facts := accessFacts(t, s)
	for _, r := range f.Requests {
		if r.Method != http.MethodGet || r.Token != scanToken {
			t.Errorf("%s %s with another token or method", r.Method, r.Path)
		}
	}
	for _, secret := range []string{"MARK-123", "MARK-456", "MARK-789", scanToken, "ssh-ed25519"} {
		if strings.Contains(sprint(list, facts, s.Notes()), secret) {
			t.Errorf("%q is reported", secret)
		}
	}
}

func TestANextPageElsewhereIsNotFollowedAndRefusalsAreClassified(t *testing.T) {
	f := world(t)
	s := open(t, f, nil)
	if got := s.nextLink(`<https://elsewhere.example/x?page=2>; rel="next"`); got != "elsewhere" {
		t.Errorf("%q", got)
	}
	var into struct{}
	for status, want := range map[int]error{401: ErrCredential, 403: connector.ErrDenied, 404: connector.ErrNotFound} {
		f.Refuse = func(string) int { return status }
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		is(t, s.get(ctx, "/user", &into), want)
		cancel()
	}
}

func TestActivityComesFromAuditEvents(t *testing.T) {
	f := world(t)
	entry := func(at, name string) map[string]any {
		return map[string]any{"id": 1, "author_id": 2, "event_name": name, "created_at": at}
	}
	f.Audit = []map[string]any{entry("2026-03-12T00:00:00Z", "repository_git_operation"), entry("2026-03-11T00:00:00Z", "something_else"), entry("2026-03-09T00:00:00Z", "user_added")}
	s := open(t, f, map[string]string{"activity": "true"})
	var got []string
	through, err := s.ReadActivity(context.Background(), march, func(a connector.Activity) error { got = append(got, a.Native+" "+a.Action+" "+a.Principal); return nil })
	if err != nil || through.Day() != 12 || !slices.Equal(got, []string{"repository_git_operation read gl:user:2"}) {
		t.Fatalf("%v %v %q", through, err, got)
	}
	_, err = open(t, f, nil).ReadActivity(context.Background(), time.Time{}, nil)
	is(t, err, connector.ErrDenied)
}

func TestLeavingNamesWhatWasSetUp(t *testing.T) {
	text := func(set map[string]string) string {
		var out []string
		for _, s := range (&conn{}).Leaving(connector.Config{Settings: set}, "") {
			out = append(out, s.Title)
		}
		return strings.Join(out, "\n")
	}
	if v := text(nil); strings.Contains(v, "changes") || !strings.Contains(v, "access token") {
		t.Errorf("%s", v)
	}
	if v := text(map[string]string{"change_user": "1"}); !strings.Contains(v, "token for changes") {
		t.Errorf("%s", v)
	}
}

func FuzzOutsideInput(f *testing.F) {
	f.Add(`{"v":1,"op":"member","group":1,"user":2}`, "gitlab://gitlab.com/project/1/file/main/a%2Fb", `<https://gitlab.com/api/v4/x?page=2>; rel="next"`)
	f.Fuzz(func(t *testing.T, ref, id, link string) {
		s := &session{set: &settings{host: "gitlab.com", api: "https://gitlab.com/api/v4"}}
		if r, err := parseRef(ref); err == nil && !r.whole() {
			t.Fatal("half a reference")
		}
		if parts, ok := s.parseID(id); ok {
			for _, p := range parts {
				if p == "" || p == "." || p == ".." {
					t.Fatalf("%q", id)
				}
			}
		}
		if next := s.nextLink(link); next != "" && next != "elsewhere" && !strings.HasPrefix(next, "https://gitlab.com/api/v4/") {
			t.Fatalf("%q leaves the API", next)
		}
	})
}
