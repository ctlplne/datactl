package github

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestListingAndReading(t *testing.T) {
	f := world(t)
	s := open(t, f, map[string]string{"branches": "release"})
	_, byPath, cursors := discovered(t, s, "")
	for path, want := range map[string]string{
		"github/acme/payments/README.md": "how it works", "github/acme/payments/src/pay.go": "package pay // MARK-123",
		"github/acme/payments/.branches/release/notes.txt":    "release notes",
		"github/acme/payments/.history/c1c1c1c1c1/config.env": "password = MARK-456\n",
		"github/acme/payments/.issues/1":                      "Crash\nit breaks\nme too\n", "github/acme/payments/.issues/2": "Fix\nthe fix\nrename this\n",
		"github/acme/payments/.releases/v1": "v1\nfirst\n", "github/acme/payments/.releases/v1/tool.txt": "asset bytes",
		"github/acme/site/index.html": "<p>hello</p>",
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
	for path, state := range map[string]connector.ObjectState{"github/acme/payments/vendor/lib": connector.StateUnsupported,
		"github/acme/payments/.wiki": connector.StateUnsupported, "github/acme/payments/.history/c2c2c2c2c2/logo.png": connector.StateUnsupported} {
		if byPath[path].State != state {
			t.Errorf("%s: %q", path, byPath[path].State)
		}
	}
	if _, ok := byPath["github/acme/payments/.history/c2c2c2c2c2/config.env"]; ok {
		t.Error("a removal added nothing")
	}
	_, err := read(t, s, byPath["github/acme/payments/big.bin"])
	is(t, err, ErrLFS)
	if o := byPath["github/acme/payments/README.md"]; o.Ref.Revision != blobSHA("how it works") {
		t.Errorf("the version of a file is its blob: %q", o.Ref.Revision)
	}
	if n := strings.Join(s.Notes(), "\n"); !strings.Contains(n, "30 days") {
		t.Errorf("how far back: %q", n)
	}
	if _, _, after := discovered(t, s, cursors[0]); len(after) != 2 {
		t.Errorf("resumed after the first repository: %v", after)
	}
	for _, bad := range []string{"", "github://" + s.set.host + "/repo/100/file/main", "github://other/repo/1/issue/1", "github://" + s.set.host + "/repo/100/nothing/x"} {
		if _, _, err := s.OpenObject(context.Background(), connector.Ref{ID: bad, Namespace: "acme/payments"}, connector.ReadPlan{}); err == nil {
			t.Errorf("%q was opened", bad)
		}
	}
	short := open(t, f, map[string]string{"history_commits": "1"})
	_, byPath, _ = discovered(t, short, "")
	if _, ok := byPath["github/acme/payments/.history/c1c1c1c1c1/config.env"]; ok {
		t.Error("more commits than allowed")
	}
	if n := strings.Join(short.Notes(), "\n"); !strings.Contains(n, "history_commits was reached") {
		t.Errorf("%q", n)
	}
}

func TestAPartThatIsRefusedIsListedAsDenied(t *testing.T) {
	f := world(t)
	f.Refuse = func(path string) int {
		if strings.HasSuffix(path, "/payments/issues") || strings.Contains(path, "/site/git/") {
			return 403
		}
		return 0
	}
	_, byPath, _ := discovered(t, open(t, f, nil), "")
	for _, path := range []string{"github/acme/payments/.issues", "github/acme/site/.files"} {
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
	f.Edit(func() {
		x := f.Repo("payments")
		delete(x.Branches["main"], "README.md")
		x.Branches["main"]["new.txt"] = "new"
		x.Pushed = now()
		x.Commits = append([]FCommit{{SHA: "d3d3d3d3d3d3", At: now(), Files: []change{{Filename: "README.md", Status: "removed"}, {Filename: "new.txt", Status: "added", Patch: patch("+new")}}}}, x.Commits...)
		f.Repos = f.Repos[:2]
	})
	if _, err = s.ReadDelta(context.Background(), connector.Scope{}, cursor, emit); err != nil {
		t.Fatal(err)
	}
	for id, kind := range map[string]string{s.id("repo", "100", "file", "main", "new.txt"): "upsert", s.id("repo", "100", "file", "main", "README.md"): "delete",
		s.id("repo", "100", "commit", "d3d3d3d3d3d3", "new.txt"): "upsert", s.id("repo", "201"): "missing", s.id("repo", "200"): "upsert"} {
		if got[id] != kind {
			t.Errorf("%s: %q, want %s", id, got[id], kind)
		}
	}
	if got[s.id("repo", "200", "file", "main", "index.html")] != "" {
		t.Error("an untouched repository was listed again")
	}
	_, err = s.ReadDelta(context.Background(), connector.Scope{}, "nonsense", emit)
	is(t, err, connector.ErrCursorExpired)
}

func TestRateLimitsAreWaitedOutOrReported(t *testing.T) {
	f := world(t)
	left := 2
	f.Limit = func(w http.ResponseWriter, _ string) bool {
		if left == 0 {
			return false
		}
		left--
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusForbidden)
		return true
	}
	s := open(t, f, map[string]string{"app_id": "", "installation_id": ""})
	s.cred = credential{token: "audit_token"}
	var waits []time.Duration
	s.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	var into struct{}
	_ = s.get(context.Background(), "/orgs/acme", &into)
	if !slices.Equal(waits, []time.Duration{30 * time.Second, 30 * time.Second}) {
		t.Errorf("secondary limit: %v", waits)
	}
	// The primary limit ends later than is worth waiting for.
	f.Limit = func(w http.ResponseWriter, _ string) bool {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(now().Add(time.Hour).Unix(), 10))
		w.WriteHeader(http.StatusForbidden)
		return true
	}
	err := s.get(context.Background(), "/orgs/acme", &into)
	is(t, err, ErrThrottled)
}

func TestANextPageElsewhereIsNotFollowed(t *testing.T) {
	f := world(t)
	s := open(t, f, nil)
	if got := s.nextLink(`<https://elsewhere.example/x?page=2>; rel="next"`); got != "elsewhere" {
		t.Errorf("%q", got)
	}
}

func TestCheckNamesMissingAndExcessPermissions(t *testing.T) {
	f := world(t)
	r, err := open(t, f, changeSettings).Check(context.Background())
	if err != nil || !r.Reachable || len(r.Missing) != 0 || len(r.Excess) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	for permission, what := range map[string]string{"contents": "contents: read", "issues": "issues: read", "pull_requests": "pull_requests: read",
		"members": "members: read", "administration": "administration: read", "organization_administration": "Administration: read"} {
		f := world(t)
		delete(f.Perms, permission)
		r, err := open(t, f, nil).Check(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(r.Missing, "\n"), what) {
			t.Errorf("without %s: %q", permission, r.Missing)
		}
	}
	f = world(t)
	f.Perms["contents"], f.Perms["secrets"] = "write", "read"
	r, err = open(t, f, nil).Check(context.Background())
	if err != nil || !slices.Equal(r.Excess, []string{"contents: write", "secrets: read"}) {
		t.Errorf("excess: %q %v", r.Excess, err)
	}
}

// reads are the requests that scanning may send, besides the request for the
// installation's token.
var reads = regexp.MustCompile(`^(POST /api/v3/app/installations/11/access_tokens|GET /api/v3/(app|installation/repositories|orgs/acme(/(members|teams(/[^/]+/members)?|installations|audit-log))?|repos/acme/[^/]+(/(git/(trees/.+|blobs/[0-9a-f]+)|commits(/[0-9a-f]+)?|issues(/[0-9]+(/comments)?)?|pulls(/[0-9]+)?/comments|releases(/[0-9]+|/assets/[0-9]+)?|teams|collaborators|keys|invitations))?))$`)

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
	cursor, _ := s.ReadDelta(context.Background(), connector.Scope{}, "", nil)
	if _, err := s.ReadDelta(context.Background(), connector.Scope{}, cursor, func(connector.Change) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.Requests {
		if line := r.Method + " " + r.Path; !reads.MatchString(line) {
			t.Errorf("unexpected request: %s", line)
		}
	}
	for _, secret := range []string{"MARK-123", "MARK-456", "ghs-scan", "PRIVATE KEY", "ssh-ed25519"} {
		if strings.Contains(sprint(list, facts, s.Notes()), secret) {
			t.Errorf("%q is reported", secret)
		}
	}
}

func TestActivityComesFromTheAuditLog(t *testing.T) {
	f := world(t)
	entry := func(ms int, action string) map[string]any {
		return map[string]any{"@timestamp": ms, "action": action, "actor": "ada", "actor_id": 2, "repo": "acme/payments"}
	}
	f.Audit = []map[string]any{entry(4000, "git.clone"), entry(3000, "git.push"), entry(2000, "org.update"), entry(1000, "repo.access")}
	f.PageSize = 1
	s := open(t, f, map[string]string{"activity": "true"})
	var got []string
	through, err := s.ReadActivity(context.Background(), time.UnixMilli(1500), func(a connector.Activity) error {
		got = append(got, a.Native+" "+a.Action+" "+a.Principal)
		return nil
	})
	if err != nil || through.UnixMilli() != 4000 || !slices.Equal(got, []string{"git.clone read gh:user:2", "git.push write gh:user:2"}) {
		t.Fatalf("%v %v %q", through, err, got)
	}
	if !strings.Contains(strings.Join(s.Notes(), " "), "seven days") {
		t.Error("the shorter keeping of git events is not said")
	}
	_, err = open(t, f, nil).ReadActivity(context.Background(), time.Time{}, nil)
	is(t, err, connector.ErrDenied)
}

func TestSettingsAndEndpoints(t *testing.T) {
	for address, want := range map[string]string{"https://github.com": "https://api.github.com", "https://acme.ghe.com": "https://api.acme.ghe.com",
		"https://git.acme.example": "https://git.acme.example/api/v3"} {
		cfg := connector.Config{Settings: map[string]string{"url": address, "organization": org}}
		s, err := parse(cfg)
		if err != nil || s.api != want {
			t.Errorf("%s: %+v %v", address, s, err)
		}
		rules, err := New().Endpoints(cfg)
		if err != nil || len(rules) < 1 || strings.Contains(address, "acme.example") && len(rules) != 1 {
			t.Errorf("%s: %+v %v", address, rules, err)
		}
	}
	for _, bad := range []string{"http://github.com", "https://github.com/path", "https://u:p@github.com", "github.com"} {
		if _, err := parse(connector.Config{Settings: map[string]string{"url": bad, "organization": org}}); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

func TestATreeTooLargeForOneAnswerIsWalked(t *testing.T) {
	f := world(t)
	f.Truncate = true
	f.Repo("payments").Branches["main"]["a/b/c.txt"] = "deep"
	_, byPath, _ := discovered(t, open(t, f, nil), "")
	for _, path := range []string{"github/acme/payments/README.md", "github/acme/payments/src/pay.go", "github/acme/payments/a/b/c.txt"} {
		if _, ok := byPath[path]; !ok {
			t.Errorf("not listed: %s", path)
		}
	}
}

func TestARedirectedDownloadCarriesNoCredential(t *testing.T) {
	f := world(t)
	f.Redirect = true
	s := open(t, f, nil)
	_, byPath, _ := discovered(t, s, "")
	got, err := read(t, s, byPath["github/acme/payments/.releases/v1/tool.txt"])
	if err != nil || got != "asset bytes of tool.txt" {
		t.Fatalf("%q %v", got, err)
	}
	last := f.Requests[len(f.Requests)-1]
	if !strings.HasPrefix(last.Path, "/assets-store/") || last.Auth != "" {
		t.Errorf("%+v", last)
	}
}
