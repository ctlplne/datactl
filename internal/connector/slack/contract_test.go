package slack

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestDiscoverListsChannelsDaysAndFiles(t *testing.T) {
	f := world(t)
	f.PageSize = 2
	l := discovered(t, open(t, f, nil), connector.Scope{}, "")
	want := map[string]string{"slack/Acme": "workspace", "slack/Acme/general": "channel", "slack/Acme/general/2026-03-10.txt": "message",
		"slack/Acme/general/2026-03-19.txt": "message", "slack/Acme/secret": "channel", "slack/Acme/partners": "channel",
		"slack/Acme/files/F1/plan.txt": "file", "slack/Acme/files/F3/sheet": "file", "slack/Acme/files/F4/mine.txt": "file"}
	for p, kind := range want {
		if o, ok := l.byPath[p]; !ok || o.Kind != kind {
			t.Errorf("%s: %+v, want a %s", p, o.Kind, kind)
		}
	}
	for p := range l.byPath {
		if strings.Contains(p, "hidden") || strings.Contains(p, "direct-") {
			t.Errorf("listed: %s", p)
		}
	}
	if o := l.byPath["slack/Acme/partners"]; o.Attributes["shared_with_other_organisations"] != "T0PARTNER" {
		t.Errorf("%+v", o.Attributes)
	}
	if o := l.byPath["slack/Acme/files/F2/flyer.txt"]; o.Protection["public_link"] == "" {
		t.Errorf("%+v", o.Protection)
	}
	if o := l.byPath["slack/Acme/files/F3/sheet"]; o.State != connector.StateUnsupported {
		t.Errorf("a file kept elsewhere is %q", o.State)
	}
	small := discovered(t, open(t, f, map[string]string{"max_file_bytes": "5"}), connector.Scope{}, "")
	if o := small.byPath["slack/Acme/files/F1/plan.txt"]; o.State != connector.StateUnsupported || !strings.Contains(o.StateNote, "too large") {
		t.Errorf("a file over max_file_bytes: %q %q", o.State, o.StateNote)
	}
	// Direct messages only when switched on.
	l = discovered(t, open(t, f, map[string]string{"direct_messages": "true"}), connector.Scope{}, "")
	if _, ok := l.byPath["slack/Acme/direct-D0DM"]; !ok {
		t.Error("the direct message is missing")
	}
}

func TestDiscoverResumesAtEveryCheckpoint(t *testing.T) {
	f := world(t)
	f.PageSize = 1
	s := open(t, f, nil)
	whole := discovered(t, s, connector.Scope{}, "")
	if len(whole.cursors) < 6 {
		t.Fatalf("only %d checkpoints", len(whole.cursors))
	}
	for i, c := range whole.cursors {
		seen := map[string]bool{}
		n := 0
		err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
			if n <= i {
				seen[o.Ref.ID] = true
			}
			return nil
		}, func(string) error { n++; return nil })
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range discovered(t, s, connector.Scope{}, c).objects {
			seen[o.Ref.ID] = true
		}
		for _, o := range whole.objects {
			if !seen[o.Ref.ID] {
				t.Fatalf("resumed at %d: %s was never listed", i, o.Ref.Path)
			}
		}
	}
	if err := s.Discover(context.Background(), connector.Scope{}, "nonsense", nil, nil); err == nil {
		t.Error("a bad cursor was accepted")
	}
}

func TestAChannelWhoseMessagesCannotBeReadIsDeniedNotMissing(t *testing.T) {
	f := world(t)
	f.Tokens[scanToken].Bot = true
	f.Channel("C0GEN").Members = []string{alice, bob}
	l := discovered(t, open(t, f, nil), connector.Scope{}, "")
	if o := l.byPath["slack/Acme/general"]; o.State != connector.StateDenied || !strings.Contains(o.StateNote, "add the account") {
		t.Fatalf("%+v", o)
	}
}

func TestMessagesAndFilesAreReadAndOnlyFromSlack(t *testing.T) {
	f := world(t)
	s := open(t, f, nil)
	l := discovered(t, s, connector.Scope{}, "")
	got, err := read(t, s, l.byPath["slack/Acme/general/2026-03-10.txt"], connector.ReadPlan{})
	if err != nil || got != alice+": first words\n"+bob+": a reply\n" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err = read(t, s, l.byPath["slack/Acme/files/F1/plan.txt"], connector.ReadPlan{MaxBytes: 3}); err != nil || got != "the" {
		t.Fatalf("%q %v", got, err)
	}
	// A file address on another host gets no token, also on a host that the
	// network policy allows.
	for _, address := range []string{f.Server.URL + "/files-pri/F1", "https://files.example/F1"} {
		f.Edit(func() { f.File("F1").URL = address })
		before := len(f.Seen())
		if _, err := read(t, s, l.byPath["slack/Acme/files/F1/plan.txt"], connector.ReadPlan{}); err == nil {
			t.Fatalf("%s was fetched", address)
		}
		for _, r := range f.Seen()[before:] {
			if strings.HasPrefix(r.Path, "/files-pri/") {
				t.Fatalf("the token went to %s%s", r.Host, r.Path)
			}
		}
	}
	for _, bad := range []string{"", "slack://T0001/day/C0GEN/yesterday", "slack://OTHER/file/F1", "slack://T0001/file/%2E%2E"} {
		if _, _, err := s.OpenObject(context.Background(), connector.Ref{ID: bad}, connector.ReadPlan{}); err == nil {
			t.Errorf("%q was opened", bad)
		}
	}
}

func TestChangesFeedSeesNewEditedAndDeletedMessages(t *testing.T) {
	f := world(t)
	s := open(t, f, nil)
	got := map[string]connector.Change{}
	emit := func(c connector.Change) error { got[c.Object.Ref.ID] = c; return nil }
	cursor, err := s.ReadDelta(context.Background(), connector.Scope{}, "", emit)
	if err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
	before := discovered(t, s, connector.Scope{}, "").byPath["slack/Acme/general/2026-03-19.txt"]
	f.Edit(func() {
		g := f.Channel("C0GEN")
		g.Messages[1].Text, g.Messages[1].Edited = "changed words", "1773920500.000100"
		f.Channel("G0SEC").Messages = nil
		f.Channels = slices.DeleteFunc(f.Channels, func(c *FChannel) bool { return c.ID == "C0OPS" })
		f.Files = append(f.Files, &FFile{ID: "F9", Name: "new.txt", User: alice, Content: "n", Channels: []string{"C0GEN"}, Created: now().Unix()})
	})
	cursor, err = s.ReadDelta(context.Background(), connector.Scope{}, cursor, emit)
	if err != nil {
		t.Fatal(err)
	}
	if c := got[before.Ref.ID]; c.Kind != "upsert" || c.Object.Ref.Revision == before.Ref.Revision {
		t.Errorf("an edit changes the version of the day: %+v", c)
	}
	for objectID, kind := range map[string]string{"slack://T0001/day/G0SEC/2026-03-19": "delete", "slack://T0001/channel/C0OPS": "missing", "slack://T0001/file/F9": "upsert"} {
		if got[objectID].Kind != kind {
			t.Errorf("%s: %q, want %s", objectID, got[objectID].Kind, kind)
		}
	}
	if _, err = s.ReadDelta(context.Background(), connector.Scope{}, "nonsense", emit); !errors.Is(err, connector.ErrCursorExpired) {
		t.Errorf("%v %v", cursor, err)
	}
}

func TestThrottlingWaitsForRetryAfterThenReports(t *testing.T) {
	f := world(t)
	left := 2
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/api/conversations.list" && left > 0 {
			left--
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return true
		}
		return false
	}
	l := discovered(t, open(t, f, nil), connector.Scope{}, "")
	if _, ok := l.byPath["slack/Acme/general"]; !ok || left != 0 {
		t.Fatal("not retried")
	}
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/api/conversations.history" {
			w.WriteHeader(http.StatusTooManyRequests)
			return true
		}
		return false
	}
	l = discovered(t, open(t, f, nil), connector.Scope{}, "")
	if o := l.byPath["slack/Acme/general"]; o.State != connector.StateThrottled {
		t.Fatalf("%q", o.State)
	}
}

func TestCheckNamesTheMissingScope(t *testing.T) {
	f := world(t)
	all := slices.Clone(f.Tokens[scanToken].Scopes)
	check := func() connector.CheckReport {
		t.Helper()
		r, err := open(t, f, map[string]string{"direct_messages": "true", "change_user": chgUser}).Check(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := check(); !r.Reachable || len(r.Missing) != 0 || !strings.Contains(r.ReadProof, "read messages of public channels") {
		t.Fatalf("%+v", r)
	}
	for scope, what := range map[string]string{"channels:read": "list public channels", "groups:read": "list private channels", "im:read": "list direct messages",
		"channels:history": "read messages of public channels", "groups:history": "read messages of private channels", "users:read": "list people",
		"usergroups:read": "list user groups", "files:read": "list files", "team:read": "name the workspace"} {
		f.Tokens[scanToken].Scopes = slices.DeleteFunc(slices.Clone(all), func(s string) bool { return s == scope })
		if r := check(); !slices.ContainsFunc(r.Missing, func(m string) bool { return strings.HasPrefix(m, what) && strings.Contains(m, scope) }) {
			t.Errorf("without %s: %q", scope, r.Missing)
		}
	}
	f.Tokens[scanToken].Scopes = all
	// The account for changes must be its own.
	f.Tokens[chgToken].User = scanUser
	if r := check(); !slices.ContainsFunc(r.Missing, func(m string) bool { return strings.Contains(m, "change_user") }) {
		t.Errorf("%q", r.Missing)
	}
}

// reads are the requests that reading may send.
var reads = regexp.MustCompile(`^(POST /api/(auth\.test|admin\.teams\.list|admin\.conversations\.search)|GET /api/(admin\.apps\.approved\.list|team\.info|users\.list|conversations\.(list|members|history|replies)|usergroups(\.users)?\.list|files\.(list|info))|GET /files-pri/F[0-9]+|GET /audit/v1/logs)$`)

func TestReadingSendsOnlyDocumentedReadsAndLeaksNothing(t *testing.T) {
	f := world(t)
	s := open(t, f, map[string]string{"direct_messages": "true", "activity": "true"})
	ctx := context.Background()
	if _, err := s.Check(ctx); err != nil {
		t.Fatal(err)
	}
	l := discovered(t, s, connector.Scope{}, "")
	for _, o := range l.objects {
		if o.State == connector.StatePresent && (o.Kind == "file" || o.Kind == "message") {
			if _, err := read(t, s, o, connector.ReadPlan{}); err != nil {
				t.Fatalf("%s: %v", o.Ref.Path, err)
			}
		}
	}
	facts := accessFacts(t, s)
	cursor, _ := s.ReadDelta(ctx, connector.Scope{}, "", func(connector.Change) error { return nil })
	if _, err := s.ReadDelta(ctx, connector.Scope{}, cursor, func(connector.Change) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.Seen() {
		if line := r.Method + " " + r.Path; !reads.MatchString(line) {
			t.Errorf("an undocumented request: %s", line)
		}
		if host := "http://" + r.Host; host != f.Server.URL && host != f.Host.URL {
			t.Errorf("a request to %s", r.Host)
		}
	}
	dump := sprint(facts, l.objects)
	for _, secret := range []string{"secret-public", scanToken, "first words", "MARK-123", "reaction-that-is-not-read"} {
		if strings.Contains(dump, secret) {
			t.Errorf("%q is in what was reported", secret)
		}
	}
}

func TestErrorsAreClassifiedAndNameNoSecret(t *testing.T) {
	f := world(t)
	s := open(t, f, nil)
	l := discovered(t, s, connector.Scope{}, "")
	o := l.byPath["slack/Acme/files/F1/plan.txt"]
	for code, want := range map[string]error{"invalid_auth": ErrCredential, "token_revoked": ErrCredential, "missing_scope": connector.ErrDenied,
		"not_in_channel": connector.ErrDenied, "file_not_found": connector.ErrNotFound, "ratelimited": ErrThrottled, "plan_upgrade_required": ErrPlan, "something_new": nil} {
		f.Hook = func(w http.ResponseWriter, _ *http.Request) bool {
			reply(w, js{"ok": false, "error": code, "warning": "a message that names payroll"})
			return true
		}
		_, err := read(t, s, o, connector.ReadPlan{})
		if err == nil || want != nil && !errors.Is(err, want) {
			t.Errorf("%s: %v", code, err)
		}
		if err != nil && (strings.Contains(err.Error(), "payroll") || strings.Contains(err.Error(), scanToken)) {
			t.Errorf("%s: %v", code, err)
		}
	}
}

func TestActivityComesFromTheAuditLog(t *testing.T) {
	f := world(t)
	entry := func(i int, action, user string, entity js) map[string]any {
		return map[string]any{"id": strconv.Itoa(i), "date_create": i, "action": action, "actor": js{"type": "user", "user": js{"id": user}}, "entity": entity, "context": js{"ip_address": "192.0.2.1"}}
	}
	f.Audit = []map[string]any{
		entry(400, "file_downloaded", alice, js{"type": "file", "file": js{"id": "F1"}}),
		entry(300, "file_public_link_created", bob, js{"type": "file", "file": js{"id": "F2"}}),
		entry(200, "user_login", bob, js{"type": "user"}),
		entry(100, "file_download_blocked", bob, js{"type": "file", "file": js{"id": "F1"}}),
	}
	f.PageSize = 1
	s := open(t, f, map[string]string{"activity": "true"})
	var got []string
	through, err := s.ReadActivity(context.Background(), zeroTime(), func(a connector.Activity) error {
		got = append(got, a.Native+" "+a.Action+" "+a.Outcome+" "+a.Resource)
		return nil
	})
	if err != nil || through.Unix() != 400 || len(got) != 3 || got[0] != "file_downloaded read success slack://T0001/file/F1" || !strings.Contains(got[2], "denied") {
		t.Fatalf("%v %v %q", through, err, got)
	}
	got = nil
	if through, err = s.ReadActivity(context.Background(), through, func(a connector.Activity) error { got = append(got, a.Native); return nil }); err != nil || len(got) != 0 || through.Unix() != 400 {
		t.Fatalf("%v %v %q", through, err, got)
	}
	if _, err = open(t, f, nil).ReadActivity(context.Background(), zeroTime(), nil); !errors.Is(err, connector.ErrDenied) {
		t.Fatalf("activity that is not switched on is not an empty log: %v", err)
	}
}

func TestThreadsAreReadWithoutAReplyCount(t *testing.T) {
	for _, sign := range []string{"", "thread_ts", "latest_reply"} {
		f := world(t)
		f.ThreadSign = sign
		s := open(t, f, nil)
		day := discovered(t, s, connector.Scope{}, "").byPath["slack/Acme/general/2026-03-10.txt"]
		got, err := read(t, s, day, connector.ReadPlan{})
		if err != nil || !strings.Contains(got, "a reply") {
			t.Fatalf("marked by %q: %q %v", sign, got, err)
		}
		if len(s.Notes()) != 0 {
			t.Errorf("marked by %q: %q", sign, s.Notes())
		}
		// A new reply changes the version of its day.
		g := f.Channel("C0GEN").Messages[0]
		f.Edit(func() { g.Replies = append(g.Replies, &FMessage{TS: "1773140200.000100", User: alice, Text: "again"}) })
		after := discovered(t, open(t, f, nil), connector.Scope{}, "").byPath["slack/Acme/general/2026-03-10.txt"]
		if sign != "thread_ts" && after.Ref.Revision == day.Ref.Revision {
			t.Errorf("marked by %q: a new reply does not change the version", sign)
		}
	}
}

func TestAThreadThatCannotBeReadIsCounted(t *testing.T) {
	f := world(t)
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/api/conversations.replies" {
			fail(w, "access_denied")
			return true
		}
		return false
	}
	s := open(t, f, nil)
	day := discovered(t, s, connector.Scope{}, "").byPath["slack/Acme/general/2026-03-10.txt"]
	for range 2 {
		if got, err := read(t, s, day, connector.ReadPlan{}); err != nil || !strings.Contains(got, "first words") {
			t.Fatalf("%q %v", got, err)
		}
	}
	if n := s.Notes(); len(n) != 1 || !strings.Contains(n[0], "1 thread") {
		t.Fatalf("%q", n)
	}
}
