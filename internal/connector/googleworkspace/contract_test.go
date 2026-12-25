package googleworkspace

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

func TestDiscoverListsEachItemOnceWithStableIDs(t *testing.T) {
	f := estate(t)
	s := open(t, f, map[string]string{"mail": MailMetadata, "page_size": "2"})
	objs, _ := discover(t, s, connector.Scope{})
	seen := map[string]int{}
	for _, o := range objs {
		seen[o.Ref.ID]++
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("%s listed %d times", id, n)
		}
	}
	by := byName(objs)
	if o := by["link to budget"]; o.Kind != "link" || o.Size != 0 || o.Attributes["shortcut_target"] != "gws://C0test/file/f1" {
		t.Fatalf("shortcut: %+v", o)
	}
	if o := by["budget.txt"]; o.Ref.ID != "gws://C0test/file/f1" || o.Parent != "gws://C0test/file/d1" || o.Ref.Revision != "rev:r1" || o.Attributes["drive_labels"] != "" && o.Attributes["drive_labels"] != "lbl-conf" {
		t.Fatalf("file: %+v", o)
	}
	if o := by["ledger.txt"]; o.Parent != "gws://C0test/drive/drv1" || o.Ref.Account != "ana@example.test" {
		t.Fatalf("shared: %+v", o)
	}
	if o := by["locked.pdf"]; o.State != connector.StateUnsupported || !strings.Contains(o.StateNote, "disabled") {
		t.Fatalf("blocked: %+v", o)
	}
	// A message is named by date and identifier; subject, sender and the names
	// of a person's labels are content and are not stored.
	if o := by["2024-01-01 00:00 m1"]; o.Kind != "message" || o.Attributes["from"] != "" {
		t.Fatalf("mail: %+v", o)
	}
	for _, o := range objs {
		for _, v := range []string{o.Name, o.Ref.Path, o.Attributes["from"]} {
			for _, content := range []string{"Salary run", "hr@example.test", "Payroll"} {
				if strings.Contains(v, content) {
					t.Errorf("%s stores content %q", o.Ref.ID, content)
				}
			}
		}
	}
	if o := by["private-of-eve.txt"]; o.Name != "" {
		t.Fatal("a suspended person's files were listed")
	}
	if o := by["My Drive of eve@example.test"]; o.State != connector.StateDenied || !strings.Contains(o.StateNote, "suspended") {
		t.Fatalf("a suspended account is closed, not gone: %+v", o)
	}
	with := open(t, f, map[string]string{"mail": MailMetadata, "mail_subjects": "true"})
	more, _ := discover(t, with, connector.Scope{})
	if o := byName(more)["Salary run"]; o.Attributes["from"] != "hr@example.test" || byName(more)["Payroll"].Name == "" {
		t.Fatalf("mail_subjects=true: %+v", o)
	}
	// A rename or a move does not change the ID.
	f.files["f1"].name, f.files["f1"].parent = "renamed.txt", ""
	objs, _ = discover(t, s, connector.Scope{})
	if o := byName(objs)["renamed.txt"]; o.Ref.ID != "gws://C0test/file/f1" {
		t.Fatalf("%+v", o)
	}
}

func TestRestartFromACheckpoint(t *testing.T) {
	f := estate(t)
	for i := 0; i < 9; i++ {
		f.addFile(gFile{id: fmt.Sprintf("x%d", i), name: fmt.Sprintf("x%d.txt", i), owner: "ana@example.test", content: "x"})
	}
	s := open(t, f, map[string]string{"page_size": "3"})
	all, cps := discover(t, s, connector.Scope{})
	for i := range cps {
		got := map[string]bool{}
		err := s.Discover(context.Background(), connector.Scope{}, cps[i], func(o connector.Object) error { got[o.Ref.ID] = true; return nil }, func(string) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		c, _ := parseCursor(cps[i])
		for _, o := range all {
			after := o.Ref.Namespace != "" && c.Done && strings.HasPrefix(o.Ref.Path, "users/ben") && c.Unit == "u:ana@example.test"
			if after && !got[o.Ref.ID] {
				t.Fatalf("%s missed after %s", o.Ref.ID, cps[i])
			}
		}
	}
	// Resuming in the middle of a listing returns the rest of it.
	mid := cursor{Unit: "u:ana@example.test", Token: "p6", Begun: true}.String()
	var rest []string
	if err := s.Discover(context.Background(), connector.Scope{}, mid, func(o connector.Object) error { rest = append(rest, o.Name); return nil }, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rest, "x8.txt") || slices.Contains(rest, "budget.txt") {
		t.Fatalf("%v", rest)
	}
	if err := s.Discover(context.Background(), connector.Scope{}, "junk", nil, nil); err == nil {
		t.Fatal("a junk cursor was accepted")
	}
}

// Delegation lets the key act for anybody. These prove that it does not.
func TestNobodyOutsideTheScopeIsActedFor(t *testing.T) {
	for name, set := range map[string]map[string]string{
		"named":    {"users": "ana@example.test"},
		"org unit": {"org_units": "/Finance"},
		"excluded": {"exclude_users": "ben@example.test"},
	} {
		t.Run(name, func(t *testing.T) {
			f := estate(t)
			set["mail"], set["drive_labels"] = MailContent, "true"
			s := open(t, f, set)
			if _, err := s.Check(context.Background()); err != nil {
				t.Fatal(err)
			}
			objs, _ := discover(t, s, connector.Scope{})
			if err := s.ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil }); err != nil && !errors.Is(err, connector.ErrDenied) {
				t.Fatal(err)
			}
			for _, o := range objs {
				if o.State == connector.StatePresent && (o.Kind == "file" || o.Kind == "message") {
					if r, _, err := s.OpenObject(context.Background(), o.Ref, connector.ReadPlan{MaxBytes: 100}); err == nil {
						r.Close()
					}
				}
			}
			if _, err := s.ReadDelta(context.Background(), connector.Scope{}, "", nil); err != nil {
				t.Fatal(err)
			}
			// A reference that names somebody else is refused before a token.
			before := len(f.issued)
			for _, who := range []string{"ben@example.test", "eve@example.test"} {
				_, _, err := s.OpenObject(context.Background(), connector.Ref{Account: who, ID: "gws://C0test/file/f4", Revision: "rev:r1"}, connector.ReadPlan{})
				if !errors.Is(err, ErrOutOfScope) {
					t.Fatalf("%s: %v", who, err)
				}
			}
			if len(f.issued) != before {
				t.Fatal("a token was requested for a person outside the scope")
			}
			for _, ti := range f.issued {
				switch ti.sub {
				case "ana@example.test":
					if ti.scope == scopeDriveWrite && ti.iss == scanSA {
						// the probe for excess is for the administrator only
						t.Errorf("write scope asked for a person: %+v", ti)
					}
				case admin:
					if !slices.Contains(adminScopes, ti.scope) && !s.inScope(admin) && ti.scope != scopeDriveWrite && ti.scope != "https://mail.google.com/" {
						t.Errorf("the administrator was acted for with %s", ti.scope)
					}
				default:
					t.Errorf("acted for %s", ti.sub)
				}
			}
			for _, r := range f.log {
				if r.sub != "ana@example.test" && r.sub != admin {
					t.Errorf("request as %s: %s", r.sub, r.path)
				}
				if r.method != http.MethodGet {
					t.Errorf("the scan sent %s %s", r.method, r.path)
				}
			}
		})
	}
}

func TestReadsArePinnedBoundedAndTheirStatesDistinct(t *testing.T) {
	f := estate(t)
	s := open(t, f, map[string]string{"mail": MailContent})
	objs, _ := discover(t, s, connector.Scope{})
	by := byName(objs)
	read := func(ref connector.Ref, max int64) (string, error) {
		r, _, err := s.OpenObject(context.Background(), ref, connector.ReadPlan{MaxBytes: max})
		if err != nil {
			return "", err
		}
		defer r.Close()
		b, err := io.ReadAll(r)
		return string(b), err
	}
	if got, err := read(by["budget.txt"].Ref, 4); err != nil || got != "0123" {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := read(by["memo"].Ref, 100); err != nil || got != "memo text" {
		t.Fatalf("export: %q %v", got, err)
	}
	if _, err := read(by["huge"].Ref, 0); !errors.Is(err, ErrExportTooLarge) {
		t.Fatalf("huge: %v", err)
	}
	if _, err := read(by["locked.pdf"].Ref, 0); !errors.Is(err, ErrDownloadBlocked) || !errors.Is(err, connector.ErrDenied) {
		t.Fatalf("blocked: %v", err)
	}
	if _, err := read(by["link to budget"].Ref, 0); !errors.Is(err, ErrNoContent) {
		t.Fatalf("shortcut: %v", err)
	}
	if got, err := read(by["2024-01-01 00:00 m1"].Ref, 0); err != nil || !strings.Contains(got, "salary table") {
		t.Fatalf("mail: %q %v", got, err)
	}
	f.files["f1"].rev = 2
	if _, err := read(by["budget.txt"].Ref, 0); !errors.Is(err, ErrChanged) {
		t.Fatalf("changed: %v", err)
	}
	// Replaced between the check and the download.
	f.files["f1"].rev = 1
	f.setHook(func(w http.ResponseWriter, r *http.Request, _ tokenInfo) bool {
		if r.URL.Query().Get("alt") == "media" {
			f.files["f1"].rev = 3
		}
		return false
	})
	if _, err := read(by["budget.txt"].Ref, 0); !errors.Is(err, ErrChanged) {
		t.Fatalf("changed during the read: %v", err)
	}
	f.setHook(nil)
	delete(f.files, "f1")
	if _, err := read(by["budget.txt"].Ref, 0); !errors.Is(err, connector.ErrNotFound) {
		t.Fatalf("gone: %v", err)
	}
	// Metadata only mail never reads a body, and never asks for the scope.
	f2 := estate(t)
	m := open(t, f2, map[string]string{"mail": MailMetadata})
	objs2, _ := discover(t, m, connector.Scope{})
	if _, _, err := m.OpenObject(context.Background(), byName(objs2)["2024-01-01 00:00 m1"].Ref, connector.ReadPlan{}); !errors.Is(err, connector.ErrDenied) {
		t.Fatalf("%v", err)
	}
	for _, ti := range f2.issued {
		if ti.scope == scopeGmailRead {
			t.Fatal("gmail.readonly was asked for with mail=metadata")
		}
	}
}

func TestThrottlingDenialAndRevocationAreDistinct(t *testing.T) {
	f := estate(t)
	n := 0
	f.setHook(func(w http.ResponseWriter, r *http.Request, ti tokenInfo) bool {
		if r.URL.Path == "/drive/v3/files" && n < 2 {
			n++
			apiErr(w, 403, "userRateLimitExceeded")
			return true
		}
		return false
	})
	s := open(t, f, nil)
	if objs, _ := discover(t, s, connector.Scope{}); byName(objs)["budget.txt"].Name == "" || n != 2 {
		t.Fatalf("rate limit was not retried (%d)", n)
	}
	f.setHook(func(w http.ResponseWriter, r *http.Request, ti tokenInfo) bool {
		if r.URL.Path == "/drive/v3/files" {
			w.Header().Set("Retry-After", "0")
			apiErr(w, 429, "rateLimitExceeded")
			return true
		}
		return false
	})
	var got []connector.Object
	err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error { got = append(got, o); return nil }, func(string) error { return nil })
	if !errors.Is(err, ErrThrottled) || errors.Is(err, connector.ErrDenied) || got[len(got)-1].State != connector.StateThrottled {
		t.Fatalf("%v %+v", err, got)
	}
	// One person's access is revoked: their drive is denied, the others are read.
	f.setHook(func(w http.ResponseWriter, r *http.Request, ti tokenInfo) bool {
		if r.URL.Path == "/drive/v3/files" && ti.sub == "ana@example.test" {
			apiErr(w, 403, "insufficientPermissions")
			return true
		}
		return false
	})
	objs, _ := discover(t, s, connector.Scope{})
	by := byName(objs)
	if by["My Drive of ana@example.test"].State != connector.StateDenied || by["locked.pdf"].Name == "" {
		t.Fatalf("%+v", by["My Drive of ana@example.test"])
	}
	// A scope that delegation does not include is a denied unit.
	f.setHook(nil)
	f.delegated[scanSA] = []string{scopeUsers, scopeGroups, scopeMembers, scopeDomains}
	s2 := open(t, f, map[string]string{"shared_drives": "false"})
	objs, _ = discover(t, s2, connector.Scope{})
	if o := byName(objs)["My Drive of ana@example.test"]; o.State != connector.StateDenied || !strings.Contains(o.StateNote, "delegation") {
		t.Fatalf("%+v", o)
	}
}

func TestSharedDriveWithoutAMemberInScopeIsDeniedNotSkipped(t *testing.T) {
	f := estate(t)
	f.drives = append(f.drives, sharedDrive{ID: "drv2", Name: "Board"})
	f.members["drv2"] = []permission{grantee("user", "eve@example.test", "organizer")}
	f.addFile(gFile{id: "b1", name: "board.txt", drive: "drv2", parent: "drv2", content: "b"})
	s := open(t, f, nil)
	objs, _ := discover(t, s, connector.Scope{})
	by := byName(objs)
	if by["Board"].State != connector.StateDenied || by["board.txt"].Name != "" {
		t.Fatalf("%+v", by["Board"])
	}
}

func TestCheckNamesTheMissingScopeAndExcess(t *testing.T) {
	f := estate(t)
	s := open(t, f, map[string]string{"mail": MailContent, "drive_labels": "true"})
	rep, err := s.Check(context.Background())
	if err != nil || !rep.Reachable || len(rep.Missing) != 0 || len(rep.Excess) != 0 {
		t.Fatalf("%+v %v", rep, err)
	}
	if !strings.Contains(rep.Identity, scanSA) || !strings.Contains(rep.Identity, admin) {
		t.Fatal(rep.Identity)
	}
	for _, scope := range []string{scopeUsers, scopeGroups, scopeMembers, scopeDomains, scopeDriveRead, scopeGmailRead, scopeLabels} {
		f := estate(t)
		f.delegated[scanSA] = slices.DeleteFunc(slices.Clone(readScopes), func(s string) bool { return s == scope })
		s := open(t, f, map[string]string{"mail": MailContent, "drive_labels": "true", "users": "ana@example.test"})
		rep, err := s.Check(context.Background())
		if err != nil || !slices.ContainsFunc(rep.Missing, func(m string) bool { return strings.HasSuffix(m, scope) }) {
			t.Errorf("%s: %v %v", scope, rep.Missing, err)
		}
	}
	f.delegated[scanSA] = append(f.delegated[scanSA], scopeDriveWrite)
	rep, _ = open(t, f, nil).Check(context.Background())
	if len(rep.Excess) != 1 || !strings.Contains(rep.Excess[0], scopeDriveWrite) {
		t.Fatalf("%v", rep.Excess)
	}
	// The probe token is not used for anything.
	for _, r := range f.log {
		if r.scope == scopeDriveWrite {
			t.Fatal("the write token was used")
		}
	}
}

func TestDeltaRenamesMovesTrashRemovalAndExpiry(t *testing.T) {
	f := estate(t)
	s := open(t, f, map[string]string{"mail": MailMetadata, "page_size": "1"})
	delta := func(cur string) ([]connector.Change, string, error) {
		var out []connector.Change
		next, err := s.ReadDelta(context.Background(), connector.Scope{}, cur, func(c connector.Change) error { out = append(out, c); return nil })
		return out, next, err
	}
	// An empty cursor returns the position and reports nothing, also about what
	// cannot be read.
	ch, base, err := delta("")
	if err != nil || len(ch) != 0 || base == "" {
		t.Fatalf("%v %v", ch, err)
	}
	f.files["f1"].name = "renamed.txt"
	f.record(gChange{file: "f1"}, "u:ana@example.test")
	f.files["f2"].trashed = true
	f.record(gChange{file: "f2"}, "u:ana@example.test")
	// Gone from the feed's view without a file: deleted or access lost.
	f.record(gChange{file: "gone", removed: true}, "u:ana@example.test")
	// Moved into the shared drive: removed from the person, reported by the drive.
	moved := f.files["d1"]
	moved.drive, moved.owner, moved.parent = "drv1", "", "drv1"
	f.record(gChange{file: "d1", removed: true}, "u:ana@example.test")
	f.record(gChange{file: "d1"}, "d:drv1")
	f.newMail("ana@example.test", &gMail{id: "m2", subject: "New", body: "b"})
	f.mail["ana@example.test"] = f.mail["ana@example.test"][1:]
	f.event("ana@example.test", "messagesDeleted", "m1")
	ch, next, err := delta(base)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]connector.Change{}
	for _, c := range ch {
		old, dup := got[c.Object.Ref.ID]
		if dup && old.Kind == "upsert" && c.Kind == "missing" {
			continue // out of one feed, there in another: it is there
		}
		if dup && old.Kind != "missing" {
			t.Errorf("%s reported twice: %+v %+v", c.Object.Ref.ID, old, c)
		}
		got[c.Object.Ref.ID] = c
	}
	if c := got["gws://C0test/file/f1"]; c.Kind != "upsert" || c.Object.Name != "renamed.txt" {
		t.Fatalf("rename: %+v", c)
	}
	if c := got["gws://C0test/file/f2"]; c.Object.Attributes["trashed"] != "true" {
		t.Fatalf("trash: %+v", c)
	}
	// Google does not say whether it was deleted: the next full listing decides.
	if c := got["gws://C0test/file/gone"]; c.Kind != "missing" {
		t.Fatalf("a file that is out of sight: %+v", c)
	}
	if c := got["gws://C0test/file/d1"]; c.Object.State != connector.StatePresent || c.Object.Parent != "gws://C0test/drive/drv1" || c.Object.Name != "plans" {
		t.Fatalf("move: %+v", c)
	}
	if got["gws://C0test/mail/ana@example.test/m1"].Kind != "delete" || got["gws://C0test/mail/ana@example.test/m2"].Kind != "upsert" {
		t.Fatalf("mail: %+v", ch)
	}
	// Nothing changed: only what stays closed is said again.
	ch2, _, err := delta(next)
	if err != nil || slices.ContainsFunc(ch2, func(c connector.Change) bool { return c.Object.State != connector.StateDenied }) {
		t.Fatalf("%v %v", ch2, err)
	}
	// Positions that Google no longer keeps.
	for _, key := range []string{"u:ana@example.test", "d:drv1", "m:ana@example.test"} {
		f.expired[key] = true
		if _, _, err := delta(next); !errors.Is(err, connector.ErrCursorExpired) {
			t.Fatalf("%s: %v", key, err)
		}
		f.expired[key] = false
	}
	if _, _, err := delta("junk"); !errors.Is(err, connector.ErrCursorExpired) {
		t.Fatal(err)
	}
	// Who is a member of a shared drive changed: only a full listing can say
	// what that means for everything in it.
	f.record(gChange{drive: true}, "d:drv1")
	if _, _, err := delta(next); !errors.Is(err, connector.ErrCursorExpired) {
		t.Fatalf("drive change: %v", err)
	}
	f.changes["d:drv1"] = f.changes["d:drv1"][:len(f.changes["d:drv1"])-1]
	// Somebody new needs a full listing; somebody suspended is closed, not deleted.
	f.addUser("new@example.test", "/", false)
	s = open(t, f, map[string]string{"mail": MailMetadata})
	if _, _, err := delta(next); !errors.Is(err, connector.ErrCursorExpired) {
		t.Fatalf("new person: %v", err)
	}
	delete(f.users, "new@example.test")
	f.users["ben@example.test"].Suspended = true
	s = open(t, f, map[string]string{"mail": MailMetadata})
	ch, _, err = delta(next)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range ch {
		if c.Kind == "delete" {
			t.Fatalf("a suspension deleted %+v", c)
		}
	}
	if !slices.ContainsFunc(ch, func(c connector.Change) bool {
		return c.Object.State == connector.StateDenied && c.Object.Name == "My Drive of ben@example.test"
	}) {
		t.Fatalf("%+v", ch)
	}
	s = open(t, f, map[string]string{"mail": MailMetadata, "exclude_users": "ben@example.test"})
	ch, _, err = delta(next)
	if err != nil || !slices.ContainsFunc(ch, func(c connector.Change) bool { return c.Object.State == connector.StateExcluded }) {
		t.Fatalf("%+v %v", ch, err)
	}
}

func TestFederationSignsThroughIAMCredentials(t *testing.T) {
	f := estate(t)
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("platform-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := open(t, f, map[string]string{"credential_mode": ModeFederation, "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/q",
		"subject_token_file": tok, "service_account_email": scanSA, "sts_endpoint": f.srv.URL + "/sts", "iam_credentials_endpoint": f.srv.URL + "/iam"})
	objs, _ := discover(t, s, connector.Scope{})
	if byName(objs)["budget.txt"].Name == "" {
		t.Fatal("nothing listed")
	}
	for _, ti := range f.issued {
		if ti.iss != scanSA || ti.sub == "" {
			t.Fatalf("%+v", ti)
		}
	}
}

func TestSettingsAndEndpoints(t *testing.T) {
	base := map[string]string{"customer_id": "C0test", "admin_email": admin, "users": "*", "credential_mode": ModeServiceAccountKey}
	bad := []map[string]string{{"users": ""}, {"users": "not-an-address"}, {"admin_email": ""}, {"customer_id": ""}, {"mail": "all"}, {"org_units": "Finance"},
		{"users": "a@example.test", "org_units": "/x"}, {"credential_mode": "metadata_server"}, {"credential_mode": ModeFederation},
		{"credential_mode": ModeFederation, "audience": "//iam.googleapis.com/x", "subject_token_file": "/t", "service_account_email": scanSA, "sts_endpoint": "http://sts.example.test"}}
	for _, extra := range bad {
		set := map[string]string{}
		for k, v := range base {
			set[k] = v
		}
		for k, v := range extra {
			set[k] = v
		}
		if _, err := New().Endpoints(connector.Config{Settings: set}); err == nil {
			t.Errorf("accepted %v", extra)
		}
	}
	rules, err := New().Endpoints(connector.Config{Settings: map[string]string{"customer_id": "C0test", "admin_email": admin, "users": "*", "credential_mode": ModeServiceAccountKey, "mail": "content", "drive_labels": "true"},
		ReadFile: func(context.Context, string) ([]byte, error) { t.Fatal("read a file"); return nil, nil }})
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for _, r := range rules {
		hosts = append(hosts, r.Host)
	}
	want := []string{"oauth2.googleapis.com", "www.googleapis.com", "admin.googleapis.com", "gmail.googleapis.com", "drivelabels.googleapis.com"}
	if !slices.Equal(hosts, want) {
		t.Fatalf("%v", hosts)
	}
}

func TestEveryConnectionGoesThroughNetxAndTokensOnlyToGoogle(t *testing.T) {
	f := estate(t)
	s := open(t, f, nil)
	discover(t, s, connector.Scope{})
	s.cfg.Net.Set([]netx.Rule{{Host: "other.example.test", Port: 443}})
	s.hc.Close()
	if err := s.Discover(context.Background(), connector.Scope{}, "", func(connector.Object) error { return nil }, func(string) error { return nil }); !errors.Is(err, netx.ErrNotAllowed) {
		t.Fatal(err)
	}
	// A request to a host that is not Google's carries no token.
	_, err := s.do(context.Background(), call{method: http.MethodGet, base: "https://evil.example.test", path: "/x", subject: admin, scope: scopeUsers, why: forAdmin}) //nolint:bodyclose // refused
	if err == nil || !strings.Contains(err.Error(), "hosts of Google only") {
		t.Fatal(err)
	}
}

func TestSecretsAndMessagesNeverAppearInErrors(t *testing.T) {
	f := estate(t)
	s := open(t, f, map[string]string{"mail": MailContent})
	var all []string
	record := func(err error) {
		if err != nil {
			all = append(all, err.Error())
		}
	}
	for _, mode := range []string{"500", "403", "401", "junk", "cut"} {
		f.setHook(func(w http.ResponseWriter, r *http.Request, _ tokenInfo) bool {
			switch mode {
			case "500":
				apiErr(w, 500, "backendError")
			case "403":
				apiErr(w, 403, "forbidden")
			case "401":
				apiErr(w, 401, "authError")
			case "junk":
				_, _ = io.WriteString(w, "{broken text that must never be repeated")
			case "cut":
				panic(http.ErrAbortHandler)
			}
			return true
		})
		rep, err := s.Check(context.Background())
		record(err)
		all = append(all, fmt.Sprintf("%+v", rep))
		record(s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error { all = append(all, o.StateNote); return nil }, func(string) error { return nil }))
		record(s.ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil }))
		_, _, err = s.OpenObject(context.Background(), connector.Ref{Account: "ana@example.test", ID: "gws://C0test/file/f1"}, connector.ReadPlan{})
		record(err)
	}
	key := strings.Split(keyFile(scanSA), "\\n")[1][:30]
	for _, text := range all {
		for _, bad := range []string{key, "tok-", "@example.test/", "must never be repeated", "PRIVATE", "salary table", base64.URLEncoding.EncodeToString([]byte("Subject"))} {
			if strings.Contains(text, bad) {
				t.Fatalf("output holds %q: %s", bad, text)
			}
		}
	}
}
