package microsoft365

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
)

func TestDiscoverListsEverySortOfObject(t *testing.T) {
	f := world(t)
	f.PageSize = 2
	s := open(t, f, everything)
	l := discovered(t, s, connector.Scope{}, "")
	want := map[string]string{
		"sites/Finance": "site", "sites/Finance/Documents": "drive", "sites/Finance/Documents/HR": "folder",
		"sites/Finance/Documents/HR/pay.txt": "file", "sites/Finance/Documents/plan.txt": "file", "sites/Finance/Documents/Public/flyer.txt": "file",
		"sites/Finance/lists/Contacts": "table", "sites/Locked": "site",
		"onedrive/alice@contoso.example": "onedrive", "onedrive/alice@contoso.example/OneDrive": "drive", "onedrive/alice@contoso.example/OneDrive/notes.txt": "file",
		"teams/Staff": "team", "teams/Staff/General": "channel", "teams/Staff/Deals": "channel",
		"teams/Staff/General/messages/20260203T040506Z-100.html": "message", "teams/Staff/General/messages/20260203T040506Z-101.html": "message",
		"mail/alice@contoso.example": "mailbox", "mail/alice@contoso.example/Inbox": "folder", "mail/alice@contoso.example/Inbox/Old": "folder",
	}
	for p, kind := range want {
		if o, ok := l.byPath[p]; !ok || o.Kind != kind {
			t.Errorf("%s: %+v, want a %s", p, o, kind)
		}
	}
	if _, ok := l.byPath["teams/Staff/General/messages/20260203T040506Z-102.html"]; ok {
		t.Error("a deleted message was listed")
	}
	if o := l.byPath["sites/Locked"]; o.State != connector.StateDenied {
		t.Errorf("a site that refuses is %q, not denied", o.State)
	}
	pay := l.byPath["sites/Finance/Documents/HR/pay.txt"]
	if pay.Ref.ID != "m365://"+Tenant+"/item/"+strings.ReplaceAll(siteA, ",", "%2C")+"/b%21driveA/pay" {
		t.Errorf("the ID is not made of tenant, site, drive and item: %s", pay.Ref.ID)
	}
	if pay.Parent != l.byPath["sites/Finance/Documents/HR"].Ref.ID || pay.Attributes["web_url"] == "" || !strings.HasPrefix(pay.Ref.Revision, "q:") {
		t.Errorf("%+v", pay)
	}
	if l.byPath["sites/Finance/Documents/plan.txt"].Parent != l.byPath["sites/Finance/Documents"].Ref.ID {
		t.Error("a file in the root does not belong to the library")
	}
	for _, o := range l.objects {
		if strings.Contains(o.Ref.Path, "Subject") || strings.HasSuffix(o.Name, "s.eml") {
			t.Errorf("a subject became a name: %s", o.Name)
		}
	}
}

func TestDiscoverResumesAtEveryCheckpoint(t *testing.T) {
	f := world(t)
	f.PageSize = 1
	s := open(t, f, everything)
	whole := discovered(t, s, connector.Scope{}, "")
	if len(whole.cursors) < 10 {
		t.Fatalf("only %d checkpoints", len(whole.cursors))
	}
	for i, c := range whole.cursors {
		// What was emitted up to this checkpoint.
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
		rest := discovered(t, s, connector.Scope{}, c)
		for _, o := range rest.objects {
			seen[o.Ref.ID] = true
			if want, ok := whole.byPath[o.Ref.Path]; !ok || want.Ref.ID != o.Ref.ID {
				t.Fatalf("resumed at %d: %s does not match the whole listing", i, o.Ref.Path)
			}
		}
		for _, o := range whole.objects {
			if !seen[o.Ref.ID] {
				t.Fatalf("resumed at %d: %s was never listed", i, o.Ref.Path)
			}
		}
	}
	for _, bad := range []string{"x", "m365:1:%%%", "m365:1:" + strings.Repeat("A", 70<<10)} {
		if err := s.Discover(context.Background(), connector.Scope{}, bad, nil, nil); err == nil {
			t.Error("a bad cursor was accepted")
		}
	}
}

func TestScopeAndExclusions(t *testing.T) {
	f := world(t)
	l := discovered(t, open(t, f, everything), connector.Scope{Include: []string{"sites/Finance/**"}, Exclude: []string{"sites/Finance/Documents/HR/**"}}, "")
	for p := range l.byPath {
		if !strings.HasPrefix(p, "sites/Finance") || strings.Contains(p, "pay.txt") {
			t.Errorf("out of scope: %s", p)
		}
	}
	if _, ok := l.byPath["sites/Finance/Documents/plan.txt"]; !ok {
		t.Error("what is in scope is missing")
	}
	for _, r := range f.Seen() {
		if strings.HasPrefix(r.Path, "/v1.0/users/") && strings.Contains(r.Path, "mailFolders") {
			t.Fatalf("mail was read although it is out of scope: %s", r.Path)
		}
	}
}

func TestMovesRenamesDeletionsAndAnExpiredToken(t *testing.T) {
	f := world(t)
	s := open(t, f, nil)
	changes := map[string]connector.Change{}
	collect := func(c connector.Change) error { changes[c.Object.Ref.ID] = c; return nil }
	cursor, err := s.ReadDelta(context.Background(), connector.Scope{}, "", collect)
	if err != nil || len(changes) != 0 {
		t.Fatalf("taking a position reports nothing: %v %v", changes, err)
	}
	before := discovered(t, s, connector.Scope{}, "")
	pay, plan := before.byPath["sites/Finance/Documents/HR/pay.txt"], before.byPath["sites/Finance/Documents/plan.txt"]
	drive := f.Sites[0].Drives[0]
	f.Edit(func() {
		p := drive.Item("pay")
		p.Name, p.Parent, p.Content = "pay-2027.txt", "pub", "new"
		p.Version++
		f.Touch(p)
		f.Delete(drive.Item("plan"))
	})
	cursor2, err := s.ReadDelta(context.Background(), connector.Scope{}, cursor, collect)
	if err != nil {
		t.Fatal(err)
	}
	moved := changes[pay.Ref.ID]
	if moved.Kind != "upsert" || moved.Object.Ref.Path != "sites/Finance/Documents/Public/pay-2027.txt" || moved.Object.Ref.Revision == pay.Ref.Revision {
		t.Errorf("a moved and rewritten file keeps its ID and changes path and version: %+v", moved)
	}
	if changes[plan.Ref.ID].Kind != "delete" || len(changes) != 2 {
		t.Errorf("changes: %+v", changes)
	}
	// A renamed folder is named alone; what is in it gets its new path too.
	clear(changes)
	f.Edit(func() { p := drive.Item("pub"); p.Name = "Open"; f.Touch(p) })
	cursor2, err = s.ReadDelta(context.Background(), connector.Scope{}, cursor2, collect)
	if err != nil || len(changes) != 3 || changes[pay.Ref.ID].Object.Ref.Path != "sites/Finance/Documents/Open/pay-2027.txt" {
		t.Fatalf("%v %v", changes, err)
	}
	// A drive that is new is something that the feed cannot tell.
	f.Edit(func() {
		f.Sites[0].Drives = append(f.Sites[0].Drives, &FDrive{ID: "b!new", Name: "New", Items: []*FItem{{ID: "root-n", Folder: true, Version: 1, Perms: []*FPerm{}}}})
	})
	_, err = s.ReadDelta(context.Background(), connector.Scope{}, cursor2, collect)
	is(t, err, connector.ErrCursorExpired)
	f.Edit(func() { f.Sites[0].Drives = f.Sites[0].Drives[:1]; f.Expired = true })
	_, err = s.ReadDelta(context.Background(), connector.Scope{}, cursor2, collect)
	is(t, err, connector.ErrCursorExpired)
	_, err = s.ReadDelta(context.Background(), connector.Scope{}, "not a cursor", collect)
	is(t, err, connector.ErrCursorExpired)
}

// A token that expires in the middle of a listing starts that drive again.
func TestListingSurvivesAGoneToken(t *testing.T) {
	f := world(t)
	f.PageSize = 2
	gone := false
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if !gone && r.URL.Query().Get("token") != "" {
			gone = true
			w.Header().Set("Location", f.Server.URL+r.URL.Path)
			graphError(w, 410, "resyncRequired", "resyncChangesApplyDifferences")
			return true
		}
		return false
	}
	l := discovered(t, open(t, f, nil), connector.Scope{}, "")
	if _, ok := l.byPath["sites/Finance/Documents/Public/flyer.txt"]; !ok || !gone {
		t.Fatal("the items after the gone token are missing")
	}
}

func TestThrottlingIsRetriedWithRetryAfterThenReported(t *testing.T) {
	for _, status := range []int{429, 503} {
		f := world(t)
		left := 2
		f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/drives") && left > 0 {
				left--
				w.Header().Set("Retry-After", "1")
				graphError(w, status, "activityLimitReached", "")
				return true
			}
			return false
		}
		start := time.Now()
		l := discovered(t, open(t, f, nil), connector.Scope{}, "")
		if _, ok := l.byPath["sites/Finance/Documents/plan.txt"]; !ok || left != 0 || time.Since(start) < 2*time.Millisecond {
			t.Fatalf("%d: not retried after waiting", status)
		}
		// Throttling that does not end is a state of the drive, or an error.
		f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/root/delta") {
				graphError(w, status, "activityLimitReached", "")
				return true
			}
			return false
		}
		l = discovered(t, open(t, f, nil), connector.Scope{}, "")
		if o := l.byPath["sites/Finance/Documents"]; o.State != connector.StateThrottled {
			t.Fatalf("%d: the drive is %q", status, o.State)
		}
	}
}

func TestContentIsPinnedBoundedAndFetchedFromTheSharePointHostOnly(t *testing.T) {
	f := world(t)
	s := open(t, f, everything)
	l := discovered(t, s, connector.Scope{}, "")
	pay := l.byPath["sites/Finance/Documents/HR/pay.txt"]
	before := len(f.Seen())
	got, err := read(t, s, pay, connector.ReadPlan{})
	if err != nil || got != "salary table of nobody in particular" {
		t.Fatalf("%q %v", got, err)
	}
	var downloads int
	for _, r := range f.Seen()[before:] {
		if "http://"+r.Host == f.Files.URL {
			downloads++
			if r.Auth != "" {
				t.Error("the token went to the download host")
			}
		}
	}
	if downloads != 1 {
		t.Fatalf("%d downloads", downloads)
	}
	if got, err = read(t, s, pay, connector.ReadPlan{MaxBytes: 6}); err != nil || got != "salary" || f.Seen()[len(f.Seen())-2].Range != "bytes=0-5" {
		t.Fatalf("sample: %q %v", got, err)
	}
	// The file changes between the listing and the read.
	f.Edit(func() { p := f.Sites[0].Drives[0].Item("pay"); p.Content, p.Version = "other", 2 })
	_, err = read(t, s, pay, connector.ReadPlan{})
	is(t, err, ErrChanged)
	// It changes while it is being read.
	flyer := l.byPath["sites/Finance/Documents/Public/flyer.txt"]
	r, _, err := s.OpenObject(context.Background(), flyer.Ref, connector.ReadPlan{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	f.Edit(func() { p := f.Sites[0].Drives[0].Item("flyer"); p.Content, p.Version = "rewritten", 2 })
	buf := make([]byte, 100)
	for err == nil {
		_, err = r.Read(buf)
	}
	is(t, err, ErrChanged)
	// Mail and channel messages, attachments included in the MIME form.
	for p, want := range map[string]string{"mail/alice@contoso.example/Inbox/20260304T050607Z.eml": "body of the message",
		"teams/Staff/General/messages/20260203T040506Z-101.html": "reply"} {
		got, err := read(t, s, l.byPath[p], connector.ReadPlan{})
		if err != nil || !strings.Contains(got, want) {
			t.Errorf("%s: %q %v", p, got, err)
		}
	}
	var rows []connector.Row
	contacts := l.byPath["sites/Finance/lists/Contacts"]
	stats, err := s.ReadTable(context.Background(), contacts.Ref, connector.ReadPlan{Columns: []string{"Title", "Phone"}}, func(r connector.Row) error { rows = append(rows, r); return nil })
	if err != nil || !stats.Complete || len(rows) != 2 || *rows[0].Values[1] != "555-0100" || rows[1].Values[1] != nil {
		t.Fatalf("rows %d %+v %v", len(rows), stats, err)
	}
	stats, err = s.ReadTable(context.Background(), contacts.Ref, connector.ReadPlan{Columns: []string{"Title"}, MaxRows: 1}, func(connector.Row) error { return nil })
	if err != nil || stats.Complete || stats.Rows != 1 {
		t.Fatalf("%+v %v", stats, err)
	}
	for _, bad := range []string{"", "m365://" + Tenant + "/item/a/b", strings.Replace(pay.Ref.ID, Tenant, "other", 1), "m365://" + Tenant + "/item/a/%2E%2E/c"} {
		if _, _, err := s.OpenObject(context.Background(), connector.Ref{ID: bad}, connector.ReadPlan{}); err == nil {
			t.Errorf("%q was opened", bad)
		}
	}
}

func TestADownloadAddressElsewhereIsRefused(t *testing.T) {
	f := world(t)
	s := open(t, f, nil)
	pay := discovered(t, s, connector.Scope{}, "").byPath["sites/Finance/Documents/HR/pay.txt"]
	elsewhere, target := 0, ""
	other := NewFake(t) // a second server that nobody allowed
	other.Hook = func(http.ResponseWriter, *http.Request) bool { return true }
	stand = &standIn{graph: f.Server.URL, login: f.Server.URL, downloads: []string{f.Files.URL}}
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/items/pay") && r.URL.RawQuery == "" {
			elsewhere++
			answer(w, obj{"id": "pay", "size": 4, "file": obj{"hashes": obj{"quickXorHash": strings.TrimPrefix(pay.Ref.Revision, "q:")}},
				"@microsoft.graph.downloadUrl": target + "/dl/x/y?tempauth=preauth-secret"})
			return true
		}
		return false
	}
	// First a host that the network policy would stop anyway, then the Graph
	// host, which it allows: a download goes to SharePoint hosts only.
	for i, address := range []string{other.Files.URL, f.Server.URL} {
		target = address
		_, err := read(t, s, pay, connector.ReadPlan{})
		if err == nil || elsewhere != i+1 || len(other.Seen()) != 0 || strings.Contains(err.Error(), "preauth") {
			t.Fatalf("%s: err=%v requests elsewhere=%d", address, err, len(other.Seen()))
		}
	}
	for _, r := range f.Seen() {
		if strings.HasPrefix(r.Path, "/dl/") {
			t.Fatalf("downloaded from %s", r.Host)
		}
	}
}

// A next page on another address would take the token with it.
func TestANextPageElsewhereIsRefused(t *testing.T) {
	f := world(t)
	s := open(t, f, nil)
	f.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/getAllSites") {
			answer(w, obj{"value": []obj{}, "@odata.nextLink": f.Files.URL + "/v1.0/sites/getAllSites?$skiptoken=1"})
			return true
		}
		return false
	}
	err := s.Discover(context.Background(), connector.Scope{}, "", func(connector.Object) error { return nil }, func(string) error { return nil })
	if err == nil {
		t.Fatal("followed")
	}
	for _, r := range f.Seen() {
		if "http://"+r.Host == f.Files.URL {
			t.Fatal("the token was sent to another host")
		}
	}
}

func TestStatesOfFilesAndLabels(t *testing.T) {
	f := world(t)
	d := f.Sites[0].Drives[0]
	d.Items = append(d.Items,
		file("big", "big.txt", "root", strings.Repeat("x", 200)),
		&FItem{ID: "bad", Name: "bad.txt", Parent: "root", Content: "x", Malware: true},
		&FItem{ID: "out", Name: "out.docx", Parent: "root", Content: "x", CheckedOut: true, Labels: []string{"label-secret"}, Retention: "Keep 7 years"},
		&FItem{ID: "enc", Name: "enc.docx", Parent: "root", Content: "x", Encrypted: true},
		&FItem{ID: "note", Name: "plain.docx", Parent: "root", Content: "x"},
	)
	s := open(t, f, map[string]string{"labels": "all", "max_file_bytes": "100"})
	l := discovered(t, s, connector.Scope{}, "")
	get := func(n string) connector.Object { return l.byPath["sites/Finance/Documents/"+n] }
	for name, state := range map[string]connector.ObjectState{"big.txt": connector.StateUnsupported, "bad.txt": connector.StateUnsupported, "enc.docx": connector.StateEncrypted, "out.docx": connector.StatePresent} {
		if get(name).State != state {
			t.Errorf("%s is %q, want %q", name, get(name).State, state)
		}
	}
	if o := get("out.docx"); o.Protection["sensitivity_label"] != "label-secret" || o.Protection["retention_label"] != "Keep 7 years" || o.Protection["checkout"] == "" {
		t.Errorf("%+v", o.Protection)
	}
	if o := get("plain.docx"); o.Protection["sensitivity_label"] != "none" || o.Protection["retention_label"] != "none" {
		t.Errorf("%+v", o.Protection)
	}
	var labels []string
	if err := s.ReadLabels(context.Background(), connector.Scope{}, func(l connector.ObjectLabel) error { labels = append(labels, l.Source+"="+l.LabelID); return nil }); err != nil {
		t.Fatal(err)
	}
	slices.Sort(labels)
	if !slices.Equal(labels, []string{"microsoft365 retention=Keep 7 years", "microsoft365 sensitivity=label-secret"}) {
		t.Errorf("%v", labels)
	}
	// Without the setting, no label request is made.
	before := len(f.Seen())
	discovered(t, open(t, f, nil), connector.Scope{}, "")
	for _, r := range f.Seen()[before:] {
		if strings.Contains(r.Path, "Label") {
			t.Fatalf("labels were asked for: %s", r.Path)
		}
	}
}

// documented are the requests that reading may send, each from a page that the
// package documentation names.
var documented = []string{
	`POST /` + Tenant + `/oauth2/v2\.0/token`,
	`GET /v1\.0/sites/getAllSites`, `GET /v1\.0/sites/[^/]+:/.+`, `GET /v1\.0/sites/[^/]+`, `GET /v1\.0/sites/[^/]+/drives`, `GET /v1\.0/sites/[^/]+/lists`,
	`GET /v1\.0/sites/[^/]+/lists/[^/]+/(columns|items)`,
	`GET /v1\.0/drives/[^/]+/root/delta`, `GET /v1\.0/drives/[^/]+/items/[^/]+`, `GET /v1\.0/drives/[^/]+/items/[^/]+/children`, `GET /v1\.0/drives/[^/]+/items/[^/]+/(permissions|retentionLabel)`,
	`POST /v1\.0/drives/[^/]+/items/[^/]+/extractSensitivityLabels`,
	`GET /v1\.0/users`, `GET /v1\.0/users/[^/]+/drives`, `GET /v1\.0/groups`, `GET /v1\.0/groups/[^/]+(/members)?`,
	`GET /v1\.0/teams`, `GET /v1\.0/teams/[^/]+/allChannels`, `GET /v1\.0/teams/[^/]+/channels/[^/]+/(allMembers|filesFolder|messages)`,
	`GET /v1\.0/teams/[^/]+/channels/[^/]+/messages/[^/]+(/replies/[^/]+)?`,
	`GET /v1\.0/users/[^/]+/mailFolders(/[^/]+/(childFolders|messages))?`,
	`GET /v1\.0/users/[^/]+/messages(/[^/]+(/\$value|/attachments)?)?`,
	`GET /dl/[^/]+/[^/]+`,
}

func TestReadingSendsOnlyDocumentedReadsAndLeaksNothing(t *testing.T) {
	f := world(t)
	d := f.Sites[0].Drives[0]
	d.Items = append(d.Items, &FItem{ID: "doc", Name: "x.docx", Parent: "root", Content: "x"})
	s := open(t, f, map[string]string{"onedrive": "true", "teams": "true", "teams_messages": "true", "mail": "true", "labels": "all"})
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
	facts := access(t, s)
	if _, err := s.ReadDelta(ctx, connector.Scope{}, "", func(connector.Change) error { return nil }); err != nil {
		t.Fatal(err)
	}
	var patterns []*regexp.Regexp
	for _, p := range documented {
		patterns = append(patterns, regexp.MustCompile("^"+p+"$"))
	}
	for _, r := range f.Seen() {
		line := r.Method + " " + r.Path
		if !slices.ContainsFunc(patterns, func(p *regexp.Regexp) bool { return p.MatchString(line) }) {
			t.Errorf("an undocumented request: %s", line)
		}
		if host := "http://" + r.Host; host != f.Server.URL && host != f.Files.URL {
			t.Errorf("a request to %s", r.Host)
		}
	}
	// The secrets of links and of downloads are in no fact and no object.
	dump := sprint(facts, l.objects)
	for _, secret := range []string{"secret-link", "secret-share-id", "preauth-", scanSecret, chgSecret, "salary table"} {
		if strings.Contains(dump, secret) {
			t.Errorf("%q is in the reported facts", secret)
		}
	}
}

func TestErrorsNameNoContentAndNoSecret(t *testing.T) {
	f := world(t)
	s := open(t, f, nil)
	pay := discovered(t, s, connector.Scope{}, "").byPath["sites/Finance/Documents/HR/pay.txt"]
	for status, want := range map[int]error{401: ErrCredential, 403: connector.ErrDenied, 404: connector.ErrNotFound, 410: connector.ErrCursorExpired, 412: ErrChanged, 429: ErrThrottled, 500: nil} {
		f.Hook = func(w http.ResponseWriter, _ *http.Request) bool {
			graphError(w, status, "someCode", "")
			return true
		}
		_, err := read(t, s, pay, connector.ReadPlan{})
		if err == nil || want != nil && !errors.Is(err, want) || status != 404 && errors.Is(err, connector.ErrNotFound) {
			t.Errorf("%d: %v", status, err)
		}
		if err != nil && (strings.Contains(err.Error(), "payroll") || strings.Contains(err.Error(), "must not be repeated")) {
			t.Errorf("%d repeats the provider's message: %v", status, err)
		}
	}
	// A wrong secret: the token service quotes it, the error does not.
	f.Hook = nil
	f.Apps[ScanApp].Secret = "another"
	_, err := open(t, f, nil).Check(context.Background())
	is(t, err, ErrCredential)
	if strings.Contains(err.Error(), scanSecret) {
		t.Errorf("the secret is in %v", err)
	}
}

func TestTheByteBudgetPacesDownloads(t *testing.T) {
	f := world(t)
	cfg := f.Config(t, nil)
	cfg.Budget.BytesPerSecond = 200
	o, err := New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := o.(*session)
	pay := discovered(t, s, connector.Scope{}, "").byPath["sites/Finance/Documents/HR/pay.txt"]
	start := time.Now()
	got, err := read(t, s, pay, connector.ReadPlan{})
	// 36 bytes at 200 a second take 180 ms.
	if err != nil || time.Since(start) < time.Duration(len(got))*time.Second/250 {
		t.Fatalf("%d bytes in %v: %v", len(got), time.Since(start), err)
	}
}
