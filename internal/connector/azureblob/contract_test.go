package azureblob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/netx"
)

func discoverAll(s connector.Session, scope connector.Scope, cur string) ([]connector.Object, error) {
	var got []connector.Object
	err := s.Discover(context.Background(), scope, cur, func(o connector.Object) error { got = append(got, o); return nil }, func(string) error { return nil })
	return got, err
}

func TestDiscoverPagesAndResumes(t *testing.T) {
	f := newFake(t)
	f.put("alpha", simpleBlobs(25)...)
	f.put("beta", simpleBlobs(3)...)
	s, _ := newTestSession(t, f, map[string]string{"page_size": "10"}, nil)
	objs, cursors := collect(t, s, connector.Scope{})
	files, buckets := 0, 0
	for _, o := range objs {
		switch o.Kind {
		case "file":
			files++
		case "bucket":
			buckets++
		}
	}
	if files != 28 || buckets != 2 || len(cursors) < 5 {
		t.Fatalf("files=%d buckets=%d checkpoints=%v", files, buckets, cursors)
	}
	mid := cursors[2]
	again, err := discoverAll(s, connector.Scope{}, mid)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) >= len(objs) {
		t.Fatalf("resume listed everything again: %d of %d", len(again), len(objs))
	}
	c, _ := parseCursor(mid)
	got := map[string]bool{}
	for _, o := range again {
		got[o.Ref.ID] = true
	}
	// Containers after the one in the cursor are listed in full.
	for _, o := range objs {
		if o.Ref.Namespace > c.Container && !got[o.Ref.ID] {
			t.Fatalf("object %s missed after resume from %s", o.Ref.ID, mid)
		}
	}
	// Within the container of the cursor, everything from the marker on is there.
	if c.Marker != "" {
		var n int
		fmt.Sscanf(strings.TrimPrefix(c.Marker, "m"), "%d", &n)
		for i, b := range f.containers[c.Container] {
			if i >= n && !got[s.objectID(c.Container, b.name, "")] {
				t.Fatalf("blob %s missed after resume", b.name)
			}
		}
	}
}

func TestDiscoverBadCursor(t *testing.T) {
	f := newFake(t)
	f.put("a", simpleBlobs(1)...)
	s, _ := newTestSession(t, f, nil, nil)
	if _, err := discoverAll(s, connector.Scope{}, "garbage"); err == nil {
		t.Fatal("bad cursor accepted")
	}
}

func TestObjectStatesAndFolders(t *testing.T) {
	f := newFake(t)
	f.hns = true
	yes := true
	f.put("data",
		fblob{name: "archive/old.bin", etag: "e1", tier: "Archive", size: 10},
		fblob{name: "archive", etag: "e0", folder: true},
		fblob{name: "cpk.bin", etag: "e2", cpk: "abc123=", size: 4},
		fblob{name: "gone.txt", etag: "e3", deleted: true, size: 1},
		fblob{name: "plain.txt", etag: "e4", data: []byte("hello"), meta: map[string]string{"owner": "pat@example.test"}},
		fblob{name: "v.txt", etag: "e5", version: "2024-01-01T00:00:00Z", current: &yes, data: []byte("v")},
	)
	s, _ := newTestSession(t, f, map[string]string{"list_deleted": "true", "list_versions": "true", "owner_metadata_key": "owner"}, nil)
	objs, _ := collect(t, s, connector.Scope{})
	by := map[string]connector.Object{}
	for _, o := range objs {
		by[o.Ref.Path] = o
	}
	if o := by["archive/old.bin"]; o.State != connector.StateUnsupported || !strings.Contains(o.StateNote, "rehydrate") || o.Parent != "azblob://acct1/data/archive" {
		t.Fatalf("archived: %+v", o)
	}
	if o := by["archive"]; o.Kind != "folder" {
		t.Fatalf("folder: %+v", o)
	}
	if o := by["cpk.bin"]; o.State != connector.StateEncrypted || !strings.Contains(o.Protection["encryption"], "customer-provided") {
		t.Fatalf("cpk: %+v", o)
	}
	if o := by["gone.txt"]; o.State != connector.StateDeleted {
		t.Fatalf("deleted: %+v", o)
	}
	if o := by["plain.txt"]; o.State != connector.StatePresent || o.Owner != "pat@example.test" || o.Ref.Revision != "etag:e4" {
		t.Fatalf("plain: %+v", o)
	}
	if o := by["data"]; o.Kind != "bucket" || o.Protection["public_access"] != "none" || o.Protection["soft_delete"] != "enabled, 7 days" ||
		!strings.HasPrefix(o.Protection["versioning"], "unknown:") {
		t.Fatalf("container: %+v", o)
	}
}

func TestDiscoverDeniedContainerIsReported(t *testing.T) {
	f := newFake(t)
	f.put("open", simpleBlobs(2)...)
	f.put("secret", simpleBlobs(2)...)
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/secret") && r.URL.Query().Get("comp") == "list" {
			xmlErr(w, 403, "AuthorizationPermissionMismatch")
			return true
		}
		return false
	})
	s, _ := newTestSession(t, f, nil, nil)
	objs, _ := collect(t, s, connector.Scope{})
	states, files := map[string]connector.ObjectState{}, 0
	for _, o := range objs {
		if o.Kind == "bucket" {
			states[o.Name] = o.State
		} else {
			files++
		}
	}
	if states["secret"] != connector.StateDenied || states["open"] != connector.StatePresent || files != 2 {
		t.Fatalf("states %v files %d", states, files)
	}
}

func TestPermissionLossNeverLooksLikeDeletion(t *testing.T) {
	f := newFake(t)
	f.put("c", fblob{name: "a.txt", etag: "e1", data: []byte("hello")})
	s, _ := newTestSession(t, f, nil, nil)
	ref := connector.Ref{Namespace: "c", Path: "a.txt", Revision: "etag:e1"}
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/c/a.txt" {
			xmlErr(w, 403, "AuthorizationPermissionMismatch")
			return true
		}
		return false
	})
	_, _, err := s.OpenObject(context.Background(), ref, connector.ReadPlan{})
	if !errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
		t.Fatalf("permission loss read as %v", err)
	}
	// A listing that loses its permission is an error or a denied state, never an empty container.
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("comp") == "list" && r.URL.Path != "/" {
			xmlErr(w, 403, "AuthorizationFailure")
			return true
		}
		return false
	})
	objs, err := discoverAll(s, connector.Scope{}, "")
	if err != nil || len(objs) != 1 || objs[0].State != connector.StateDenied {
		t.Fatalf("objs=%+v err=%v", objs, err)
	}
	// A real deletion is still reported as one.
	f.setHook(nil)
	f.containers["c"] = nil
	_, _, err = s.OpenObject(context.Background(), ref, connector.ReadPlan{})
	if !errors.Is(err, connector.ErrNotFound) {
		t.Fatalf("deleted blob read as %v", err)
	}
}

func TestThrottlingIsRetriedHonouringRetryAfterThenReported(t *testing.T) {
	f := newFake(t)
	f.put("a", simpleBlobs(2)...)
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("comp") == "list" && r.URL.Path == "/a" && f.hit("slow") <= 2 {
			w.Header().Set("Retry-After", "1")
			xmlErr(w, 503, "ServerBusy")
			return true
		}
		return false
	})
	s, _ := newTestSession(t, f, nil, nil)
	start := time.Now()
	objs, _ := collect(t, s, connector.Scope{})
	if len(objs) != 3 {
		t.Fatalf("objects after retry = %d", len(objs))
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("Retry-After of one second was not scaled down by the test backoff")
	}
	f2 := newFake(t)
	f2.put("a", simpleBlobs(2)...)
	f2.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("comp") == "list" && r.URL.Path == "/a" {
			w.Header().Set("Retry-After", "0")
			xmlErr(w, 429, "TooManyRequests")
			return true
		}
		return false
	})
	s2, _ := newTestSession(t, f2, nil, nil)
	var got []connector.Object
	err := s2.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error { got = append(got, o); return nil }, func(string) error { return nil })
	if !errors.Is(err, ErrThrottled) || len(got) != 1 || got[0].State != connector.StateThrottled {
		t.Fatalf("err=%v got=%+v", err, got)
	}
	if n := f2.count("ListBlobs"); n > cloudhttp.MaxAttempts*2 {
		t.Fatalf("retries exceeded the budget: %d", n)
	}
}

func TestMalformedXMLFailsClosedWithoutEcho(t *testing.T) {
	f := newFake(t)
	f.put("a", simpleBlobs(1)...)
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("comp") == "list" && r.URL.Path == "/a" {
			_, _ = io.WriteString(w, `<EnumerationResults><Blobs><Blob><Name>x</Name><Properties><Content-Length>notanumber</Content-Length></Properties></Blob></Blobs><NextMa`)
			return true
		}
		return false
	})
	s, _ := newTestSession(t, f, nil, nil)
	_, err := discoverAll(s, connector.Scope{}, "")
	if err == nil || strings.Contains(err.Error(), "notanumber") {
		t.Fatalf("err = %v", err)
	}
}

func TestOpenObjectPinsTheRevisionAndBoundsTheRead(t *testing.T) {
	f := newFake(t)
	yes, no := true, false
	f.put("c",
		fblob{name: "a.txt", etag: "e1", data: []byte("0123456789")},
		fblob{name: "e.txt", etag: "e9", data: []byte{}},
		fblob{name: "v.txt", etag: "ev2", version: "V2", current: &yes, data: []byte("new")},
		fblob{name: "v.txt", etag: "ev1", version: "V1", current: &no, data: []byte("old")},
		fblob{name: "ar.txt", etag: "ea", tier: "Archive", size: 3},
		fblob{name: "k.txt", etag: "ek", cpk: "zz", size: 3},
	)
	s, _ := newTestSession(t, f, nil, nil)
	read := func(ref connector.Ref, max int64) (string, connector.ObjectVersion, error) {
		r, v, err := s.OpenObject(context.Background(), ref, connector.ReadPlan{MaxBytes: max})
		if err != nil {
			return "", v, err
		}
		defer r.Close()
		b, err := io.ReadAll(r)
		return string(b), v, err
	}
	got, ver, err := read(connector.Ref{Namespace: "c", Path: "a.txt", Revision: "etag:e1"}, 4)
	if err != nil || got != "0123" || ver.Revision != "etag:e1" || ver.Size != 10 {
		t.Fatalf("bounded read: %q %+v %v", got, ver, err)
	}
	if _, _, err := read(connector.Ref{Namespace: "c", Path: "a.txt", Revision: "etag:stale"}, 4); !errors.Is(err, ErrChanged) {
		t.Fatalf("changed blob read as %v", err)
	}
	if got, _, err := read(connector.Ref{Namespace: "c", Path: "e.txt", Revision: "etag:e9"}, 4); err != nil || got != "" {
		t.Fatalf("empty blob: %q %v", got, err)
	}
	if got, _, err := read(connector.Ref{Namespace: "c", Path: "v.txt", Revision: "version:V1"}, 0); err != nil || got != "old" {
		t.Fatalf("version read: %q %v", got, err)
	}
	if _, _, err := read(connector.Ref{Namespace: "c", Path: "ar.txt", Revision: "etag:ea"}, 0); !errors.Is(err, ErrArchived) {
		t.Fatalf("archived: %v", err)
	}
	if _, _, err := read(connector.Ref{Namespace: "c", Path: "k.txt", Revision: "etag:ek"}, 0); !errors.Is(err, ErrKeyUnavailable) || !errors.Is(err, connector.ErrDenied) {
		t.Fatalf("customer key: %v", err)
	}
	// A server that ignores the range must not exceed the plan, and one that
	// ignores If-Match must not slip a different revision through.
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/c/a.txt" {
			w.Header().Set("ETag", `"other"`)
			_, _ = io.WriteString(w, "0123456789")
			return true
		}
		return false
	})
	if _, _, err := read(connector.Ref{Namespace: "c", Path: "a.txt", Revision: "etag:e1"}, 4); !errors.Is(err, ErrChanged) {
		t.Fatalf("revision swap read as %v", err)
	}
}

func TestCutTransferIsAnError(t *testing.T) {
	f := newFake(t)
	f.put("c", fblob{name: "a.txt", etag: "e1", data: []byte("0123456789")})
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/c/a.txt" {
			w.Header().Set("ETag", `"e1"`)
			w.Header().Set("Content-Length", "10")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "0123")
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		return false
	})
	s, _ := newTestSession(t, f, nil, nil)
	r, _, err := s.OpenObject(context.Background(), connector.Ref{Namespace: "c", Path: "a.txt", Revision: "etag:e1"}, connector.ReadPlan{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := io.ReadAll(r); err == nil {
		t.Fatal("a transfer that was cut looked like a short blob")
	}
}

func TestExpiredTokenIsRenewedOnce(t *testing.T) {
	f := newFake(t)
	f.put("a", simpleBlobs(1)...)
	s, _ := newTestSession(t, f, nil, nil)
	if _, err := s.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := f.count("token")
	f.mu.Lock()
	f.token = "tok-2" // the service rotated; the cached token is now refused
	f.mu.Unlock()
	if objs, _ := collect(t, s, connector.Scope{}); len(objs) != 2 {
		t.Fatalf("objects = %d", len(objs))
	}
	if f.count("token") != before+1 {
		t.Fatalf("token fetches: %d -> %d", before, f.count("token"))
	}
	// A credential that stays refused is reported as such, not as missing permission.
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Path, "oauth2") {
			xmlErr(w, 401, "AuthenticationFailed")
			return true
		}
		return false
	})
	_, err := discoverAll(s, connector.Scope{}, "")
	if !errors.Is(err, ErrCredential) || errors.Is(err, connector.ErrDenied) {
		t.Fatalf("err = %v", err)
	}
}

func TestSecretsAreResolvedAtTheMomentOfUse(t *testing.T) {
	f := newFake(t)
	f.put("a", simpleBlobs(1)...)
	s, sec := newTestSession(t, f, map[string]string{"credential_mode": ModeAccountKey}, map[string]string{"account_key": testAccountKey})
	for i := 0; i < 3; i++ {
		collect(t, s, connector.Scope{})
	}
	if n, r := sec.count("account_key"), int(s.Requests()); n != r {
		t.Fatalf("key resolved %d times for %d requests: it must be resolved for each signature and not kept", n, r)
	}
	// A secret that cannot be resolved stops the request before it leaves.
	sec.mu.Lock()
	delete(sec.vals, "account_key")
	sec.mu.Unlock()
	before := f.count("ListContainers")
	if _, err := discoverAll(s, connector.Scope{}, ""); err == nil || f.count("ListContainers") != before {
		t.Fatalf("a request was sent without a resolvable secret: %v", err)
	}
}

func TestEveryConnectionGoesThroughNetx(t *testing.T) {
	f := newFake(t)
	f.put("a", simpleBlobs(1)...)
	s, _ := newTestSession(t, f, nil, nil)
	var seen []netx.Attempt
	s.cfg.Net.Observe(func(a netx.Attempt) { seen = append(seen, a) })
	collect(t, s, connector.Scope{})
	if len(seen) == 0 {
		t.Fatal("no connection was reported to the egress observer")
	}
	// A destination that is not configured is refused before any connection.
	s.cfg.Net.Set([]netx.Rule{{Host: "other.example.test", Port: 443, Purpose: "x"}})
	s.hc.Close()
	if _, err := discoverAll(s, connector.Scope{}, ""); !errors.Is(err, netx.ErrNotAllowed) {
		t.Fatalf("unlisted destination: %v", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	f := newFake(t)
	f.put("a", simpleBlobs(1)...)
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("comp") == "list" && r.URL.Path == "/" {
			http.Redirect(w, r, "http://127.0.0.1:1/steal", http.StatusFound)
			return true
		}
		return false
	})
	s, _ := newTestSession(t, f, nil, nil)
	if _, err := discoverAll(s, connector.Scope{}, ""); err == nil {
		t.Fatal("a redirect was accepted")
	}
}

func TestSettingsAreValidated(t *testing.T) {
	cases := map[string]map[string]string{
		"no mode":             {"account": "acct1", "credential_mode": ""},
		"unknown mode":        {"account": "acct1", "credential_mode": "magic"},
		"no account":          {"credential_mode": ModeSAS},
		"bad account":         {"account": "Bad_Name", "credential_mode": ModeSAS},
		"plain http":          {"account": "acct1", "endpoint": "http://127.0.0.1:10000/acct1", "credential_mode": ModeSAS},
		"plain authority":     {"account": "acct1", "credential_mode": ModeSPSecret, "tenant_id": "t", "client_id": "c", "authority_host": "http://login.example.test"},
		"sp without tenant":   {"account": "acct1", "credential_mode": ModeSPSecret, "client_id": "c"},
		"workload relative":   {"account": "acct1", "credential_mode": ModeWorkloadID, "tenant_id": "t", "client_id": "c", "federated_token_file": "token"},
		"subscription alone":  {"account": "acct1", "credential_mode": ModeManagedID, "subscription_id": "s"},
		"management with key": {"account": "acct1", "credential_mode": ModeAccountKey, "subscription_id": "s", "resource_group": "rg"},
		"endpoint on ip":      {"endpoint": "https://10.0.0.5", "credential_mode": ModeSAS},
		"credentials in url":  {"account": "acct1", "endpoint": "https://user:pw@acct1.blob.core.windows.net", "credential_mode": ModeSAS},
		"query in url":        {"account": "acct1", "endpoint": "https://acct1.blob.core.windows.net/?sig=x", "credential_mode": ModeSAS},
		"folder depth":        {"account": "acct1", "credential_mode": ModeSAS, "folder_depth": "99"},
		"page size too large": {"account": "acct1", "credential_mode": ModeSAS, "page_size": "50000"},
		"unknown cloud":       {"account": "acct1", "credential_mode": ModeSAS, "cloud": "mars"},
	}
	for name, set := range cases {
		if _, err := New().Endpoints(connector.Config{Settings: set}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEndpointsListExactlyWhatIsNeeded(t *testing.T) {
	hosts := func(set map[string]string) string {
		rules, err := New().Endpoints(connector.Config{Settings: set})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rules {
			out = append(out, fmt.Sprintf("%s:%d", r.Host, r.Port))
		}
		return strings.Join(out, ",")
	}
	if got := hosts(map[string]string{"account": "contosodata", "credential_mode": ModeAccountKey}); got != "contosodata.blob.core.windows.net:443,contosodata.dfs.core.windows.net:443" {
		t.Errorf("key: %s", got)
	}
	if got := hosts(map[string]string{"account": "contosodata", "credential_mode": ModeSPSecret, "tenant_id": "t", "client_id": "c", "subscription_id": "s", "resource_group": "r"}); got !=
		"contosodata.blob.core.windows.net:443,contosodata.dfs.core.windows.net:443,login.microsoftonline.com:443,management.azure.com:443" {
		t.Errorf("sp with management: %s", got)
	}
	if got := hosts(map[string]string{"account": "contosodata", "credential_mode": ModeManagedID, "cloud": "usgov"}); got !=
		"contosodata.blob.core.usgovcloudapi.net:443,contosodata.dfs.core.usgovcloudapi.net:443,169.254.169.254:80" {
		t.Errorf("managed identity: %s", got)
	}
	if got := hosts(map[string]string{"endpoint": "https://files.example.test:8443", "account": "acct1", "credential_mode": ModeSAS}); got != "files.example.test:8443" {
		t.Errorf("private endpoint: %s", got)
	}
}

func TestSecretsNeverAppearInErrorsOrReports(t *testing.T) {
	canary := "Zq" + strings.Repeat("8a", 12) // built at run time, never stored as a literal
	sas := "sv=2022-11-02&ss=b&srt=sco&sp=rl&se=2099-01-01T00:00:00Z&sig=" + canary
	f := newFake(t)
	f.put("a", simpleBlobs(2)...)
	var all []string
	record := func(err error) {
		if err != nil {
			all = append(all, err.Error())
		}
	}
	s, _ := newTestSession(t, f, map[string]string{"credential_mode": ModeSAS}, map[string]string{"sas_token": sas})
	for _, mode := range []string{"503", "403", "xml", "cut", "closed"} {
		f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
			switch mode {
			case "503":
				xmlErr(w, 503, "ServerBusy")
			case "403":
				xmlErr(w, 403, "AuthorizationFailure")
			case "xml":
				_, _ = io.WriteString(w, "<broken")
			case "cut":
				panic(http.ErrAbortHandler)
			case "closed":
				f.srv.CloseClientConnections()
				panic(http.ErrAbortHandler)
			}
			return true
		})
		rep, err := s.Check(context.Background())
		record(err)
		all = append(all, fmt.Sprint(rep))
		_, err = discoverAll(s, connector.Scope{}, "")
		record(err)
		_, _, err = s.OpenObject(context.Background(), connector.Ref{Namespace: "a", Path: "dir/0000.txt"}, connector.ReadPlan{})
		record(err)
		record(s.ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil }))
	}
	f.srv.Close()
	_, err := discoverAll(s, connector.Scope{}, "")
	record(err)
	rep, err := s.Check(context.Background())
	record(err)
	all = append(all, fmt.Sprintf("%+v", rep))
	for _, text := range all {
		for _, bad := range []string{canary, "sig=", "must never be repeated", "SharedKey"} {
			if strings.Contains(text, bad) {
				t.Fatalf("output contains %q: %s", bad, text)
			}
		}
	}
	if len(all) < 10 {
		t.Fatalf("too few error paths exercised: %d", len(all))
	}
}

func TestPlainHTTPIsDeclaredInTheReport(t *testing.T) {
	f := newFake(t)
	f.put("a", simpleBlobs(1)...)
	s, _ := newTestSession(t, f, nil, nil)
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range rep.Warnings {
		found = found || strings.Contains(w, "plain http")
	}
	if !found {
		t.Fatalf("warnings = %v", rep.Warnings)
	}
}
