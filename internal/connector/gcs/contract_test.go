package gcs

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/netx"
)

func TestDiscoverPagesAndResumes(t *testing.T) {
	f := newFake(t)
	f.addBucket("alpha", nil)
	f.addBucket("beta", nil)
	f.put("alpha", simpleObjects(25)...)
	f.put("beta", simpleObjects(3)...)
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
		t.Fatalf("files=%d buckets=%d checkpoints=%d", files, buckets, len(cursors))
	}
	mid := cursors[2]
	again, err := discoverAll(s, connector.Scope{}, mid)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) >= len(objs) {
		t.Fatalf("resume listed everything again: %d of %d", len(again), len(objs))
	}
	got := map[string]bool{}
	for _, o := range again {
		got[o.Ref.ID] = true
	}
	c, _ := parseCursor(mid)
	for _, o := range objs {
		if o.Kind == "file" && o.Ref.Namespace > c.Bucket && !got[o.Ref.ID] {
			t.Fatalf("%s missed after resume from %s", o.Ref.ID, mid)
		}
	}
	if c.Token != "" {
		var n int
		fmt.Sscanf(strings.TrimPrefix(c.Token, "t"), "%d", &n)
		for i, o := range f.objects[c.Bucket] {
			if i >= n && !got[objectID(c.Bucket, o.name, "")] {
				t.Fatalf("object %s missed after resume", o.name)
			}
		}
	}
}

func TestDiscoverBadCursor(t *testing.T) {
	f := newFake(t)
	f.addBucket("a", nil)
	s, _ := newTestSession(t, f, nil, nil)
	if _, err := discoverAll(s, connector.Scope{}, "garbage"); err == nil {
		t.Fatal("bad cursor accepted")
	}
}

func TestBucketProtectionAndObjectStates(t *testing.T) {
	f := newFake(t)
	f.addBucket("data", map[string]any{
		"versioning": map[string]any{"enabled": true}, "encryption": map[string]any{"defaultKmsKeyName": "projects/p/locations/l/keyRings/r/cryptoKeys/k"},
		"retentionPolicy": map[string]any{"retentionPeriod": "86400", "isLocked": true}, "lifecycle": map[string]any{"rule": []any{map[string]any{}, map[string]any{}}},
		"softDeletePolicy": map[string]any{"retentionDurationSeconds": "604800"}, "locationType": "dual-region", "rpo": "ASYNC_TURBO",
		"logging": map[string]any{"logBucket": "logs"}, "ipFilter": map[string]any{"mode": "Enabled"},
	})
	f.put("data",
		fobj{name: "a.txt", data: []byte("hello"), md5: "1B2M2Y8AsgTpgAmY7PhCfg==", meta: map[string]string{"owner": "pat@example.test"}},
		fobj{name: "arch.bin", data: []byte("x"), class: "ARCHIVE"},
		fobj{name: "csek.bin", size: 3, csek: "abc="},
		fobj{name: "old.txt", gen: "1", data: []byte("old"), deleted: true},
		fobj{name: "old.txt", gen: "2", data: []byte("new")},
		fobj{name: "gone.txt", gen: "9", data: []byte("x"), soft: true},
		fobj{name: "held.txt", data: []byte("x"), holdTemp: true, retainTill: "2030-01-01T00:00:00Z", kms: "projects/p/locations/l/keyRings/r/cryptoKeys/k2"},
	)
	s, _ := newTestSession(t, f, map[string]string{"list_versions": "true", "list_soft_deleted": "true", "owner_metadata_key": "owner"}, nil)
	objs, _ := collect(t, s, connector.Scope{})
	by := map[string]connector.Object{}
	for _, o := range objs {
		by[o.Ref.ID] = o
	}
	b := by["gs://data"]
	want := map[string]string{"versioning": "true", "encryption": "customer-managed key projects/p/locations/l/keyRings/r/cryptoKeys/k", "retention": "86400 seconds, locked", "lifecycle_policy": "2 rules",
		"soft_delete": "enabled, 604800 seconds", "replication": "dual-region, rpo ASYNC_TURBO", "access_logging": "to gs://logs", "public_network_access": "ip filter Enabled",
		"uniform_bucket_level_access": "true", "public_access_prevention": "inherited", "managed_folders": "0"}
	for k, v := range want {
		if b.Protection[k] != v {
			t.Errorf("%s = %q, want %q", k, b.Protection[k], v)
		}
	}
	if o := by["gs://data/a.txt"]; o.State != connector.StatePresent || o.Digest != "md5:d41d8cd98f00b204e9800998ecf8427e" || o.Owner != "pat@example.test" || o.Ref.Revision != "generation:1000" && !strings.HasPrefix(o.Ref.Revision, "generation:") {
		t.Fatalf("a.txt: %+v", o)
	}
	if o := by["gs://data/arch.bin"]; o.State != connector.StatePresent || o.Attributes["storage_class"] != "ARCHIVE" {
		t.Fatalf("archive class is readable at once: %+v", o)
	}
	if o := by["gs://data/csek.bin"]; o.State != connector.StateEncrypted || !strings.Contains(o.Protection["encryption"], "customer-supplied") {
		t.Fatalf("csek: %+v", o)
	}
	if o := by["gs://data/old.txt?generation=1"]; o.Ref.Revision != "version:1" || o.Attributes["live"] != "false" {
		t.Fatalf("noncurrent: %+v", o)
	}
	if o := by["gs://data/gone.txt?generation=9"]; o.State != connector.StateDeleted {
		t.Fatalf("soft deleted: %+v", o)
	}
	if o := by["gs://data/held.txt"]; o.Protection["legal_hold"] == "" || o.Protection["retention"] != "until 2030-01-01T00:00:00Z" || !strings.HasPrefix(o.Protection["encryption"], "customer-managed") {
		t.Fatalf("held: %+v", o)
	}
}

func TestFoldersAndManagedFolders(t *testing.T) {
	f := newFake(t)
	f.addBucket("flat", nil)
	f.addBucket("hier", map[string]any{"hierarchicalNamespace": map[string]any{"enabled": true}})
	f.put("flat", fobj{name: "a/b/c.txt", data: []byte("x")}, fobj{name: "a/d.txt", data: []byte("x")})
	f.managed["flat"] = []string{"a/b/"}
	f.folders["hier"] = []string{"x/", "x/y/"}
	f.put("hier", fobj{name: "x/y/z.txt", data: []byte("x")})
	s, _ := newTestSession(t, f, map[string]string{"folder_depth": "2"}, nil)
	objs, _ := collect(t, s, connector.Scope{})
	by := map[string]connector.Object{}
	for _, o := range objs {
		by[o.Ref.ID] = o
	}
	if o := by["gs://flat/a/b/c.txt"]; o.Parent != "gs://flat/a/b/" {
		t.Fatalf("flat parent: %+v", o)
	}
	if o := by["gs://flat/a/b/"]; o.Kind != "folder" {
		t.Fatalf("folder: %+v", o)
	}
	if by["gs://flat"].Protection["managed_folders"] != "1" {
		t.Fatalf("%v", by["gs://flat"].Protection)
	}
	if o := by["gs://hier/x/y/z.txt"]; o.Parent != "gs://hier/x/y/" {
		t.Fatalf("hier parent: %+v", o)
	}
	if o := by["gs://hier/x/y/"]; o.Kind != "folder" || o.Parent != "gs://hier/x/" {
		t.Fatalf("hier folder: %+v", o)
	}
	if !strings.HasPrefix(by["gs://hier"].Protection["managed_folders"], "unsupported") {
		t.Fatalf("%v", by["gs://hier"].Protection)
	}
}

func TestDeniedBucketIsReportedAndPermissionLossIsNotDeletion(t *testing.T) {
	f := newFake(t)
	f.addBucket("open", nil)
	f.addBucket("secret", nil)
	f.put("open", simpleObjects(2)...)
	f.put("secret", simpleObjects(2)...)
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/storage/v1/b/secret/o") && r.Method == http.MethodGet && !strings.Contains(r.URL.Path, "/o/") {
			jsonErr(w, 403, "forbidden", "text that must never be repeated")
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
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/o/") {
			jsonErr(w, 403, "forbidden", "denied")
			return true
		}
		return false
	})
	_, _, err := s.OpenObject(context.Background(), connector.Ref{Namespace: "open", Path: "dir/0000.txt", Revision: "generation:1000"}, connector.ReadPlan{})
	if !errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
		t.Fatalf("permission loss read as %v", err)
	}
	f.setHook(nil)
	_, _, err = s.OpenObject(context.Background(), connector.Ref{Namespace: "open", Path: "missing.txt", Revision: "generation:1"}, connector.ReadPlan{})
	if !errors.Is(err, connector.ErrNotFound) {
		t.Fatalf("a missing object read as %v", err)
	}
	// A bucket that is configured by name and then denied is reported, not dropped.
	s2, _ := newTestSession(t, f, map[string]string{"buckets": "open,hidden"}, nil)
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/storage/v1/b/hidden" {
			jsonErr(w, 403, "forbidden", "denied")
			return true
		}
		return false
	})
	objs2, _ := collect(t, s2, connector.Scope{})
	st := map[string]connector.ObjectState{}
	for _, o := range objs2 {
		if o.Kind == "bucket" {
			st[o.Name] = o.State
		}
	}
	if st["hidden"] != connector.StateDenied || st["open"] != connector.StatePresent {
		t.Fatalf("%v", st)
	}
}

func TestThrottlingIsRetriedThenReported(t *testing.T) {
	f := newFake(t)
	f.addBucket("a", nil)
	f.put("a", simpleObjects(2)...)
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/storage/v1/b/a/o" && f.hit("slow") <= 2 {
			w.Header().Set("Retry-After", "1")
			jsonErr(w, 429, "rateLimitExceeded", "slow down")
			return true
		}
		return false
	})
	s, _ := newTestSession(t, f, nil, nil)
	start := time.Now()
	if objs, _ := collect(t, s, connector.Scope{}); len(objs) != 3 {
		t.Fatalf("objects after retry = %d", len(objs))
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("Retry-After was not scaled down by the test backoff")
	}
	f2 := newFake(t)
	f2.addBucket("a", nil)
	f2.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/storage/v1/b/a/o" {
			w.Header().Set("Retry-After", "0")
			jsonErr(w, 503, "backendError", "x")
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
	if n := f2.count("slow"); n > cloudhttp.MaxAttempts*2 {
		t.Fatalf("%d", n)
	}
	// A 403 that is really rate limiting is retried and reported as throttling.
	f3 := newFake(t)
	f3.addBucket("a", nil)
	f3.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/storage/v1/b/a/o" {
			jsonErr(w, 403, "userRateLimitExceeded", "x")
			return true
		}
		return false
	})
	s3, _ := newTestSession(t, f3, nil, nil)
	if _, err := discoverAll(s3, connector.Scope{}, ""); errors.Is(err, connector.ErrDenied) {
		t.Fatalf("rate limiting looked like a permission problem: %v", err)
	}
}

func TestMalformedJSONFailsClosedWithoutEcho(t *testing.T) {
	f := newFake(t)
	f.addBucket("a", nil)
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/storage/v1/b/a/o" {
			_, _ = io.WriteString(w, `{"items":[{"name":"x","size":notanumber`)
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

func TestOpenObjectPinsGenerationAndBoundsTheRead(t *testing.T) {
	f := newFake(t)
	f.addBucket("c", nil)
	f.put("c", fobj{name: "a.txt", gen: "5", data: []byte("0123456789")}, fobj{name: "e.txt", gen: "6", data: []byte{}},
		fobj{name: "v.txt", gen: "1", data: []byte("old"), deleted: true}, fobj{name: "v.txt", gen: "2", data: []byte("new")}, fobj{name: "k.txt", gen: "7", size: 3, csek: "zz"})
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
	got, ver, err := read(connector.Ref{Namespace: "c", Path: "a.txt", Revision: "generation:5"}, 4)
	if err != nil || got != "0123" || ver.Revision != "generation:5" || ver.Size != 10 || ver.Digest != "md5:d41d8cd98f00b204e9800998ecf8427e" {
		t.Fatalf("%q %+v %v", got, ver, err)
	}
	if _, _, err := read(connector.Ref{Namespace: "c", Path: "a.txt", Revision: "generation:4"}, 4); !errors.Is(err, ErrChanged) {
		t.Fatalf("overwritten object read as %v", err)
	}
	if got, _, err := read(connector.Ref{Namespace: "c", Path: "e.txt", Revision: "generation:6"}, 4); err != nil || got != "" {
		t.Fatalf("empty: %q %v", got, err)
	}
	if got, _, err := read(connector.Ref{Namespace: "c", Path: "v.txt", Revision: "version:1"}, 0); err != nil || got != "old" {
		t.Fatalf("noncurrent: %q %v", got, err)
	}
	if _, _, err := read(connector.Ref{Namespace: "c", Path: "k.txt", Revision: "generation:7"}, 0); !errors.Is(err, ErrKeyUnavailable) || !errors.Is(err, connector.ErrDenied) {
		t.Fatalf("customer-supplied key: %v", err)
	}
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/o/a.txt") {
			w.Header().Set("x-goog-generation", "99")
			_, _ = io.WriteString(w, "0123456789")
			return true
		}
		return false
	})
	if _, _, err := read(connector.Ref{Namespace: "c", Path: "a.txt", Revision: "generation:5"}, 4); !errors.Is(err, ErrChanged) {
		t.Fatalf("a swapped generation read as %v", err)
	}
	// A server that ignores the range must not exceed the plan.
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/o/a.txt") {
			_, _ = io.WriteString(w, "0123456789")
			return true
		}
		return false
	})
	if got, _, err := read(connector.Ref{Namespace: "c", Path: "a.txt", Revision: "generation:5"}, 4); err != nil || got != "0123" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestCutTransferIsAnError(t *testing.T) {
	f := newFake(t)
	f.addBucket("c", nil)
	f.put("c", fobj{name: "a.txt", gen: "5", data: []byte("0123456789")})
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/o/a.txt") {
			w.Header().Set("Content-Length", "10")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "0123")
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		return false
	})
	s, _ := newTestSession(t, f, nil, nil)
	r, _, err := s.OpenObject(context.Background(), connector.Ref{Namespace: "c", Path: "a.txt", Revision: "generation:5"}, connector.ReadPlan{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := io.ReadAll(r); err == nil {
		t.Fatal("a cut transfer looked like a short object")
	}
}

func TestExpiredTokenIsRenewedOnceAndRejectionIsNotPermissionLoss(t *testing.T) {
	f := newFake(t)
	f.addBucket("a", nil)
	f.put("a", simpleObjects(1)...)
	s, _ := newTestSession(t, f, nil, nil)
	if _, err := discoverAll(s, connector.Scope{}, ""); err != nil {
		t.Fatal(err)
	}
	before := f.count("token")
	f.mu.Lock()
	f.token = "tok-2"
	f.mu.Unlock()
	if objs, _ := collect(t, s, connector.Scope{}); len(objs) != 2 {
		t.Fatalf("objects = %d", len(objs))
	}
	if f.count("token") != before+1 {
		t.Fatalf("token fetches %d -> %d", before, f.count("token"))
	}
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/storage/") {
			jsonErr(w, 401, "authError", "Invalid Credentials")
			return true
		}
		return false
	})
	if _, err := discoverAll(s, connector.Scope{}, ""); !errors.Is(err, ErrCredential) || errors.Is(err, connector.ErrDenied) {
		t.Fatalf("err = %v", err)
	}
}

func TestServiceAccountKeyAssertionVerifiesAndSecretsAreResolvedPerUse(t *testing.T) {
	f := newFake(t)
	f.addBucket("a", nil)
	f.put("a", simpleObjects(1)...)
	s, sec := newTestSession(t, f, nil, nil)
	if _, err := discoverAll(s, connector.Scope{}, ""); err != nil {
		t.Fatal(err)
	}
	form := f.forms[0]
	if form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		t.Fatalf("%v", form)
	}
	parts := strings.Split(form.Get("assertion"), ".")
	_, pub := testKeyJSON()
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, 5, sum[:], sig); err != nil {
		t.Fatalf("assertion does not verify: %v", err)
	}
	var claims map[string]any
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(b, &claims)
	if claims["scope"] != scopeStorage || claims["iss"] != "scan@proj-one-12345.iam.gserviceaccount.com" || !strings.HasSuffix(claims["aud"].(string), "/token") {
		t.Fatalf("%v", claims)
	}
	// The key is read again at each token fetch and not kept.
	s.tokens(audStorage).Invalidate()
	if _, err := discoverAll(s, connector.Scope{}, ""); err != nil {
		t.Fatal(err)
	}
	if sec.count("service_account_key") != 2 {
		t.Fatalf("key resolved %d times", sec.count("service_account_key"))
	}
	// A key that is not a key file is refused without echoing it.
	s2, _ := newTestSession(t, f, nil, map[string]string{"service_account_key": `{"type":"service_account","client_email":"x","private_key":"-----BEGIN ` + `PRIVATE KEY-----\nQUJDREVGRw==\n-----END ` + `PRIVATE KEY-----"}`})
	rep, err := s2.Check(context.Background())
	if err == nil || len(rep.Missing) == 0 || strings.Contains(err.Error(), "QUJDREVGRw") {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestFederationAndMetadataFlows(t *testing.T) {
	f := newFake(t)
	f.addBucket("a", nil)
	f.put("a", simpleObjects(1)...)
	dir := t.TempDir()
	subj := filepath.Join(dir, "subject")
	write := func(body string) {
		if err := os.WriteFile(subj, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("subject-token-" + strings.Repeat("z", 5) + "\n")
	audience := "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/q"
	set := map[string]string{"credential_mode": ModeFederation, "audience": audience, "subject_token_file": subj, "sts_endpoint": f.srv.URL + "/sts"}
	s, _ := newTestSession(t, f, set, nil)
	rep, err := s.Check(context.Background())
	if err != nil || !strings.Contains(rep.Identity, "federated") {
		t.Fatalf("%+v %v", rep, err)
	}
	form := f.forms[len(f.forms)-1]
	if form.Get("subject_token") != "subject-token-zzzzz" || form.Get("audience") != audience || form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" {
		t.Fatalf("%v", form)
	}
	// With impersonation the storage token comes from IAM Credentials, and the
	// token may be a field of a JSON file.
	f2 := newFake(t)
	f2.addBucket("a", nil)
	f2.put("a", simpleObjects(1)...)
	write(`{"token":"from-json","other":"x"}`)
	s2, _ := newTestSession(t, f2, map[string]string{"credential_mode": ModeFederation, "audience": audience, "subject_token_file": subj, "subject_token_format": "json", "subject_token_field": "token",
		"sts_endpoint": f2.srv.URL + "/sts", "iam_credentials_endpoint": f2.srv.URL + "/impersonate", "service_account_email": "scan@proj-one-12345.iam.gserviceaccount.com"}, nil)
	rep2, err := s2.Check(context.Background())
	if err != nil || !strings.Contains(rep2.Identity, "scan@proj-one-12345.iam.gserviceaccount.com") || f2.count("impersonate") != 1 {
		t.Fatalf("%+v %v", rep2, err)
	}
	if got := f2.forms[0].Get("subject_token"); got != "from-json" {
		t.Fatalf("subject token %q", got)
	}
	// Metadata server: no secret is read.
	s3, sec := newTestSession(t, f, map[string]string{"credential_mode": ModeMetadata}, nil)
	rep3, err := s3.Check(context.Background())
	if err != nil || !strings.Contains(rep3.Identity, "scan@proj-one-12345.iam.gserviceaccount.com") || len(sec.reads) != 0 {
		t.Fatalf("%+v %v %v", rep3, err, sec.reads)
	}
}

// The credential configuration file of Google can name any URL, file or
// program. There is no setting that takes it.
func TestCredentialConfigurationFilesAreNotAccepted(t *testing.T) {
	for _, st := range descriptor.Settings {
		if strings.Contains(st.Key, "external_account") || strings.Contains(st.Key, "credential_source") || st.Key == "metadata_endpoint" {
			t.Errorf("setting %s", st.Key)
		}
	}
}

// Endpoints is called to show where a source connects. It reads nothing.
func TestEndpointsReadsNoFiles(t *testing.T) {
	rules, err := New().Endpoints(connector.Config{Settings: map[string]string{"project": "proj-one-12345", "credential_mode": ModeFederation,
		"audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/q", "subject_token_file": "/nonexistent/token",
		"service_account_email": "scan@proj-one-12345.iam.gserviceaccount.com"},
		ReadFile: func(context.Context, string) ([]byte, error) { t.Fatal("Endpoints read a file"); return nil, nil }})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rules {
		got = append(got, r.Host)
	}
	if !slices.Equal(got, []string{"storage.googleapis.com", "sts.googleapis.com", "iamcredentials.googleapis.com"}) {
		t.Fatalf("%v", got)
	}
}

// A token of the machine's own identity, or one exchanged for a file of the
// machine, never goes anywhere but Google. The source is refused before any
// token is asked for.
func TestIdentityModesRefuseCustomEndpoints(t *testing.T) {
	f := newFake(t)
	f.addBucket("a", nil)
	was := metadataURL
	metadataURL = f.srv.URL
	t.Cleanup(func() { metadataURL = was })
	subj := filepath.Join(t.TempDir(), "subject")
	if err := os.WriteFile(subj, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := map[string]string{"project": "proj-one-12345", "allow_plaintext_endpoint": "true", "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/q",
		"subject_token_file": subj, "sts_endpoint": f.srv.URL + "/sts"}
	cases := map[string]map[string]string{
		"custom endpoint":        {"endpoint": f.srv.URL},
		"other https host":       {"endpoint": "https://storage.example.test"},
		"look-alike host":        {"endpoint": "https://storage.googleapis.com.example.test"},
		"plain google":           {"endpoint": "http://storage.googleapis.com"},
		"other port":             {"endpoint": "https://storage.googleapis.com:8443"},
		"custom resource":        {"project_iam": "true", "resource_manager_endpoint": f.srv.URL},
		"own certificate bundle": {"ca_file": "/etc/datactl/secrets/ca.pem"},
	}
	for _, mode := range []string{ModeMetadata, ModeFederation} {
		for name, extra := range cases {
			set := map[string]string{"credential_mode": mode}
			for k, v := range base {
				set[k] = v
			}
			for k, v := range extra {
				set[k] = v
			}
			cfg := connector.Config{Settings: set, ReadFile: connectortest.ReadFile, Net: netx.NewPolicy(netx.Rule{Host: "127.0.0.1", Purpose: "test"})}
			if _, err := New().Endpoints(cfg); err == nil {
				t.Errorf("%s, %s: endpoints listed", mode, name)
			}
			if _, err := New().Open(context.Background(), cfg); err == nil {
				t.Errorf("%s, %s: opened", mode, name)
			}
		}
	}
	if f.count("metadata") != 0 || f.count("sts") != 0 || f.count("token") != 0 {
		t.Fatalf("a token was asked for: metadata=%d sts=%d", f.count("metadata"), f.count("sts"))
	}
	// The defaults are accepted.
	if _, err := New().Endpoints(connector.Config{Settings: map[string]string{"project": "proj-one-12345", "credential_mode": ModeMetadata}}); err != nil {
		t.Fatal(err)
	}
}

// The operator of the host decides about its identity, its files and the token
// services that its files may be sent to.
func TestTheSettingsSayWhatTheyUseOfTheHost(t *testing.T) {
	uses := descriptor.HostUses(map[string]string{"credential_mode": ModeMetadata})
	if len(uses) != 1 || uses[0].Kind != connector.HostIdentity {
		t.Fatalf("%+v", uses)
	}
	got := map[string]string{}
	for _, u := range descriptor.HostUses(map[string]string{"credential_mode": ModeFederation, "subject_token_file": "/x", "ca_file": "/y", "sts_endpoint": "https://sts.corp.example/v1/token"}) {
		got[u.Key] = u.Kind
	}
	want := map[string]string{"subject_token_file": connector.HostCredential, "ca_file": connector.HostFile, "sts_endpoint": connector.HostEndpoint}
	if !maps.Equal(got, want) {
		t.Fatalf("%v", got)
	}
}

func TestEveryConnectionGoesThroughNetx(t *testing.T) {
	f := newFake(t)
	f.addBucket("a", nil)
	s, _ := newTestSession(t, f, nil, nil)
	var seen []netx.Attempt
	s.cfg.Net.Observe(func(a netx.Attempt) { seen = append(seen, a) })
	collect(t, s, connector.Scope{})
	if len(seen) == 0 {
		t.Fatal("no connection reached the observer")
	}
	s.cfg.Net.Set([]netx.Rule{{Host: "other.example.test", Port: 443}})
	s.hc.Close()
	if _, err := discoverAll(s, connector.Scope{}, ""); !errors.Is(err, netx.ErrNotAllowed) {
		t.Fatalf("%v", err)
	}
}

func TestSettingsAreValidatedAndEndpointsAreExact(t *testing.T) {
	bad := map[string]map[string]string{
		"no mode":         {"project": "proj-one-12345"},
		"no project":      {"credential_mode": ModeMetadata},
		"bad project":     {"project": "X", "credential_mode": ModeMetadata},
		"bad bucket":      {"buckets": "UPPER", "credential_mode": ModeMetadata},
		"plain endpoint":  {"project": "proj-one-12345", "credential_mode": ModeMetadata, "endpoint": "http://127.0.0.1:4443"},
		"plain token":     {"project": "proj-one-12345", "credential_mode": ModeServiceAccountKey, "token_endpoint": "http://127.0.0.1/token"},
		"iam no project":  {"buckets": "abc", "credential_mode": ModeMetadata, "project_iam": "true"},
		"federation file": {"project": "proj-one-12345", "credential_mode": ModeFederation, "audience": "//iam.googleapis.com/projects/1/x", "subject_token_file": "relative"},
		"no audience":     {"project": "proj-one-12345", "credential_mode": ModeFederation, "subject_token_file": "/t"},
		"bad email":       {"project": "proj-one-12345", "credential_mode": ModeFederation, "audience": "//iam.googleapis.com/projects/1/x", "subject_token_file": "/t", "service_account_email": "a@evil.example"},
		"bad depth":       {"project": "proj-one-12345", "credential_mode": ModeMetadata, "folder_depth": "50"},
		"creds in url":    {"project": "proj-one-12345", "credential_mode": ModeMetadata, "endpoint": "https://u:p@storage.googleapis.com"},
	}
	for name, set := range bad {
		if _, err := New().Endpoints(connector.Config{Settings: set}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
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
	if got := hosts(map[string]string{"project": "proj-one-12345", "credential_mode": ModeServiceAccountKey}); got != "storage.googleapis.com:443,oauth2.googleapis.com:443" {
		t.Errorf("key: %s", got)
	}
	if got := hosts(map[string]string{"project": "proj-one-12345", "credential_mode": ModeMetadata, "project_iam": "true"}); got != "storage.googleapis.com:443,metadata.google.internal:80,cloudresourcemanager.googleapis.com:443" {
		t.Errorf("metadata: %s", got)
	}
}

func TestSecretsNeverAppearInErrorsOrReports(t *testing.T) {
	f := newFake(t)
	f.addBucket("a", nil)
	f.put("a", simpleObjects(2)...)
	keyJSON, _ := testKeyJSON()
	var key struct {
		PrivateKey string `json:"private_key"`
	}
	_ = json.Unmarshal([]byte(keyJSON), &key)
	body := strings.Split(strings.Split(key.PrivateKey, "\n")[1], "")[0:20]
	canaries := []string{strings.Join(body, ""), "tok-1", "must never be repeated"}
	var all []string
	record := func(err error) {
		if err != nil {
			all = append(all, err.Error())
		}
	}
	s, _ := newTestSession(t, f, nil, nil)
	for _, mode := range []string{"503", "403", "json", "cut", "closed", "401"} {
		f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/token" {
				return false
			}
			switch mode {
			case "503":
				jsonErr(w, 503, "backendError", "must never be repeated")
			case "403":
				jsonErr(w, 403, "forbidden", "must never be repeated")
			case "401":
				jsonErr(w, 401, "authError", "must never be repeated")
			case "json":
				_, _ = io.WriteString(w, "{broken")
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
		all = append(all, fmt.Sprintf("%+v", rep))
		_, err = discoverAll(s, connector.Scope{}, "")
		record(err)
		_, _, err = s.OpenObject(context.Background(), connector.Ref{Namespace: "a", Path: "dir/0000.txt"}, connector.ReadPlan{})
		record(err)
		record(s.ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil }))
	}
	f.srv.Close()
	_, err := discoverAll(s, connector.Scope{}, "")
	record(err)
	for _, text := range all {
		for _, bad := range canaries {
			if strings.Contains(text, bad) {
				t.Fatalf("output contains %q: %s", bad, text)
			}
		}
	}
	if len(all) < 10 {
		t.Fatalf("too few paths: %d", len(all))
	}
}

func TestTheOnlyDifferenceBetweenModesIsTheTokenSource(t *testing.T) {
	// Every request carries the bearer token and nothing else of the credential.
	f := newFake(t)
	f.addBucket("a", nil)
	f.put("a", simpleObjects(1)...)
	var seen []http.Header
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/storage/") {
			seen = append(seen, r.Header.Clone())
		}
		return false
	})
	s, _ := newTestSession(t, f, nil, nil)
	collect(t, s, connector.Scope{})
	if len(seen) == 0 {
		t.Fatal("no storage request seen")
	}
	for _, h := range seen {
		if !slices.Equal(h.Values("Authorization"), []string{"Bearer tok-1"}) {
			t.Fatalf("headers: %v", h)
		}
	}
	_ = fmt.Sprint
}

// Gone, denied and held by the soft-delete policy are three answers.
func TestGoneDeniedAndSoftDeletedAreThreeStates(t *testing.T) {
	f := newFake(t)
	f.addBucket("c", nil)
	f.put("c", fobj{name: "held.txt", gen: "5", data: []byte("x"), soft: true}, fobj{name: "denied.txt", gen: "6", data: []byte("x")})
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/o/denied.txt") {
			jsonErr(w, 403, "forbidden", "x")
			return true
		}
		return false
	})
	s, _ := newTestSession(t, f, nil, nil)
	open := func(name, gen string) error {
		r, _, err := s.OpenObject(context.Background(), connector.Ref{Namespace: "c", Path: name, Revision: "generation:" + gen}, connector.ReadPlan{})
		if err == nil {
			r.Close()
		}
		return err
	}
	held, gone, denied := open("held.txt", "5"), open("gone.txt", "1"), open("denied.txt", "6")
	if !errors.Is(held, ErrSoftDeleted) || !errors.Is(held, connector.ErrNotFound) || errors.Is(held, connector.ErrDenied) {
		t.Errorf("held: %v", held)
	}
	if !errors.Is(gone, connector.ErrNotFound) || errors.Is(gone, ErrSoftDeleted) || errors.Is(gone, connector.ErrDenied) {
		t.Errorf("gone: %v", gone)
	}
	if !errors.Is(denied, connector.ErrDenied) || errors.Is(denied, connector.ErrNotFound) || errors.Is(denied, ErrSoftDeleted) {
		t.Errorf("denied: %v", denied)
	}
	// An identity that may not look up soft-deleted objects learns only that
	// there is no live one, and is told that the rest is unknown.
	f.setHook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("softDeleted") == "true" {
			jsonErr(w, 403, "forbidden", "x")
			return true
		}
		return false
	})
	if err := open("held.txt", "5"); !errors.Is(err, connector.ErrNotFound) || errors.Is(err, ErrSoftDeleted) || !strings.Contains(err.Error(), "could not be read") {
		t.Errorf("%v", err)
	}
}
