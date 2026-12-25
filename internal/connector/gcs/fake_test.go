package gcs

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/netx"
)

type fobj struct {
	name       string
	gen        string
	data       []byte
	size       int64
	md5        string
	class      string
	csek       string
	deleted    bool // noncurrent generation
	soft       bool // soft-deleted
	acl        []aclJSON
	meta       map[string]string
	kms        string
	holdTemp   bool
	retainTill string
}

// fakeGCS speaks enough of the JSON API, written from the public reference, to
// exercise the connector. Behaviour is injected through hook.
type fakeGCS struct {
	t   *testing.T
	srv *httptest.Server

	mu        sync.Mutex
	buckets   map[string]map[string]any // name -> bucket resource fields
	objects   map[string][]fobj
	policies  map[string]policyJSON // key: bucket or bucket/managed/<folder>
	managed   map[string][]string
	folders   map[string][]string
	hmac      []map[string]string
	perms     map[string][]string
	token     string
	calls     map[string]int
	hook      func(w http.ResponseWriter, r *http.Request) bool
	forms     []url.Values
	crm       map[string]policyJSON
	pageMax   int
	bucketACL map[string][]aclJSON
	defACL    map[string][]aclJSON
}

func newFake(t *testing.T) *fakeGCS {
	f := &fakeGCS{t: t, buckets: map[string]map[string]any{}, objects: map[string][]fobj{}, policies: map[string]policyJSON{}, managed: map[string][]string{}, folders: map[string][]string{},
		perms: map[string][]string{}, token: "tok-1", calls: map[string]int{}, crm: map[string]policyJSON{}, pageMax: 1000, bucketACL: map[string][]aclJSON{}, defACL: map[string][]aclJSON{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeGCS) setHook(h func(w http.ResponseWriter, r *http.Request) bool) {
	f.mu.Lock()
	f.hook = h
	f.mu.Unlock()
}

func (f *fakeGCS) count(op string) int { f.mu.Lock(); defer f.mu.Unlock(); return f.calls[op] }
func (f *fakeGCS) hit(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[op]++
	return f.calls[op]
}

func (f *fakeGCS) addBucket(name string, extra map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := map[string]any{"name": name, "location": "EUROPE-WEST1", "locationType": "region", "storageClass": "STANDARD", "timeCreated": "2024-01-01T00:00:00Z", "updated": "2024-01-02T00:00:00Z",
		"iamConfiguration": map[string]any{"uniformBucketLevelAccess": map[string]any{"enabled": true}, "publicAccessPrevention": "inherited"}}
	for k, v := range extra {
		b[k] = v
	}
	f.buckets[name] = b
}

func (f *fakeGCS) put(bucket string, objs ...fobj) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range objs {
		if objs[i].gen == "" {
			objs[i].gen = strconv.Itoa(1000 + len(f.objects[bucket]) + i)
		}
	}
	f.objects[bucket] = append(f.objects[bucket], objs...)
	sort.SliceStable(f.objects[bucket], func(i, j int) bool {
		a, b := f.objects[bucket][i], f.objects[bucket][j]
		if a.name != b.name {
			return a.name < b.name
		}
		return a.gen < b.gen
	})
}

func jsonErr(w http.ResponseWriter, status int, reason, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": status, "message": msg, "errors": []any{map[string]any{"reason": reason}}}})
}

func (f *fakeGCS) writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeGCS) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	hook := f.hook
	f.mu.Unlock()
	if hook != nil && hook(w, r) {
		return
	}
	p := r.URL.EscapedPath()
	switch {
	case p == "/token":
		f.hit("token")
		_ = r.ParseForm()
		f.mu.Lock()
		f.forms = append(f.forms, r.PostForm)
		tok := f.token
		f.mu.Unlock()
		f.writeJSON(w, map[string]any{"access_token": tok, "expires_in": 3600, "token_type": "Bearer"})
		return
	case p == "/sts":
		f.hit("sts")
		_ = r.ParseForm()
		f.mu.Lock()
		f.forms = append(f.forms, r.PostForm)
		f.mu.Unlock()
		f.writeJSON(w, map[string]any{"access_token": "sts-token", "expires_in": 3600})
		return
	case strings.HasPrefix(p, "/impersonate/"):
		f.hit("impersonate")
		if r.Header.Get("Authorization") != "Bearer sts-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.writeJSON(w, map[string]any{"accessToken": f.token, "expireTime": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
		return
	case strings.HasPrefix(p, "/computeMetadata/v1/instance/service-accounts/default/"):
		if r.Header.Get("Metadata-Flavor") != "Google" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if strings.HasSuffix(p, "/email") {
			_, _ = io.WriteString(w, "scan@proj-one-12345.iam.gserviceaccount.com")
			return
		}
		f.hit("metadata")
		f.writeJSON(w, map[string]any{"access_token": f.token, "expires_in": 3599})
		return
	case p == "/subject":
		_, _ = io.WriteString(w, "eyJhbGciOiJub25lIn0."+base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"system:serviceaccount:ns:datactl"}`))+".")
		return
	case strings.HasPrefix(p, "/v1/projects/") && strings.HasSuffix(p, ":getIamPolicy"):
		f.hit("projectIam")
		name := strings.TrimSuffix(strings.TrimPrefix(p, "/v1/projects/"), ":getIamPolicy")
		pol, ok := f.crm[name]
		if !ok {
			jsonErr(w, 403, "forbidden", "denied")
			return
		}
		f.writeJSON(w, pol)
		return
	}
	f.mu.Lock()
	ok := r.Header.Get("Authorization") == "Bearer "+f.token || r.Header.Get("Authorization") == "Bearer sts-token"
	f.mu.Unlock()
	if !ok {
		jsonErr(w, 401, "authError", "Invalid Credentials")
		return
	}
	f.storage(w, r, p)
}

func (f *fakeGCS) storage(w http.ResponseWriter, r *http.Request, p string) {
	q := r.URL.Query()
	switch {
	case p == "/storage/v1/b":
		f.hit("ListBuckets")
		f.mu.Lock()
		var names []string
		for n := range f.buckets {
			names = append(names, n)
		}
		f.mu.Unlock()
		sort.Strings(names)
		var items []any
		for _, n := range names {
			items = append(items, f.buckets[n])
		}
		f.writeJSON(w, map[string]any{"items": items})
		return
	case strings.HasPrefix(p, "/storage/v1/projects/") && strings.HasSuffix(p, "/hmacKeys"):
		f.hit("hmac")
		f.writeJSON(w, map[string]any{"items": f.hmac})
		return
	}
	rest, ok := strings.CutPrefix(p, "/storage/v1/b/")
	if !ok {
		jsonErr(w, 404, "notFound", "no such route")
		return
	}
	parts := strings.SplitN(rest, "/", 2)
	bucket, _ := url.PathUnescape(parts[0])
	sub := ""
	if len(parts) == 2 {
		sub = parts[1]
	}
	f.mu.Lock()
	b, exists := f.buckets[bucket]
	f.mu.Unlock()
	if !exists {
		jsonErr(w, 404, "notFound", "The specified bucket does not exist.")
		return
	}
	switch {
	case sub == "":
		f.hit("GetBucket")
		out := map[string]any{}
		for k, v := range b {
			out[k] = v
		}
		if q.Get("projection") == "full" {
			out["acl"], out["defaultObjectAcl"] = f.bucketACL[bucket], f.defACL[bucket]
		}
		f.writeJSON(w, out)
	case sub == "o":
		f.hit("ListObjects")
		f.listObjects(w, bucket, q)
	case strings.HasPrefix(sub, "o/"):
		f.hit("GetObject")
		name, _ := url.PathUnescape(strings.TrimPrefix(sub, "o/"))
		f.getObject(w, r, bucket, name)
	case sub == "iam":
		f.hit("GetIamPolicy")
		pol, ok := f.policies[bucket]
		if !ok {
			jsonErr(w, 403, "forbidden", "caller does not have storage.buckets.getIamPolicy")
			return
		}
		f.writeJSON(w, pol)
	case sub == "iam/testPermissions":
		f.hit("TestIamPermissions")
		var granted []string
		for _, want := range q["permissions"] {
			for _, have := range f.perms[bucket] {
				if want == have {
					granted = append(granted, want)
				}
			}
		}
		f.writeJSON(w, map[string]any{"permissions": granted})
	case sub == "managedFolders":
		f.hit("ListManagedFolders")
		var items []any
		for _, n := range f.managed[bucket] {
			items = append(items, map[string]any{"name": n})
		}
		f.writeJSON(w, map[string]any{"items": items})
	case strings.HasPrefix(sub, "managedFolders/") && strings.HasSuffix(sub, "/iam"):
		f.hit("ManagedFolderIam")
		name, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(sub, "managedFolders/"), "/iam"))
		pol, ok := f.policies[bucket+"/managed/"+name]
		if !ok {
			jsonErr(w, 403, "forbidden", "denied")
			return
		}
		f.writeJSON(w, pol)
	case sub == "folders":
		f.hit("ListFolders")
		var items []any
		for _, n := range f.folders[bucket] {
			items = append(items, map[string]any{"name": n})
		}
		f.writeJSON(w, map[string]any{"items": items})
	default:
		jsonErr(w, 404, "notFound", "no such route")
	}
}

func (f *fakeGCS) listObjects(w http.ResponseWriter, bucket string, q url.Values) {
	f.mu.Lock()
	objs := f.objects[bucket]
	pageMax := f.pageMax
	f.mu.Unlock()
	max, _ := strconv.Atoi(q.Get("maxResults"))
	if max <= 0 || max > pageMax {
		max = pageMax
	}
	start := 0
	if t := q.Get("pageToken"); t != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(t, "t"))
		if err != nil {
			jsonErr(w, 400, "invalid", "bad token")
			return
		}
		start = n
	}
	versions := q.Get("versions") == "true"
	soft := q.Get("softDeleted") == "true"
	full := q.Get("projection") == "full"
	var items []any
	next := ""
	for i := start; i < len(objs); i++ {
		o := objs[i]
		if pre := q.Get("prefix"); pre != "" && !strings.HasPrefix(o.name, pre) {
			continue
		}
		if o.soft != soft || (o.deleted && !versions) {
			continue
		}
		if len(items) == max {
			next = "t" + strconv.Itoa(i)
			break
		}
		size := int64(len(o.data))
		if o.data == nil {
			size = o.size
		}
		it := map[string]any{"name": o.name, "generation": o.gen, "size": strconv.FormatInt(size, 10), "timeCreated": "2024-01-01T00:00:00Z", "updated": "2024-01-02T00:00:00Z",
			"storageClass": orDefault(o.class, "STANDARD"), "contentType": "text/plain", "etag": "etag" + o.gen}
		if o.md5 != "" {
			it["md5Hash"] = o.md5
		}
		if o.deleted {
			it["timeDeleted"] = "2024-02-01T00:00:00Z"
		}
		if o.soft {
			it["softDeleteTime"] = "2024-02-01T00:00:00Z"
			it["hardDeleteTime"] = "2024-02-08T00:00:00Z"
		}
		if o.csek != "" {
			it["customerEncryption"] = map[string]any{"encryptionAlgorithm": "AES256", "keySha256": o.csek}
		}
		if o.kms != "" {
			it["kmsKeyName"] = o.kms
		}
		if o.holdTemp {
			it["temporaryHold"] = true
		}
		if o.retainTill != "" {
			it["retentionExpirationTime"] = o.retainTill
		}
		if o.meta != nil {
			it["metadata"] = o.meta
		}
		if full {
			it["acl"] = o.acl
		}
		items = append(items, it)
	}
	out := map[string]any{"items": items}
	if next != "" {
		out["nextPageToken"] = next
	}
	f.writeJSON(w, out)
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func (f *fakeGCS) getObject(w http.ResponseWriter, r *http.Request, bucket, name string) {
	q := r.URL.Query()
	if q.Get("softDeleted") == "true" {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, o := range f.objects[bucket] {
			if o.name == name && o.soft && o.gen == q.Get("generation") {
				f.writeJSON(w, map[string]any{"name": name, "generation": o.gen, "softDeleteTime": "2024-02-01T00:00:00Z"})
				return
			}
		}
		jsonErr(w, 404, "notFound", "No such object")
		return
	}
	f.mu.Lock()
	var found *fobj
	for i := range f.objects[bucket] {
		o := &f.objects[bucket][i]
		if o.name != name || o.soft {
			continue
		}
		if g := q.Get("generation"); g != "" {
			if o.gen == g {
				found = o
			}
		} else if !o.deleted {
			found = o
		}
	}
	f.mu.Unlock()
	if found == nil {
		jsonErr(w, 404, "notFound", "No such object")
		return
	}
	if want := q.Get("ifGenerationMatch"); want != "" && want != found.gen {
		jsonErr(w, 412, "conditionNotMet", "Precondition Failed")
		return
	}
	if found.csek != "" {
		jsonErr(w, 400, "customerEncryptionKeyRequired", "The object is encrypted with a customer-supplied encryption key")
		return
	}
	data := found.data
	status := 200
	if rg := r.Header.Get("Range"); rg != "" {
		var from, to int
		if _, err := fmt.Sscanf(rg, "bytes=%d-%d", &from, &to); err == nil {
			if from >= len(data) {
				jsonErr(w, 416, "requestedRangeNotSatisfiable", "range")
				return
			}
			end := min(to+1, len(data))
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, end-1, len(data)))
			data, status = data[from:end], 206
		}
	}
	w.Header().Set("x-goog-generation", found.gen)
	w.Header().Set("x-goog-hash", "crc32c=AAAAAA==,md5=1B2M2Y8AsgTpgAmY7PhCfg==")
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// session helpers -------------------------------------------------------------

type testSecrets struct {
	mu    sync.Mutex
	vals  map[string]string
	reads map[string]int
}

func (s *testSecrets) get(_ context.Context, key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads[key]++
	v, ok := s.vals[key]
	if !ok {
		return "", fmt.Errorf("no secret %s", key)
	}
	return v, nil
}

func (s *testSecrets) count(k string) int { s.mu.Lock(); defer s.mu.Unlock(); return s.reads[k] }

func init() { retryBase = time.Millisecond }

var (
	keyOnce sync.Once
	keyPEM  string
	keyPub  *rsa.PublicKey
)

// testKeyJSON returns a service account key file with a key made at run time.
func testKeyJSON() (string, *rsa.PublicKey) {
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		keyPub = &k.PublicKey
	})
	b, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "scan@proj-one-12345.iam.gserviceaccount.com", "private_key_id": "kid1", "private_key": keyPEM})
	return string(b), keyPub
}

// standInForGoogle lets the fake receive what the product only gives to hosts
// of Google: tokens of the machine's own identity.
func standInForGoogle(t *testing.T, f *fakeGCS) {
	t.Helper()
	u, _ := url.Parse(f.srv.URL)
	was := metadataURL
	metadataURL, testProviders[u.Host] = f.srv.URL, true
	t.Cleanup(func() { metadataURL = was; delete(testProviders, u.Host) })
}

func newTestSession(t *testing.T, f *fakeGCS, set map[string]string, sec map[string]string) (*session, *testSecrets) {
	t.Helper()
	u, _ := url.Parse(f.srv.URL)
	keyJSON, _ := testKeyJSON()
	settings := map[string]string{"project": "proj-one-12345", "endpoint": f.srv.URL, "allow_plaintext_endpoint": "true", "credential_mode": ModeServiceAccountKey,
		"token_endpoint": f.srv.URL + "/token", "page_size": "1000", "resource_manager_endpoint": f.srv.URL}
	for k, v := range set {
		if v == "-" {
			delete(settings, k)
			continue
		}
		settings[k] = v
	}
	ts := &testSecrets{vals: map[string]string{"service_account_key": keyJSON}, reads: map[string]int{}}
	for k, v := range sec {
		ts.vals[k] = v
	}
	standInForGoogle(t, f)
	cfg := connector.Config{SourceID: "src_test", Settings: settings, Secrets: ts.get, ReadFile: connectortest.ReadFile, Net: netx.NewPolicy(netx.Rule{Host: u.Hostname(), Port: urlPort(u), Purpose: "test"})}
	c := New()
	if _, err := c.Endpoints(cfg); err != nil {
		t.Fatalf("settings rejected: %v", err)
	}
	sess, err := c.Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess.(*session), ts
}

func collect(t *testing.T, s connector.Session, scope connector.Scope) ([]connector.Object, []string) {
	t.Helper()
	var objs []connector.Object
	var cps []string
	err := s.Discover(context.Background(), scope, "", func(o connector.Object) error { objs = append(objs, o); return nil }, func(c string) error { cps = append(cps, c); return nil })
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	return objs, cps
}

func discoverAll(s connector.Session, scope connector.Scope, cur string) ([]connector.Object, error) {
	var got []connector.Object
	err := s.Discover(context.Background(), scope, cur, func(o connector.Object) error { got = append(got, o); return nil }, func(string) error { return nil })
	return got, err
}

func simpleObjects(n int) []fobj {
	out := make([]fobj, n)
	for i := range out {
		out[i] = fobj{name: fmt.Sprintf("dir/%04d.txt", i), data: []byte(fmt.Sprintf("body %d", i))}
	}
	return out
}

func jsonMarshal(v any) ([]byte, error)   { return json.Marshal(v) }
func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func errorsIs(err, target error) bool { return errors.Is(err, target) }
