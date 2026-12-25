package s3

import (
	"context"
	"crypto/tls"
	"encoding/xml"
	"fmt"
	"net"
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

// objMeta is one synthetic object of the fake store.
type objMeta struct {
	Key          string
	Size         int64
	ETag         string
	StorageClass string
	Modified     time.Time
	Body         []byte
}

// keySource serves sorted keys without holding them all in memory.
type keySource interface {
	Len() int
	At(i int) objMeta
}

type sliceSource []objMeta

func (s sliceSource) Len() int         { return len(s) }
func (s sliceSource) At(i int) objMeta { return s[i] }

// genSource generates n keys of the form "dir/00000042" on demand.
type genSource struct{ n int }

func (g genSource) Len() int { return g.n }
func (g genSource) At(i int) objMeta {
	return objMeta{Key: fmt.Sprintf("data/%08d", i), Size: int64(i % 1000), ETag: fmt.Sprintf("%032x", i), StorageClass: "STANDARD",
		Modified: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)}
}

// fakeStore answers the S3 REST API with recorded-shape XML. Tests replace
// parts of it through hook.
type fakeStore struct {
	t       *testing.T
	srv     *httptest.Server
	mu      sync.Mutex
	buckets map[string]keySource
	// hook runs first; returning true means it answered.
	hook    func(w http.ResponseWriter, r *http.Request) bool
	hits    map[string]int
	maxPage int

	sts, iam, control http.HandlerFunc
}

func newFakeStore(t *testing.T, buckets map[string]keySource) *fakeStore {
	f := &fakeStore{t: t, buckets: buckets, hits: map[string]int{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// awsSession returns a session configured as AWS whose connections to the
// real AWS host names are redirected to a TLS fake. The configured network
// rules are checked separately in TestEndpointsAreExact.
func awsSession(t *testing.T, buckets map[string]keySource, extra map[string]string, tune func(*fakeStore)) (*session, *fakeStore) {
	t.Helper()
	f := &fakeStore{t: t, buckets: buckets, hits: map[string]int{}}
	if tune != nil {
		tune(f)
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	retryBase = time.Millisecond
	t.Cleanup(func() { retryBase = 500 * time.Millisecond })
	settings := map[string]string{"credential_mode": ModeStatic, "access_key_id": "AK" + strings.Repeat("X", 6), "region": "us-east-1", "excess_check": "simulate"}
	for k, v := range extra {
		settings[k] = v
	}
	set, err := parseSettings(connector.Config{Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	cfg := connector.Config{SourceID: "src_test", Settings: settings, Net: netx.NewPolicy(), ReadFile: connectortest.ReadFile,
		Secrets: func(context.Context, string) (string, error) { return "sk-" + strings.Repeat("y", 8), nil }}
	s, err := newSession(context.Background(), cfg, set)
	if err != nil {
		t.Fatal(err)
	}
	addr := f.srv.Listener.Addr().String()
	s.ins.base = &http.Transport{
		DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test redirect of AWS host names to a local fake
	}
	return s, f
}

func (f *fakeStore) hit(k string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits[k]++
	return f.hits[k]
}

func (f *fakeStore) count(k string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[k]
}

func xmlError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message><RequestId>T1</RequestId></Error>`, code, msg)
}

func (f *fakeStore) serve(w http.ResponseWriter, r *http.Request) {
	// AWS-style host names are routed by name: virtual-hosted buckets become
	// path-style requests and the other services reach their handlers.
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	switch {
	case strings.HasPrefix(host, "sts."):
		f.hit("sts")
		if f.sts != nil {
			f.sts(w, r)
			return
		}
	case strings.HasPrefix(host, "iam."):
		f.hit("iam")
		if f.iam != nil {
			f.iam(w, r)
			return
		}
	case strings.Contains(host, ".s3-control."):
		f.hit("control")
		if f.control != nil {
			f.control(w, r)
			return
		}
		xmlError(w, 404, "NoSuchPublicAccessBlockConfiguration", "none")
		return
	case strings.Contains(host, ".s3.") && strings.HasSuffix(host, ".amazonaws.com"):
		r.URL.Path = "/" + strings.SplitN(host, ".s3.", 2)[0] + r.URL.Path
	}
	if f.hook != nil && f.hook(w, r) {
		return
	}
	bucket, key := splitPath(r.URL.Path)
	q := r.URL.Query()
	switch {
	case bucket == "":
		f.listBuckets(w)
	case key != "":
		f.object(w, r, bucket, key)
	default:
		src, ok := f.buckets[bucket]
		if !ok {
			xmlError(w, 404, "NoSuchBucket", "The specified bucket does not exist")
			return
		}
		f.bucketOp(w, r, bucket, src, q)
	}
}

func splitPath(p string) (bucket, key string) {
	p = strings.TrimPrefix(p, "/")
	b, k, _ := strings.Cut(p, "/")
	return b, k
}

func (f *fakeStore) listBuckets(w http.ResponseWriter) {
	f.hit("ListBuckets")
	names := make([]string, 0, len(f.buckets))
	for n := range f.buckets {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>owner1</ID><DisplayName>owner</DisplayName></Owner><Buckets>`)
	for _, n := range names {
		fmt.Fprintf(&b, `<Bucket><Name>%s</Name><CreationDate>2023-05-06T07:08:09.000Z</CreationDate></Bucket>`, n)
	}
	b.WriteString(`</Buckets></ListAllMyBucketsResult>`)
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(b.String()))
}

// bucketOp answers listing and the configuration reads with the "not
// configured" answers a fresh bucket gives.
func (f *fakeStore) bucketOp(w http.ResponseWriter, r *http.Request, bucket string, src keySource, q url.Values) {
	for sub, resp := range map[string][3]string{
		"encryption":        {"404", "ServerSideEncryptionConfigurationNotFoundError", "none"},
		"object-lock":       {"404", "ObjectLockConfigurationNotFoundError", "none"},
		"lifecycle":         {"404", "NoSuchLifecycleConfiguration", "none"},
		"replication":       {"404", "ReplicationConfigurationNotFoundError", "none"},
		"publicAccessBlock": {"404", "NoSuchPublicAccessBlockConfiguration", "none"},
		"policy":            {"404", "NoSuchBucketPolicy", "none"},
		"ownershipControls": {"404", "OwnershipControlsNotFoundError", "none"},
		"policyStatus":      {"404", "NoSuchBucketPolicy", "none"},
	} {
		if _, ok := q[sub]; ok {
			code, _ := strconv.Atoi(resp[0])
			xmlError(w, code, resp[1], "not configured")
			return
		}
	}
	w.Header().Set("Content-Type", "application/xml")
	switch {
	case q.Has("versioning"):
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>`))
	case q.Has("logging"):
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><BucketLoggingStatus xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>`))
	case q.Has("acl"):
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><AccessControlPolicy><Owner><ID>owner1</ID></Owner><AccessControlList><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>owner1</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant></AccessControlList></AccessControlPolicy>`))
	case q.Get("list-type") == "2":
		f.listV2(w, r, bucket, src, q)
	default:
		xmlError(w, 501, "NotImplemented", "not implemented by the fake")
	}
}

type listResult struct {
	XMLName     xml.Name `xml:"ListBucketResult"`
	Name        string
	Prefix      string
	KeyCount    int
	MaxKeys     int
	Encoding    string `xml:"EncodingType"`
	IsTruncated bool
	Contents    []listItem
}

type listItem struct {
	Key          string
	LastModified string
	ETag         string
	Size         int64
	StorageClass string
	Owner        *struct{ ID string }
}

func (f *fakeStore) listV2(w http.ResponseWriter, r *http.Request, bucket string, src keySource, q url.Values) {
	f.hit("ListObjectsV2")
	f.hit("ListObjectsV2:" + bucket)
	max := 1000
	if v, err := strconv.Atoi(q.Get("max-keys")); err == nil && v > 0 {
		max = v
	}
	if f.maxPage > 0 && max > f.maxPage {
		max = f.maxPage
	}
	prefix, after := q.Get("prefix"), q.Get("start-after")
	// First index with key > after.
	i := sort.Search(src.Len(), func(i int) bool { return src.At(i).Key > after })
	res := listResult{Name: bucket, Prefix: prefix, MaxKeys: max, Encoding: q.Get("encoding-type")}
	for ; i < src.Len() && len(res.Contents) < max; i++ {
		o := src.At(i)
		if !strings.HasPrefix(o.Key, prefix) {
			continue
		}
		key := o.Key
		if res.Encoding == "url" {
			key = url.QueryEscape(key)
		}
		sc := o.StorageClass
		if sc == "" {
			sc = "STANDARD"
		}
		res.Contents = append(res.Contents, listItem{Key: key, LastModified: o.Modified.UTC().Format("2006-01-02T15:04:05.000Z"), ETag: `"` + o.ETag + `"`, Size: o.Size, StorageClass: sc, Owner: &struct{ ID string }{"owner1"}})
	}
	for ; i < src.Len(); i++ {
		if strings.HasPrefix(src.At(i).Key, prefix) {
			res.IsTruncated = true
			break
		}
	}
	res.KeyCount = len(res.Contents)
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(res)
}

func (f *fakeStore) object(w http.ResponseWriter, r *http.Request, bucket, key string) {
	src, ok := f.buckets[bucket]
	if !ok {
		xmlError(w, 404, "NoSuchBucket", "no bucket")
		return
	}
	key, _ = url.PathUnescape(key)
	i := sort.Search(src.Len(), func(i int) bool { return src.At(i).Key >= key })
	if i == src.Len() || src.At(i).Key != key {
		xmlError(w, 404, "NoSuchKey", "no key")
		return
	}
	o := src.At(i)
	if o.StorageClass == "GLACIER" || o.StorageClass == "DEEP_ARCHIVE" {
		xmlError(w, 403, "InvalidObjectState", "The operation is not valid for the object's storage class")
		return
	}
	if m := r.Header.Get("If-Match"); m != "" && m != `"`+o.ETag+`"` {
		xmlError(w, 412, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold")
		return
	}
	f.hit("GetObject")
	w.Header().Set("ETag", `"`+o.ETag+`"`)
	w.Header().Set("Last-Modified", o.Modified.UTC().Format(http.TimeFormat))
	body := o.Body
	status := 200
	if rg := r.Header.Get("Range"); rg != "" && strings.HasPrefix(rg, "bytes=") {
		lo, hi, _ := strings.Cut(strings.TrimPrefix(rg, "bytes="), "-")
		l, _ := strconv.Atoi(lo)
		h, _ := strconv.Atoi(hi)
		if len(body) == 0 {
			xmlError(w, 416, "InvalidRange", "The requested range is not satisfiable")
			return
		}
		if h >= len(body) {
			h = len(body) - 1
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", l, h, len(body)))
		body, status = body[l:h+1], 206
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// testSession opens a session on the fake with static credentials. Credentials
// are built at run time so that no key-shaped literal sits in the repository.
func testSession(t *testing.T, endpoint string, extra map[string]string, budget connector.Budget) *session {
	t.Helper()
	retryBase = time.Millisecond
	t.Cleanup(func() { retryBase = 500 * time.Millisecond })
	settings := map[string]string{"endpoint": endpoint, "flavor": "other", "credential_mode": ModeStatic, "access_key_id": "AK" + strings.Repeat("X", 6)}
	for k, v := range extra {
		settings[k] = v
	}
	cfg := connector.Config{
		SourceID: "src_test", Settings: settings, Budget: budget, ReadFile: connectortest.ReadFile,
		Secrets: func(_ context.Context, key string) (string, error) {
			if key == "secret_access_key" {
				return "sk-" + strings.Repeat("y", 8), nil
			}
			return "", fmt.Errorf("no secret %s", key)
		},
	}
	// The network policy is exactly what the connector says it needs.
	rules, err := New().Endpoints(cfg)
	if err != nil {
		t.Fatalf("endpoints: %v", err)
	}
	cfg.Net = netx.NewPolicy(rules...)
	sess, err := New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess.(*session)
}

// collect runs a full discovery and returns the objects in emission order.
func collect(t *testing.T, s *session, scope connector.Scope) ([]connector.Object, []string) {
	t.Helper()
	var objs []connector.Object
	var cursors []string
	err := s.Discover(context.Background(), scope, "", func(o connector.Object) error { objs = append(objs, o); return nil },
		func(c string) error { cursors = append(cursors, c); return nil })
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	return objs, cursors
}
