package azureblob

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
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

// testAccountKey opens nothing. It is put together here so that no file of the
// repository holds text that looks like a key.
var testAccountKey = base64.StdEncoding.EncodeToString([]byte("key-for-tests"))

// fakeBlob is one blob of the fake service.
type fblob struct {
	name     string
	data     []byte
	etag     string
	tier     string
	cpk      string
	folder   bool
	deleted  bool
	version  string
	current  *bool
	snapshot string
	meta     map[string]string
	size     int64 // when data is nil
}

// fakeAzure speaks enough of the Blob, Data Lake, token and Resource Manager
// protocols, written from the public REST documentation, to exercise the
// connector. Behaviour is injected through hook.
type fakeAzure struct {
	t   *testing.T
	srv *httptest.Server

	mu         sync.Mutex
	containers map[string][]fblob
	public     map[string]string // container -> blob or container
	policies   map[string][][3]string
	hns        bool
	token      string
	calls      map[string]int
	hook       func(w http.ResponseWriter, r *http.Request) bool
	tokenReqs  []url.Values
	dfs        map[string]map[string]string // container/path -> headers
	dfsOrder   map[string][]string
	arm        map[string]any // path suffix -> document
	pageMax    int
}

func newFake(t *testing.T) *fakeAzure {
	f := &fakeAzure{t: t, containers: map[string][]fblob{}, public: map[string]string{}, policies: map[string][][3]string{}, calls: map[string]int{}, token: "tok-1",
		dfs: map[string]map[string]string{}, dfsOrder: map[string][]string{}, arm: map[string]any{}, pageMax: 5000}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAzure) setHook(h func(w http.ResponseWriter, r *http.Request) bool) {
	f.mu.Lock()
	f.hook = h
	f.mu.Unlock()
}

func (f *fakeAzure) count(op string) int { f.mu.Lock(); defer f.mu.Unlock(); return f.calls[op] }
func (f *fakeAzure) hit(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[op]++
	return f.calls[op]
}

func (f *fakeAzure) put(container string, blobs ...fblob) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.containers[container] = append(f.containers[container], blobs...)
	sort.SliceStable(f.containers[container], func(i, j int) bool { return f.containers[container][i].name < f.containers[container][j].name })
}

func xmlErr(w http.ResponseWriter, status int, code string) {
	w.Header().Set("x-ms-error-code", code)
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><Error><Code>%s</Code><Message>text that must never be repeated</Message></Error>`, code)
}

func (f *fakeAzure) authed(w http.ResponseWriter, r *http.Request) bool {
	a := r.Header.Get("Authorization")
	q := r.URL.Query()
	switch {
	case strings.HasPrefix(a, "Bearer "):
		f.mu.Lock()
		ok := a == "Bearer "+f.token
		f.mu.Unlock()
		if ok {
			return true
		}
	case strings.HasPrefix(a, "SharedKey "), q.Get("sig") != "":
		return true
	}
	xmlErr(w, 401, "AuthenticationFailed")
	return false
}

func (f *fakeAzure) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	hook := f.hook
	f.mu.Unlock()
	if hook != nil && hook(w, r) {
		return
	}
	p := strings.Trim(r.URL.Path, "/")
	switch {
	case strings.HasPrefix(p, "tenant/oauth2/v2.0/token"), strings.HasSuffix(p, "/oauth2/v2.0/token"):
		f.serveToken(w, r)
		return
	case strings.HasPrefix(p, "metadata/identity/oauth2/token"):
		f.hit("imds")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": f.token, "expires_in": "3600"})
		return
	case strings.HasPrefix(p, "subscriptions/"), strings.HasPrefix(p, "providers/"):
		f.serveARM(w, r, p)
		return
	case strings.HasPrefix(p, "dfs/"):
		f.serveDFS(w, r, strings.TrimPrefix(p, "dfs/"))
		return
	}
	if !f.authed(w, r) {
		return
	}
	q := r.URL.Query()
	parts := strings.SplitN(p, "/", 2)
	switch {
	case p == "" && q.Get("comp") == "list":
		f.hit("ListContainers")
		f.listContainers(w)
	case p == "" && q.Get("restype") == "account":
		f.hit("AccountInfo")
		w.Header().Set("x-ms-sku-name", "Standard_LRS")
		w.Header().Set("x-ms-account-kind", "StorageV2")
		w.Header().Set("x-ms-is-hns-enabled", strconv.FormatBool(f.hns))
		w.WriteHeader(http.StatusOK)
	case p == "" && q.Get("restype") == "service":
		f.hit("ServiceProps")
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, `<?xml version="1.0"?><StorageServiceProperties><DeleteRetentionPolicy><Enabled>true</Enabled><Days>7</Days></DeleteRetentionPolicy></StorageServiceProperties>`)
	case len(parts) == 1 && q.Get("comp") == "list":
		f.hit("ListBlobs")
		f.listBlobs(w, parts[0], q)
	case len(parts) == 1 && q.Get("comp") == "acl":
		f.hit("GetContainerACL")
		f.getACL(w, parts[0])
	case len(parts) == 1 && q.Get("restype") == "container":
		f.hit("ContainerProps")
		if _, ok := f.containers[parts[0]]; !ok {
			xmlErr(w, 404, "ContainerNotFound")
			return
		}
		if a := f.public[parts[0]]; a != "" {
			w.Header().Set("x-ms-blob-public-access", a)
		}
		w.Header().Set("x-ms-has-immutability-policy", "false")
		w.WriteHeader(http.StatusOK)
	case len(parts) == 2:
		f.hit("GetBlob")
		f.getBlob(w, r, parts[0], parts[1])
	default:
		xmlErr(w, 400, "InvalidUri")
	}
}

func (f *fakeAzure) serveToken(w http.ResponseWriter, r *http.Request) {
	f.hit("token")
	_ = r.ParseForm()
	f.mu.Lock()
	f.tokenReqs = append(f.tokenReqs, r.PostForm)
	tok := f.token
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "expires_in": 3600, "token_type": "Bearer"})
}

func (f *fakeAzure) listContainers(w http.ResponseWriter) {
	f.mu.Lock()
	var names []string
	for n := range f.containers {
		names = append(names, n)
	}
	f.mu.Unlock()
	sort.Strings(names)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><EnumerationResults><Containers>`)
	for _, n := range names {
		fmt.Fprintf(&b, `<Container><Name>%s</Name><Properties><Last-Modified>Mon, 01 Jan 2024 10:00:00 GMT</Last-Modified><LeaseState>available</LeaseState><PublicAccess>%s</PublicAccess><HasImmutabilityPolicy>false</HasImmutabilityPolicy><HasLegalHold>false</HasLegalHold></Properties></Container>`, n, f.public[n])
	}
	b.WriteString(`</Containers><NextMarker/></EnumerationResults>`)
	w.Header().Set("Content-Type", "application/xml")
	_, _ = io.WriteString(w, b.String())
}

func (f *fakeAzure) listBlobs(w http.ResponseWriter, c string, q url.Values) {
	f.mu.Lock()
	blobs, ok := f.containers[c]
	pageMax := f.pageMax
	f.mu.Unlock()
	if !ok {
		xmlErr(w, 404, "ContainerNotFound")
		return
	}
	max, _ := strconv.Atoi(q.Get("maxresults"))
	if max <= 0 || max > pageMax {
		max = pageMax
	}
	start := 0
	if m := q.Get("marker"); m != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(m, "m"))
		if err != nil {
			xmlErr(w, 400, "InvalidQueryParameterValue")
			return
		}
		start = n
	}
	inc := q.Get("include")
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><EnumerationResults><Blobs>`)
	next := ""
	n := 0
	for i := start; i < len(blobs); i++ {
		bl := blobs[i]
		if pre := q.Get("prefix"); pre != "" && !strings.HasPrefix(bl.name, pre) {
			continue
		}
		if bl.deleted && !strings.Contains(inc, "deleted") {
			continue
		}
		if (bl.version != "" || bl.snapshot != "") && !strings.Contains(inc, "versions") && !strings.Contains(inc, "snapshots") {
			continue
		}
		if n == max {
			next = "m" + strconv.Itoa(i)
			break
		}
		n++
		size := int64(len(bl.data))
		if bl.data == nil {
			size = bl.size
		}
		b.WriteString("<Blob><Name>" + xmlEscape(bl.name) + "</Name>")
		if bl.snapshot != "" {
			b.WriteString("<Snapshot>" + bl.snapshot + "</Snapshot>")
		}
		if bl.version != "" {
			b.WriteString("<VersionId>" + bl.version + "</VersionId>")
			if bl.current != nil {
				fmt.Fprintf(&b, "<IsCurrentVersion>%t</IsCurrentVersion>", *bl.current)
			}
		}
		if bl.deleted {
			b.WriteString("<Deleted>true</Deleted>")
		}
		fmt.Fprintf(&b, `<Properties><Creation-Time>Mon, 01 Jan 2024 10:00:00 GMT</Creation-Time><Last-Modified>Tue, 02 Jan 2024 10:00:00 GMT</Last-Modified><Etag>%s</Etag><Content-Length>%d</Content-Length><Content-Type>text/plain</Content-Type><BlobType>BlockBlob</BlobType>`, bl.etag, size)
		if bl.tier != "" {
			b.WriteString("<AccessTier>" + bl.tier + "</AccessTier>")
		}
		if bl.cpk != "" {
			b.WriteString("<CustomerProvidedKeySha256>" + bl.cpk + "</CustomerProvidedKeySha256>")
		} else {
			b.WriteString("<ServerEncrypted>true</ServerEncrypted>")
		}
		b.WriteString("</Properties><Metadata>")
		if bl.folder {
			b.WriteString("<hdi_isfolder>true</hdi_isfolder>")
		}
		for k, v := range bl.meta {
			b.WriteString("<" + k + ">" + xmlEscape(v) + "</" + k + ">")
		}
		b.WriteString("</Metadata></Blob>")
	}
	fmt.Fprintf(&b, `</Blobs><NextMarker>%s</NextMarker></EnumerationResults>`, next)
	w.Header().Set("Content-Type", "application/xml")
	_, _ = io.WriteString(w, b.String())
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xmlEscapeTo(&b, s)
	return b.String()
}

func xmlEscapeTo(b *bytes.Buffer, s string) error {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	_, err := b.WriteString(r.Replace(s))
	return err
}

func (f *fakeAzure) getACL(w http.ResponseWriter, c string) {
	f.mu.Lock()
	_, ok := f.containers[c]
	pol := f.policies[c]
	f.mu.Unlock()
	if !ok {
		xmlErr(w, 404, "ContainerNotFound")
		return
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><SignedIdentifiers>`)
	for _, p := range pol {
		fmt.Fprintf(&b, `<SignedIdentifier><Id>%s</Id><AccessPolicy><Start>2024-01-01T00:00:00Z</Start><Expiry>%s</Expiry><Permission>%s</Permission></AccessPolicy></SignedIdentifier>`, p[0], p[1], p[2])
	}
	b.WriteString(`</SignedIdentifiers>`)
	w.Header().Set("Content-Type", "application/xml")
	_, _ = io.WriteString(w, b.String())
}

func (f *fakeAzure) find(c, name, version, snapshot string) (fblob, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range f.containers[c] {
		if b.name != name || b.deleted {
			continue
		}
		switch {
		case version != "" && b.version == version, snapshot != "" && b.snapshot == snapshot:
			return b, true
		case version == "" && snapshot == "" && b.snapshot == "" && (b.version == "" || b.current != nil && *b.current):
			return b, true
		}
	}
	return fblob{}, false
}

func (f *fakeAzure) getBlob(w http.ResponseWriter, r *http.Request, c, name string) {
	name, _ = url.PathUnescape(name)
	q := r.URL.Query()
	b, ok := f.find(c, name, q.Get("versionid"), q.Get("snapshot"))
	if !ok {
		if _, has := f.containers[c]; !has {
			xmlErr(w, 404, "ContainerNotFound")
			return
		}
		xmlErr(w, 404, "BlobNotFound")
		return
	}
	if b.tier == "Archive" {
		xmlErr(w, 409, "BlobArchived")
		return
	}
	if b.cpk != "" {
		xmlErr(w, 409, "BlobUsesCustomerSpecifiedEncryption")
		return
	}
	if m := r.Header.Get("If-Match"); m != "" && m != `"`+b.etag+`"` {
		xmlErr(w, 412, "ConditionNotMet")
		return
	}
	data := b.data
	status := 200
	if rg := r.Header.Get("Range"); rg != "" {
		var from, to int
		if _, err := fmt.Sscanf(rg, "bytes=%d-%d", &from, &to); err == nil {
			if from >= len(data) {
				xmlErr(w, 416, "InvalidRange")
				return
			}
			end := min(to+1, len(data))
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, end-1, len(data)))
			data, status = data[from:end], 206
		}
	}
	w.Header().Set("ETag", `"`+b.etag+`"`)
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// serveDFS answers List Paths and Get Access Control for hierarchical accounts.
func (f *fakeAzure) serveDFS(w http.ResponseWriter, r *http.Request, p string) {
	f.hit("dfs " + r.Method)
	if !f.authed(w, r) {
		return
	}
	parts := strings.SplitN(p, "/", 2)
	c := parts[0]
	if r.Method == http.MethodGet {
		f.mu.Lock()
		order := f.dfsOrder[c]
		f.mu.Unlock()
		type path struct {
			Name        string `json:"name"`
			IsDirectory string `json:"isDirectory,omitempty"`
		}
		var out struct {
			Paths []path `json:"paths"`
		}
		for _, n := range order {
			h := f.dfs[c+"/"+n]
			out.Paths = append(out.Paths, path{Name: n, IsDirectory: h["dir"]})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	name := ""
	if len(parts) == 2 {
		name = strings.Trim(parts[1], "/")
	}
	f.mu.Lock()
	h, ok := f.dfs[c+"/"+name]
	f.mu.Unlock()
	if !ok {
		xmlErr(w, 404, "PathNotFound")
		return
	}
	if h["deny"] != "" {
		xmlErr(w, 403, "AuthorizationPermissionMismatch")
		return
	}
	w.Header().Set("x-ms-owner", h["owner"])
	w.Header().Set("x-ms-group", h["group"])
	w.Header().Set("x-ms-permissions", h["perms"])
	w.Header().Set("x-ms-acl", h["acl"])
	w.WriteHeader(http.StatusOK)
}

func (f *fakeAzure) serveARM(w http.ResponseWriter, r *http.Request, p string) {
	f.hit("arm")
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":{"code":"InvalidAuthenticationToken"}}`)
		return
	}
	f.mu.Lock()
	var doc any
	var found bool
	for suffix, d := range f.arm {
		if strings.HasSuffix("/"+p, suffix) {
			doc, found = d, true
		}
	}
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if !found {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":{"code":"ResourceNotFound"}}`)
		return
	}
	if code, ok := doc.(int); ok {
		w.WriteHeader(code)
		_, _ = io.WriteString(w, `{"error":{"code":"AuthorizationFailed"}}`)
		return
	}
	_ = json.NewEncoder(w).Encode(doc)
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

// standInForAzure lets the fake receive what the product only gives to hosts of
// Azure: a token of the machine's own identity.
func standInForAzure(t *testing.T, f *fakeAzure) {
	t.Helper()
	u, _ := url.Parse(f.srv.URL)
	was := imdsURL
	imdsURL, testProviders[u.Host] = f.srv.URL, true
	t.Cleanup(func() { imdsURL = was; delete(testProviders, u.Host) })
}

// newTestSession opens a session against the fake. The endpoint, DFS, token,
// metadata and management hosts are all the fake, so that one netx rule set
// covers them and every request is subject to it.
func newTestSession(t *testing.T, f *fakeAzure, set map[string]string, sec map[string]string) (*session, *testSecrets) {
	t.Helper()
	u, _ := url.Parse(f.srv.URL)
	settings := map[string]string{"account": "acct1", "endpoint": f.srv.URL, "allow_plaintext_endpoint": "true", "credential_mode": ModeSPSecret, "tenant_id": "tenant",
		"client_id": "client1", "authority_host": f.srv.URL, "page_size": "1000"}
	for k, v := range set {
		if v == "-" {
			delete(settings, k)
			continue
		}
		settings[k] = v
	}
	ts := &testSecrets{vals: map[string]string{"client_secret": "unit-secret"}, reads: map[string]int{}}
	for k, v := range sec {
		ts.vals[k] = v
	}
	standInForAzure(t, f)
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

func simpleBlobs(n int) []fblob {
	out := make([]fblob, n)
	for i := range out {
		out[i] = fblob{name: fmt.Sprintf("dir/%04d.txt", i), etag: fmt.Sprintf("0x8DC%08X", i), data: []byte(fmt.Sprintf("body %d", i))}
	}
	return out
}
