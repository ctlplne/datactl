package load

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ctlplne/datactl/lab/dataset/synth"
	"github.com/ctlplne/datactl/lab/services/estate"
)

const bucket = "company-files"

// The accounts of the object store: people in groups, each of which reads some
// top folders, and the account that scans, which is refused the sealed folder.
const mostStoreUsers = 120

// storeUsers is smaller for a small set, because every account takes a run of
// mc.
func storeUsers(objects int) int { return min(max(objects/25, 16), mostStoreUsers) }

var storeGroups = func() map[string][]string {
	g := map[string][]string{"everything": {""}}
	for _, d := range departments[:len(departments)-1] {
		g["team-"+d] = []string{d + "/"}
	}
	g["managers"] = []string{"finance/", "hr/", "sales/"}
	return g
}()

func storeUser(i int) string { return fmt.Sprintf("u-person-%03d", i) }

// groupsOf puts every user into the team of one department, a few also into the
// managers, and the first two into the group that reads everything.
func groupsOf(i int) []string {
	out := []string{"team-" + departments[i%(len(departments)-1)]}
	if i%11 == 3 {
		out = append(out, "managers")
	}
	if i < 2 {
		out = append(out, "everything")
	}
	return out
}

// StoreReaders are those of the first n users that may read the object with
// this key.
func StoreReaders(key string, n int) []string {
	var out []string
	for i := range n {
		for _, g := range groupsOf(i) {
			if readable(storeGroups[g], key) {
				out = append(out, storeUser(i))
				break
			}
		}
	}
	return out
}

func readable(prefixes []string, key string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

func statement(effect string, actions []string, resources ...string) map[string]any {
	return map[string]any{"Effect": effect, "Action": actions, "Resource": resources}
}

type scanAccount struct{ key, secret string }

// prepareStore creates the bucket and the accounts.
func prepareStore(ctx context.Context, s *estate.ObjectStore, dir string, seed uint64, users int) (scanAccount, error) {
	r := synth.New(seed, "load/store")
	scan := scanAccount{"datactl-scan", r.Chars(32, synth.Base62)}
	if err := s.MakeBucket(ctx, bucket); err != nil {
		return scan, err
	}
	policy := func(name string, statements ...map[string]any) error {
		b, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": statements})
		if err != nil {
			return err
		}
		file := filepath.Join(dir, name+".json")
		if err := os.WriteFile(file, b, 0o600); err != nil {
			return err
		}
		return s.Admin(ctx, "admin", "policy", "create", "lab", name, file)
	}
	all := "arn:aws:s3:::" + bucket
	if err := policy("scan",
		statement("Allow", []string{"s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketVersioning", "s3:GetBucketPolicy", "s3:GetLifecycleConfiguration",
			"s3:GetEncryptionConfiguration", "s3:GetBucketObjectLockConfiguration", "s3:GetBucketLocation"}, all),
		statement("Allow", []string{"s3:GetObject", "s3:GetObjectVersion"}, all+"/*"),
		statement("Deny", []string{"s3:GetObject", "s3:GetObjectVersion"}, all+"/"+sealed+"/*")); err != nil {
		return scan, err
	}
	if err := s.Admin(ctx, "admin", "user", "add", "lab", scan.key, scan.secret); err != nil {
		return scan, err
	}
	if err := s.Admin(ctx, "admin", "policy", "attach", "lab", "scan", "--user", scan.key); err != nil {
		return scan, err
	}
	// Each account takes a run of mc, so several are made at once.
	members := map[string][]string{}
	var wg sync.WaitGroup
	errs := make([]error, users)
	free := make(chan struct{}, 6)
	for i := range users {
		secret := r.Chars(32, synth.Base62)
		free <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-free }()
			errs[i] = s.Admin(ctx, "admin", "user", "add", "lab", storeUser(i), secret)
		}()
		for _, g := range groupsOf(i) {
			members[g] = append(members[g], storeUser(i))
		}
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return scan, err
	}
	for name, prefixes := range storeGroups {
		var objects []string
		for _, p := range prefixes {
			objects = append(objects, all+"/"+p+"*")
		}
		if err := policy("read-"+name, statement("Allow", []string{"s3:GetObject"}, objects...)); err != nil {
			return scan, err
		}
		if err := s.Admin(ctx, append([]string{"admin", "group", "add", "lab", name}, members[name]...)...); err != nil {
			return scan, err
		}
		if err := s.Admin(ctx, "admin", "policy", "attach", "lab", "read-"+name, "--group", name); err != nil {
			return scan, err
		}
	}
	return scan, nil
}

type upload struct {
	key, contentType string
	body             []byte
}

// uploader writes objects with several requests at once. It holds at most a few
// objects, so memory does not grow with the set.
type uploader struct {
	ctx  context.Context
	in   chan upload
	wg   sync.WaitGroup
	mu   sync.Mutex
	errs []error
}

func newUploader(ctx context.Context, s *estate.ObjectStore) *uploader {
	u := &uploader{ctx: ctx, in: make(chan upload, 8)}
	for range 8 {
		u.wg.Add(1)
		go func() {
			defer u.wg.Done()
			for x := range u.in {
				if err := s.Put(ctx, bucket, x.key, x.contentType, x.body); err != nil {
					u.mu.Lock()
					u.errs = append(u.errs, err)
					u.mu.Unlock()
				}
			}
		}()
	}
	return u
}

func (u *uploader) put(o Object, body []byte, contentType string) error {
	u.mu.Lock()
	failed := len(u.errs) > 0
	u.mu.Unlock()
	if failed {
		return u.close()
	}
	select {
	case u.in <- upload{o.Key, contentType, body}:
		return nil
	case <-u.ctx.Done():
		return u.ctx.Err()
	}
}

func (u *uploader) close() error {
	if u.in != nil {
		close(u.in)
		u.in = nil
		u.wg.Wait()
	}
	return errors.Join(u.errs[:min(3, len(u.errs))]...)
}

// meter stands between datactl and the object store and counts what the store
// serves. It passes the host name on, because the signature covers it.
type meter struct {
	URL    string
	server *http.Server

	mu     sync.Mutex
	counts Served
	active atomic.Int64
}

// Served is what the source was asked and what it gave out.
type Served struct {
	Requests     map[string]int64 `json:"requests"` // by operation
	ContentBytes int64            `json:"content_bytes"`
	OtherBytes   int64            `json:"other_bytes"` // listings, permissions and errors
	PeakRequests int64            `json:"peak_concurrent_requests"`
}

func (a Served) minus(b Served) Served {
	out := Served{Requests: map[string]int64{}, ContentBytes: a.ContentBytes - b.ContentBytes, OtherBytes: a.OtherBytes - b.OtherBytes, PeakRequests: a.PeakRequests}
	for k, v := range a.Requests {
		if d := v - b.Requests[k]; d > 0 {
			out.Requests[k] = d
		}
	}
	return out
}

func (a Served) total() (n int64) {
	for _, v := range a.Requests {
		n += v
	}
	return n
}

func operation(r *http.Request) string {
	q := r.URL.Query()
	_, object, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	switch {
	case strings.HasPrefix(r.URL.Path, "/minio/admin/"):
		return "admin"
	case r.Method == http.MethodHead:
		return "head"
	case r.Method == http.MethodGet && object != "" && !q.Has("list-type"):
		return "get_object"
	case r.Method == http.MethodGet && (q.Has("list-type") || q.Has("versions")):
		return "list_objects"
	case r.Method == http.MethodGet:
		return "read_settings"
	}
	return "write"
}

type countedBody struct {
	io.ReadCloser
	add func(int64)
}

func (c countedBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.add(int64(n))
	return n, err
}

func startMeter(target string) (*meter, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	m := &meter{URL: "http://" + l.Addr().String(), counts: Served{Requests: map[string]int64{}}}
	tr := &http.Transport{MaxIdleConnsPerHost: 64, DisableCompression: true}
	p := &httputil.ReverseProxy{Transport: tr, FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = pr.In.Host
		},
		ModifyResponse: func(res *http.Response) error {
			content := operation(res.Request) == "get_object" && res.StatusCode < 300
			res.Body = countedBody{res.Body, func(n int64) {
				m.mu.Lock()
				defer m.mu.Unlock()
				if content {
					m.counts.ContentBytes += n
				} else {
					m.counts.OtherBytes += n
				}
			}}
			return nil
		}}
	m.server = &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := m.active.Add(1)
		defer m.active.Add(-1)
		m.mu.Lock()
		m.counts.Requests[operation(r)]++
		m.counts.PeakRequests = max(m.counts.PeakRequests, n)
		m.mu.Unlock()
		p.ServeHTTP(w, r)
	})}
	go func() { _ = m.server.Serve(l) }()
	return m, nil
}

func (m *meter) read() Served {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.counts
	out.Requests = map[string]int64{}
	for k, v := range m.counts.Requests {
		out.Requests[k] = v
	}
	return out
}

func (m *meter) close() {
	if err := m.server.Close(); err != nil {
		fmt.Fprintln(os.Stderr, "closing the meter:", err)
	}
}
