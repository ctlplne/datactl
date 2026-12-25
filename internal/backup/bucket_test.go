package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/testminio"
)

type depot struct {
	t      *testing.T
	s      *testminio.Server
	admin  *awss3.Client
	bucket string
}

func newDepot(t *testing.T, lock bool) *depot {
	t.Helper()
	d := &depot{t: t, s: testminio.Start(t), bucket: "backups-" + testminio.Hex(t, 4)}
	d.admin = d.s.Client(d.s.Access, d.s.Secret, "")
	if _, err := d.admin.CreateBucket(context.Background(), &awss3.CreateBucketInput{Bucket: &d.bucket, ObjectLockEnabledForBucket: aws.Bool(lock)}); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *depot) open(change func(*BucketOptions)) *Bucket {
	d.t.Helper()
	o := BucketOptions{Endpoint: d.s.Endpoint, Credentials: credentials.NewStaticCredentialsProvider(d.s.Access, d.s.Secret, ""), part: 5 << 20, pause: 5 * time.Millisecond}
	if change != nil {
		change(&o)
	}
	b, err := NewBucket("s3://"+d.bucket+"/site-a/datactl", o)
	if err != nil {
		d.t.Fatal(err)
	}
	return b
}

// left counts uploads that were begun and neither finished nor taken back. They
// cost money and no list of objects shows them.
func (d *depot) left() int {
	d.t.Helper()
	out, err := d.admin.ListMultipartUploads(context.Background(), &awss3.ListMultipartUploadsInput{Bucket: &d.bucket, Prefix: aws.String("site-a/datactl/")})
	if err != nil {
		d.t.Fatal(err)
	}
	return len(out.Uploads)
}

func content(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, 1))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.UintN(256))
	}
	return b
}

func backupName(i int) string {
	return fmt.Sprintf("datactl-0123456789-%s-abcdef%02d.dbk", time.Date(2026, 1, 1, 0, i, 0, 0, time.UTC).Format("20060102T150405Z"), i)
}

func put(t *testing.T, s Store, name string, data []byte) {
	t.Helper()
	w, err := s.Create(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Abort()
	for b := data; len(b) > 0; {
		n := min(len(b), 700_001)
		if _, err := w.Write(b[:n]); err != nil {
			t.Fatal(err)
		}
		b = b[n:]
	}
	if err := w.Commit(); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, s Store, name string) []byte {
	t.Helper()
	r, err := s.Open(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestABucketKeepsBackups(t *testing.T) {
	d := newDepot(t, false)
	b := d.open(nil)
	ctx := context.Background()
	if all, err := b.List(ctx); err != nil || len(all) != 0 {
		t.Fatalf("an empty bucket: %v %v", all, err)
	}
	big, small := content(1, 17<<20+3), content(2, 900)
	put(t, b, backupName(1), big)
	put(t, b, backupName(2), small)
	// Something else in the same place is neither shown nor deleted.
	for _, key := range []string{"site-a/datactl/notes.txt", "site-a/datactl/deeper/" + backupName(3), backupName(4)} {
		if _, err := d.admin.PutObject(ctx, &awss3.PutObjectInput{Bucket: &d.bucket, Key: aws.String(key), Body: strings.NewReader("x")}); err != nil {
			t.Fatal(err)
		}
	}
	all, err := b.List(ctx)
	if err != nil || len(all) != 2 || all[0].Name != backupName(2) || all[1].Bytes != int64(len(big)) {
		t.Fatalf("the list is %+v %v", all, err)
	}
	if !bytes.Equal(get(t, b, backupName(1)), big) || !bytes.Equal(get(t, b, backupName(2)), small) {
		t.Fatal("a backup came back changed")
	}
	if err := b.Delete(ctx, "notes.txt"); err == nil {
		t.Error("a foreign object was deleted")
	}
	if err := b.Delete(ctx, backupName(1)); err != nil {
		t.Fatal(err)
	}
	if all, _ = b.List(ctx); len(all) != 1 {
		t.Errorf("after deleting one of two: %+v", all)
	}
	if _, err := b.Open(ctx, backupName(1)); err == nil || !strings.Contains(err.Error(), "there is no") {
		t.Errorf("opening a deleted backup: %v", err)
	}
	if n := d.left(); n != 0 {
		t.Errorf("%d uploads were left behind", n)
	}
}

func TestABackupIsNeverReplacedOrShownHalfWay(t *testing.T) {
	d := newDepot(t, false)
	b := d.open(nil)
	ctx := context.Background()
	first, err := b.Create(ctx, backupName(1))
	if err != nil {
		t.Fatal(err)
	}
	second, err := b.Create(ctx, backupName(1))
	if err != nil {
		t.Fatal(err)
	}
	one, two := content(3, 6<<20), content(4, 6<<20)
	if _, err := first.Write(one); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Write(two); err != nil {
		t.Fatal(err)
	}
	if all, err := b.List(ctx); err != nil || len(all) != 0 {
		t.Fatalf("a backup is shown before it is complete: %v %v", all, err)
	}
	if err := first.Commit(); err != nil {
		t.Fatal(err)
	}
	second.Abort()
	if _, err := b.Create(ctx, backupName(1)); err == nil || !strings.Contains(err.Error(), "never replaced") {
		t.Fatalf("a later writer: %v", err)
	}
	if !bytes.Equal(get(t, b, backupName(1)), one) {
		t.Fatal("the first backup was replaced")
	}
	// Giving up leaves nothing, also when the caller's context has ended.
	stopped, cancel := context.WithCancel(ctx)
	w, err := b.Create(stopped, backupName(2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(two); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := w.Commit(); err == nil {
		t.Error("an upload was finished after its context had ended")
	}
	w.Abort()
	if n := d.left(); n != 0 {
		t.Errorf("%d uploads were left behind", n)
	}
}

// line is a proxy that breaks what passes through it.
type line struct {
	*httptest.Server
	cutAfter atomic.Int64 // bytes of a download after which the connection dies
	cuts     atomic.Int64
	refuse   func(r *http.Request) int // a status to answer with instead
	instead  func(w http.ResponseWriter, r *http.Request) bool
}

func newLine(t *testing.T, target string) *line {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	l := &line{refuse: func(*http.Request) int { return 0 }, instead: func(http.ResponseWriter, *http.Request) bool { return false }}
	// The host in a signed request is the proxy's, so MinIO has to see it.
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(u); r.Out.Host = r.In.Host }, ErrorLog: nil}
	l.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status := l.refuse(r); status != 0 {
			w.WriteHeader(status)
			return
		}
		if l.instead(w, r) {
			return
		}
		if n := l.cutAfter.Load(); n > 0 && r.Method == http.MethodGet && r.Header.Get("Range") != "" {
			w = &shortWriter{ResponseWriter: w, left: n, cut: func() { l.cuts.Add(1) }}
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(l.Close)
	return l
}

type shortWriter struct {
	http.ResponseWriter
	left int64
	cut  func()
}

func (s *shortWriter) Write(b []byte) (int, error) {
	if int64(len(b)) > s.left {
		_, _ = s.ResponseWriter.Write(b[:s.left])
		if f, ok := s.ResponseWriter.(http.Flusher); ok {
			f.Flush()
		}
		s.cut()
		panic(http.ErrAbortHandler)
	}
	s.left -= int64(len(b))
	return s.ResponseWriter.Write(b)
}

func TestABrokenDownloadGoesOnWhereItStopped(t *testing.T) {
	d := newDepot(t, false)
	data := content(5, 9<<20)
	put(t, d.open(nil), backupName(1), data)
	l := newLine(t, d.s.Endpoint)
	l.cutAfter.Store(1 << 20)
	b := d.open(func(o *BucketOptions) { o.Endpoint = l.URL })
	if got := get(t, b, backupName(1)); !bytes.Equal(got, data) {
		t.Fatalf("%d bytes came back, equal %v", len(got), bytes.Equal(got, data))
	}
	if l.cuts.Load() < 5 {
		t.Fatalf("the connection broke %d times: this test proves nothing", l.cuts.Load())
	}
	// The rest of another file is not the rest of this one.
	r, err := b.Open(context.Background(), backupName(1))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := io.CopyN(io.Discard, r, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := d.admin.PutObject(context.Background(), &awss3.PutObjectInput{Bucket: &d.bucket, Key: aws.String("site-a/datactl/" + backupName(1)), Body: bytes.NewReader(content(6, 9<<20))}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, r); err == nil {
		t.Error("two different files were read as one")
	}
	// A store that is gone ends the download with an error.
	l.refuse = func(*http.Request) int { return http.StatusServiceUnavailable }
	l.cutAfter.Store(1)
	if r, err := b.Open(context.Background(), backupName(1)); err == nil {
		if _, err := io.Copy(io.Discard, r); err == nil {
			t.Error("a store that answers nothing was read to the end")
		}
	}
}

func TestAnUploadSurvivesABusyStoreAndNotADeadOne(t *testing.T) {
	d := newDepot(t, false)
	l := newLine(t, d.s.Endpoint)
	var mu sync.Mutex
	tried := map[string]int{}
	l.refuse = func(r *http.Request) int {
		mu.Lock()
		defer mu.Unlock()
		if n := r.URL.Query().Get("partNumber"); n != "" {
			if tried[n]++; tried[n] < 3 {
				return http.StatusServiceUnavailable
			}
		}
		return 0
	}
	b := d.open(func(o *BucketOptions) { o.Endpoint = l.URL })
	data := content(7, 11<<20)
	put(t, b, backupName(1), data)
	if tried["1"] != 3 || !bytes.Equal(get(t, b, backupName(1)), data) {
		t.Fatalf("tries %v", tried)
	}
	l.refuse = func(r *http.Request) int {
		if r.URL.Query().Get("partNumber") == "2" {
			return http.StatusInternalServerError
		}
		return 0
	}
	w, err := b.Create(context.Background(), backupName(2))
	if err != nil {
		t.Fatal(err)
	}
	_, werr := w.Write(content(8, 11<<20))
	if err := errors.Join(werr, w.Commit()); err == nil {
		t.Fatal("a backup with a missing part was finished")
	}
	w.Abort()
	if all, err := b.List(context.Background()); err != nil || len(all) != 1 {
		t.Errorf("the list is %v %v", all, err)
	}
	if n := d.left(); n != 0 {
		t.Errorf("%d uploads were left behind", n)
	}
}

// TestALockedBackupCannotBeDeleted is about somebody who took over the host and
// its credentials.
func TestALockedBackupCannotBeDeleted(t *testing.T) {
	d := newDepot(t, true)
	ctx := context.Background()
	b := d.open(func(o *BucketOptions) { o.Lock, o.LockMode = time.Hour, "compliance" })
	data := content(9, 6<<20)
	put(t, b, backupName(1), data)
	key := aws.String("site-a/datactl/" + backupName(1))
	versions, err := d.admin.ListObjectVersions(ctx, &awss3.ListObjectVersionsInput{Bucket: &d.bucket, Prefix: key})
	if err != nil || len(versions.Versions) != 1 {
		t.Fatalf("%+v %v", versions, err)
	}
	if _, err := d.admin.DeleteObject(ctx, &awss3.DeleteObjectInput{Bucket: &d.bucket, Key: key, VersionId: versions.Versions[0].VersionId, BypassGovernanceRetention: aws.Bool(true)}); err == nil {
		t.Fatal("the administrator of the store deleted a locked backup")
	}
	if !bytes.Equal(get(t, b, backupName(1)), data) {
		t.Fatal("the backup is damaged")
	}
	plain := newDepot(t, false)
	if w, err := plain.open(func(o *BucketOptions) { o.Lock, o.LockMode = time.Hour, "compliance" }).Create(ctx, backupName(1)); err == nil {
		w.Abort()
		t.Fatal("a bucket that cannot lock took a backup that has to be locked")
	} else if !strings.Contains(err.Error(), "without object lock") {
		t.Errorf("the message does not say what is missing: %v", err)
	}
	if _, err := NewBucket("s3://b", BucketOptions{Lock: time.Hour, Credentials: credentials.NewStaticCredentialsProvider("a", "b", "")}); err == nil {
		t.Error("a lock without a mode was accepted")
	}
}

// TestCredentialsThatCanOnlyWrite: the host that writes backups needs no right
// to read or delete them.
func TestCredentialsThatCanOnlyWrite(t *testing.T) {
	d := newDepot(t, false)
	mc, err := exec.LookPath("mc")
	if err != nil {
		t.Fatalf("this test needs the MinIO client mc on PATH: %v", err)
	}
	home, secret := t.TempDir(), testminio.Hex(t, 16)
	run := func(stdin string, args ...string) {
		t.Helper()
		c := exec.Command(mc, append([]string{"--config-dir", home}, args...)...)
		c.Stdin = strings.NewReader(stdin)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("mc %s: %v %s", args[0], err, out)
		}
	}
	run("", "alias", "set", "lab", d.s.Endpoint, d.s.Access, d.s.Secret)
	run("", "admin", "user", "add", "lab", "writer", secret)
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:AbortMultipartUpload"],"Resource":["arn:aws:s3:::` + d.bucket + `/site-a/datactl/*"]}]}`
	run(policy, "admin", "policy", "create", "lab", "write-only", "/dev/stdin")
	run("", "admin", "policy", "attach", "lab", "write-only", "--user", "writer")
	writer := d.open(func(o *BucketOptions) { o.Credentials = credentials.NewStaticCredentialsProvider("writer", secret, "") })
	data := content(10, 6<<20)
	put(t, writer, backupName(1), data)
	if !bytes.Equal(get(t, d.open(nil), backupName(1)), data) {
		t.Fatal("the backup is not what was written")
	}
	for what, err := range map[string]error{
		"list":   func() error { _, err := writer.List(context.Background()); return err }(),
		"open":   func() error { _, err := writer.Open(context.Background(), backupName(1)); return err }(),
		"delete": writer.Delete(context.Background(), backupName(1)),
	} {
		if err == nil || !strings.Contains(err.Error(), "may not do this") {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// TestTheStoreIsAskedNotToReplaceAnything: MinIO ignores the condition at the
// end of an upload, AWS and others enforce it. What matters here is that it is
// sent, that a refusal is final, and that only a store that does not know it at
// all is asked without it.
func TestTheStoreIsAskedNotToReplaceAnything(t *testing.T) {
	d := newDepot(t, false)
	l := newLine(t, d.s.Endpoint)
	var asked []string
	answer := ""
	l.instead = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPost || !r.URL.Query().Has("uploadId") {
			return false
		}
		asked = append(asked, r.Header.Get("If-None-Match"))
		if answer == "" || r.Header.Get("If-None-Match") == "" {
			return false
		}
		status := map[string]int{"PreconditionFailed": http.StatusPreconditionFailed, "NotImplemented": http.StatusNotImplemented}[answer]
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "<Error><Code>%s</Code><Message>no</Message></Error>", answer)
		return true
	}
	b := d.open(func(o *BucketOptions) { o.Endpoint = l.URL })
	put(t, b, backupName(1), []byte("one"))
	if !slices.Equal(asked, []string{"*"}) {
		t.Errorf("the store was asked with %q", asked)
	}
	asked, answer = nil, "PreconditionFailed"
	w, err := b.Create(context.Background(), backupName(2))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Commit(); err == nil || !strings.Contains(err.Error(), "never replaced") || !slices.Equal(asked, []string{"*"}) {
		t.Errorf("a refusal was not final: %v, asked with %q", err, asked)
	}
	w.Abort()
	asked, answer = nil, "NotImplemented"
	put(t, b, backupName(3), []byte("three"))
	if !slices.Contains(asked, "") || string(get(t, b, backupName(3))) != "three" {
		t.Errorf("an older store was asked with %q", asked)
	}
}

func TestABucketThatCannotBeUsedSaysWhy(t *testing.T) {
	d := newDepot(t, false)
	secret := testminio.Hex(t, 16)
	var mu sync.Mutex
	var reached []string
	for _, tc := range []struct {
		name, place, want string
		change            func(*BucketOptions)
	}{
		{"no such bucket", "s3://nowhere-" + testminio.Hex(t, 4), "no such bucket", nil},
		{"unknown key", "s3://" + d.bucket, "does not accept the credentials", func(o *BucketOptions) {
			o.Credentials = credentials.NewStaticCredentialsProvider("nobody", secret, "")
		}},
		{"wrong secret", "s3://" + d.bucket, "does not accept the credentials", func(o *BucketOptions) {
			o.Credentials = credentials.NewStaticCredentialsProvider(d.s.Access, secret, "")
		}},
		{"nobody there", "s3://" + d.bucket, "refused", func(o *BucketOptions) { o.Endpoint = "http://" + closedPort(t) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := BucketOptions{Endpoint: d.s.Endpoint, Credentials: credentials.NewStaticCredentialsProvider(d.s.Access, d.s.Secret, ""), pause: time.Millisecond,
				Observe: func(a netx.Attempt) { mu.Lock(); reached = append(reached, a.Address); mu.Unlock() }}
			if tc.change != nil {
				tc.change(&o)
			}
			b, err := NewBucket(tc.place, o)
			if err != nil {
				t.Fatal(err)
			}
			_, err = b.List(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
			if err != nil && (strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), d.s.Secret)) {
				t.Error("the message shows a secret")
			}
		})
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reached) == 0 || slices.ContainsFunc(reached, func(h string) bool { return !strings.HasPrefix(h, "127.0.0.1:") }) {
		t.Errorf("connections to %v", reached)
	}
	for _, bad := range []string{"s3://", "s3:///x", "s3://a b", "s3://b/x?versionId=1", "/var/backups"} {
		if _, err := NewBucket(bad, BucketOptions{Credentials: credentials.NewStaticCredentialsProvider("a", "b", "")}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	for _, bad := range []string{"store.example.com", "ftp://store", "https://user:pw@store.example.com", "https://store.example.com/path"} {
		if _, err := NewBucket("s3://b", BucketOptions{Endpoint: bad, Credentials: credentials.NewStaticCredentialsProvider("a", "b", "")}); err == nil {
			t.Errorf("the endpoint %q was accepted", bad)
		}
	}
}

func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// A store that answers with a redirect does not get the credentials sent on.
func TestCredentialsStayAtTheConfiguredStore(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the redirect was followed") }))
	defer other.Close()
	liar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer liar.Close()
	b, err := NewBucket("s3://b", BucketOptions{Endpoint: liar.URL, Credentials: credentials.NewStaticCredentialsProvider("a", "b", ""), pause: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.List(context.Background()); err == nil {
		t.Error("a redirect was taken for a list")
	}
}
