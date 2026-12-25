package s3

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

type minioServer struct {
	endpoint, access, secret string
}

func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// startMinIO runs the minio binary from PATH with its data in a temporary
// directory, on loopback and random ports. Only this process is stopped.
// DATACTL_TEST_S3_ENDPOINT (with _ACCESS_KEY and _SECRET_KEY) selects an
// existing S3-compatible server instead.
func startMinIO(t *testing.T) *minioServer {
	t.Helper()
	if ep := os.Getenv("DATACTL_TEST_S3_ENDPOINT"); ep != "" {
		ms := &minioServer{endpoint: ep, access: os.Getenv("DATACTL_TEST_S3_ACCESS_KEY"), secret: os.Getenv("DATACTL_TEST_S3_SECRET_KEY")}
		if ms.access == "" || ms.secret == "" {
			t.Fatal("DATACTL_TEST_S3_ENDPOINT needs DATACTL_TEST_S3_ACCESS_KEY and DATACTL_TEST_S3_SECRET_KEY")
		}
		return ms
	}
	bin, err := exec.LookPath("minio")
	if err != nil {
		t.Fatalf("the S3 integration tests need the minio binary on PATH (brew install minio) or DATACTL_TEST_S3_ENDPOINT set to a server they may create buckets on: %v", err)
	}
	ms := &minioServer{access: "root" + randHex(t, 4), secret: randHex(t, 16)}
	var lastErr error
	for range 3 {
		api, console := freeAddr(t), freeAddr(t)
		var out bytes.Buffer
		cmd := exec.Command(bin, "server", t.TempDir(), "--address", api, "--console-address", console, "--quiet")
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "MINIO_ROOT_USER=" + ms.access, "MINIO_ROOT_PASSWORD=" + ms.secret, "MINIO_UPDATE=off"}
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatalf("start minio: %v", err)
		}
		exited := make(chan struct{})
		go func() { _ = cmd.Wait(); close(exited) }()
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			<-exited
		})
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-exited:
				lastErr = fmt.Errorf("minio exited: %s", strings.TrimSpace(out.String()))
			default:
			}
			if lastErr != nil {
				break
			}
			resp, err := http.Get("http://" + api + "/minio/health/ready")
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					ms.endpoint = "http://" + api
					return ms
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		_ = cmd.Process.Kill()
		<-exited
		if lastErr == nil {
			lastErr = errors.New("minio did not become ready in 60s: " + strings.TrimSpace(out.String()))
		}
		if !strings.Contains(lastErr.Error(), "address already in use") {
			break
		}
		lastErr = nil
	}
	t.Fatalf("minio did not start: %v", lastErr)
	return nil
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func (ms *minioServer) client(access, secret, token string) *awss3.Client {
	return awss3.New(awss3.Options{Region: "us-east-1", BaseEndpoint: aws.String(ms.endpoint), UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider(access, secret, token), RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired})
}

func (ms *minioServer) session(t *testing.T, access, secret, token string, extra map[string]string) *session {
	t.Helper()
	settings := map[string]string{"endpoint": ms.endpoint, "flavor": "minio", "credential_mode": ModeStatic, "access_key_id": access}
	for k, v := range extra {
		settings[k] = v
	}
	cfg := connector.Config{SourceID: "src_minio", Settings: settings, Secrets: func(_ context.Context, key string) (string, error) {
		switch key {
		case "secret_access_key", "admin_secret_key":
			return secret, nil
		case "session_token":
			if token != "" {
				return token, nil
			}
		}
		return "", fmt.Errorf("no secret %s", key)
	}}
	rules, err := New().Endpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Net = netx.NewPolicy(rules...)
	sess, err := New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess.(*session)
}

func put(t *testing.T, c *awss3.Client, bucket, key, body string) string {
	t.Helper()
	r, err := c.PutObject(context.Background(), &awss3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(key), Body: strings.NewReader(body), Metadata: map[string]string{"owner": "carol@example.test"}})
	if err != nil {
		t.Fatalf("put %s/%s: %v", bucket, key, err)
	}
	return aws.ToString(r.VersionId)
}

func TestMinIOIntegration(t *testing.T) {
	ms := startMinIO(t)
	ctx := context.Background()
	root := ms.client(ms.access, ms.secret, "")
	mk := func(name string, lock bool) {
		if _, err := root.CreateBucket(ctx, &awss3.CreateBucketInput{Bucket: aws.String(name), ObjectLockEnabledForBucket: aws.Bool(lock)}); err != nil {
			t.Fatalf("create bucket %s: %v", name, err)
		}
	}
	mk("public-data", false)
	mk("private-data", false)
	mk("versioned", false)
	mk("locked", true)
	mk("empty-one", false)
	if _, err := root.PutBucketVersioning(ctx, &awss3.PutBucketVersioningInput{Bucket: aws.String("versioned"), VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled}}); err != nil {
		t.Fatal(err)
	}
	if _, err := root.PutBucketLifecycleConfiguration(ctx, &awss3.PutBucketLifecycleConfigurationInput{Bucket: aws.String("private-data"),
		LifecycleConfiguration: &types.BucketLifecycleConfiguration{Rules: []types.LifecycleRule{{ID: aws.String("expire"), Status: types.ExpirationStatusEnabled,
			Filter: &types.LifecycleRuleFilter{Prefix: aws.String("tmp/")}, Expiration: &types.LifecycleExpiration{Days: aws.Int32(30)}}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := root.PutObjectLockConfiguration(ctx, &awss3.PutObjectLockConfigurationInput{Bucket: aws.String("locked"),
		ObjectLockConfiguration: &types.ObjectLockConfiguration{ObjectLockEnabled: types.ObjectLockEnabledEnabled,
			Rule: &types.ObjectLockRule{DefaultRetention: &types.DefaultRetention{Mode: types.ObjectLockRetentionModeGovernance, Days: aws.Int32(7)}}}}); err != nil {
		t.Fatal(err)
	}

	unusual := []string{"plain.txt", "with space/and+plus.txt", "ünïcode/日本語/файл.txt", "dots/a.b/..c/b..txt", ".hidden", "...three", "folder/", "percent%25/q?x#y", strings.Repeat("deep/", 60) + "leaf.txt", "trailing-slash-dir/inner/"}
	for _, k := range unusual {
		put(t, root, "private-data", k, "content of "+k)
	}
	for i := range 30 {
		put(t, root, "public-data", fmt.Sprintf("pub/%03d.txt", i), "public body "+fmt.Sprint(i))
	}
	v1 := put(t, root, "versioned", "doc.txt", "first revision")
	v2 := put(t, root, "versioned", "doc.txt", "second revision, longer")
	put(t, root, "versioned", "gone.txt", "deleted later")
	if _, err := root.DeleteObject(ctx, &awss3.DeleteObjectInput{Bucket: aws.String("versioned"), Key: aws.String("gone.txt")}); err != nil {
		t.Fatal(err)
	}
	put(t, root, "locked", "held.txt", "retained")

	// A multipart upload: the ETag is not a content hash.
	up, err := root.CreateMultipartUpload(ctx, &awss3.CreateMultipartUploadInput{Bucket: aws.String("private-data"), Key: aws.String("multi.bin")})
	if err != nil {
		t.Fatal(err)
	}
	var parts []types.CompletedPart
	for i, size := range []int{5 << 20, 1024} {
		r, err := root.UploadPart(ctx, &awss3.UploadPartInput{Bucket: aws.String("private-data"), Key: aws.String("multi.bin"), UploadId: up.UploadId, PartNumber: aws.Int32(int32(i + 1)), Body: bytes.NewReader(bytes.Repeat([]byte("m"), size))})
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, types.CompletedPart{ETag: r.ETag, PartNumber: aws.Int32(int32(i + 1))})
	}
	if _, err := root.CompleteMultipartUpload(ctx, &awss3.CompleteMultipartUploadInput{Bucket: aws.String("private-data"), Key: aws.String("multi.bin"), UploadId: up.UploadId, MultipartUpload: &types.CompletedMultipartUpload{Parts: parts}}); err != nil {
		t.Fatal(err)
	}

	// public-data becomes readable by anyone through a bucket policy.
	pol := `{"Version":"2012-10-17","Statement":[{"Sid":"PublicRead","Effect":"Allow","Principal":{"AWS":["*"]},"Action":["s3:GetObject"],"Resource":["arn:aws:s3:::public-data/pub/*"]}]}`
	if _, err := root.PutBucketPolicy(ctx, &awss3.PutBucketPolicyInput{Bucket: aws.String("public-data"), Policy: aws.String(pol)}); err != nil {
		t.Fatal(err)
	}

	rs := ms.session(t, ms.access, ms.secret, "", map[string]string{"list_versions": "true", "owner_metadata_key": "owner", "max_head_requests": "100", "page_size": "7", "folder_depth": "1"})

	t.Run("check", func(t *testing.T) {
		rep, err := rs.Check(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !rep.Reachable || rep.Identity != "access key "+ms.access || len(rep.Missing) != 0 || !strings.HasPrefix(rep.Properties["transport_security"], "none: plain http") {
			t.Fatalf("report %+v", rep)
		}
		if rep.Properties["bucket.empty-one"] != "list ok; get not verified (bucket is empty)" || rep.Properties["bucket.private-data"] != "list ok; get ok" {
			t.Fatalf("props %v", rep.Properties)
		}
	})

	var objs []connector.Object
	var cursors []string
	t.Run("discover", func(t *testing.T) {
		objs, cursors = collect(t, rs, connector.Scope{})
		byID := map[string]connector.Object{}
		for _, o := range objs {
			byID[o.Ref.ID] = o
		}
		for _, k := range unusual {
			found := false
			for _, o := range objs {
				if o.Ref.Namespace == "private-data" && o.Ref.Path == k {
					found = true
				}
			}
			if !found {
				t.Errorf("key %q was not discovered", k)
			}
		}
		b := byID["s3://locked"]
		if b.Protection["object_lock"] != "enabled" || b.Protection["retention_default"] != "GOVERNANCE 7 days" || b.Protection["versioning"] != "enabled" {
			t.Errorf("locked protection %v", b.Protection)
		}
		if p := byID["s3://private-data"].Protection; !strings.HasPrefix(p["lifecycle"], "1 rules, 1 enabled, shortest expiry 30 days") || p["versioning"] != "disabled" {
			t.Errorf("private protection %v", p)
		}
		for _, k := range []string{"encryption", "replication", "logging", "public_access_block", "policy_status", "access_points"} {
			if byID["s3://private-data"].Protection[k] == "" {
				t.Errorf("protection %s missing", k)
			}
		}
		// Versions: two for doc.txt with distinct stable IDs, and a delete marker.
		var docs, markers int
		ids := map[string]bool{}
		for _, o := range objs {
			if o.Ref.Namespace == "versioned" && o.Ref.Path == "doc.txt" {
				docs++
				if !strings.Contains(o.Ref.ID, "?versionId=") || !strings.HasPrefix(o.Ref.Revision, "version:") {
					t.Errorf("version identity %+v", o.Ref)
				}
			}
			if o.State == connector.StateDeleted && o.Ref.Path == "gone.txt" {
				markers++
			}
			if ids[o.Ref.ID] {
				t.Errorf("duplicate ID %s", o.Ref.ID)
			}
			ids[o.Ref.ID] = true
		}
		if docs != 2 || markers != 1 {
			t.Errorf("docs=%d markers=%d", docs, markers)
		}
		for _, o := range objs {
			if o.Ref.Path == "multi.bin" && (!strings.HasPrefix(o.Digest, "etag-multipart:") || o.Size != 5<<20+1024) {
				t.Errorf("multipart %+v", o)
			}
			if o.Ref.Path == "plain.txt" {
				if !strings.HasPrefix(o.Digest, "etag-md5:") || o.Owner != "carol@example.test" {
					t.Errorf("plain %+v", o)
				}
			}
		}
		if len(cursors) < 8 {
			t.Errorf("checkpoints %d", len(cursors))
		}
	})

	t.Run("resume_from_every_checkpoint", func(t *testing.T) {
		all := map[string]bool{}
		for _, o := range objs {
			all[o.Ref.ID] = true
		}
		for i, c := range cursors {
			if i%5 != 0 {
				continue
			}
			got := map[string]bool{}
			err := rs.Discover(ctx, connector.Scope{}, c, func(o connector.Object) error { got[o.Ref.ID] = true; return nil }, func(string) error { return nil })
			if err != nil {
				t.Fatalf("resume from %s: %v", c, err)
			}
			// Everything emitted after the checkpoint in the full run must be here.
			// Emission order is the order of objs; find the first object after it.
			cur, _ := parseCursor(c)
			for _, o := range objs {
				if o.Kind == "bucket" {
					continue
				}
				after := o.Ref.Namespace > cur.Bucket || (o.Ref.Namespace == cur.Bucket && !cur.Done && keyAfter(cur, o))
				if after && !got[o.Ref.ID] {
					t.Fatalf("cursor %s: %s missing after resume", c, o.Ref.ID)
				}
			}
		}
	})

	t.Run("open_object", func(t *testing.T) {
		var ref connector.Ref
		for _, o := range objs {
			if o.Ref.Namespace == "private-data" && o.Ref.Path == "multi.bin" {
				ref = o.Ref
			}
		}
		rc, ver, err := rs.OpenObject(ctx, ref, connector.ReadPlan{Mode: "sample", MaxBytes: 100})
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if len(got) != 100 || ver.Size != 5<<20+1024 || !strings.HasPrefix(ver.Digest, "etag-multipart:") || ver.Revision != ref.Revision {
			t.Fatalf("len=%d ver=%+v", len(got), ver)
		}
		// Exact version: the first revision is still readable, with its own content.
		for _, c := range []struct{ v, want string }{{v1, "first revision"}, {v2, "second revision, longer"}} {
			rc, ver, err := rs.OpenObject(ctx, connector.Ref{Namespace: "versioned", Path: "doc.txt", Revision: "version:" + c.v}, connector.ReadPlan{MaxBytes: 1000})
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			if string(b) != c.want || ver.Revision != "version:"+c.v {
				t.Fatalf("version %s: %q %+v", c.v, b, ver)
			}
		}
		// A revision that is no longer current by ETag is reported as changed.
		put(t, root, "private-data", "plain.txt", "overwritten")
		_, _, err = rs.OpenObject(ctx, connector.Ref{Namespace: "private-data", Path: "plain.txt", Revision: "etag:" + strings.Repeat("0", 32)}, connector.ReadPlan{MaxBytes: 10})
		if !errors.Is(err, ErrChanged) {
			t.Fatalf("changed: %v", err)
		}
		_, _, err = rs.OpenObject(ctx, connector.Ref{Namespace: "private-data", Path: "does-not-exist"}, connector.ReadPlan{MaxBytes: 10})
		if !errors.Is(err, connector.ErrNotFound) {
			t.Fatalf("missing: %v", err)
		}
	})

	t.Run("public_policy_matches_reality", func(t *testing.T) {
		anon := func(bucket, key string) int {
			resp, err := http.Get(ms.endpoint + "/" + bucket + "/" + key)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			return resp.StatusCode
		}
		if anon("public-data", "pub/001.txt") != 200 || anon("private-data", "multi.bin") != 403 {
			t.Fatal("anonymous access is not what the test set up")
		}
		var grants []connector.Grant
		principals := map[string]connector.Principal{}
		err := rs.ReadAccess(ctx, connector.Scope{}, func(f connector.AccessFact) error {
			if f.Grant != nil {
				grants = append(grants, *f.Grant)
			}
			if f.Principal != nil {
				principals[f.Principal.Ref.ID] = *f.Principal
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		var publicOn []string
		for _, g := range grants {
			if g.Principal == "s3:anonymous" && g.Effect == "allow" {
				publicOn = append(publicOn, g.Resource+" "+strings.Join(g.Actions, ",")+" "+g.Attributes["key_pattern"])
			}
		}
		if len(publicOn) != 1 || publicOn[0] != "s3://public-data read pub/*" || principals["s3:anonymous"].Kind != "anonymous" {
			t.Fatalf("anonymous grants %v", publicOn)
		}
	})

	t.Run("least_privilege_user", func(t *testing.T) {
		sp, err := sts.New(sts.Options{Region: "us-east-1", BaseEndpoint: aws.String(ms.endpoint), Credentials: credentials.NewStaticCredentialsProvider(ms.access, ms.secret, "")}).
			AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String("arn:aws:iam::minio:role/x"), RoleSessionName: aws.String("scan"), DurationSeconds: aws.Int32(3600), Policy: aws.String(
				`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListBucket","s3:GetObject","s3:GetBucketLocation"],"Resource":["arn:aws:s3:::public-data","arn:aws:s3:::public-data/*","arn:aws:s3:::versioned","arn:aws:s3:::versioned/*"]}]}`)})
		if err != nil {
			t.Fatalf("assume role on minio: %v", err)
		}
		c := sp.Credentials
		lp := ms.session(t, aws.ToString(c.AccessKeyId), aws.ToString(c.SecretAccessKey), aws.ToString(c.SessionToken), map[string]string{"buckets": "private-data,public-data,versioned"})
		rep, err := lp.Check(ctx)
		if err != nil {
			t.Fatal(err)
		}
		joined := strings.Join(rep.Missing, "\n")
		if !strings.Contains(joined, "bucket private-data: s3:ListBucket denied") || strings.Contains(joined, "public-data") || strings.Contains(joined, "versioned") {
			t.Fatalf("missing %q props %v", joined, rep.Properties)
		}
		objs, _ := collect(t, lp, connector.Scope{})
		states := map[string]connector.ObjectState{}
		files := 0
		for _, o := range objs {
			if o.Kind == "bucket" {
				states[o.Name] = o.State
			} else {
				files++
			}
		}
		if states["private-data"] != connector.StateDenied || states["public-data"] != connector.StatePresent || files < 30 {
			t.Fatalf("states %v files %d", states, files)
		}
		if _, _, err := lp.OpenObject(ctx, connector.Ref{Namespace: "private-data", Path: "multi.bin"}, connector.ReadPlan{MaxBytes: 5}); !errors.Is(err, connector.ErrDenied) {
			t.Fatalf("denied read: %v", err)
		}
		if rc, _, err := lp.OpenObject(ctx, connector.Ref{Namespace: "public-data", Path: "pub/001.txt"}, connector.ReadPlan{MaxBytes: 5}); err != nil {
			t.Fatalf("allowed read: %v", err)
		} else {
			_ = rc.Close()
		}
	})

	t.Run("admin_api", func(t *testing.T) {
		as := ms.session(t, ms.access, ms.secret, "", map[string]string{"admin_access_key_id": ms.access})
		var n int
		if err := as.ReadAccess(ctx, connector.Scope{Include: []string{"public-data/**"}}, func(connector.AccessFact) error { n++; return nil }); err != nil {
			t.Fatalf("admin read: %v", err)
		}
		if body, err := as.adminGet(ctx, "list-canned-policies", nil); err != nil || !strings.Contains(string(body), "readonly") {
			t.Fatalf("canned policies: %v %q", err, body)
		}
		// A credential that is not an admin is refused, and that is reported.
		bad := ms.session(t, ms.access, "wrong-"+ms.secret, "", map[string]string{"admin_access_key_id": ms.access})
		if _, err := bad.adminGet(ctx, "groups", nil); !errors.Is(err, connector.ErrDenied) {
			t.Fatalf("bad admin credential: %v", err)
		}
	})
}

// keyAfter reports whether the object is at or after the cursor within its bucket.
func keyAfter(c cursor, o connector.Object) bool {
	if c.Versions {
		return o.Ref.Path >= c.KeyMarker
	}
	return o.Ref.Path > c.After
}
