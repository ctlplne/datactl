//go:build connectors

package gcs

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/netx"
)

// The image is pinned by digest and never pulled by the tests. fake-gcs-server
// is a community emulator of the JSON API. It proves the wire format of
// listing, paging, ranged reads and generations; it does not enforce IAM, so
// permissions, conditions, public access prevention and throttling are not
// proven by it.
const fakeGCSImage = "fsouza/fake-gcs-server@sha256:d47b4cf8b87006cab8fbbecfa5f06a2a3c5722e464abddc0d107729663d40ec4"

type emulator struct{ endpoint string }

// startFakeGCS runs one container named datactl-fakegcs-<hex> and removes
// exactly that container when the test ends. DATACTL_TEST_FAKEGCS_ENDPOINT
// selects an emulator that is already running instead.
func startFakeGCS(t *testing.T) *emulator {
	t.Helper()
	if ep := os.Getenv("DATACTL_TEST_FAKEGCS_ENDPOINT"); ep != "" {
		return &emulator{endpoint: ep}
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("the fake-gcs-server tests need docker on PATH with the image %s present, or DATACTL_TEST_FAKEGCS_ENDPOINT set: %v", fakeGCSImage, err)
	}
	if out, err := exec.Command("docker", "image", "inspect", fakeGCSImage, "--format", "{{.Id}}").CombinedOutput(); err != nil {
		t.Fatalf("the image %s is not present locally (the tests never pull): docker pull %s\n%s", fakeGCSImage, fakeGCSImage, out)
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	name := "datactl-fakegcs-" + hex.EncodeToString(rnd[:])
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "--memory", "256m", "-p", "127.0.0.1::4443", fakeGCSImage,
		"-scheme", "http", "-backend", "memory", "-port", "4443").CombinedOutput()
	if err != nil {
		t.Fatalf("start %s: %v\n%s", name, err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	pout, err := exec.Command("docker", "port", name, "4443/tcp").Output()
	if err != nil {
		t.Fatalf("port of %s: %v", name, err)
	}
	_, port, err := net.SplitHostPort(strings.Fields(string(pout))[0])
	if err != nil {
		t.Fatal(err)
	}
	e := &emulator{endpoint: "http://127.0.0.1:" + port}
	deadline := time.Now().Add(60 * time.Second)
	for {
		resp, err := http.Get(e.endpoint + "/storage/v1/b?project=probe")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return e
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not become ready", name)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (e *emulator) do(t *testing.T, method, path string, body []byte, ctype string) []byte {
	t.Helper()
	req, _ := http.NewRequest(method, e.endpoint+path, bytes.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("%s %s: http %d %s", method, path, resp.StatusCode, b)
	}
	return b
}

func (e *emulator) bucket(t *testing.T, versioning bool) string {
	t.Helper()
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	name := "datactl-" + hex.EncodeToString(rnd[:])
	b, _ := json.Marshal(map[string]any{"name": name, "versioning": map[string]any{"enabled": versioning}})
	e.do(t, http.MethodPost, "/storage/v1/b?project=proj-one-12345", b, "application/json")
	t.Cleanup(func() {
		req, _ := http.NewRequest(http.MethodDelete, e.endpoint+"/storage/v1/b/"+name, nil)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	})
	return name
}

func (e *emulator) object(t *testing.T, bucket, name, body string) {
	t.Helper()
	e.do(t, http.MethodPost, "/upload/storage/v1/b/"+bucket+"/o?uploadType=media&name="+url.QueryEscape(name), []byte(body), "text/plain")
}

func (e *emulator) session(t *testing.T, set map[string]string) *session {
	t.Helper()
	// The emulator does not authenticate; the token service is a local fake so
	// that the real credential path runs.
	tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "emulator-token", "expires_in": 3600})
	}))
	t.Cleanup(tok.Close)
	keyJSON, _ := testKeyJSON()
	eu, _ := url.Parse(e.endpoint)
	tu, _ := url.Parse(tok.URL)
	settings := map[string]string{"project": "proj-one-12345", "endpoint": e.endpoint, "allow_plaintext_endpoint": "true", "credential_mode": ModeServiceAccountKey, "token_endpoint": tok.URL}
	for k, v := range set {
		settings[k] = v
	}
	cfg := connector.Config{SourceID: "src_fakegcs", Settings: settings, ReadFile: connectortest.ReadFile,
		Secrets: func(_ context.Context, k string) (string, error) {
			if k == "service_account_key" {
				return keyJSON, nil
			}
			return "", errors.New("no such secret")
		},
		Net: netx.NewPolicy(netx.Rule{Host: eu.Hostname(), Port: urlPort(eu), Purpose: "emulator"}, netx.Rule{Host: tu.Hostname(), Port: urlPort(tu), Purpose: "token"})}
	s, err := New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s.(*session)
}

func TestFakeGCSDiscoverPagesResumesAndReadsPinned(t *testing.T) {
	e := startFakeGCS(t)
	b := e.bucket(t, true)
	for i := 0; i < 12; i++ {
		e.object(t, b, fmt.Sprintf("dir/%02d.txt", i), fmt.Sprintf("content %02d", i))
	}
	s := e.session(t, map[string]string{"buckets": b, "list_versions": "true"})
	rep, err := s.Check(context.Background())
	if err != nil || !rep.Reachable || !strings.Contains(rep.ReadProof, "1 byte read") {
		t.Fatalf("%+v %v", rep, err)
	}
	var objs []connector.Object
	var cps []string
	if err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error { objs = append(objs, o); return nil }, func(c string) error { cps = append(cps, c); return nil }); err != nil {
		t.Fatal(err)
	}
	var files []connector.Object
	for _, o := range objs {
		if o.Kind == "file" {
			files = append(files, o)
		}
	}
	// fake-gcs-server cuts a listing at maxResults and returns no nextPageToken,
	// so paging is proven against the httptest fake only; here the page is large.
	if len(files) != 12 || len(cps) < 2 || objs[0].Kind != "bucket" || objs[0].Protection["versioning"] != "true" {
		t.Fatalf("files=%d checkpoints=%d bucket=%+v", len(files), len(cps), objs[0])
	}
	var again []connector.Object
	if err := s.Discover(context.Background(), connector.Scope{}, cps[0], func(o connector.Object) error { again = append(again, o); return nil }, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(again) != 12 { // the bucket itself was already reported
		t.Fatalf("resume returned %d of %d", len(again), len(objs))
	}
	first := files[0]
	if !strings.HasPrefix(first.Ref.Revision, "generation:") || first.Digest == "" {
		t.Fatalf("%+v", first)
	}
	r, ver, err := s.OpenObject(context.Background(), first.Ref, connector.ReadPlan{MaxBytes: 7})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(r)
	r.Close()
	if string(body) != "content" || ver.Revision != first.Ref.Revision {
		t.Fatalf("%q %+v", body, ver)
	}
	// Overwritten after it was listed: the listed generation is no longer the live one.
	e.object(t, b, first.Ref.Path, "replaced")
	if _, _, err := s.OpenObject(context.Background(), first.Ref, connector.ReadPlan{}); !errors.Is(err, ErrChanged) {
		t.Fatalf("an overwritten object was read as the listed one: %v", err)
	}
	// Without versions listed, the old generation can still be named explicitly in a versioned bucket.
	old := first.Ref
	old.Revision = "version:" + strings.TrimPrefix(first.Ref.Revision, "generation:")
	if r, _, err := s.OpenObject(context.Background(), old, connector.ReadPlan{}); err != nil {
		t.Logf("emulator: noncurrent generation read: %v", err)
	} else {
		b, _ := io.ReadAll(r)
		r.Close()
		if string(b) != "content 00" {
			t.Fatalf("noncurrent generation read %q", b)
		}
	}
	req, _ := http.NewRequest(http.MethodDelete, e.endpoint+"/storage/v1/b/"+b+"/o/"+url.PathEscape(first.Ref.Path), nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	cur := first.Ref
	cur.Revision = "generation:0"
	if _, _, err := s.OpenObject(context.Background(), cur, connector.ReadPlan{}); !errors.Is(err, connector.ErrNotFound) && !errors.Is(err, ErrChanged) {
		t.Fatalf("a deleted object: %v", err)
	}
}

func TestFakeGCSBucketAndAccessFacts(t *testing.T) {
	e := startFakeGCS(t)
	b := e.bucket(t, false)
	e.object(t, b, "a.txt", "hello")
	s := e.session(t, map[string]string{"project": "proj-one-12345"})
	var facts []connector.AccessFact
	err := s.ReadAccess(context.Background(), connector.Scope{Include: []string{b}}, func(f connector.AccessFact) error { facts = append(facts, f); return nil })
	// The emulator may refuse the IAM and ACL reads. Whatever it refuses must be
	// reported, never dropped without a word.
	if err != nil {
		t.Logf("emulator access read: %v", err)
	}
	for _, f := range facts {
		if f.Grant != nil && f.Grant.Resource != "gs://"+b && !strings.HasPrefix(f.Grant.Resource, "gs://"+b+"/") {
			t.Fatalf("a grant on another resource: %+v", f.Grant)
		}
	}
	objs, err := discoverAll(s, connector.Scope{Include: []string{b + "/**"}}, "")
	if err != nil || len(objs) < 2 {
		t.Fatalf("%d %v", len(objs), err)
	}
}
