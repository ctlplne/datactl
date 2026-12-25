//go:build connectors

package azureblob

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/netx"
)

// The image is pinned by digest and never pulled by the tests. Azurite is a
// local emulator that Microsoft publishes; it proves the wire format of the
// Blob service and the SharedKey and SAS schemes, not Azure's behaviour for
// permissions, role assignments, the Data Lake endpoint or throttling.
const azuriteImage = "mcr.microsoft.com/azure-storage/azurite@sha256:647c63a91102a9d8e8000aab803436e1fc85fbb285e7ce830a82ee5d6661cf37"

const azuriteAccount = "devstoreaccount1"

// azuriteKey is the account key that the emulator documents for itself. It is
// assembled at run time so that no secret scanner mistakes it for a live key.
func azuriteKey() string {
	return "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1" + "OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPT" + "Otr/KBHBeksoGMGw=="
}

type azurite struct {
	endpoint string // http://127.0.0.1:port/devstoreaccount1
}

// startAzurite runs one container named datactl-azurite-<hex> and removes
// exactly that container when the test ends. DATACTL_TEST_AZURITE_ENDPOINT
// selects an emulator that is already running instead.
func startAzurite(t *testing.T) *azurite {
	t.Helper()
	if ep := os.Getenv("DATACTL_TEST_AZURITE_ENDPOINT"); ep != "" {
		return &azurite{endpoint: ep}
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("the Azurite tests need docker on PATH with the image %s present, or DATACTL_TEST_AZURITE_ENDPOINT set: %v", azuriteImage, err)
	}
	if out, err := exec.Command("docker", "image", "inspect", azuriteImage, "--format", "{{.Id}}").CombinedOutput(); err != nil {
		t.Fatalf("the image %s is not present locally (the tests never pull): docker pull %s\n%s", azuriteImage, azuriteImage, out)
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	name := "datactl-azurite-" + hex.EncodeToString(rnd[:])
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "--memory", "512m", "-p", "127.0.0.1::10000", azuriteImage,
		"azurite-blob", "--blobHost", "0.0.0.0", "--skipApiVersionCheck", "--loose", "--inMemoryPersistence").CombinedOutput()
	if err != nil {
		t.Fatalf("start %s: %v\n%s", name, err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	pout, err := exec.Command("docker", "port", name, "10000/tcp").Output()
	if err != nil {
		t.Fatalf("port of %s: %v", name, err)
	}
	_, port, err := net.SplitHostPort(strings.Fields(string(pout))[0])
	if err != nil {
		t.Fatal(err)
	}
	a := &azurite{endpoint: "http://127.0.0.1:" + port + "/" + azuriteAccount}
	deadline := time.Now().Add(60 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+port, time.Second)
		if err == nil {
			_ = c.Close()
			if resp, err := a.send(http.MethodGet, "/?comp=list", nil, nil); err == nil {
				resp.Body.Close()
				return a
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not become ready", name)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// send makes a signed request for test setup. It is not product code.
func (a *azurite) send(method, pathQuery string, body []byte, hdr map[string]string) (*http.Response, error) {
	u, _ := url.Parse(a.endpoint)
	raw := a.endpoint + pathQuery
	if strings.HasPrefix(pathQuery, "/?") {
		raw = a.endpoint + "/" + pathQuery[1:]
	}
	req, err := http.NewRequest(method, raw, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	req.Header.Set("x-ms-version", apiVersion)
	req.ContentLength = int64(len(body))
	_ = u
	if err := signSharedKey(req, azuriteAccount, azuriteKey()); err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		resp.Body.Close()
		return nil, fmt.Errorf("%s %s: http %d %s", method, pathQuery, resp.StatusCode, b)
	}
	return resp, nil
}

func (a *azurite) must(t *testing.T, method, pathQuery string, body []byte, hdr map[string]string) {
	t.Helper()
	resp, err := a.send(method, pathQuery, body, hdr)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func (a *azurite) container(t *testing.T) string {
	t.Helper()
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	name := "datactl-" + hex.EncodeToString(rnd[:])
	a.must(t, http.MethodPut, "/"+name+"?restype=container", nil, nil)
	t.Cleanup(func() {
		if resp, err := a.send(http.MethodDelete, "/"+name+"?restype=container", nil, nil); err == nil {
			resp.Body.Close()
		}
	})
	return name
}

func (a *azurite) blob(t *testing.T, c, name, body string) {
	t.Helper()
	a.must(t, http.MethodPut, "/"+c+"/"+name, []byte(body), map[string]string{"x-ms-blob-type": "BlockBlob", "Content-Type": "text/plain"})
}

func (a *azurite) session(t *testing.T, mode string, set, sec map[string]string) *session {
	t.Helper()
	u, _ := url.Parse(a.endpoint)
	settings := map[string]string{"account": azuriteAccount, "endpoint": a.endpoint, "allow_plaintext_endpoint": "true", "credential_mode": mode}
	for k, v := range set {
		settings[k] = v
	}
	secrets := map[string]string{"account_key": azuriteKey()}
	for k, v := range sec {
		secrets[k] = v
	}
	cfg := connector.Config{SourceID: "src_azurite", Settings: settings, ReadFile: connectortest.ReadFile, Net: netx.NewPolicy(netx.Rule{Host: u.Hostname(), Port: urlPort(u), Purpose: "azurite"}),
		Secrets: func(_ context.Context, k string) (string, error) {
			if v, ok := secrets[k]; ok {
				return v, nil
			}
			return "", errors.New("no such secret")
		}}
	if _, err := New().Endpoints(cfg); err != nil {
		t.Fatal(err)
	}
	s, err := New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s.(*session)
}

// accountSAS signs an account SAS the way the documentation describes
// (version 2022-11-02), with the emulator's key.
func accountSAS(perms string, expiry time.Time) string {
	se := expiry.UTC().Format("2006-01-02T15:04:05Z")
	sts := strings.Join([]string{azuriteAccount, perms, "b", "sco", "", se, "", "https,http", "2022-11-02", "", ""}, "\n")
	key, _ := base64.StdEncoding.DecodeString(azuriteKey())
	sig := base64.StdEncoding.EncodeToString(crypto.HMACSHA256(key, []byte(sts)))
	q := url.Values{"sv": {"2022-11-02"}, "ss": {"b"}, "srt": {"sco"}, "sp": {perms}, "se": {se}, "spr": {"https,http"}, "sig": {sig}}
	return q.Encode()
}

func TestAzuriteDiscoverPagesResumesAndReadsPinned(t *testing.T) {
	a := startAzurite(t)
	c := a.container(t)
	for i := 0; i < 12; i++ {
		a.blob(t, c, fmt.Sprintf("dir/%02d.txt", i), fmt.Sprintf("content %02d", i))
	}
	s := a.session(t, ModeAccountKey, map[string]string{"containers": c, "page_size": "5"}, nil)
	rep, err := s.Check(context.Background())
	if err != nil || !rep.Reachable || !strings.Contains(rep.ReadProof, "1 byte read") || len(rep.Excess) == 0 {
		t.Fatalf("%+v %v", rep, err)
	}
	var objs []connector.Object
	var cps []string
	if err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error { objs = append(objs, o); return nil }, func(c string) error { cps = append(cps, c); return nil }); err != nil {
		t.Fatal(err)
	}
	files := 0
	var first connector.Object
	for _, o := range objs {
		if o.Kind == "file" {
			files++
			if first.Ref.ID == "" {
				first = o
			}
		}
	}
	if files != 12 || len(cps) < 3 {
		t.Fatalf("files=%d checkpoints=%d", files, len(cps))
	}
	var again []connector.Object
	if err := s.Discover(context.Background(), connector.Scope{}, cps[1], func(o connector.Object) error { again = append(again, o); return nil }, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(again) == 0 || len(again) >= len(objs) {
		t.Fatalf("resume returned %d of %d", len(again), len(objs))
	}
	if first.Digest == "" || !strings.HasPrefix(first.Ref.Revision, "etag:") {
		t.Fatalf("first: %+v", first)
	}
	// A bounded read pinned to the listed ETag.
	r, ver, err := s.OpenObject(context.Background(), first.Ref, connector.ReadPlan{MaxBytes: 7})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	r.Close()
	if string(b) != "content" || ver.Revision != first.Ref.Revision {
		t.Fatalf("%q %+v", b, ver)
	}
	// The blob changes after it was listed.
	a.blob(t, c, first.Ref.Path, "replaced")
	if _, _, err := s.OpenObject(context.Background(), first.Ref, connector.ReadPlan{}); !errors.Is(err, ErrChanged) {
		t.Fatalf("a replaced blob was read as the listed one: %v", err)
	}
	a.must(t, http.MethodDelete, "/"+c+"/"+first.Ref.Path, nil, nil)
	if _, _, err := s.OpenObject(context.Background(), first.Ref, connector.ReadPlan{}); !errors.Is(err, connector.ErrNotFound) {
		t.Fatalf("a deleted blob: %v", err)
	}
}

func TestAzuriteSASAndAccessFacts(t *testing.T) {
	a := startAzurite(t)
	c := a.container(t)
	a.blob(t, c, "a.txt", "hello")
	// Public access level and a stored access policy.
	acl := `<?xml version="1.0" encoding="utf-8"?><SignedIdentifiers><SignedIdentifier><Id>readonly</Id><AccessPolicy><Start>2024-01-01T00:00:00Z</Start><Expiry>2099-01-01T00:00:00Z</Expiry><Permission>rl</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>`
	a.must(t, http.MethodPut, "/"+c+"?restype=container&comp=acl", []byte(acl), map[string]string{"x-ms-blob-public-access": "blob", "Content-Type": "application/xml"})
	sas := accountSAS("rwdl", time.Now().Add(30*24*time.Hour))
	s := a.session(t, ModeSAS, map[string]string{"containers": c}, map[string]string{"sas_token": sas})
	rep, err := s.Check(context.Background())
	if err != nil || !rep.Reachable || !strings.Contains(rep.Identity, "account SAS") {
		t.Fatalf("%+v %v", rep, err)
	}
	if j := strings.Join(rep.Excess, "|"); !strings.Contains(j, "write (w)") || !strings.Contains(j, "delete (d)") {
		t.Fatalf("excess %v", rep.Excess)
	}
	if rep.ReadProof == "" || len(rep.Missing) != 0 && !strings.Contains(strings.Join(rep.Missing, "|"), "sample") {
		t.Fatalf("%+v", rep)
	}
	var facts []connector.AccessFact
	err = s.ReadAccess(context.Background(), connector.Scope{}, func(f connector.AccessFact) error { facts = append(facts, f); return nil })
	// A SAS may not read container ACLs. The container says so, and the read of
	// the rest of the account is complete.
	if err != nil || !slices.Equal(gaps(facts), []string{"azblob://devstoreaccount1/" + c}) {
		t.Fatalf("a SAS cannot read stored access policies, and the gap must be reported: gaps %q, %v", gaps(facts), err)
	}
	facts = nil
	k := a.session(t, ModeAccountKey, map[string]string{"containers": c}, nil)
	if err := k.ReadAccess(context.Background(), connector.Scope{}, func(f connector.AccessFact) error { facts = append(facts, f); return nil }); err != nil {
		t.Fatal(err)
	}
	var pub, pol bool
	for _, f := range facts {
		if g := f.Grant; g != nil {
			pub = pub || g.Attributes["source"] == "public_access" && g.Attributes["public_access_level"] == "blob" && slices.Equal(g.Actions, []string{"read"})
			pol = pol || g.Attributes["source"] == "stored_access_policy" && g.Attributes["policy_id"] == "readonly" && slices.Equal(g.Actions, []string{"list", "read"})
		}
	}
	if !pub || !pol {
		t.Fatalf("public=%v policy=%v facts=%d err=%v", pub, pol, len(facts), err)
	}
	// An expired SAS is refused by the service. The container must not be
	// public: Azurite lets an anonymous read through when a SAS is invalid.
	private := a.container(t)
	a.blob(t, private, "a.txt", "hello")
	bad := a.session(t, ModeSAS, map[string]string{"containers": private}, map[string]string{"sas_token": accountSAS("rl", time.Now().Add(-time.Hour))})
	_, _, rerr := bad.OpenObject(context.Background(), connector.Ref{Namespace: private, Path: "a.txt"}, connector.ReadPlan{})
	if rerr == nil || errors.Is(rerr, connector.ErrNotFound) || strings.Contains(rerr.Error(), "sig=") {
		t.Fatalf("an expired SAS read as %v", rerr)
	}
}
