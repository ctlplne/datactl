package s3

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
)

func simpleKeys(n int) sliceSource {
	out := make(sliceSource, n)
	for i := range out {
		out[i] = objMeta{Key: fmt.Sprintf("dir/%04d.txt", i), Size: int64(i), ETag: fmt.Sprintf("%032x", i), Modified: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)}
	}
	return out
}

func TestDiscoverPagesAndResumes(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"alpha": simpleKeys(25), "beta": simpleKeys(3)})
	s := testSession(t, f.srv.URL, map[string]string{"page_size": "10"}, connector.Budget{})
	objs, cursors := collect(t, s, connector.Scope{})
	var files, buckets int
	for _, o := range objs {
		switch o.Kind {
		case "file":
			files++
		case "bucket":
			buckets++
		}
	}
	if files != 28 || buckets != 2 {
		t.Fatalf("files=%d buckets=%d", files, buckets)
	}
	if len(cursors) < 5 {
		t.Fatalf("checkpoints = %v", cursors)
	}
	// Resume from a mid-bucket checkpoint: nothing before it, everything after it.
	mid := cursors[2]
	var again []connector.Object
	err := s.Discover(context.Background(), connector.Scope{}, mid, func(o connector.Object) error { again = append(again, o); return nil }, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, o := range objs {
		seen[o.Ref.ID] = true
	}
	got := map[string]bool{}
	for _, o := range again {
		got[o.Ref.ID] = true
		if !seen[o.Ref.ID] {
			t.Fatalf("resumed run produced unknown object %s", o.Ref.ID)
		}
	}
	// Every file after the checkpoint must be present.
	c, _ := parseCursor(mid)
	for _, o := range objs {
		if o.Kind != "file" {
			continue
		}
		after := o.Ref.Namespace > c.Bucket || (o.Ref.Namespace == c.Bucket && o.Ref.Path > c.After)
		if after && !got[o.Ref.ID] {
			t.Fatalf("object %s was missed after resume from %s", o.Ref.ID, mid)
		}
	}
	if len(again) >= len(objs) {
		t.Fatalf("resume re-listed everything: %d of %d", len(again), len(objs))
	}
}

func TestDiscoverBadCursor(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"a": simpleKeys(1)})
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	err := s.Discover(context.Background(), connector.Scope{}, "garbage", func(connector.Object) error { return nil }, func(string) error { return nil })
	if err == nil {
		t.Fatal("bad cursor accepted")
	}
}

func TestDiscoverDeniedBucketIsReported(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"open": simpleKeys(2), "secret": simpleKeys(2)})
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/secret") && r.URL.Query().Get("list-type") == "2" {
			xmlError(w, 403, "AccessDenied", "Access Denied")
			return true
		}
		return false
	}
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	objs, _ := collect(t, s, connector.Scope{})
	states := map[string]connector.ObjectState{}
	files := 0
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

func TestThrottlingIsRetriedThenReported(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"a": simpleKeys(2)})
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("list-type") == "2" && f.hit("slow") <= 2 {
			xmlError(w, 503, "SlowDown", "Please reduce your request rate")
			return true
		}
		return false
	}
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	objs, _ := collect(t, s, connector.Scope{})
	if len(objs) != 3 {
		t.Fatalf("objects after retry = %d", len(objs))
	}
	// A store that never recovers ends in a throttled bucket and an error.
	f2 := newFakeStore(t, map[string]keySource{"a": simpleKeys(2)})
	f2.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("list-type") == "2" {
			xmlError(w, 503, "SlowDown", "Please reduce your request rate")
			return true
		}
		return false
	}
	s2 := testSession(t, f2.srv.URL, nil, connector.Budget{})
	var got []connector.Object
	err := s2.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error { got = append(got, o); return nil }, func(string) error { return nil })
	if !errors.Is(err, ErrThrottled) {
		t.Fatalf("err = %v", err)
	}
	if len(got) != 1 || got[0].State != connector.StateThrottled {
		t.Fatalf("got %+v", got)
	}
	if n := f2.count("ListObjectsV2"); n > 7 {
		t.Fatalf("retries exceeded the budget: %d requests", n)
	}
}

func TestClockSkewIsCorrected(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"a": simpleKeys(1)})
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("list-type") == "2" && f.hit("skew") == 1 {
			w.Header().Set("Date", time.Now().Add(-2*time.Hour).UTC().Format(http.TimeFormat))
			xmlError(w, 403, "RequestTimeTooSkewed", "The difference between the request time and the current time is too large.")
			return true
		}
		return false
	}
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	objs, _ := collect(t, s, connector.Scope{})
	if len(objs) != 2 {
		t.Fatalf("objects = %d", len(objs))
	}
}

func TestMalformedXMLFailsClosed(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"a": simpleKeys(1)})
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("list-type") == "2" {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, `<ListBucketResult><Contents><Key>x</Key><Size>notanumber</Size></Contents><IsTrunc`)
			return true
		}
		return false
	}
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	err := s.Discover(context.Background(), connector.Scope{}, "", func(connector.Object) error { return nil }, func(string) error { return nil })
	if err == nil {
		t.Fatal("malformed listing was accepted")
	}
	if strings.Contains(err.Error(), "notanumber") {
		t.Fatalf("error repeats response content: %v", err)
	}
}

func TestArchivedAndMultipartObjects(t *testing.T) {
	now := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	f := newFakeStore(t, map[string]keySource{"a": sliceSource{
		{Key: "archive/old.bin", Size: 10, ETag: strings.Repeat("a", 32), StorageClass: "DEEP_ARCHIVE", Modified: now},
		{Key: "big/multi.bin", Size: 1 << 30, ETag: strings.Repeat("b", 32) + "-12", Modified: now},
		{Key: "plain.txt", Size: 5, ETag: strings.Repeat("C", 32), Modified: now, Body: []byte("hello")},
	}})
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	objs, _ := collect(t, s, connector.Scope{})
	by := map[string]connector.Object{}
	for _, o := range objs {
		by[o.Ref.Path] = o
	}
	if o := by["archive/old.bin"]; o.State != connector.StateUnsupported || !strings.Contains(o.StateNote, "restore") {
		t.Fatalf("archived: %+v", o)
	}
	if d := by["big/multi.bin"].Digest; !strings.HasPrefix(d, "etag-multipart:") {
		t.Fatalf("multipart digest %q", d)
	}
	if d := by["plain.txt"].Digest; d != "etag-md5:"+strings.Repeat("c", 32) {
		t.Fatalf("plain digest %q", d)
	}
	// Reading an archived object is refused with a distinct error.
	_, _, err := s.OpenObject(context.Background(), by["archive/old.bin"].Ref, connector.ReadPlan{MaxBytes: 10})
	if !errors.Is(err, ErrArchived) {
		t.Fatalf("err = %v", err)
	}
}

func TestOpenObjectHonoursMaxBytesAndRevision(t *testing.T) {
	body := []byte(strings.Repeat("0123456789", 100))
	f := newFakeStore(t, map[string]keySource{"a": sliceSource{{Key: "empty", ETag: strings.Repeat("e", 32)}, {Key: "k.txt", Size: int64(len(body)), ETag: strings.Repeat("d", 32), Body: body}}})
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	objs, _ := collect(t, s, connector.Scope{})
	var ref connector.Ref
	var emptyRef connector.Ref
	for _, o := range objs {
		if o.Ref.Path == "k.txt" {
			ref = o.Ref
		}
		if o.Ref.Path == "empty" {
			emptyRef = o.Ref
		}
	}
	rc, ver, err := s.OpenObject(context.Background(), ref, connector.ReadPlan{Mode: "sample", MaxBytes: 25})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if len(got) != 25 || ver.Size != int64(len(body)) || ver.Revision != ref.Revision {
		t.Fatalf("len=%d ver=%+v ref=%+v", len(got), ver, ref)
	}
	// The object was replaced after listing: the pinned revision no longer matches.
	stale := ref
	stale.Revision = "etag:" + strings.Repeat("0", 32)
	if _, _, err := s.OpenObject(context.Background(), stale, connector.ReadPlan{MaxBytes: 5}); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale revision: %v", err)
	}
	rc, _, err = s.OpenObject(context.Background(), emptyRef, connector.ReadPlan{MaxBytes: 5})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(rc); len(b) != 0 {
		t.Fatal("empty object returned bytes")
	}
	_ = rc.Close()
	if _, _, err := s.OpenObject(context.Background(), connector.Ref{Namespace: "a", Path: "missing"}, connector.ReadPlan{}); !errors.Is(err, connector.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
}

func TestOpenObjectBytesPerSecond(t *testing.T) {
	body := []byte(strings.Repeat("x", 2048))
	f := newFakeStore(t, map[string]keySource{"a": sliceSource{{Key: "k", Size: 2048, ETag: strings.Repeat("d", 32), Body: body}}})
	s := testSession(t, f.srv.URL, nil, connector.Budget{BytesPerSecond: 8192})
	start := time.Now()
	rc, _, err := s.OpenObject(context.Background(), connector.Ref{Namespace: "a", Path: "k"}, connector.ReadPlan{})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(rc)
	_ = rc.Close()
	if d := time.Since(start); d < 200*time.Millisecond {
		t.Fatalf("2048 bytes at 8192 B/s took only %v", d)
	}
}

func TestScopePrefixAndFolders(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"a": sliceSource{
		{Key: "logs/2024/01/a.log", ETag: strings.Repeat("1", 32)}, {Key: "logs/2024/02/b.log", ETag: strings.Repeat("2", 32)},
		{Key: "other/c.txt", ETag: strings.Repeat("3", 32)},
	}})
	s := testSession(t, f.srv.URL, map[string]string{"folder_depth": "2"}, connector.Budget{})
	var prefixes []string
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("list-type") == "2" {
			prefixes = append(prefixes, r.URL.Query().Get("prefix"))
		}
		return false
	}
	objs, _ := collect(t, s, connector.Scope{Include: []string{"a/logs/**"}, Exclude: []string{"a/logs/2024/02/**"}})
	var names []string
	for _, o := range objs {
		if o.Kind != "bucket" {
			names = append(names, o.Kind+":"+o.Ref.Path)
		}
	}
	want := "folder:logs/ folder:logs/2024/ file:logs/2024/01/a.log"
	if strings.Join(names, " ") != want {
		t.Fatalf("got %v", names)
	}
	if len(prefixes) == 0 || prefixes[0] != "logs/" {
		t.Fatalf("listing prefix = %v", prefixes)
	}
}

func TestHeadBudgetOwnerAndStates(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"a": sliceSource{
		{Key: "k1", Size: 1, ETag: strings.Repeat("1", 32), Body: []byte("x")},
		{Key: "k2-denied", Size: 1, ETag: strings.Repeat("2", 32)},
		{Key: "k4-beyond-budget", Size: 1, ETag: strings.Repeat("4", 32)},
	}})
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodHead || !strings.HasPrefix(r.URL.Path, "/a/") {
			return false
		}
		switch strings.TrimPrefix(r.URL.Path, "/a/") {
		case "k1":
			w.Header().Set("X-Amz-Meta-Owner", "alice@example.test")
			w.Header().Set("X-Amz-Server-Side-Encryption", "AES256")
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
		case "k2-denied":
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusOK)
		}
		return true
	}
	s := testSession(t, f.srv.URL, map[string]string{"owner_metadata_key": "owner", "max_head_requests": "3"}, connector.Budget{})
	objs, _ := collect(t, s, connector.Scope{})
	by := map[string]connector.Object{}
	for _, o := range objs {
		by[o.Ref.Path] = o
	}
	if o := by["k1"]; o.Owner != "alice@example.test" || o.MediaType != "text/plain" || o.Protection["encryption"] != "AES256" {
		t.Fatalf("k1 = %+v", o)
	}
	if by["k2-denied"].State != connector.StateDenied {
		t.Fatalf("k2 state %q", by["k2-denied"].State)
	}
	if by["k4-beyond-budget"].Owner == "" && by["k4-beyond-budget"].State != connector.StatePresent {
		t.Fatalf("k4 = %+v", by["k4-beyond-budget"])
	}
}

func TestUnusualKeysSurviveEncoding(t *testing.T) {
	keys := []string{"a b/c+d.txt", "dir/ünï/日本語.txt", "dots/../x", "trailing/", "100%/q?x#y", strings.Repeat("long/", 150) + "f"}
	var src sliceSource
	for _, k := range keys {
		src = append(src, objMeta{Key: k, ETag: strings.Repeat("a", 32)})
	}
	sortSlice(src)
	f := newFakeStore(t, map[string]keySource{"a": src})
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	objs, _ := collect(t, s, connector.Scope{})
	got := map[string]string{}
	for _, o := range objs {
		if o.Kind != "bucket" {
			got[o.Ref.Path] = o.Ref.ID
		}
	}
	for _, k := range keys {
		if _, ok := got[k]; !ok {
			t.Errorf("key %q lost", k)
		}
	}
	if id := got["100%/q?x#y"]; id != "s3://a/100%25/q%3Fx%23y" {
		t.Errorf("id %q", id)
	}
	ids := map[string]bool{}
	for _, id := range got {
		if ids[id] {
			t.Errorf("duplicate id %s", id)
		}
		ids[id] = true
	}
}

func sortSlice(s sliceSource) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j].Key < s[j-1].Key; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func TestEndpointsAreExact(t *testing.T) {
	c := New()
	rules, err := c.Endpoints(connector.Config{Settings: map[string]string{"credential_mode": ModeStatic, "access_key_id": "k", "region": "eu-west-1", "buckets": "one,two", "regions": "us-east-2"}})
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for _, r := range rules {
		hosts = append(hosts, fmt.Sprintf("%s:%d", r.Host, r.Port))
	}
	want := []string{"s3.eu-west-1.amazonaws.com:443", "one.s3.eu-west-1.amazonaws.com:443", "two.s3.eu-west-1.amazonaws.com:443", "*.s3-control.eu-west-1.amazonaws.com:443",
		"s3.us-east-2.amazonaws.com:443", "one.s3.us-east-2.amazonaws.com:443", "two.s3.us-east-2.amazonaws.com:443", "*.s3-control.us-east-2.amazonaws.com:443", "sts.eu-west-1.amazonaws.com:443"}
	if strings.Join(hosts, ",") != strings.Join(want, ",") {
		t.Fatalf("got  %v\nwant %v", hosts, want)
	}
	rules, err = c.Endpoints(connector.Config{Settings: map[string]string{"credential_mode": ModeInstanceRole, "endpoint": "http://10.0.0.5:9000", "addressing": "path"}})
	if err != nil || len(rules) != 2 || rules[0].Host != "10.0.0.5" || rules[0].Port != 9000 || rules[1].Host != imdsHost {
		t.Fatalf("rules %v err %v", rules, err)
	}
	for _, bad := range []map[string]string{
		{},
		{"credential_mode": ModeStatic},
		{"credential_mode": ModeWebIdentity, "role_arn": "r", "web_identity_token_file": "relative"},
		{"credential_mode": ModeStatic, "access_key_id": "k", "endpoint": "ftp://x"},
		{"credential_mode": ModeAssumeRole, "access_key_id": "k", "role_arn": "r", "endpoint": "https://x"},
	} {
		if _, err := c.Endpoints(connector.Config{Settings: bad}); err == nil {
			t.Errorf("settings %v accepted", bad)
		}
	}
}

func TestNetworkPolicyBlocksOtherHosts(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"a": simpleKeys(1)})
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	// A redirect to a destination outside the policy must not be followed.
	other := newFakeStore(t, map[string]keySource{"z": simpleKeys(1)})
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, other.srv.URL+r.URL.Path, http.StatusTemporaryRedirect)
		return true
	}
	if _, err := s.buckets(context.Background()); err == nil {
		t.Fatal("redirect was followed")
	}
	if other.count("ListBuckets") != 0 {
		t.Fatal("request reached a host outside the policy")
	}
}

func TestEncryptedWithUnavailableKey(t *testing.T) {
	f := newFakeStore(t, map[string]keySource{"a": sliceSource{{Key: "k", Size: 1, ETag: strings.Repeat("3", 32), Body: []byte("x")}}})
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodGet && r.URL.Path == "/a/k" {
			xmlError(w, 400, "KMS.DisabledException", "key is disabled")
			return true
		}
		return false
	}
	s := testSession(t, f.srv.URL, nil, connector.Budget{})
	_, _, err := s.OpenObject(context.Background(), connector.Ref{Namespace: "a", Path: "k"}, connector.ReadPlan{MaxBytes: 1})
	if !errors.Is(err, ErrKeyUnavailable) || !errors.Is(err, connector.ErrDenied) {
		t.Fatalf("err = %v", err)
	}
}
