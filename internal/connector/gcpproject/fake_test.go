package gcpproject

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/netx"
)

const (
	marker = "PROVIDER-MESSAGE-TEXT"
	token  = "token-from-the-exchange"
)

var subject = "subject-" + strings.Repeat("s", 20)

// fakeGoogle answers the APIs by host and path. A list is served one entry per
// page. A document is served as it is.
type fakeGoogle struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	lists    map[string]fakeList // "host/path" and, for folders and projects, "?parent"
	docs     map[string]any      // "host/path"
	deny     map[string]string   // "host/path" to the reason
	throttle map[string]int
	held     []string // permissions that testIamPermissions reports
	calls    []string
	badHosts []string
}

type fakeList struct {
	field string
	items []any
}

func newFake(t *testing.T) *fakeGoogle {
	f := &fakeGoogle{t: t, lists: map[string]fakeList{}, docs: map[string]any{}, deny: map[string]string{}, throttle: map[string]int{}, held: allPermissions()}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	oldT, oldB := wrapTransport, retryBase
	retryBase = time.Millisecond
	wrapTransport = func(policy *netx.Policy) *http.Transport {
		return &http.Transport{
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(address)
				n, _ := strconv.Atoi(port)
				if _, ok := policy.Check(host, n); err != nil || !ok {
					f.mu.Lock()
					f.badHosts = append(f.badHosts, address)
					f.mu.Unlock()
					return nil, netx.ErrNotAllowed
				}
				return (&net.Dialer{}).DialContext(ctx, network, f.srv.Listener.Addr().String())
			},
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // the stand-in answers for the Google host names
		}
	}
	t.Cleanup(func() {
		wrapTransport, retryBase = oldT, oldB
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.badHosts) > 0 {
			t.Errorf("connections to hosts that are not allowed: %v", f.badHosts)
		}
	})
	return f
}

func (f *fakeGoogle) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	f.mu.Lock()
	defer f.mu.Unlock()
	key := r.Host + r.URL.EscapedPath()
	fail := func(status int, code, reason string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": status, "status": code, "message": "caller x@y " + marker,
			"details": []any{map[string]any{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason}}}})
	}
	if r.Host == "sts.googleapis.com" {
		form, _ := url.ParseQuery(string(body))
		if form.Get("subject_token") != subject {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"` + marker + `"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token, "expires_in": 3600})
		return
	}
	f.calls = append(f.calls, r.Method+" "+key)
	if r.Header.Get("Authorization") != "Bearer "+token {
		f.t.Errorf("no token on %s", key)
	}
	// The only requests with another method read a policy or ask about
	// permissions.
	if r.Method != http.MethodGet && !strings.HasSuffix(key, ":getIamPolicy") && !strings.HasSuffix(key, ":testIamPermissions") {
		f.t.Errorf("%s %s is not a read", r.Method, key)
	}
	if reason, ok := f.deny[key]; ok {
		fail(403, "PERMISSION_DENIED", reason)
		return
	}
	if f.throttle[key] > 0 {
		f.throttle[key]--
		w.Header().Set("Retry-After", "0")
		fail(429, "RESOURCE_EXHAUSTED", "RATE_LIMIT_EXCEEDED")
		return
	}
	if strings.HasSuffix(key, ":testIamPermissions") {
		var req struct{ Permissions []string }
		_ = json.Unmarshal(body, &req)
		var out []string
		for _, p := range req.Permissions {
			if slices.Contains(f.held, p) {
				out = append(out, p)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"permissions": out})
		return
	}
	if d, ok := f.docs[key]; ok {
		_ = json.NewEncoder(w).Encode(d)
		return
	}
	l, ok := f.lists[key]
	if parent := r.URL.Query().Get("parent"); parent != "" {
		l, ok = f.lists[key+"?"+parent]
	}
	if !ok {
		_, _ = w.Write([]byte("{}"))
		return
	}
	n, _ := strconv.Atoi(r.URL.Query().Get("pageToken"))
	out := map[string]any{}
	if n < len(l.items) {
		out[l.field] = []any{l.items[n]}
		if strings.Contains(key, "/aggregated/") {
			e := l.items[n].(map[string]any)
			out[l.field] = map[string]any{e["scope"].(string): map[string]any{"disks": []any{e}}}
		}
	}
	if n+1 < len(l.items) {
		out["nextPageToken"] = strconv.Itoa(n + 1)
	}
	_ = json.NewEncoder(w).Encode(out)
}

// openFake opens a session that signs in with workload identity federation.
func openFake(t *testing.T, f *fakeGoogle, extra map[string]string) *session {
	t.Helper()
	file := t.TempDir() + "/subject"
	if err := os.WriteFile(file, []byte(subject), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{"project_id": "shop-prod", "credential_mode": "workload_identity_federation",
		"audience": "//iam.googleapis.com/projects/1234567/locations/global/workloadIdentityPools/p/providers/q", "subject_token_file": file}
	for k, v := range extra {
		settings[k] = v
	}
	cfg := connector.Config{SourceID: "src_test", Settings: settings, ReadFile: connectortest.ReadFile, Budget: connector.Budget{RequestsPerSecond: 100_000},
		Secrets: func(context.Context, string) (string, error) { return "", nil }}
	rules, err := New().Endpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Net = netx.NewPolicy(rules...)
	s, err := New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s.(*session)
}
