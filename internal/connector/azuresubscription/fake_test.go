package azuresubscription

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	sub1     = "11111111-1111-1111-1111-111111111111"
	sub2     = "22222222-2222-2222-2222-222222222222"
	tenantID = "aaaaaaaa-0000-0000-0000-000000000000"
	clientID = "cccccccc-0000-0000-0000-000000000000"
	selfID   = "99999999-0000-0000-0000-000000000000"
	marker   = "PROVIDER-MESSAGE-TEXT"
)

var clientSecret = "azure-secret-" + strings.Repeat("z", 20)

// fakeARM answers the Resource Manager and the token service. A list is keyed
// by its path in lower case and served one entry per page.
type fakeARM struct {
	t   *testing.T
	srv *httptest.Server

	mu    sync.Mutex
	lists map[string][]any
	deny  map[string]bool // path suffix in lower case
	// unregistered are the path suffixes of resource providers that the
	// subscription has not registered.
	unregistered []string
	throttle     map[string]int
	calls        []*http.Request
	badHosts     []string
	nextHost     string // host that next links point to
}

func newFake(t *testing.T) *fakeARM {
	f := &fakeARM{t: t, lists: map[string][]any{}, deny: map[string]bool{}, throttle: map[string]int{}, nextHost: managementHost}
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
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // the stand-in answers for the Azure host names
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

func token() string {
	claims, _ := json.Marshal(map[string]string{"oid": selfID, "appid": clientID})
	return "x." + base64.RawURLEncoding.EncodeToString(claims) + ".y"
}

func (f *fakeARM) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	c := r.Clone(context.Background())
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c)
	path := strings.ToLower(r.URL.Path)
	fail := func(status int, code string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": "client " + selfID + " " + marker}})
	}
	if r.Host == loginHost {
		form, _ := url.ParseQuery(string(body))
		if form.Get("client_secret") != clientSecret {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"` + marker + `"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token(), "expires_in": 3600})
		return
	}
	if r.Host != managementHost || r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+token() || r.URL.Query().Get("api-version") == "" {
		f.t.Errorf("unexpected request %s %s%s", r.Method, r.Host, r.URL)
		fail(400, "BadRequest")
		return
	}
	for _, suffix := range f.unregistered {
		if strings.HasSuffix(path, suffix) {
			fail(409, "MissingSubscriptionRegistration")
			return
		}
	}
	for suffix := range f.deny {
		if strings.HasSuffix(path, suffix) {
			fail(403, "AuthorizationFailed")
			return
		}
	}
	for suffix, n := range f.throttle {
		if n > 0 && strings.HasSuffix(path, suffix) {
			f.throttle[suffix] = n - 1
			w.Header().Set("Retry-After", "0")
			fail(429, "TooManyRequests")
			return
		}
	}
	list := f.lists[path]
	if r.URL.Query().Get("$filter") == "atScope()" {
		list = f.lists[path+"?atscope"]
	}
	n, _ := strconv.Atoi(r.URL.Query().Get("$skiptoken"))
	out := map[string]any{"value": []any{}}
	if n < len(list) {
		out["value"] = []any{list[n]}
	}
	if n+1 < len(list) {
		q := r.URL.Query()
		q.Set("$skiptoken", strconv.Itoa(n+1))
		out["nextLink"] = "https://" + f.nextHost + r.URL.Path + "?" + q.Encode()
	}
	_ = json.NewEncoder(w).Encode(out)
}

// openFake opens a session with a client secret.
func openFake(t *testing.T, f *fakeARM, extra map[string]string) *session {
	t.Helper()
	settings := map[string]string{"subscription_id": sub1, "tenant_id": tenantID, "client_id": clientID, "credential_mode": ModeSecret}
	for k, v := range extra {
		settings[k] = v
	}
	cfg := connector.Config{SourceID: "src_test", Settings: settings, ReadFile: connectortest.ReadFile,
		Secrets: func(_ context.Context, k string) (string, error) {
			if k == "client_secret" {
				return clientSecret, nil
			}
			return "", nil
		},
		Budget: connector.Budget{RequestsPerSecond: 100_000}}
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

func (f *fakeARM) paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.calls {
		out = append(out, r.Host+strings.ToLower(r.URL.Path))
	}
	slices.Sort(out)
	return slices.Compact(out)
}
