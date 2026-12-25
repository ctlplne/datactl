package cloudhttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

func newClient(t *testing.T, h http.HandlerFunc) (*Client, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	p := netx.NewPolicy(netx.Rule{Host: "127.0.0.1", Port: 0, Purpose: "test"})
	c := New(p.Transport(), connector.Budget{RequestsPerSecond: 1000}, 2, 1000)
	c.RetryBase = time.Millisecond
	return c, srv.URL
}

func get(url string) func() (*http.Request, error) {
	return func() (*http.Request, error) { return http.NewRequest(http.MethodGet, url, nil) }
}

func TestRetriesThrottlingAndHonoursRetryAfter(t *testing.T) {
	var n atomic.Int32
	c, u := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) <= 2 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	start := time.Now()
	resp, err := c.Do(context.Background(), get(u))
	if err != nil || resp.StatusCode != http.StatusOK || n.Load() != 3 {
		t.Fatalf("%v %v %d", resp, err, n.Load())
	}
	resp.Body.Close()
	if time.Since(start) > 2*time.Second {
		t.Fatal("a hint of one second slowed a test whose base delay is one millisecond")
	}
	if c.Throttled() != 2 || c.Requests() != 3 {
		t.Fatalf("throttled=%d requests=%d", c.Throttled(), c.Requests())
	}
}

func TestStopsAfterTheBudgetAndReturnsTheAnswer(t *testing.T) {
	var n atomic.Int32
	c, u := newClient(t, func(w http.ResponseWriter, r *http.Request) { n.Add(1); w.WriteHeader(http.StatusTooManyRequests) })
	resp, err := c.Do(context.Background(), get(u))
	if err != nil || resp.StatusCode != http.StatusTooManyRequests || int(n.Load()) != MaxAttempts {
		t.Fatalf("%v %v %d", resp, err, n.Load())
	}
	resp.Body.Close()
}

func TestRetryAfterIsCapped(t *testing.T) {
	r := &http.Response{Header: http.Header{"Retry-After": {"86400"}}}
	if d := retryAfter(r); d != maxRetryWait {
		t.Fatalf("%v", d)
	}
	r.Header.Set("Retry-After", time.Now().Add(10*time.Second).UTC().Format(http.TimeFormat))
	if d := retryAfter(r); d <= 0 || d > 11*time.Second {
		t.Fatalf("%v", d)
	}
}

func TestContextEndsTheWait(t *testing.T) {
	c, u := newClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	c.RetryBase = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	resp, err := c.Do(ctx, get(u))
	if resp != nil {
		resp.Body.Close()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
}

func TestScrubRemovesQueryAndUserInfo(t *testing.T) {
	c, _ := newClient(t, func(w http.ResponseWriter, r *http.Request) {})
	resp, err := c.Do(context.Background(), get("http://user:pw@127.0.0.1:1/path?sig=SECRETVALUE#frag"))
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("no error")
	}
	for _, bad := range []string{"SECRETVALUE", "pw", "sig=", "frag"} {
		if strings.Contains(err.Error(), bad) {
			t.Fatalf("%q in %v", bad, err)
		}
	}
	if !strings.Contains(err.Error(), "/path") {
		t.Fatalf("the path should stay: %v", err)
	}
}

func TestParseToken(t *testing.T) {
	now := time.Unix(1000, 0)
	tok, err := ParseToken(200, []byte(`{"access_token":"a","expires_in":"3600"}`), now)
	if err != nil || tok.Value != "a" || !tok.Expires.Equal(now.Add(time.Hour)) {
		t.Fatalf("%+v %v", tok, err)
	}
	tok, _ = ParseToken(200, []byte(`{"access_token":"a","expires_on":"1600"}`), now)
	if !tok.Expires.Equal(time.Unix(1600, 0)) {
		t.Fatalf("%v", tok.Expires)
	}
	_, err = ParseToken(400, []byte(`{"error":"invalid_client","error_description":"AADSTS7000215 secret abc"}`), now)
	var re *ErrTokenRefused
	if !errors.As(err, &re) || re.Code != "invalid_client" || strings.Contains(err.Error(), "abc") {
		t.Fatalf("%v", err)
	}
	_, err = ParseToken(200, []byte(`not json with secret`), now)
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("%v", err)
	}
	if _, err := ParseToken(400, []byte(`{"error":"bad code with spaces and \"quotes\""}`), now); strings.Contains(err.Error(), "spaces") {
		t.Fatalf("unsafe code echoed: %v", err)
	}
}

func TestCachedRefreshesBeforeExpiry(t *testing.T) {
	now := time.Unix(0, 0)
	n := 0
	c := &Cached{Now: func() time.Time { return now }, Fetch: func(context.Context) (Token, error) {
		n++
		return Token{Value: "t", Expires: now.Add(10 * time.Minute)}, nil
	}}
	for i := 0; i < 3; i++ {
		_, _ = c.Token(context.Background())
	}
	now = now.Add(9 * time.Minute) // inside the refresh window
	_, _ = c.Token(context.Background())
	if n != 2 {
		t.Fatalf("fetches = %d", n)
	}
	c.Invalidate()
	_, _ = c.Token(context.Background())
	if n != 3 {
		t.Fatalf("fetches = %d", n)
	}
}

func FuzzParseToken(f *testing.F) {
	f.Add(200, `{"access_token":"a","expires_in":3600}`)
	f.Add(401, `{"error":{"code":"x"}}`)
	f.Fuzz(func(t *testing.T, status int, body string) { _, _ = ParseToken(status, []byte(body), time.Now()) })
}
