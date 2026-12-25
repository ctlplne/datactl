package cloudhttp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// ErrThrottled means the service kept refusing for load until the retry budget ended.
var ErrThrottled = errors.New("store is throttling requests")

// MaxAttempts bounds the tries for one request.
const MaxAttempts = 6

// maxRetryWait caps a Retry-After value so that a hostile or broken server
// cannot park a worker.
const maxRetryWait = 60 * time.Second

// Client is an HTTP client with a concurrency and rate budget, retries and a
// request counter. It is safe for concurrent use.
type Client struct {
	HC *http.Client
	// RetryBase is the first backoff delay. Tests shorten it.
	RetryBase time.Duration

	base http.RoundTripper
	sem  chan struct{}

	mu       sync.Mutex
	interval time.Duration
	next     time.Time

	requests atomic.Int64
	throttle atomic.Int64
	plain    atomic.Bool
	tlsSeen  atomic.Pointer[string]
}

// New builds a client over a netx transport. Zero budget values use the given defaults.
func New(tr *http.Transport, b connector.Budget, defConcurrency int, defRPS float64) *Client {
	conc := b.MaxConcurrency
	if conc <= 0 {
		conc = defConcurrency
	}
	rps := b.RequestsPerSecond
	if rps <= 0 {
		rps = defRPS
	}
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	c := &Client{base: tr, sem: make(chan struct{}, conc), interval: time.Duration(float64(time.Second) / rps), RetryBase: 500 * time.Millisecond}
	c.HC = &http.Client{Transport: c, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return c
}

// Requests reports how many HTTP requests were sent.
func (c *Client) Requests() int64 { return c.requests.Load() }

// Throttled reports how many answers asked to slow down.
func (c *Client) Throttled() int64 { return c.throttle.Load() }

// Plaintext reports whether any request used http.
func (c *Client) Plaintext() bool { return c.plain.Load() }

// TLSVersion names the TLS version of the last verified connection, or "".
func (c *Client) TLSVersion() string {
	if p := c.tlsSeen.Load(); p != nil {
		return *p
	}
	return ""
}

// Close drops idle connections.
func (c *Client) Close() {
	if t, ok := c.base.(*http.Transport); ok {
		t.CloseIdleConnections()
	}
}

func (c *Client) wait(ctx context.Context) error {
	if c.interval <= 0 {
		return nil
	}
	c.mu.Lock()
	now := time.Now()
	if c.next.Before(now) {
		c.next = now
	}
	at := c.next
	c.next = at.Add(c.interval)
	c.mu.Unlock()
	return sleep(ctx, time.Until(at))
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// RoundTrip applies the budget. The concurrency slot is held until the body is
// closed so that streaming reads count.
func (c *Client) RoundTrip(r *http.Request) (*http.Response, error) {
	select {
	case c.sem <- struct{}{}:
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	if err := c.wait(r.Context()); err != nil {
		<-c.sem
		return nil, err
	}
	c.requests.Add(1)
	if r.URL.Scheme == "http" {
		c.plain.Store(true)
	}
	resp, err := c.base.RoundTrip(r)
	if err != nil {
		<-c.sem
		return nil, err
	}
	if resp.TLS != nil {
		v := tlsName(resp.TLS.Version)
		c.tlsSeen.Store(&v)
	}
	if resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusTooManyRequests {
		c.throttle.Add(1)
	}
	resp.Body = &slotBody{ReadCloser: resp.Body, release: func() { <-c.sem }}
	return resp, nil
}

func tlsName(v uint16) string {
	switch v {
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return "TLS (older than 1.2 or unknown)"
}

type slotBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *slotBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}

// Do sends the request that build makes, again for every try, and retries
// throttling (429, 503), server errors (500, 502, 504) and connection
// failures with exponential backoff and jitter. A Retry-After header sets the
// wait. After the last try the final response is returned as it is, so the
// caller can classify it. The returned error never contains a query string.
func (c *Client) Do(ctx context.Context, build func() (*http.Request, error)) (*http.Response, error) {
	var lastErr error
	for attempt := 0; attempt < MaxAttempts; attempt++ {
		req, err := build()
		if err != nil {
			return nil, err
		}
		resp, err := c.HC.Do(req.WithContext(ctx))
		if err != nil {
			err = Scrub(err)
			if ctx.Err() != nil || !retryableError(err) || attempt == MaxAttempts-1 {
				return nil, err
			}
			lastErr = err
			if err := sleep(ctx, c.backoff(attempt, 0)); err != nil {
				return nil, err
			}
			continue
		}
		if !retryableStatus(resp.StatusCode) || attempt == MaxAttempts-1 {
			return resp, nil
		}
		wait := c.backoff(attempt, retryAfter(resp))
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		if err := sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

func retryableStatus(s int) bool {
	return s == http.StatusTooManyRequests || s == http.StatusServiceUnavailable || s == http.StatusInternalServerError ||
		s == http.StatusBadGateway || s == http.StatusGatewayTimeout
}

func retryableError(err error) bool {
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)
}

func retryAfter(resp *http.Response) time.Duration {
	v := resp.Header.Get("Retry-After")
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return min(time.Duration(n)*time.Second, maxRetryWait)
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(0, min(time.Until(t), maxRetryWait))
	}
	return 0
}

func (c *Client) backoff(attempt int, hint time.Duration) time.Duration {
	if hint > 0 {
		// A server hint is honoured as given, scaled down only for tests that
		// shorten RetryBase below the default.
		if c.RetryBase < 500*time.Millisecond {
			return min(hint, c.RetryBase*4)
		}
		return hint
	}
	d := c.RetryBase << min(attempt, 8)
	if d <= 0 || d > 20*time.Second {
		d = 20 * time.Second
	}
	return time.Duration(rand.Int64N(int64(d)/2+1)) + d/2
}

// Scrub removes the URL query and user information from transport errors.
func Scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		u := ue.URL
		if p, perr := url.Parse(u); perr == nil {
			p.RawQuery, p.User, p.Fragment = "", nil, ""
			u = p.String()
		} else {
			u = "(unreadable url)"
		}
		return fmt.Errorf("%s %s: %w", ue.Op, u, ue.Err)
	}
	return err
}

// ReadLimited reads up to limit bytes of a response body and closes it.
func ReadLimited(resp *http.Response, limit int64) ([]byte, error) {
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, Scrub(err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("response is larger than %d bytes", limit)
	}
	return b, nil
}

// Drain discards a small remainder and closes the body.
func Drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}
