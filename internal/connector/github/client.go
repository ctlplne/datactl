package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/version"
)

// Errors a caller can test for.
var (
	ErrThrottled  = fmt.Errorf("github: %w", cloudhttp.ErrThrottled)
	ErrCredential = errors.New("github: the credential was refused")
	// ErrLFS marks a file whose content is kept by Git LFS and is not read.
	ErrLFS = errors.New("github: the file is stored with Git LFS and was not read")
)

const (
	apiVersion = "2022-11-28"
	maxJSON    = 64 << 20
	maxPages   = 100_000
	maxItems   = 1_000_000
	// maxWait is the longest pause that a rate limit is waited out for.
	maxWait = 2 * time.Minute
)

// credential names how to sign in: as an app, or with a token.
type credential struct {
	app, installation string
	key, token        string // names of the secrets
}

type cached struct {
	etag string
	body []byte
	next string
}

type session struct {
	cfg  connector.Config
	set  *settings
	cred credential
	hc   *cloudhttp.Client

	tokens *cloudhttp.Cached

	mu    sync.Mutex
	etags map[string]cached
	left  []string // notes
	// sleep waits out a rate limit. Tests replace it.
	sleep func(context.Context, time.Duration) error
}

func newSession(cfg connector.Config, set *settings, cred credential) *session {
	hc := cloudhttp.New(cfg.Net.Transport(), cfg.Budget, 1, 10)
	s := &session{cfg: cfg, set: set, cred: cred, hc: hc, etags: map[string]cached{}, sleep: func(ctx context.Context, d time.Duration) error {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return nil
		}
	}}
	if cred.app != "" {
		s.tokens = &cloudhttp.Cached{Fetch: s.installationToken, Now: func() time.Time { return now() }}
	}
	return s
}

func (s *session) Close() error { s.hc.Close(); return nil }

// note records something that was left out and is no error.
func (s *session) note(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.left {
		if x == text {
			return
		}
	}
	if len(s.left) < 50 {
		s.left = append(s.left, text)
	}
}

// Notes implements connector.Noter.
func (s *session) Notes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.left...)
}

func (s *session) secret(ctx context.Context, name string) (string, error) {
	if s.cfg.Secrets == nil {
		return "", fmt.Errorf("github: secret %s is not available", name)
	}
	v, err := s.cfg.Secrets(ctx, name)
	if err != nil {
		return "", fmt.Errorf("github: resolve secret %s: %w", name, err)
	}
	if strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("github: secret %s is empty", name)
	}
	return strings.TrimSpace(v), nil
}

// appToken signs the short-lived token that only asks about the app itself.
func (s *session) appToken(ctx context.Context) (string, error) {
	pem, err := s.secret(ctx, s.cred.key)
	if err != nil {
		return "", err
	}
	signer, err := crypto.ParseRSASigner([]byte(pem))
	if err != nil {
		return "", fmt.Errorf("%w: the private key cannot be read", ErrCredential)
	}
	// Issued a minute ago for clocks that differ, and within the ten minutes
	// that GitHub allows.
	at := now()
	return cloudhttp.SignJWT(signer, map[string]any{"alg": "RS256", "typ": "JWT"},
		map[string]any{"iat": at.Add(-time.Minute).Unix(), "exp": at.Add(8 * time.Minute).Unix(), "iss": s.cred.app})
}

// grant is what an installation token says about itself.
type grant struct {
	Token     string            `json:"token"`
	Expires   time.Time         `json:"expires_at"`
	Perms     map[string]string `json:"permissions"`
	Selection string            `json:"repository_selection"`
}

func (s *session) newGrant(ctx context.Context) (grant, error) {
	var g grant
	jwt, err := s.appToken(ctx)
	if err != nil {
		return g, err
	}
	resp, err := s.roundTrip(ctx, http.MethodPost, s.set.api+"/app/installations/"+url.PathEscape(s.cred.installation)+"/access_tokens", jwt, "", nil, "") //nolint:bodyclose // closed or handed on below
	if err != nil {
		return g, err
	}
	b, err := cloudhttp.ReadLimited(resp, maxJSON)
	if err != nil {
		return g, fmt.Errorf("github: %w", err)
	}
	if resp.StatusCode != http.StatusCreated || json.Unmarshal(b, &g) != nil || g.Token == "" || g.Expires.IsZero() {
		return g, fmt.Errorf("%w: no installation token (http %d)", ErrCredential, resp.StatusCode)
	}
	return g, nil
}

func (s *session) installationToken(ctx context.Context) (cloudhttp.Token, error) {
	g, err := s.newGrant(ctx)
	return cloudhttp.Token{Value: g.Token, Expires: g.Expires}, err
}

func (s *session) bearer(ctx context.Context) (string, error) {
	if s.tokens != nil {
		return s.tokens.Token(ctx)
	}
	return s.secret(ctx, s.cred.token)
}

// roundTrip sends one request. GET requests are retried on server errors by the
// client; writes are not.
func (s *session) roundTrip(ctx context.Context, method, address, token, accept string, body []byte, etag string) (*http.Response, error) {
	build := func() (*http.Request, error) {
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, address, r)
		if err != nil {
			return nil, errors.New("github: the request could not be built")
		}
		if accept == "" {
			accept = "application/vnd.github+json"
		}
		req.Header.Set("Accept", accept)
		req.Header.Set("X-GitHub-Api-Version", apiVersion)
		req.Header.Set("User-Agent", "datactl/"+version.Get().Version)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		return req, nil
	}
	if method == http.MethodGet {
		resp, err := s.hc.Do(ctx, build)
		if err != nil {
			return nil, fmt.Errorf("github: %w", err)
		}
		return resp, nil
	}
	req, err := build()
	if err != nil {
		return nil, err
	}
	resp, err := s.hc.HC.Do(req)
	if err != nil {
		return nil, fmt.Errorf("github: %w: %w", connector.ErrUncertain, cloudhttp.Scrub(err))
	}
	return resp, nil
}

// limited reports how long a rate limit asks to wait, if the answer is one.
func limited(resp *http.Response) (time.Duration, bool) {
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusTooManyRequests {
		return 0, false
	}
	if v, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && v >= 0 {
		return time.Duration(v) * time.Second, true
	}
	if resp.Header.Get("X-RateLimit-Remaining") == "0" {
		reset, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64)
		if err != nil {
			return time.Minute, true
		}
		return max(time.Unix(reset, 0).Sub(now()), 0), true
	}
	// A secondary limit without a hint: GitHub asks for a minute.
	if resp.StatusCode == http.StatusTooManyRequests {
		return time.Minute, true
	}
	return 0, false
}

func refusal(status int, write bool) error {
	switch {
	case status == http.StatusUnauthorized:
		return ErrCredential
	case status == http.StatusForbidden:
		return connector.ErrDenied
	case status == http.StatusNotFound || status == http.StatusGone:
		return connector.ErrNotFound
	case status >= 500 && write:
		return connector.ErrUncertain
	}
	return errors.New("unexpected answer")
}

// fetch performs a signed request on the API and waits out rate limits. It
// returns the body and, for listings, the address of the next page.
func (s *session) fetch(ctx context.Context, method, address string, body []byte) ([]byte, string, int, error) {
	var last cached
	if method == http.MethodGet {
		s.mu.Lock()
		last = s.etags[address]
		s.mu.Unlock()
	}
	for attempt := 0; ; attempt++ {
		token, err := s.bearer(ctx)
		if err != nil {
			return nil, "", 0, err
		}
		resp, err := s.roundTrip(ctx, method, address, token, "", body, last.etag) //nolint:bodyclose // closed or handed on below
		if err != nil {
			return nil, "", 0, err
		}
		if wait, is := limited(resp); is {
			cloudhttp.Drain(resp)
			if wait > maxWait || attempt >= 3 {
				return nil, "", resp.StatusCode, fmt.Errorf("%w; it asks to wait %s", ErrThrottled, wait.Round(time.Second))
			}
			if err := s.sleep(ctx, wait); err != nil {
				return nil, "", 0, err
			}
			continue
		}
		// Unchanged since it was asked for: GitHub does not count this against
		// the primary limit.
		if resp.StatusCode == http.StatusNotModified && last.etag != "" {
			cloudhttp.Drain(resp)
			return last.body, last.next, http.StatusOK, nil
		}
		next, etag := s.nextLink(resp.Header.Get("Link")), resp.Header.Get("ETag")
		b, err := cloudhttp.ReadLimited(resp, maxJSON)
		if err != nil {
			return nil, "", 0, fmt.Errorf("github: %w", err)
		}
		if resp.StatusCode >= 300 {
			return b, "", resp.StatusCode, fmt.Errorf("github: %w (http %d)", refusal(resp.StatusCode, method != http.MethodGet), resp.StatusCode)
		}
		if method == http.MethodGet && etag != "" && len(b) < 1<<20 {
			s.mu.Lock()
			if len(s.etags) < 10_000 {
				s.etags[address] = cached{etag, b, next}
			}
			s.mu.Unlock()
		}
		return b, next, resp.StatusCode, nil
	}
}

// nextLink takes the next page from the Link header, only if it stays on the
// configured API.
func (s *session) nextLink(header string) string {
	for _, part := range strings.Split(header, ",") {
		target, rel, ok := strings.Cut(strings.TrimSpace(part), ";")
		if ok && strings.TrimSpace(rel) == `rel="next"` {
			v := strings.Trim(strings.TrimSpace(target), "<>")
			if strings.HasPrefix(v, s.set.api+"/") {
				return v
			}
			return "elsewhere"
		}
	}
	return ""
}

func (s *session) address(path string, q url.Values) string {
	v := s.set.api + path
	if len(q) > 0 {
		v += "?" + q.Encode()
	}
	return v
}

// get decodes one object.
func (s *session) get(ctx context.Context, path string, into any) error {
	b, _, _, err := s.fetch(ctx, http.MethodGet, s.address(path, nil), nil)
	if err != nil {
		return err
	}
	if json.Unmarshal(b, into) != nil {
		return errors.New("github: the answer could not be parsed")
	}
	return nil
}

var errShape = errors.New("github: the answer lacks a field that this connector relies on; see the connector's documentation")

// list walks the pages of a listing. field names the list inside the answer,
// empty when the answer is the list.
func list[T any](ctx context.Context, s *session, path string, q url.Values, field string, fn func(T) error) error {
	v := url.Values{"per_page": {"100"}}
	for k, x := range q {
		v[k] = x
	}
	address := s.address(path, v)
	seen := map[string]bool{}
	for range maxPages {
		b, next, _, err := s.fetch(ctx, http.MethodGet, address, nil)
		if err != nil {
			return err
		}
		var items []T
		if field == "" {
			if json.Unmarshal(b, &items) != nil || items == nil {
				return errShape
			}
		} else {
			var a map[string]json.RawMessage
			if json.Unmarshal(b, &a) != nil || a[field] == nil || json.Unmarshal(a[field], &items) != nil {
				return errShape
			}
		}
		for _, x := range items {
			if err := fn(x); err != nil {
				return err
			}
		}
		if next == "" {
			return nil
		}
		if next == "elsewhere" || seen[next] {
			return errors.New("github: a listing did not say how to go on within the configured API")
		}
		seen[next] = true
		address = next
	}
	return errors.New("github: a listing has too many pages")
}

// download streams a release asset. GitHub answers with the bytes or with a
// redirect, which is followed without the credential.
func (s *session) download(ctx context.Context, path string, limit int64) (io.ReadCloser, error) {
	token, err := s.bearer(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := s.roundTrip(ctx, http.MethodGet, s.address(path, nil), token, "application/octet-stream", nil, "") //nolint:bodyclose // closed or handed on below
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusTemporaryRedirect {
		location := resp.Header.Get("Location")
		cloudhttp.Drain(resp)
		if resp, err = s.roundTrip(ctx, http.MethodGet, location, "", "application/octet-stream", nil, ""); err != nil { //nolint:bodyclose // closed or handed on below
			return nil, err
		}
	}
	if resp.StatusCode != http.StatusOK {
		cloudhttp.Drain(resp)
		return nil, fmt.Errorf("github download: %w (http %d)", refusal(resp.StatusCode, false), resp.StatusCode)
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, limit), resp.Body}, nil
}
