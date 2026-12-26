package gitlab

import (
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

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/version"
)

// Errors a caller can test for.
var (
	ErrThrottled  = fmt.Errorf("gitlab: %w", cloudhttp.ErrThrottled)
	ErrCredential = errors.New("gitlab: the token was refused")
	// ErrLFS marks a file whose content is kept by Git LFS and is not read.
	ErrLFS = errors.New("gitlab: the file is stored with Git LFS and was not read")
)

const (
	maxJSON  = 64 << 20
	maxPages = 100_000
	maxItems = 1_000_000
)

type session struct {
	cfg connector.Config
	set *settings
	key string // name of the secret
	hc  *cloudhttp.Client

	mu   sync.Mutex
	left []string
}

func newSession(cfg connector.Config, set *settings, key string) *session {
	return &session{cfg: cfg, set: set, key: key, hc: cloudhttp.New(cfg.Net.Transport(), cfg.Budget, 2, 10)}
}

func (s *session) Close() error { s.hc.Close(); return nil }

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

// send performs one request. Reads are retried on throttling and server errors
// by the client, honouring Retry-After; writes are sent once.
func (s *session) send(ctx context.Context, method, address string, form url.Values) (*http.Response, error) {
	if s.cfg.Secrets == nil {
		return nil, fmt.Errorf("gitlab: secret %s is not available", s.key)
	}
	token, err := s.cfg.Secrets(ctx, s.key)
	if err != nil {
		return nil, fmt.Errorf("gitlab: resolve secret %s: %w", s.key, err)
	}
	if token = strings.TrimSpace(token); token == "" {
		return nil, fmt.Errorf("gitlab: secret %s is empty", s.key)
	}
	build := func() (*http.Request, error) {
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req, err := http.NewRequestWithContext(ctx, method, address, body)
		if err != nil {
			return nil, errors.New("gitlab: the request could not be built")
		}
		req.Header.Set("Private-Token", token)
		req.Header.Set("User-Agent", "datactl/"+version.Get().Version)
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		return req, nil
	}
	var resp *http.Response
	if method == http.MethodGet {
		resp, err = s.hc.Do(ctx, build) //nolint:bodyclose // returned to the caller
	} else {
		var req *http.Request
		if req, err = build(); err == nil {
			if resp, err = s.hc.HC.Do(req); err != nil { //nolint:bodyclose // returned to the caller
				err = fmt.Errorf("%w: %w", connector.ErrUncertain, cloudhttp.Scrub(err))
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("gitlab: %w", err)
	}
	var kind error
	switch {
	case resp.StatusCode < 300:
		return resp, nil
	case resp.StatusCode == http.StatusUnauthorized:
		kind = ErrCredential
	case resp.StatusCode == http.StatusForbidden:
		kind = connector.ErrDenied
	case resp.StatusCode == http.StatusNotFound:
		kind = connector.ErrNotFound
	case resp.StatusCode == http.StatusTooManyRequests:
		kind = ErrThrottled
	case resp.StatusCode >= 500 && method != http.MethodGet:
		kind = connector.ErrUncertain
	default:
		kind = errors.New("unexpected answer")
	}
	cloudhttp.Drain(resp)
	return nil, fmt.Errorf("gitlab: %w (http %d)", kind, resp.StatusCode)
}

func (s *session) address(path string, q url.Values) string {
	v := s.set.api + path
	if len(q) > 0 {
		v += "?" + q.Encode()
	}
	return v
}

func (s *session) body(ctx context.Context, address string) ([]byte, string, error) {
	resp, err := s.send(ctx, http.MethodGet, address, nil) //nolint:bodyclose // closed by ReadLimited
	if err != nil {
		return nil, "", err
	}
	next := s.nextLink(resp.Header.Get("Link"))
	b, err := cloudhttp.ReadLimited(resp, maxJSON)
	if err != nil {
		return nil, "", fmt.Errorf("gitlab: %w", err)
	}
	return b, next, nil
}

func (s *session) get(ctx context.Context, path string, into any) error {
	b, _, err := s.body(ctx, s.address(path, nil))
	if err != nil {
		return err
	}
	if json.Unmarshal(b, into) != nil {
		return errors.New("gitlab: the answer could not be parsed")
	}
	return nil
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

var errShape = errors.New("gitlab: the answer lacks a field that this connector relies on; see the connector's documentation")

// list walks the pages of a listing.
func list[T any](ctx context.Context, s *session, path string, q url.Values, fn func(T) error) error {
	v := url.Values{"per_page": {"100"}}
	for k, x := range q {
		v[k] = x
	}
	address := s.address(path, v)
	seen := map[string]bool{}
	for range maxPages {
		b, next, err := s.body(ctx, address)
		if err != nil {
			return err
		}
		var items []T
		if json.Unmarshal(b, &items) != nil || items == nil {
			return errShape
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
			return errors.New("gitlab: a listing did not say how to go on within the configured API")
		}
		seen[next] = true
		address = next
	}
	return errors.New("gitlab: a listing has too many pages")
}

func pid(id int64) string { return strconv.FormatInt(id, 10) }
