package slack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/version"
)

// Errors a caller can test for.
var (
	// ErrThrottled means Slack kept answering 429 until the retry budget ended.
	ErrThrottled = fmt.Errorf("slack: %w", cloudhttp.ErrThrottled)
	// ErrCredential means the token was refused: wrong, revoked or expired.
	ErrCredential = errors.New("slack: the token was refused")
	// ErrPlan means the method needs another Slack plan.
	ErrPlan = errors.New("slack: the workspace's plan does not offer this")
)

// The documented rate limit tiers, as the pause between two calls of a method.
const (
	tier2 = 3 * time.Second         // 20 and more a minute
	tier3 = 1200 * time.Millisecond // 50 and more a minute
	tier4 = 600 * time.Millisecond  // 100 and more a minute
	tierA = 100 * time.Millisecond  // auth.test: hundreds a minute
)

// paceScale stretches the pauses. Tests set it to zero.
var paceScale = 1.0

var retryBase = 500 * time.Millisecond

const (
	maxJSON  = 32 << 20
	maxPages = 100_000
)

type session struct {
	cfg connector.Config
	set *settings
	// tokenKey names the secret that signs in.
	tokenKey string
	hc       *cloudhttp.Client

	mu   sync.Mutex
	next map[string]time.Time // method to the earliest time of its next call

	who   *identity
	cache *directory
	// left says what was not read, and lost which threads could not be.
	left []string
	lost map[string]bool
}

func newSession(cfg connector.Config, set *settings, tokenKey string) *session {
	hc := cloudhttp.New(cfg.Net.Transport(), cfg.Budget, 2, 20)
	hc.RetryBase = retryBase
	return &session{cfg: cfg, set: set, tokenKey: tokenKey, hc: hc, next: map[string]time.Time{}}
}

func (s *session) Close() error { s.hc.Close(); return nil }

func (s *session) token(ctx context.Context, key string) (string, error) {
	if s.cfg.Secrets == nil {
		return "", fmt.Errorf("slack: secret %s is not available", key)
	}
	v, err := s.cfg.Secrets(ctx, key)
	if err != nil {
		return "", fmt.Errorf("slack: resolve secret %s: %w", key, err)
	}
	if v = strings.TrimSpace(v); v == "" {
		return "", fmt.Errorf("slack: secret %s is empty", key)
	}
	return v, nil
}

// pace waits until the method may be called again within its tier.
func (s *session) pace(ctx context.Context, method string, tier time.Duration) error {
	s.mu.Lock()
	now := time.Now()
	at := s.next[method]
	if at.Before(now) {
		at = now
	}
	s.next[method] = at.Add(time.Duration(float64(tier) * paceScale))
	s.mu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return ctx.Err()
}

// apiError is what Slack said instead of an answer: a short code and, for a
// missing scope, the scope.
type apiError struct{ code, needed string }

func (e apiError) wrap(method string) error {
	var kind error
	switch e.code {
	case "invalid_auth", "not_authed", "account_inactive", "token_revoked", "token_expired":
		kind = ErrCredential
	case "missing_scope", "not_in_channel", "access_denied", "not_allowed", "not_allowed_token_type", "restricted_action", "no_permission", "channel_is_limited_access",
		"not_visible", "not_an_admin", "team_access_not_granted":
		kind = connector.ErrDenied
	case "channel_not_found", "file_not_found", "file_deleted", "thread_not_found", "user_not_found", "no_such_subteam":
		kind = connector.ErrNotFound
	case "ratelimited":
		kind = ErrThrottled
	case "plan_upgrade_required", "not_an_enterprise", "feature_not_enabled", "team_not_on_enterprise", "paid_only":
		kind = ErrPlan
	default:
		return fmt.Errorf("slack %s: refused (%s)", method, e.code)
	}
	if e.needed != "" {
		return fmt.Errorf("slack %s: %w (%s, needs %s)", method, kind, e.code, e.needed)
	}
	return fmt.Errorf("slack %s: %w (%s)", method, kind, e.code)
}

type request struct {
	method string // Slack method name
	verb   string // GET or POST
	tier   time.Duration
	params url.Values
}

// call sends one method and decodes the answer. retry is false for writes.
func (s *session) call(ctx context.Context, r request, into any, retry bool) error {
	if err := s.pace(ctx, r.method, r.tier); err != nil {
		return err
	}
	tok, err := s.token(ctx, s.tokenKey)
	if err != nil {
		return err
	}
	build := func() (*http.Request, error) {
		address := hosts.api + "/api/" + r.method
		var req *http.Request
		var err error
		if r.verb == http.MethodPost {
			req, err = http.NewRequest(r.verb, address, strings.NewReader(r.params.Encode()))
			if err == nil {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
		} else {
			if len(r.params) > 0 {
				address += "?" + r.params.Encode()
			}
			req, err = http.NewRequest(http.MethodGet, address, nil)
		}
		if err != nil {
			return nil, errors.New("slack: the request could not be built")
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("User-Agent", "datactl/"+version.Get().Version)
		return req, nil
	}
	var resp *http.Response
	if retry {
		resp, err = s.hc.Do(ctx, build) //nolint:bodyclose // closed by ReadLimited
	} else {
		var req *http.Request
		if req, err = build(); err == nil {
			if resp, err = s.hc.HC.Do(req.WithContext(ctx)); err != nil { //nolint:bodyclose // closed by ReadLimited
				err = fmt.Errorf("%w: %w", connector.ErrUncertain, cloudhttp.Scrub(err))
			}
		}
	}
	if err != nil {
		return fmt.Errorf("slack %s: %w", r.method, err)
	}
	b, err := cloudhttp.ReadLimited(resp, maxJSON)
	if err != nil {
		return fmt.Errorf("slack %s: %w", r.method, err)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return fmt.Errorf("slack %s: %w", r.method, ErrThrottled)
	}
	if resp.StatusCode != http.StatusOK {
		if !retry && resp.StatusCode >= 500 {
			return fmt.Errorf("slack %s: %w (http %d)", r.method, connector.ErrUncertain, resp.StatusCode)
		}
		return fmt.Errorf("slack %s: unexpected answer (http %d)", r.method, resp.StatusCode)
	}
	var head struct {
		OK     bool   `json:"ok"`
		Error  string `json:"error"`
		Needed string `json:"needed"`
	}
	if json.Unmarshal(b, &head) != nil {
		return fmt.Errorf("slack %s: the answer could not be parsed", r.method)
	}
	if !head.OK {
		return apiError{code: cloudhttp.SafeToken(head.Error), needed: safeScope(head.Needed)}.wrap(r.method)
	}
	if into != nil && json.Unmarshal(b, into) != nil {
		return fmt.Errorf("slack %s: the answer could not be parsed", r.method)
	}
	return nil
}

func safeScope(v string) string {
	if len(v) > 64 || strings.Trim(v, "abcdefghijklmnopqrstuvwxyz.:_,") != "" {
		return ""
	}
	return v
}

func (s *session) get(ctx context.Context, method string, tier time.Duration, params url.Values, into any) error {
	return s.call(ctx, request{method: method, verb: http.MethodGet, tier: tier, params: params}, into, true)
}

// paged walks a cursor paged method. field names the list in the answer. An
// answer may be short and still have a next page, so only an empty cursor ends.
func paged[T any](ctx context.Context, s *session, r request, field string, fn func(T) error) error {
	params := url.Values{}
	for k, v := range r.params {
		params[k] = v
	}
	seen := map[string]bool{}
	for range maxPages {
		r.params = params
		var raw map[string]json.RawMessage
		if err := s.call(ctx, r, &raw, true); err != nil {
			return err
		}
		var list []T
		if v, ok := raw[field]; !ok || json.Unmarshal(v, &list) != nil {
			return fmt.Errorf("slack %s: the answer has no %s", r.method, field)
		}
		for _, x := range list {
			if err := fn(x); err != nil {
				return err
			}
		}
		var meta struct {
			Next string `json:"next_cursor"`
		}
		if v, ok := raw["response_metadata"]; ok {
			_ = json.Unmarshal(v, &meta)
		}
		if meta.Next == "" {
			// admin methods put the cursor beside the list.
			if v, ok := raw["next_cursor"]; ok {
				_ = json.Unmarshal(v, &meta.Next)
			}
		}
		if meta.Next == "" {
			return nil
		}
		if seen[meta.Next] {
			return fmt.Errorf("slack %s: Slack repeated a page", r.method)
		}
		seen[meta.Next] = true
		params.Set("cursor", meta.Next)
	}
	return fmt.Errorf("slack %s: too many pages", r.method)
}

func (s *session) pages(method string, tier time.Duration, params url.Values) request {
	return request{method: method, verb: http.MethodGet, tier: tier, params: params}
}
