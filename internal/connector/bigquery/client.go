package bigquery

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
)

// ErrCredential means that the credential itself was rejected.
var ErrCredential = errors.New("bigquery: the credential was rejected")

// ErrThrottled means that the service kept refusing for load.
var ErrThrottled = fmt.Errorf("bigquery: %w", cloudhttp.ErrThrottled)

// ErrBytesBilled means that a query would bill more than max_bytes_billed. It
// fails without charge (jobs/query).
var ErrBytesBilled = errors.New("bigquery: the query would bill more than max_bytes_billed")

const (
	maxAnswer = 32 << 20
	maxPages  = 10000
)

type session struct {
	cfg  connector.Config
	set  *settings
	hc   *cloudhttp.Client
	auth *cloudhttp.Google
	tok  *cloudhttp.Cached
	// tokens of the reads that do not accept the read-only scope, by scope
	other map[string]*cloudhttp.Cached

	mu    sync.Mutex
	roles map[string]rolePermissions
}

var retryBase = 500 * time.Millisecond

func newSession(cfg connector.Config, set *settings, forChanges bool) *session {
	hc := cloudhttp.New(cfg.Net.Transport(), cfg.Budget, 4, 20)
	hc.RetryBase = retryBase
	s := &session{cfg: cfg, set: set, hc: hc, roles: map[string]rolePermissions{}, other: map[string]*cloudhttp.Cached{}}
	g := &cloudhttp.Google{Client: hc, Scope: scopeRead, FederatedScope: scopeRead}
	if forChanges {
		g.Scope, g.FederatedScope = scopeChange, scopeChange
	}
	switch {
	case forChanges:
		g.Key, g.TokenURL = func(ctx context.Context) (string, error) { return s.secret(ctx, "change_service_account_key") }, set.token.String()+tokenPath(set.token)
	case set.mode == ModeServiceAccountKey:
		g.Key, g.TokenURL = func(ctx context.Context) (string, error) { return s.secret(ctx, "service_account_key") }, set.token.String()+tokenPath(set.token)
	case set.mode == ModeMetadata:
		g.MetadataURL = set.metadata.String()
	default:
		g.SubjectToken = func(ctx context.Context) (string, error) {
			raw, err := cfg.File(ctx, set.tokenFile)
			if err != nil || strings.TrimSpace(string(raw)) == "" {
				return "", errors.New("the subject token file cannot be read")
			}
			return strings.TrimSpace(string(raw)), nil
		}
		g.Audience, g.SubjectType, g.Email = set.audience, set.tokenTyp, set.email
		g.STSURL, g.IAMURL = set.sts.String(), set.creds.String()
	}
	s.auth = g
	s.tok = &cloudhttp.Cached{Fetch: g.Fetch}
	return s
}

// token returns the source of tokens for a scope. The session for changes has
// one token for everything.
func (s *session) token(scope string) *cloudhttp.Cached {
	if scope == "" || s.auth.Scope == scopeChange {
		return s.tok
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.other[scope]; ok {
		return t
	}
	g := *s.auth
	g.Scope, g.FederatedScope = scope, scope
	t := &cloudhttp.Cached{Fetch: g.Fetch}
	s.other[scope] = t
	return t
}

// tokenPath is empty: the path of the token URL is part of it already.
func tokenPath(*url.URL) string { return "" }

func (s *session) secret(ctx context.Context, key string) (string, error) {
	if s.cfg.Secrets == nil {
		return "", fmt.Errorf("bigquery: secret %s is not available", key)
	}
	v, err := s.cfg.Secrets(ctx, key)
	if err != nil {
		return "", fmt.Errorf("bigquery: resolve secret %s: %w", key, err)
	}
	if strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("bigquery: secret %s is empty", key)
	}
	return v, nil
}

func (s *session) Close() error { s.hc.Close(); return nil }

type apiError struct {
	status int
	reason string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("bigquery: refused (http %d, %s)", e.status, e.reason)
}

// Unwrap says what kind of refusal it is. The message of the service is not
// kept, because it can name resources and quote a statement.
func (e *apiError) Unwrap() error {
	switch {
	case e.reason == "bytesBilledLimitExceeded":
		return ErrBytesBilled
	case e.status == http.StatusTooManyRequests, e.status == http.StatusServiceUnavailable, e.reason == "rateLimitExceeded", e.reason == "quotaExceeded":
		return ErrThrottled
	case e.status == http.StatusUnauthorized:
		return ErrCredential
	case e.status == http.StatusForbidden:
		return connector.ErrDenied
	case e.status == http.StatusNotFound:
		return connector.ErrNotFound
	case e.status == http.StatusConflict, e.status == http.StatusPreconditionFailed:
		return connector.ErrConflict
	}
	return nil
}

type call struct {
	method string
	base   *url.URL
	path   string // escaped
	query  url.Values
	body   any
	header http.Header
	scope  string // only when the read-only scope is not accepted
}

// do sends a request and decodes the answer into out.
func (s *session) do(ctx context.Context, c call, out any) error {
	var body []byte
	if c.body != nil {
		var err error
		if body, err = json.Marshal(c.body); err != nil {
			return err
		}
	}
	renewed := false
	for {
		resp, err := s.hc.Do(ctx, func() (*http.Request, error) { //nolint:bodyclose // closed by ReadLimited or Drain on every path
			u := c.base.Scheme + "://" + c.base.Host + c.base.EscapedPath() + c.path
			if len(c.query) > 0 {
				u += "?" + c.query.Encode()
			}
			req, err := http.NewRequest(c.method, u, strings.NewReader(string(body)))
			if err != nil {
				return nil, cloudhttp.Scrub(err)
			}
			for k, v := range c.header {
				req.Header[k] = v
			}
			if c.body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			tok, err := s.token(c.scope).Token(ctx)
			if err != nil {
				var refused *cloudhttp.ErrTokenRefused
				if errors.As(err, &refused) {
					err = fmt.Errorf("%w: %w", ErrCredential, err)
				}
				return nil, fmt.Errorf("bigquery: token: %w", err)
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			return req, nil
		})
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusUnauthorized && !renewed {
			renewed = true
			cloudhttp.Drain(resp)
			s.token(c.scope).Invalidate()
			continue
		}
		b, err := cloudhttp.ReadLimited(resp, maxAnswer)
		if err != nil {
			return fmt.Errorf("bigquery: %w", err)
		}
		if resp.StatusCode/100 != 2 {
			return parseError(resp.StatusCode, b)
		}
		if out != nil && json.Unmarshal(b, out) != nil {
			return errors.New("bigquery: unreadable answer")
		}
		return nil
	}
}

func parseError(status int, b []byte) error {
	var x struct {
		Error struct {
			Status string `json:"status"`
			Errors []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
		} `json:"error"`
	}
	e := &apiError{status: status}
	if json.Unmarshal(b, &x) == nil {
		if len(x.Error.Errors) > 0 {
			e.reason = cloudhttp.SafeToken(x.Error.Errors[0].Reason)
		}
		if e.reason == "" {
			e.reason = cloudhttp.SafeToken(x.Error.Status)
		}
	}
	return e
}

func (s *session) get(ctx context.Context, path string, query url.Values, out any) error {
	return s.do(ctx, call{method: http.MethodGet, base: s.set.api, path: path, query: query}, out)
}

func (s *session) projectPath() string {
	return "/bigquery/v2/projects/" + url.PathEscape(s.set.project)
}

func (s *session) datasetPath(d string) string {
	return s.projectPath() + "/datasets/" + url.PathEscape(d)
}

func (s *session) tablePath(d, t string) string {
	return s.datasetPath(d) + "/tables/" + url.PathEscape(t)
}

// pages calls fetch with each page token until there is none.
func pages(fetch func(token string) (next string, err error)) error {
	token := ""
	for range maxPages {
		next, err := fetch(token)
		if err != nil || next == "" {
			return err
		}
		if next == token {
			return errors.New("bigquery: the service repeated its page token")
		}
		token = next
	}
	return fmt.Errorf("%w: a listing has too many pages", connector.ErrIncomplete)
}
