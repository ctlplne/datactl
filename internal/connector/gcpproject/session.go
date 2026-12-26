package gcpproject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
	"github.com/ctlplne/datactl/internal/connector/gcs"
	"github.com/ctlplne/datactl/internal/netx"
)

// wrapTransport replaces the transport. Only tests set it.
var wrapTransport func(*netx.Policy) *http.Transport

var retryBase = 500 * time.Millisecond

const (
	defaultParallel = 4
	defaultRPS      = 20
	maxPages        = 2000
	maxBody         = 16 << 20
)

type session struct {
	cfg   connector.Config
	set   *settings
	http  *cloudhttp.Client
	token *cloudhttp.Cached

	mu       sync.Mutex
	denials  map[string]bool
	found    []found
	complete bool
	unlisted cloudstore.Gaps
	projects []project
}

func newSession(cfg connector.Config, set *settings) (*session, error) {
	tr := cfg.Net.Transport()
	if wrapTransport != nil {
		tr = wrapTransport(cfg.Net)
	}
	s := &session{cfg: cfg, set: set, http: cloudhttp.New(tr, cfg.Budget, defaultParallel, defaultRPS), denials: map[string]bool{}}
	s.http.RetryBase = retryBase
	tokens, err := gcs.Tokens(cfg, s.http, cloudScope)
	if err != nil {
		return nil, fmt.Errorf("gcp_project: %w", err)
	}
	s.token = tokens
	return s, nil
}

// Close implements connector.Session.
func (s *session) Close() error {
	s.http.Close()
	return nil
}

// apiError is a refused or failed read. It names the permission and the status
// of Google, never the message.
type apiError struct {
	permission, code string
	state            connector.ObjectState
}

func (e *apiError) Error() string { return "gcp_project " + e.permission + ": " + e.code }

func (e *apiError) Is(target error) bool {
	return target == connector.ErrDenied && e.state == connector.StateDenied
}

func (s *session) signIn(ctx context.Context) (string, error) {
	tok, err := s.token.Token(ctx)
	if err == nil {
		return tok, nil
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	var refused *cloudhttp.ErrTokenRefused
	if errors.As(err, &refused) {
		return "", &apiError{permission: "sign-in", code: refused.Error(), state: connector.StateDenied}
	}
	return "", &apiError{permission: "sign-in", code: "no token could be got", state: connector.StateUnreadable}
}

// read sends one request and decodes the answer. permission is the IAM
// permission that the request needs. body is nil for a GET.
func (s *session) read(ctx context.Context, permission, method, host, path string, query url.Values, body []byte, into any) error {
	token, err := s.signIn(ctx)
	if err != nil {
		return err
	}
	target := "https://" + host + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	resp, err := s.http.Do(ctx, func() (*http.Request, error) { //nolint:bodyclose // Drain closes it on every path
		var r io.Reader
		if body != nil {
			r = strings.NewReader(string(body))
		}
		req, err := http.NewRequest(method, target, r)
		if err != nil {
			return nil, errors.New("gcp_project: an address could not be built")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	})
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		code := "request failed"
		if errors.Is(err, netx.ErrNotAllowed) {
			code = "the host is not allowed"
		}
		return &apiError{permission: permission, code: code, state: connector.StateUnreadable}
	}
	defer cloudhttp.Drain(resp)
	b, err := cloudhttp.ReadLimited(resp, maxBody)
	if err != nil {
		return &apiError{permission: permission, code: "the answer could not be read", state: connector.StateUnreadable}
	}
	if resp.StatusCode/100 == 2 {
		if json.Unmarshal(b, into) != nil {
			return &apiError{permission: permission, code: "the answer could not be read", state: connector.StateUnreadable}
		}
		return nil
	}
	var e struct {
		Error struct {
			Status  string `json:"status"`
			Details []struct {
				Reason string `json:"reason"`
			} `json:"details"`
		} `json:"error"`
	}
	_ = json.Unmarshal(b, &e)
	code := cloudhttp.SafeToken(e.Error.Status)
	reasons := ""
	for _, d := range e.Error.Details {
		if r := cloudhttp.SafeToken(d.Reason); r != "" {
			reasons = r
		}
	}
	if reasons != "" {
		code = reasons
	}
	if code == "" {
		code = fmt.Sprintf("http status %d", resp.StatusCode)
	}
	out := &apiError{permission: permission, code: code, state: connector.StateUnreadable}
	quota := strings.Contains(code, "QUOTA") || strings.Contains(code, "RATE_LIMIT") || code == "RESOURCE_EXHAUSTED"
	switch {
	case resp.StatusCode == http.StatusForbidden && code == "SERVICE_DISABLED":
		// The documented reason of an API that is not enabled. Another 403 is
		// a refusal.
		out.state = connector.StateOff
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable || quota:
		// Compute answers 403 for a quota as well.
		out.state = connector.StateThrottled
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized:
		out.state = connector.StateDenied
		s.mu.Lock()
		s.denials[permission] = true
		s.mu.Unlock()
	}
	return out
}

type probeKey struct{}

func probing(ctx context.Context) bool { return ctx.Value(probeKey{}) != nil }

// page is what every list of Google has, besides the list.
type page struct {
	NextPageToken string `json:"nextPageToken"`
	// Places that did not answer. What is in them is unknown.
	Unreachable     []string        `json:"unreachable"`
	Unreachables    []string        `json:"unreachables"`
	FailedLocations []string        `json:"failedLocations"`
	Warnings        json.RawMessage `json:"warnings"`
}

// list follows the pages of a list whose entries are in the member named field.
func (s *session) list(ctx context.Context, permission, host, path string, query url.Values, field string, each func(json.RawMessage) error) error {
	token := ""
	var incomplete error
	for range maxPages {
		q := url.Values{}
		for k, v := range query {
			q[k] = v
		}
		if token != "" {
			q.Set("pageToken", token)
		}
		var raw map[string]json.RawMessage
		if err := s.read(ctx, permission, http.MethodGet, host, path, q, nil, &raw); err != nil {
			return err
		}
		all, _ := json.Marshal(raw)
		var p page
		if json.Unmarshal(all, &p) != nil {
			return &apiError{permission: permission, code: "the answer could not be read", state: connector.StateUnreadable}
		}
		if len(p.Unreachable)+len(p.Unreachables)+len(p.FailedLocations) > 0 || len(p.Warnings) > 2 {
			incomplete = &apiError{permission: permission, code: "some locations did not answer", state: connector.StateUnreadable}
		}
		var items []json.RawMessage
		if v, ok := raw[field]; ok {
			if json.Unmarshal(v, &items) != nil {
				return &apiError{permission: permission, code: "the answer could not be read", state: connector.StateUnreadable}
			}
		}
		for _, it := range items {
			if err := each(it); err != nil {
				return err
			}
		}
		if p.NextPageToken == "" || probing(ctx) {
			return incomplete
		}
		token = p.NextPageToken
	}
	return &apiError{permission: permission, code: "the list did not end", state: connector.StateUnreadable}
}

// listScoped follows the pages of an aggregated list of Compute, which groups
// its entries by zone and region.
func (s *session) listScoped(ctx context.Context, permission, path, field string, each func(scope string, raw json.RawMessage) error) error {
	token := ""
	var incomplete error
	for range maxPages {
		q := url.Values{"returnPartialSuccess": {"true"}}
		if token != "" {
			q.Set("pageToken", token)
		}
		var res struct {
			page
			Items map[string]map[string]json.RawMessage `json:"items"`
		}
		if err := s.read(ctx, permission, http.MethodGet, hostCompute, path, q, nil, &res); err != nil {
			return err
		}
		if len(res.Unreachables) > 0 {
			incomplete = &apiError{permission: permission, code: "some locations did not answer", state: connector.StateUnreadable}
		}
		scopes := make([]string, 0, len(res.Items))
		for k := range res.Items {
			scopes = append(scopes, k)
		}
		slices.Sort(scopes)
		for _, scope := range scopes {
			var items []json.RawMessage
			if v, ok := res.Items[scope][field]; ok {
				if json.Unmarshal(v, &items) != nil {
					return &apiError{permission: permission, code: "the answer could not be read", state: connector.StateUnreadable}
				}
			}
			for _, it := range items {
				if err := each(scope, it); err != nil {
					return err
				}
			}
		}
		if res.NextPageToken == "" || probing(ctx) {
			return incomplete
		}
		token = res.NextPageToken
	}
	return &apiError{permission: permission, code: "the list did not end", state: connector.StateUnreadable}
}
