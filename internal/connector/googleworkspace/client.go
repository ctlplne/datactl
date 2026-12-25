package googleworkspace

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
)

// Errors a caller can test for.
var (
	// ErrThrottled means Google kept refusing for load until the retry budget ended.
	ErrThrottled = fmt.Errorf("googleworkspace: %w", cloudhttp.ErrThrottled)
	// ErrChanged means the file is no longer the revision that was listed.
	ErrChanged = errors.New("googleworkspace: the file changed since it was listed")
	// ErrCredential means the credential was rejected. It is not a missing permission.
	ErrCredential = errors.New("googleworkspace: the credential was rejected")
	// ErrDownloadBlocked means the owner has switched off downloading.
	ErrDownloadBlocked = errors.New("googleworkspace: download of this file is disabled")
	// ErrExportTooLarge means a Google document is larger than Google exports.
	ErrExportTooLarge = errors.New("googleworkspace: the document is larger than the export limit")
	// ErrNoContent means the item has no content to read, such as a shortcut or a form.
	ErrNoContent = errors.New("googleworkspace: the item has no content that can be read")
)

const maxJSON = 32 << 20

type session struct {
	cfg        connector.Config
	set        *settings
	hc         *cloudhttp.Client
	keySetting string
	changer    bool
	federated  *cloudhttp.Cached
	backoff    time.Duration

	mu     sync.Mutex
	tok    map[string]*cloudhttp.Cached
	people *people    // the users of the customer, read once
	dir    *directory // and their domains and groups
}

var retryBase = 500 * time.Millisecond

func newSession(cfg connector.Config, set *settings, keySetting string) *session {
	tr := cfg.Net.Transport()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	hc := cloudhttp.New(tr, cfg.Budget, defaultInFlight, defaultRPS)
	hc.RetryBase = retryBase
	s := &session{cfg: cfg, set: set, hc: hc, keySetting: keySetting, backoff: retryBase, tok: map[string]*cloudhttp.Cached{}}
	s.federated = &cloudhttp.Cached{Fetch: s.federatedToken}
	return s
}

func (s *session) Close() error { s.hc.Close(); return nil }

// Requests reports how many HTTP requests the session has made.
func (s *session) Requests() int64 { return s.hc.Requests() }

// call is one API request on behalf of a person.
type call struct {
	method  string
	base    string
	path    string // escaped
	query   url.Values
	body    []byte
	header  http.Header
	subject string
	scope   string
	why     purpose
}

// do sends a call, renews a rejected token once and retries the refusals for
// load that Google reports with status 403.
func (s *session) do(ctx context.Context, c call) (*http.Response, error) {
	renewed := false
	for attempt := 0; ; attempt++ {
		tok, err := s.token(ctx, c.subject, c.scope, c.why)
		if err != nil {
			return nil, err
		}
		resp, err := s.hc.Do(ctx, func() (*http.Request, error) {
			raw := c.base + c.path
			if len(c.query) > 0 {
				raw += "?" + c.query.Encode()
			}
			var body io.Reader
			if c.body != nil {
				body = strings.NewReader(string(c.body))
			}
			r, err := http.NewRequest(c.method, raw, body)
			if err != nil {
				return nil, cloudhttp.Scrub(err)
			}
			if !googleHost(r.URL) {
				return nil, errors.New("googleworkspace: a delegated token goes to hosts of Google only")
			}
			for k, v := range c.header {
				r.Header[k] = v
			}
			if c.body != nil {
				r.Header.Set("Content-Type", "application/json")
			}
			r.Header.Set("Authorization", "Bearer "+tok)
			return r, nil
		})
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && !renewed {
			renewed = true
			cloudhttp.Drain(resp)
			s.cache(strings.ToLower(c.subject), c.scope).Invalidate()
			continue
		}
		if resp.StatusCode != http.StatusForbidden {
			return resp, nil
		}
		e := readError(resp)
		if !e.throttled() || attempt >= cloudhttp.MaxAttempts-1 {
			// Give the classified answer back as a response the caller can read again.
			resp.Body = io.NopCloser(strings.NewReader(e.raw))
			return resp, nil
		}
		d := min(s.backoff<<attempt, 20*time.Second)
		t := time.NewTimer(d/2 + time.Duration(rand.Int64N(int64(d)/2+1)))
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

// apiError is a classified answer. The message is used for matching only.
type apiError struct {
	status int
	reason string
	gstat  string
	raw    string
}

func readError(resp *http.Response) apiError {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	e := apiError{status: resp.StatusCode, raw: string(b)}
	var x struct {
		Error struct {
			Status string `json:"status"`
			Errors []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
			Details []struct {
				Reason string `json:"reason"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(b, &x) == nil {
		if len(x.Error.Errors) > 0 {
			e.reason = cloudhttp.SafeToken(x.Error.Errors[0].Reason)
		}
		if e.reason == "" && len(x.Error.Details) > 0 {
			e.reason = cloudhttp.SafeToken(x.Error.Details[0].Reason)
		}
		e.gstat = cloudhttp.SafeToken(x.Error.Status)
	}
	return e
}

func (e apiError) throttled() bool {
	switch e.reason {
	case "rateLimitExceeded", "userRateLimitExceeded", "sharingRateLimitExceeded", "dailyLimitExceeded", "RATE_LIMIT_EXCEEDED":
		return true
	}
	return e.status == http.StatusTooManyRequests || e.status == http.StatusServiceUnavailable
}

// httpError keeps the status of an answer for callers that need it.
type httpError struct {
	status int
	err    error
}

func (h httpError) Error() string { return h.err.Error() }
func (h httpError) Unwrap() error { return h.err }

func (e apiError) wrap(op string) error { return httpError{status: e.status, err: e.classify(op)} }

func (e apiError) classify(op string) error {
	code := e.reason
	if code == "" {
		code = e.gstat
	}
	if code == "" {
		code = fmt.Sprintf("http %d", e.status)
	}
	switch {
	case e.status == http.StatusUnauthorized:
		return fmt.Errorf("googleworkspace %s: %w (%s)", op, ErrCredential, code)
	case e.throttled():
		return fmt.Errorf("googleworkspace %s: %w (%s)", op, ErrThrottled, code)
	case e.reason == "exportSizeLimitExceeded" || e.reason == "fileNotExportable":
		return fmt.Errorf("googleworkspace %s: %w", op, ErrExportTooLarge)
	case e.reason == "cannotDownloadFile" || e.reason == "fileNotDownloadable" || e.reason == "cannotExportFile" || e.reason == "downloadRestrictedForRevision" || e.reason == "cannotDownloadAbusiveFile":
		return fmt.Errorf("googleworkspace %s: %w: %w (%s)", op, ErrDownloadBlocked, connector.ErrDenied, code)
	case e.status == http.StatusForbidden || e.gstat == "PERMISSION_DENIED":
		return fmt.Errorf("googleworkspace %s: %w (%s)", op, connector.ErrDenied, code)
	case e.status == http.StatusNotFound:
		return fmt.Errorf("googleworkspace %s: %w (%s)", op, connector.ErrNotFound, code)
	}
	return fmt.Errorf("googleworkspace %s: unexpected answer (http %d, %s)", op, e.status, code)
}

// getJSON sends a call and decodes the answer.
func (s *session) getJSON(ctx context.Context, op string, c call, into any) error {
	if c.method == "" {
		c.method = http.MethodGet
	}
	resp, err := s.do(ctx, c) //nolint:bodyclose // closed by readError or ReadLimited
	if err != nil {
		return fmt.Errorf("googleworkspace %s: %w", op, err)
	}
	if resp.StatusCode/100 != 2 {
		return readError(resp).wrap(op)
	}
	b, err := cloudhttp.ReadLimited(resp, maxJSON)
	if err != nil {
		return fmt.Errorf("googleworkspace %s: %w", op, err)
	}
	if into != nil && len(b) > 0 {
		if json.Unmarshal(b, into) != nil {
			return fmt.Errorf("googleworkspace %s: response could not be parsed", op)
		}
	}
	return nil
}
