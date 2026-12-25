package gcs

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
)

// Errors a caller can test for. Each wraps a connector error where one fits.
var (
	// ErrKeyUnavailable means the object is encrypted with a key this credential cannot use.
	ErrKeyUnavailable = errors.New("gcs: encryption key is not usable by this credential")
	// ErrSoftDeleted means the object is no longer live and a soft-delete policy
	// still holds it. It also matches connector.ErrNotFound: there is no live
	// object to read, but the data exists until the policy lets it go.
	ErrSoftDeleted = errors.New("gcs: object is not live; a soft-delete policy still holds it")
	// ErrThrottled means the service kept refusing for load until the retry budget ended.
	ErrThrottled = fmt.Errorf("gcs: %w", cloudhttp.ErrThrottled)
	// ErrChanged means the object is no longer the generation that was listed.
	ErrChanged = errors.New("gcs: object generation changed since it was listed")
	// ErrCredential means the credential itself was rejected: wrong, expired or revoked. It is not a missing permission.
	ErrCredential = errors.New("gcs: the credential was rejected")
)

const maxJSON = 32 << 20

type session struct {
	cfg connector.Config
	set *settings
	hc  *cloudhttp.Client
	bps int64

	mu   sync.Mutex
	tok  map[string]*cloudhttp.Cached
	prot map[string]map[string]string // bucket protection by name
}

var retryBase = 500 * time.Millisecond

func newSession(ctx context.Context, cfg connector.Config, set *settings) (*session, error) {
	tr := cfg.Net.Transport()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if set.caFile != "" {
		pool, err := cfg.Authorities(ctx, set.caFile)
		if err != nil {
			return nil, fmt.Errorf("gcs: ca_file: %w", err)
		}
		tlsCfg.RootCAs = pool
	}
	tr.TLSClientConfig = tlsCfg
	hc := cloudhttp.New(tr, cfg.Budget, defaultConcurrency, defaultRPS)
	hc.RetryBase = retryBase
	return &session{cfg: cfg, set: set, hc: hc, bps: cfg.Budget.BytesPerSecond, tok: map[string]*cloudhttp.Cached{}, prot: map[string]map[string]string{}}, nil
}

func (s *session) Close() error { s.hc.Close(); return nil }

// Requests reports how many HTTP requests the session has made.
func (s *session) Requests() int64 { return s.hc.Requests() }

type call struct {
	method string
	base   *url.URL
	path   string // escaped, appended to the base path
	query  url.Values
	header http.Header
	body   []byte
	aud    string
}

func (s *session) do(ctx context.Context, c call) (*http.Response, error) {
	aud := c.aud
	if aud == "" {
		aud = audStorage
	}
	renewed := false
	for {
		resp, err := s.hc.Do(ctx, func() (*http.Request, error) {
			raw := c.base.Scheme + "://" + c.base.Host + strings.TrimRight(c.base.EscapedPath(), "/") + c.path
			if len(c.query) > 0 {
				raw += "?" + c.query.Encode()
			}
			var body io.Reader
			if c.body != nil {
				body = strings.NewReader(string(c.body))
			}
			req, err := http.NewRequest(c.method, raw, body)
			if err != nil {
				return nil, cloudhttp.Scrub(err)
			}
			for k, v := range c.header {
				req.Header[k] = v
			}
			if c.body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			return req, s.authorize(ctx, req, aud)
		})
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && !renewed {
			renewed = true
			cloudhttp.Drain(resp)
			s.tokens(aud).Invalidate()
			continue
		}
		return resp, nil
	}
}

// bucketPath is the escaped path of a bucket resource.
func bucketPath(bucket string, rest ...string) string {
	p := "/storage/v1/b/" + url.PathEscape(bucket)
	for _, r := range rest {
		p += "/" + r
	}
	return p
}

func objectPath(bucket, name string) string { return bucketPath(bucket, "o", url.PathEscape(name)) }

// apiError is a classified provider answer. The message is not kept: it can
// name resources and is not needed.
type apiError struct {
	status int
	reason string // first reason of the error list
	gstat  string // google.rpc status such as PERMISSION_DENIED
	text   string // lower-cased message, used only for matching
}

func readError(resp *http.Response) apiError {
	e := apiError{status: resp.StatusCode}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var x struct {
		Error struct {
			Message string `json:"message"`
			Status  string `json:"status"`
			Errors  []struct {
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
		e.text = strings.ToLower(x.Error.Message)
	}
	cloudhttp.Drain(resp)
	return e
}

func (e apiError) throttled() bool {
	switch e.reason {
	case "rateLimitExceeded", "userRateLimitExceeded", "backendError", "RATE_LIMIT_EXCEEDED":
		return true
	}
	return e.status == http.StatusTooManyRequests || e.status == http.StatusServiceUnavailable
}

func (e apiError) credential() bool {
	return e.status == http.StatusUnauthorized || e.reason == "authError" || e.gstat == "UNAUTHENTICATED"
}

func (e apiError) keyProblem() bool {
	return strings.Contains(e.text, "customer-supplied encryption") || strings.Contains(e.text, "customer supplied encryption") ||
		strings.HasPrefix(e.reason, "cloudKms") || strings.Contains(e.text, "cloud kms") || e.reason == "customerEncryptionKeyRequired"
}

func (e apiError) denied() bool {
	return e.status == http.StatusForbidden || e.gstat == "PERMISSION_DENIED"
}

func (e apiError) notFound() bool {
	return e.status == http.StatusNotFound || e.gstat == "NOT_FOUND"
}

func orStatus(e apiError) string {
	switch {
	case e.reason != "":
		return e.reason
	case e.gstat != "":
		return e.gstat
	}
	return fmt.Sprintf("http %d", e.status)
}

// wrap turns an answer into an error that callers can classify. Permission
// loss is ErrDenied and is never turned into ErrNotFound.
func (e apiError) wrap(op string) error {
	switch {
	case e.credential():
		return fmt.Errorf("gcs %s: %w (%s)", op, ErrCredential, orStatus(e))
	case e.keyProblem():
		return fmt.Errorf("gcs %s: %w: %w", op, ErrKeyUnavailable, connector.ErrDenied)
	case e.throttled():
		return fmt.Errorf("gcs %s: %w (%s)", op, ErrThrottled, orStatus(e))
	case e.denied():
		return fmt.Errorf("gcs %s: %w (%s)", op, connector.ErrDenied, orStatus(e))
	case e.status == http.StatusPreconditionFailed || e.reason == "conditionNotMet":
		return fmt.Errorf("gcs %s: %w", op, ErrChanged)
	case e.notFound():
		return fmt.Errorf("gcs %s: %w (%s)", op, connector.ErrNotFound, orStatus(e))
	}
	return fmt.Errorf("gcs %s: unexpected answer (http %d, %s)", op, e.status, orStatus(e))
}

// getJSON sends a request, checks the status and decodes a JSON body.
func (s *session) getJSON(ctx context.Context, op string, c call, into any) error {
	resp, err := s.do(ctx, c) //nolint:bodyclose // closed by readError, Drain or ReadLimited on every path
	if err != nil {
		return fmt.Errorf("gcs %s: %w", op, err)
	}
	if resp.StatusCode/100 != 2 {
		return readError(resp).wrap(op)
	}
	b, err := cloudhttp.ReadLimited(resp, maxJSON)
	if err != nil {
		return fmt.Errorf("gcs %s: %w", op, err)
	}
	if into == nil {
		return nil
	}
	if err := decodeJSON(b, into); err != nil {
		return fmt.Errorf("gcs %s: response could not be parsed", op)
	}
	return nil
}

// decodeJSON decodes without repeating the document in the error.
func decodeJSON(b []byte, into any) error {
	if err := json.Unmarshal(b, into); err != nil {
		return errors.New("malformed json")
	}
	return nil
}
