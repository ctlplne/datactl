package azureblob

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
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
	// ErrArchived means the blob is in the archive tier and needs rehydration.
	ErrArchived = errors.New("azureblob: blob is archived and needs rehydration")
	// ErrKeyUnavailable means the blob is encrypted with a customer-provided key that datactl does not hold.
	ErrKeyUnavailable = errors.New("azureblob: blob is encrypted with a customer-provided key")
	// ErrThrottled means the service kept refusing for load until the retry budget ended.
	ErrThrottled = fmt.Errorf("azureblob: %w", cloudhttp.ErrThrottled)
	// ErrChanged means the blob is no longer the revision that was listed.
	ErrChanged = errors.New("azureblob: blob revision changed since it was listed")
	// ErrCredential means the credential itself was rejected: wrong, expired or revoked. It is not a missing permission.
	ErrCredential = errors.New("azureblob: the credential was rejected")
)

const (
	maxXML  = 32 << 20
	maxJSON = 16 << 20
)

type session struct {
	cfg connector.Config
	set *settings
	hc  *cloudhttp.Client
	bps int64

	mu   sync.Mutex
	tok  map[string]*cloudhttp.Cached
	info *accountInfo
	prot map[string]string
}

type accountInfo struct {
	HNS     bool
	SKU     string
	Kind    string
	Version string
}

// retryBase is the first backoff delay; tests shorten it.
var retryBase = 500 * time.Millisecond

func newSession(ctx context.Context, cfg connector.Config, set *settings) (*session, error) {
	tr := cfg.Net.Transport()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if set.caFile != "" {
		pool, err := cfg.Authorities(ctx, set.caFile)
		if err != nil {
			return nil, fmt.Errorf("azureblob: ca_file: %w", err)
		}
		tlsCfg.RootCAs = pool
	}
	tr.TLSClientConfig = tlsCfg
	hc := cloudhttp.New(tr, cfg.Budget, defaultConcurrency, defaultRPS)
	hc.RetryBase = retryBase
	return &session{cfg: cfg, set: set, hc: hc, bps: cfg.Budget.BytesPerSecond, tok: map[string]*cloudhttp.Cached{}}, nil
}

func (s *session) Close() error { s.hc.Close(); return nil }

// Requests reports how many HTTP requests the session has made.
func (s *session) Requests() int64 { return s.hc.Requests() }

// call describes one request.
type call struct {
	method string
	base   *url.URL // blob, dfs or management base
	path   string   // appended to the base path, already escaped
	query  url.Values
	header http.Header
	aud    string // token audience; empty means storage
}

// do sends a request with the credential. A rejected bearer token is renewed once.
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
			req, err := http.NewRequest(c.method, raw, nil)
			if err != nil {
				return nil, cloudhttp.Scrub(err)
			}
			for k, v := range c.header {
				req.Header[k] = v
			}
			return req, s.authorize(ctx, req, aud)
		})
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && s.set.tokenMode() && !renewed {
			renewed = true
			cloudhttp.Drain(resp)
			s.tokens(aud).Invalidate()
			continue
		}
		return resp, nil
	}
}

// blobPath builds the escaped path of a container and blob name.
func blobPath(container, name string) string {
	p := "/" + url.PathEscape(container)
	if name != "" {
		segs := strings.Split(name, "/")
		for i, sg := range segs {
			segs[i] = url.PathEscape(sg)
		}
		p += "/" + strings.Join(segs, "/")
	}
	return p
}

// apiError is a classified provider answer. Only the status and the error code
// are kept; the message can name resources and is not needed.
type apiError struct {
	status int
	code   string
}

func readError(resp *http.Response) apiError {
	e := apiError{status: resp.StatusCode, code: cloudhttp.SafeToken(resp.Header.Get("x-ms-error-code"))}
	if e.code == "" && resp.Request != nil && resp.Request.Method != http.MethodHead {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var x struct {
			Code  string `xml:"Code"`
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(b, &x) == nil && x.Error.Code != "" {
			e.code = cloudhttp.SafeToken(x.Error.Code)
		} else if xml.Unmarshal(b, &x) == nil {
			e.code = cloudhttp.SafeToken(x.Code)
		}
	}
	cloudhttp.Drain(resp)
	return e
}

// readErrorIf is readError for a response that may be a success.
func readErrorIf(resp *http.Response) apiError {
	if resp.StatusCode/100 == 2 {
		cloudhttp.Drain(resp)
		return apiError{status: resp.StatusCode}
	}
	return readError(resp)
}

func (e apiError) denied() bool {
	switch e.code {
	case "AuthorizationPermissionMismatch", "AuthorizationFailure", "AuthorizationPermissionMismatchWithCause", "AuthorizationResourceTypeMismatch",
		"AuthorizationServiceMismatch", "AuthorizationProtocolMismatch", "InsufficientAccountPermissions", "KeyBasedAuthenticationNotPermitted",
		"AccountIsDisabled", "PublicAccessNotPermitted", "AuthorizationSourceIPMismatch", "AuthorizationFailed", "AuthorizationPermissionMismatchWithoutCause":
		return true
	}
	return e.status == http.StatusForbidden && e.code != "AuthenticationFailed"
}

func (e apiError) credential() bool {
	switch e.code {
	case "AuthenticationFailed", "InvalidAuthenticationInfo", "InvalidAuthenticationInfoException", "ExpiredAuthenticationToken", "InvalidAuthenticationToken", "ExpiredAuthenticationInfo":
		return true
	}
	return e.status == http.StatusUnauthorized || (e.status == http.StatusForbidden && e.code == "AuthenticationFailed")
}

func (e apiError) throttled() bool {
	switch e.code {
	case "ServerBusy", "OperationTimedOut", "TooManyRequests", "ThrottledRequest":
		return true
	}
	return e.status == http.StatusServiceUnavailable || e.status == http.StatusTooManyRequests
}

func (e apiError) notFound() bool {
	switch e.code {
	case "BlobNotFound", "ContainerNotFound", "ResourceNotFound", "PathNotFound", "FilesystemNotFound", "VersionNotFound", "BlobVersionNotFound", "ContainerBeingDeleted":
		return true
	}
	return e.status == http.StatusNotFound && e.code == ""
}

// wrap turns an answer into an error that callers can classify. Permission
// loss is ErrDenied, never ErrNotFound, even when the store hides a blob
// behind a 404 for callers without list permission (Azure answers 403).
func (e apiError) wrap(op string) error {
	switch {
	case e.credential():
		return fmt.Errorf("azureblob %s: %w (%s)", op, ErrCredential, orStatus(e))
	case e.code == "BlobArchived":
		return fmt.Errorf("azureblob %s: %w", op, ErrArchived)
	case e.code == "BlobUsesCustomerSpecifiedEncryption" || e.code == "BlobUsesCustomerSpecifiedEncryptionWithCustomerKeyMissing" || e.code == "CustomerProvidedKeyNotAvailable":
		return fmt.Errorf("azureblob %s: %w: %w", op, ErrKeyUnavailable, connector.ErrDenied)
	case e.denied():
		return fmt.Errorf("azureblob %s: %w (%s)", op, connector.ErrDenied, orStatus(e))
	case e.throttled():
		return fmt.Errorf("azureblob %s: %w (%s)", op, ErrThrottled, orStatus(e))
	case e.notFound():
		return fmt.Errorf("azureblob %s: %w (%s)", op, connector.ErrNotFound, orStatus(e))
	case e.status == http.StatusPreconditionFailed || e.code == "ConditionNotMet":
		return fmt.Errorf("azureblob %s: %w", op, ErrChanged)
	}
	return fmt.Errorf("azureblob %s: unexpected answer (http %d, %s)", op, e.status, orStatus(e))
}

func orStatus(e apiError) string {
	if e.code != "" {
		return e.code
	}
	return fmt.Sprintf("http %d", e.status)
}

// getXML sends a request, checks the status and decodes an XML body.
func (s *session) getXML(ctx context.Context, op string, c call, into any) error {
	resp, err := s.do(ctx, c) //nolint:bodyclose // closed by readError, Drain or ReadLimited on every path
	if err != nil {
		return fmt.Errorf("azureblob %s: %w", op, err)
	}
	if resp.StatusCode/100 != 2 {
		return readError(resp).wrap(op)
	}
	b, err := cloudhttp.ReadLimited(resp, maxXML)
	if err != nil {
		return fmt.Errorf("azureblob %s: %w", op, err)
	}
	if into != nil {
		if err := decodeXML(b, into); err != nil {
			return fmt.Errorf("azureblob %s: response could not be parsed", op)
		}
	}
	return nil
}

// decodeXML decodes without repeating the document in the error.
func decodeXML(b []byte, into any) error {
	d := xml.NewDecoder(strings.NewReader(string(b)))
	d.Strict = true
	d.CharsetReader = func(string, io.Reader) (io.Reader, error) { return nil, errors.New("unsupported charset") }
	if err := d.Decode(into); err != nil {
		return errors.New("malformed xml")
	}
	return nil
}

func (s *session) getJSON(ctx context.Context, op string, c call, into any) error {
	resp, err := s.do(ctx, c) //nolint:bodyclose // closed by readError, Drain or ReadLimited on every path
	if err != nil {
		return fmt.Errorf("azureblob %s: %w", op, err)
	}
	if resp.StatusCode/100 != 2 {
		return readError(resp).wrap(op)
	}
	b, err := cloudhttp.ReadLimited(resp, maxJSON)
	if err != nil {
		return fmt.Errorf("azureblob %s: %w", op, err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		return fmt.Errorf("azureblob %s: response could not be parsed", op)
	}
	return nil
}

func jsonString(b []byte, key string) string {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	if v, ok := m[key].(string); ok && len(v) < 256 {
		return v
	}
	return ""
}

// account reads and caches the account kind and whether the hierarchical
// namespace is on. A credential that may not read it gets the zero value and
// the reason is returned alongside.
func (s *session) account(ctx context.Context) (accountInfo, error) {
	s.mu.Lock()
	if s.info != nil {
		defer s.mu.Unlock()
		return *s.info, nil
	}
	s.mu.Unlock()
	resp, err := s.do(ctx, call{method: http.MethodGet, base: s.set.blob, path: "/", query: url.Values{"restype": {"account"}, "comp": {"properties"}}}) //nolint:bodyclose // closed by readError, Drain or ReadLimited on every path
	if err != nil {
		return accountInfo{}, fmt.Errorf("azureblob account info: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return accountInfo{}, readError(resp).wrap("account info")
	}
	info := accountInfo{HNS: strings.EqualFold(resp.Header.Get("x-ms-is-hns-enabled"), "true"), SKU: resp.Header.Get("x-ms-sku-name"),
		Kind: resp.Header.Get("x-ms-account-kind"), Version: resp.Header.Get("x-ms-version")}
	cloudhttp.Drain(resp)
	s.mu.Lock()
	s.info = &info
	s.mu.Unlock()
	return info, nil
}
