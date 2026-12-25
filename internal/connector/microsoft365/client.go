package microsoft365

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/version"
)

// Errors a caller can test for.
var (
	// ErrThrottled means Graph kept refusing for load until the retry budget ended.
	ErrThrottled = fmt.Errorf("microsoft365: %w", cloudhttp.ErrThrottled)
	// ErrCredential means the credential itself was rejected.
	ErrCredential = errors.New("microsoft365: the credential was rejected")
	// ErrChanged means the item is no longer the version that was listed.
	ErrChanged = errors.New("microsoft365: the item changed since it was listed")
	// ErrEncrypted means SharePoint cannot open the file, for example because of
	// a sensitivity label with double key encryption.
	ErrEncrypted = errors.New("microsoft365: the file is encrypted and cannot be opened")
)

const (
	maxJSON  = 32 << 20
	maxPages = 100_000
	apiRoot  = "/v1.0"
)

type credential struct {
	clientID, mode     string
	secretKey, certKey string
}

type session struct {
	cfg  connector.Config
	set  *settings
	cred credential
	hc   *cloudhttp.Client
	tok  cloudhttp.Cached
	// sharePoint signs in to the SharePoint REST interface, which takes a
	// token of its own.
	sharePoint cloudhttp.Cached
	people0    *directory
}

var retryBase = 500 * time.Millisecond

func newSession(cfg connector.Config, set *settings, cred credential) *session {
	hc := cloudhttp.New(cfg.Net.Transport(), cfg.Budget, defaultConcurrency, defaultRPS)
	hc.RetryBase = retryBase
	s := &session{cfg: cfg, set: set, cred: cred, hc: hc}
	s.signIn()
	return s
}

func (s *session) signIn() {
	s.tok.Fetch = func(ctx context.Context) (cloudhttp.Token, error) {
		return s.fetchToken(ctx, s.set.graph.String()+"/.default")
	}
	s.sharePoint.Fetch = func(ctx context.Context) (cloudhttp.Token, error) {
		return s.fetchToken(ctx, s.set.downloads[0].String()+"/.default")
	}
}

func (s *session) Close() error { s.hc.Close(); return nil }

// userAgent is the decoration that SharePoint asks for, so that traffic of a
// well-behaved application is throttled after anonymous traffic.
func userAgent() string { return "ISV|ctlplne|datactl/" + version.Get().Version }

func (s *session) secret(ctx context.Context, key string) (string, error) {
	if s.cfg.Secrets == nil {
		return "", fmt.Errorf("microsoft365: secret %s is not available", key)
	}
	v, err := s.cfg.Secrets(ctx, key)
	if err != nil {
		return "", fmt.Errorf("microsoft365: resolve secret %s: %w", key, err)
	}
	return strings.TrimSpace(v), nil
}

// fetchToken uses the client credentials grant. Secrets are resolved here, at
// the moment of use, and not kept.
func (s *session) fetchToken(ctx context.Context, scope string) (cloudhttp.Token, error) {
	endpoint := s.set.login.String() + "/" + s.set.tenant + "/oauth2/v2.0/token"
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {s.cred.clientID}, "scope": {scope}}
	const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	switch s.cred.mode {
	case ModeSecret:
		v, err := s.secret(ctx, s.cred.secretKey)
		if err != nil {
			return cloudhttp.Token{}, err
		}
		if v == "" {
			return cloudhttp.Token{}, fmt.Errorf("microsoft365: secret %s is empty", s.cred.secretKey)
		}
		form.Set("client_secret", v)
	case ModeCertificate:
		pemText, err := s.secret(ctx, s.cred.certKey)
		if err != nil {
			return cloudhttp.Token{}, err
		}
		jwt, err := assertion(pemText, endpoint, s.cred.clientID, time.Now())
		if err != nil {
			return cloudhttp.Token{}, err
		}
		form.Set("client_assertion_type", assertionType)
		form.Set("client_assertion", jwt)
	case ModeWorkload:
		b, err := s.cfg.File(ctx, s.set.tokenFile)
		if err != nil {
			return cloudhttp.Token{}, errors.New("microsoft365: the federated token file cannot be read")
		}
		form.Set("client_assertion_type", assertionType)
		form.Set("client_assertion", strings.TrimSpace(string(b)))
	}
	return cloudhttp.PostForm(ctx, s.hc, endpoint, form, http.Header{"User-Agent": {userAgent()}})
}

// assertion builds the signed client assertion that stands in for a secret.
func assertion(pemText, audience, clientID string, now time.Time) (string, error) {
	signer, err := crypto.ParseRSASigner([]byte(pemText))
	if err != nil {
		return "", errors.New("microsoft365: the client certificate has no readable private key")
	}
	_, thumb, err := crypto.CertificateThumbprints([]byte(pemText))
	if err != nil {
		return "", errors.New("microsoft365: the client certificate text has no readable certificate")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	h, err := json.Marshal(map[string]any{"alg": "PS256", "typ": "JWT", "x5t#S256": thumb})
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(map[string]any{"aud": audience, "iss": clientID, "sub": clientID, "jti": hex.EncodeToString(id[:]),
		"iat": now.Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(8 * time.Minute).Unix()})
	if err != nil {
		return "", err
	}
	signing := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	sig, err := signer.SignPS256([]byte(signing))
	if err != nil {
		return "", err
	}
	return signing + "." + enc.EncodeToString(sig), nil
}

// apiError is a classified provider answer. Only the status and the codes are
// kept; messages can name items and people.
type apiError struct {
	status      int
	code, inner string
}

func parseError(status int, body []byte) apiError {
	var a struct {
		Error struct {
			Code       string `json:"code"`
			InnerError struct {
				Code string `json:"code"`
			} `json:"innerError"`
			Inner struct {
				Code string `json:"code"`
			} `json:"innererror"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &a)
	e := apiError{status: status, code: cloudhttp.SafeToken(a.Error.Code), inner: cloudhttp.SafeToken(a.Error.InnerError.Code)}
	if e.inner == "" {
		e.inner = cloudhttp.SafeToken(a.Error.Inner.Code)
	}
	return e
}

func (e apiError) text() string {
	c := e.code
	if e.inner != "" {
		c += "/" + e.inner
	}
	return fmt.Sprintf("http %d %s", e.status, c)
}

func (e apiError) has(code string) bool {
	return strings.EqualFold(e.code, code) || strings.EqualFold(e.inner, code)
}

// wrap turns an answer into an error that callers can classify. A lost
// permission is never reported as a deletion.
func (e apiError) wrap(op string) error {
	var kind error
	switch {
	case e.status == http.StatusUnauthorized:
		kind = ErrCredential
	case e.status == http.StatusLocked && (e.has("fileDoubleKeyEncrypted") || e.has("fileDecryptionNotSupported") || e.has("fileDecryptionDeferred")):
		kind = ErrEncrypted
	case e.status == http.StatusForbidden || e.status == http.StatusLocked:
		kind = connector.ErrDenied
	case e.status == http.StatusTooManyRequests || e.status == http.StatusServiceUnavailable:
		kind = ErrThrottled
	case e.status == http.StatusNotFound:
		kind = connector.ErrNotFound
	case e.status == http.StatusGone:
		kind = connector.ErrCursorExpired
	case e.status == http.StatusPreconditionFailed:
		kind = ErrChanged
	default:
		return fmt.Errorf("microsoft365 %s: unexpected answer (%s)", op, e.text())
	}
	return fmt.Errorf("microsoft365 %s: %w (%s)", op, kind, e.text())
}

// link checks an address that Graph gave for the next request. A token goes to
// the Graph host of the cloud and nowhere else.
func (s *session) link(next string) (string, error) {
	u, err := url.Parse(next)
	if err != nil || u.Scheme != s.set.graph.Scheme || u.Host != s.set.graph.Host || u.User != nil || !strings.HasPrefix(u.EscapedPath(), apiRoot+"/") {
		return "", errors.New("microsoft365: Graph named a next page on another address; refused")
	}
	return next, nil
}

// url builds a Graph address from path segments, each escaped.
func (s *session) url(query url.Values, segments ...string) string {
	var b strings.Builder
	b.WriteString(s.set.graph.String() + apiRoot)
	for _, seg := range segments {
		b.WriteString("/" + escapeSegment(seg))
	}
	if len(query) > 0 {
		b.WriteString("?" + query.Encode())
	}
	return b.String()
}

// escapeSegment keeps the characters that Graph IDs use in a path, such as the
// commas of site IDs and the ! of drive IDs, and escapes what would change the
// meaning of the address.
func escapeSegment(v string) string {
	if v == "." || v == ".." {
		return strings.ReplaceAll(v, ".", "%2E")
	}
	return strings.NewReplacer("%2C", ",", "%21", "!").Replace(url.PathEscape(v))
}

type request struct {
	method, url string
	header      http.Header
	body        []byte
}

// send performs one request with the token, renewing a rejected token once.
// retry is false for writes: a repeated write is the change contract's decision.
func (s *session) send(ctx context.Context, r request, retry bool) (*http.Response, error) {
	renewed := false
	for {
		build := func() (*http.Request, error) {
			var body io.Reader
			if r.body != nil {
				body = bytes.NewReader(r.body)
			}
			req, err := http.NewRequest(r.method, r.url, body)
			if err != nil {
				return nil, errors.New("microsoft365: the request address could not be built")
			}
			for k, v := range r.header {
				req.Header[k] = v
			}
			if r.body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			tok, err := s.tok.Token(ctx)
			if err != nil {
				var refused *cloudhttp.ErrTokenRefused
				if errors.As(err, &refused) {
					return nil, fmt.Errorf("%w: %w", ErrCredential, err)
				}
				return nil, fmt.Errorf("microsoft365: token: %w", err)
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			req.Header.Set("User-Agent", userAgent())
			return req, nil
		}
		var resp *http.Response
		var err error
		if retry {
			resp, err = s.hc.Do(ctx, build)
		} else {
			var req *http.Request
			if req, err = build(); err == nil {
				if resp, err = s.hc.HC.Do(req.WithContext(ctx)); err != nil {
					err = fmt.Errorf("%w: %w", connector.ErrUncertain, cloudhttp.Scrub(err))
				}
			}
		}
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && !renewed {
			renewed = true
			cloudhttp.Drain(resp)
			s.tok.Invalidate()
			continue
		}
		return resp, nil
	}
}

// call sends a request and decodes a successful JSON answer into into.
func (s *session) call(ctx context.Context, op string, r request, into any) error {
	resp, err := s.send(ctx, r, true) //nolint:bodyclose // closed by ReadLimited
	if err != nil {
		return fmt.Errorf("microsoft365 %s: %w", op, err)
	}
	b, err := cloudhttp.ReadLimited(resp, maxJSON)
	if err != nil {
		return fmt.Errorf("microsoft365 %s: %w", op, err)
	}
	if resp.StatusCode/100 != 2 {
		return parseError(resp.StatusCode, b).wrap(op)
	}
	if into != nil && json.Unmarshal(b, into) != nil {
		return fmt.Errorf("microsoft365 %s: the answer could not be parsed", op)
	}
	return nil
}

func (s *session) get(ctx context.Context, op, address string, into any) error {
	return s.call(ctx, op, request{method: http.MethodGet, url: address}, into)
}

type page[T any] struct {
	Value []T    `json:"value"`
	Next  string `json:"@odata.nextLink"`
	Delta string `json:"@odata.deltaLink"`
}

// each walks a paged collection. It returns the delta link of the last page.
func each[T any](ctx context.Context, s *session, op, address string, header http.Header, fn func(T) error) (string, error) {
	seen := map[string]bool{}
	for range maxPages {
		var p page[T]
		if err := s.call(ctx, op, request{method: http.MethodGet, url: address, header: header}, &p); err != nil {
			return "", err
		}
		for _, v := range p.Value {
			if err := fn(v); err != nil {
				return "", err
			}
		}
		if p.Next == "" {
			return p.Delta, nil
		}
		if seen[p.Next] {
			return "", fmt.Errorf("microsoft365 %s: Graph repeated a page", op)
		}
		seen[p.Next] = true
		next, err := s.link(p.Next)
		if err != nil {
			return "", err
		}
		address = next
	}
	return "", fmt.Errorf("microsoft365 %s: too many pages", op)
}

func all[T any](ctx context.Context, s *session, op, address string) ([]T, error) {
	var out []T
	_, err := each(ctx, s, op, address, nil, func(v T) error {
		if len(out) >= 1_000_000 {
			return fmt.Errorf("microsoft365 %s: more entries than this connector holds", op)
		}
		out = append(out, v)
		return nil
	})
	return out, err
}
