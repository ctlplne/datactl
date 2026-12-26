package azuresubscription

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/azureblob"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
	"github.com/ctlplne/datactl/internal/netx"
)

// wrapTransport replaces the transport. Only tests set it.
var wrapTransport func(*netx.Policy) *http.Transport

var retryBase = 500 * time.Millisecond

const (
	defaultParallel = 4
	// Resource Manager refills 25 reads per second per subscription.
	defaultRPS = 20
	maxPages   = 2000
	maxBody    = 16 << 20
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
}

func newSession(cfg connector.Config, set *settings) *session {
	tr := cfg.Net.Transport()
	if wrapTransport != nil {
		tr = wrapTransport(cfg.Net)
	}
	s := &session{cfg: cfg, set: set, http: cloudhttp.New(tr, cfg.Budget, defaultParallel, defaultRPS), denials: map[string]bool{}}
	s.http.RetryBase = retryBase
	s.token = &cloudhttp.Cached{Fetch: s.fetchToken}
	return s
}

// Close implements connector.Session.
func (s *session) Close() error {
	s.http.Close()
	return nil
}

func (s *session) secret(ctx context.Context, key string) (string, error) {
	if s.cfg.Secrets == nil {
		return "", fmt.Errorf("azure_subscription: secret %s is not available", key)
	}
	v, err := s.cfg.Secrets(ctx, key)
	if err != nil {
		return "", fmt.Errorf("azure_subscription: resolve secret %s: %w", key, err)
	}
	if strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("azure_subscription: secret %s is empty", key)
	}
	return v, nil
}

func (s *session) fetchToken(ctx context.Context) (cloudhttp.Token, error) {
	const resource = "https://" + managementHost + "/"
	if s.set.mode == ModeManaged {
		q := url.Values{"api-version": {"2018-02-01"}, "resource": {resource}}
		if s.set.clientID != "" {
			q.Set("client_id", s.set.clientID)
		}
		return cloudhttp.GetToken(ctx, s.http, "http://"+imdsHost+"/metadata/identity/oauth2/token?"+q.Encode(), http.Header{"Metadata": {"true"}})
	}
	endpoint := "https://" + loginHost + "/" + s.set.tenant + "/oauth2/v2.0/token"
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {s.set.clientID}, "scope": {resource + ".default"}}
	const assertion = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	switch s.set.mode {
	case ModeSecret:
		v, err := s.secret(ctx, "client_secret")
		if err != nil {
			return cloudhttp.Token{}, err
		}
		form.Set("client_secret", v)
	case ModeCertificate:
		v, err := s.secret(ctx, "client_certificate")
		if err != nil {
			return cloudhttp.Token{}, err
		}
		jwt, err := azureblob.CertificateAssertion(v, endpoint, s.set.clientID)
		if err != nil {
			return cloudhttp.Token{}, errors.New("azure_subscription: client_certificate is not a certificate with its key")
		}
		form.Set("client_assertion_type", assertion)
		form.Set("client_assertion", jwt)
	case ModeWorkload:
		b, err := s.cfg.File(ctx, s.set.tokenFile)
		if err != nil {
			return cloudhttp.Token{}, errors.New("azure_subscription: the federated token file cannot be read")
		}
		form.Set("client_assertion_type", assertion)
		form.Set("client_assertion", strings.TrimSpace(string(b)))
	}
	return cloudhttp.PostForm(ctx, s.http, endpoint, form, nil)
}

// apiError is a refused or failed read. Its text names the operation and the
// code of Azure, never the message, which quotes identities and addresses.
type apiError struct {
	action, code string
	state        connector.ObjectState
}

func (e *apiError) Error() string { return "azure_subscription " + e.action + ": " + e.code }

func (e *apiError) Is(target error) bool {
	return target == connector.ErrDenied && e.state == connector.StateDenied
}

// get reads one document. action is the RBAC action that the read needs.
func (s *session) get(ctx context.Context, action, target string) ([]byte, error) {
	token, err := s.token.Token(ctx)
	if err != nil {
		var refused *cloudhttp.ErrTokenRefused
		if errors.As(err, &refused) {
			return nil, &apiError{action: "sign-in", code: refused.Error(), state: connector.StateDenied}
		}
		return nil, fmt.Errorf("azure_subscription: sign-in: %w", cloudhttp.Scrub(err))
	}
	resp, err := s.http.Do(ctx, func() (*http.Request, error) { //nolint:bodyclose // Drain closes it on every path
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			return nil, errors.New("azure_subscription: an address could not be built")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		code := "request failed"
		if errors.Is(err, netx.ErrNotAllowed) {
			code = "the host is not allowed"
		}
		return nil, &apiError{action: action, code: code, state: connector.StateUnreadable}
	}
	defer cloudhttp.Drain(resp)
	body, err := cloudhttp.ReadLimited(resp, maxBody)
	if err != nil {
		return nil, &apiError{action: action, code: "the answer could not be read", state: connector.StateUnreadable}
	}
	if resp.StatusCode/100 == 2 {
		return body, nil
	}
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &e)
	code := cloudhttp.SafeToken(e.Error.Code)
	if code == "" {
		code = cloudhttp.SafeToken(e.Code)
	}
	if code == "" {
		code = fmt.Sprintf("http status %d", resp.StatusCode)
	}
	out := &apiError{action: action, code: code, state: connector.StateUnreadable}
	// The documented code of a resource provider that the subscription has not
	// registered. No status is documented for it.
	if code == "MissingSubscriptionRegistration" {
		out.state = connector.StateOff
		return nil, out
	}
	switch resp.StatusCode {
	case http.StatusForbidden, http.StatusUnauthorized:
		out.state = connector.StateDenied
		s.mu.Lock()
		s.denials[action] = true
		s.mu.Unlock()
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		out.state = connector.StateThrottled
	}
	return nil, out
}

// list follows the pages of a Resource Manager list. A next link that leads
// anywhere else than the Resource Manager is not followed: it would carry the
// token there.
func (s *session) list(ctx context.Context, action, path string, query url.Values, each func(json.RawMessage) error) error {
	next := "https://" + managementHost + path + "?" + query.Encode()
	for range maxPages {
		body, err := s.get(ctx, action, next)
		if err != nil {
			return err
		}
		var page struct {
			Value    []json.RawMessage `json:"value"`
			NextLink string            `json:"nextLink"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return &apiError{action: action, code: "the answer could not be read", state: connector.StateUnreadable}
		}
		for _, v := range page.Value {
			if err := each(v); err != nil {
				return err
			}
		}
		if page.NextLink == "" || probing(ctx) {
			return nil
		}
		u, err := url.Parse(page.NextLink)
		if err != nil || u.Scheme != "https" || u.Host != managementHost && u.Host != managementHost+":443" || u.User != nil {
			return &apiError{action: action, code: "the next page is not at the Resource Manager", state: connector.StateUnreadable}
		}
		next = page.NextLink
	}
	return &apiError{action: action, code: "the list did not end", state: connector.StateUnreadable}
}

type probeKey struct{}

// probing marks Check, which reads only the first page of each list.
func probing(ctx context.Context) bool { return ctx.Value(probeKey{}) != nil }

// claims reads who a token is for. The token is not verified: it is only
// shown, and compared with the role assignments.
func (s *session) claims(ctx context.Context) (object, application string, err error) {
	tok, err := s.token.Token(ctx)
	if err != nil {
		return "", "", err
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", "", nil
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", nil //nolint:nilerr // an opaque token names nobody
	}
	var c struct {
		OID   string `json:"oid"`
		AppID string `json:"appid"`
		AZP   string `json:"azp"`
	}
	_ = json.Unmarshal(b, &c)
	if c.AppID == "" {
		c.AppID = c.AZP
	}
	if !guid.MatchString(c.OID) {
		c.OID = ""
	}
	if !guid.MatchString(c.AppID) {
		c.AppID = ""
	}
	return c.OID, c.AppID, nil
}
