package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	ErrThrottled  = fmt.Errorf("okta: %w", cloudhttp.ErrThrottled)
	ErrCredential = errors.New("okta: the credential was refused")
	// errRejected is an answer that the request itself is not accepted.
	errRejected = errors.New("the request was not accepted")
)

const (
	maxJSON  = 64 << 20
	maxPages = 100_000
	maxItems = 1_000_000
	maxWait  = 2 * time.Minute
)

// credential names how to sign in.
type credential struct {
	clientID, keyID, key, token, scope string
}

func reading(s *settings) credential {
	scope := scopes
	if s.activity {
		scope += " okta.logs.read"
	}
	return credential{clientID: s.clientID, keyID: s.keyID, key: "private_key", token: "token", scope: scope}
}

func changing(s *settings) credential {
	c := credential{keyID: s.changeKeyID, key: "change_private_key", token: "change_token", scope: "okta.apps.manage okta.groups.manage okta.apps.read okta.groups.read okta.users.read"}
	if s.changeKeyID != "" {
		c.clientID = s.changeUser
	}
	return c
}

type session struct {
	cfg   connector.Config
	set   *settings
	cred  credential
	hc    *cloudhttp.Client
	token *cloudhttp.Cached

	mu    sync.Mutex
	left  []string
	sleep func(context.Context, time.Duration) error
}

func newSession(cfg connector.Config, set *settings, cred credential) *session {
	s := &session{cfg: cfg, set: set, cred: cred, hc: cloudhttp.New(cfg.Net.Transport(), cfg.Budget, 2, 8), sleep: func(ctx context.Context, d time.Duration) error {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return nil
		}
	}}
	if cred.clientID != "" {
		s.token = &cloudhttp.Cached{Fetch: s.accessToken, Now: func() time.Time { return now() }}
	}
	return s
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
	if len(s.left) < 30 {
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
		return "", fmt.Errorf("okta: secret %s is not available", name)
	}
	v, err := s.cfg.Secrets(ctx, name)
	if err != nil {
		return "", fmt.Errorf("okta: resolve secret %s: %w", name, err)
	}
	if strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("okta: secret %s is empty", name)
	}
	return strings.TrimSpace(v), nil
}

// accessToken asks the organisation's authorization server for a token, proving
// the application with a signed assertion.
func (s *session) accessToken(ctx context.Context) (cloudhttp.Token, error) {
	pem, err := s.secret(ctx, s.cred.key)
	if err != nil {
		return cloudhttp.Token{}, err
	}
	signer, err := crypto.ParseRSASigner([]byte(pem))
	if err != nil {
		return cloudhttp.Token{}, fmt.Errorf("%w: the private key cannot be read", ErrCredential)
	}
	endpoint := s.set.base + "/oauth2/v1/token"
	at := now()
	header := map[string]any{"alg": "RS256", "typ": "JWT"}
	if s.cred.keyID != "" {
		header["kid"] = s.cred.keyID
	}
	jwt, err := cloudhttp.SignJWT(signer, header, map[string]any{"iss": s.cred.clientID, "sub": s.cred.clientID, "aud": endpoint,
		"iat": at.Unix(), "exp": at.Add(5 * time.Minute).Unix(), "jti": crypto.Digest([]byte(at.Format(time.RFC3339Nano) + s.cred.clientID))})
	if err != nil {
		return cloudhttp.Token{}, fmt.Errorf("okta: %w", err)
	}
	t, err := cloudhttp.PostForm(ctx, s.hc, endpoint, url.Values{"grant_type": {"client_credentials"}, "scope": {s.cred.scope},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {jwt}}, nil)
	if err != nil {
		return t, fmt.Errorf("%w: %w", ErrCredential, cloudhttp.Scrub(err))
	}
	return t, nil
}

func (s *session) authorization(ctx context.Context) (string, error) {
	if s.token != nil {
		t, err := s.token.Token(ctx)
		return "Bearer " + t, err
	}
	t, err := s.secret(ctx, s.cred.token)
	return "SSWS " + t, err
}

// send performs one request. Writes are sent once; a throttled read waits for
// the time that Okta names.
func (s *session) send(ctx context.Context, method, address string) ([]byte, string, error) {
	for attempt := 0; ; attempt++ {
		auth, err := s.authorization(ctx)
		if err != nil {
			return nil, "", err
		}
		build := func() (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, method, address, nil)
			if err != nil {
				return nil, errors.New("okta: the request could not be built")
			}
			req.Header.Set("Accept", "application/json")
			req.Header.Set("Authorization", auth)
			req.Header.Set("User-Agent", "datactl/"+version.Get().Version)
			return req, nil
		}
		req, err := build()
		if err != nil {
			return nil, "", err
		}
		resp, err := s.hc.HC.Do(req) //nolint:bodyclose // closed by Drain or ReadLimited below
		if err != nil {
			if method != http.MethodGet {
				return nil, "", fmt.Errorf("okta: %w: %w", connector.ErrUncertain, cloudhttp.Scrub(err))
			}
			return nil, "", fmt.Errorf("okta: %w", cloudhttp.Scrub(err))
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			wait := time.Minute
			if at, err := strconv.ParseInt(resp.Header.Get("X-Rate-Limit-Reset"), 10, 64); err == nil {
				wait = max(time.Unix(at, 0).Sub(now()), time.Second)
			}
			cloudhttp.Drain(resp)
			if wait > maxWait || attempt >= 3 {
				return nil, "", fmt.Errorf("%w; it asks to wait %s", ErrThrottled, wait.Round(time.Second))
			}
			if err := s.sleep(ctx, wait); err != nil {
				return nil, "", err
			}
			continue
		}
		next := s.nextLink(resp.Header.Values("Link"))
		status := resp.StatusCode
		b, err := cloudhttp.ReadLimited(resp, maxJSON)
		if err != nil {
			return nil, "", fmt.Errorf("okta: %w", err)
		}
		var kind error
		switch {
		case status < 300:
			return b, next, nil
		case status == http.StatusUnauthorized:
			kind = ErrCredential
		case status == http.StatusForbidden:
			kind = connector.ErrDenied
		case status == http.StatusNotFound:
			kind = connector.ErrNotFound
		case status == http.StatusBadRequest:
			kind = errRejected
		case status >= 500 && method != http.MethodGet:
			kind = connector.ErrUncertain
		default:
			kind = errors.New("unexpected answer")
		}
		return nil, "", fmt.Errorf("okta: %w (http %d)", kind, status)
	}
}

// nextLink takes the next page from the Link headers, only within the
// organisation's API.
func (s *session) nextLink(headers []string) string {
	for _, header := range headers {
		for _, part := range strings.Split(header, ", <") {
			target, rel, ok := strings.Cut(part, ";")
			if ok && strings.Contains(rel, `rel="next"`) {
				v := strings.Trim(strings.TrimSpace(target), "<>")
				if strings.HasPrefix(v, s.set.base+"/api/") {
					return v
				}
				return "elsewhere"
			}
		}
	}
	return ""
}

var errShape = errors.New("okta: the answer lacks a field that this connector relies on; see the connector's documentation")

func (s *session) get(ctx context.Context, path string, into any) error {
	b, _, err := s.send(ctx, http.MethodGet, s.set.base+path)
	if err != nil {
		return err
	}
	if json.Unmarshal(b, into) != nil {
		return errors.New("okta: the answer could not be parsed")
	}
	return nil
}

// list walks the pages of a listing.
func list[T any](ctx context.Context, s *session, path string, q url.Values, fn func(T) error) error {
	address := s.set.base + path
	if len(q) > 0 {
		address += "?" + q.Encode()
	}
	seen := map[string]bool{}
	for range maxPages {
		b, next, err := s.send(ctx, http.MethodGet, address)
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
			return errors.New("okta: a listing did not say how to go on within the organisation")
		}
		seen[next] = true
		address = next
	}
	return errors.New("okta: a listing has too many pages")
}
