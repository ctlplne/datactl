package cloudhttp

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

	"github.com/ctlplne/datactl/internal/crypto"
)

// TokenSource returns a bearer token that is valid now.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// Token is an access token with its expiry.
type Token struct {
	Value   string
	Expires time.Time
}

// Cached wraps a fetch function with a cache that refreshes shortly before
// expiry. Now is replaceable for tests.
type Cached struct {
	Fetch func(ctx context.Context) (Token, error)
	Now   func() time.Time

	mu  sync.Mutex
	tok Token
}

// refreshAhead renews a token this long before it ends.
const refreshAhead = 2 * time.Minute

// Token implements TokenSource.
func (c *Cached) Token(ctx context.Context) (string, error) {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tok.Value != "" && now().Add(refreshAhead).Before(c.tok.Expires) {
		return c.tok.Value, nil
	}
	t, err := c.Fetch(ctx)
	if err != nil {
		return "", err
	}
	if t.Value == "" {
		return "", errors.New("token service returned no token")
	}
	c.tok = t
	return t.Value, nil
}

// Invalidate drops the cached token, for example after a 401.
func (c *Cached) Invalidate() {
	c.mu.Lock()
	c.tok = Token{}
	c.mu.Unlock()
}

// Static is a token source with a fixed value.
type Static string

// Token implements TokenSource.
func (s Static) Token(context.Context) (string, error) { return string(s), nil }

// ErrTokenRefused means the token service answered with an error. Code is the
// provider's error code, which names no secret.
type ErrTokenRefused struct {
	Status int
	Code   string
}

func (e *ErrTokenRefused) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("token service refused the request (http %d, %s)", e.Status, e.Code)
	}
	return fmt.Sprintf("token service refused the request (http %d)", e.Status)
}

// ParseToken reads an OAuth token answer. expires_in may be a number or text.
// Only the error code of a failure is kept; descriptions can echo input.
func ParseToken(status int, body []byte, now time.Time) (Token, error) {
	var a struct {
		AccessToken string          `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
		ExpiresOn   json.RawMessage `json:"expires_on"`
		Error       json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(body, &a); err != nil {
		return Token{}, &ErrTokenRefused{Status: status, Code: "unreadable_answer"}
	}
	if status/100 != 2 || a.AccessToken == "" {
		code := ""
		var s string
		if json.Unmarshal(a.Error, &s) == nil {
			code = s
		} else {
			var o struct{ Status, Code string }
			if json.Unmarshal(a.Error, &o) == nil {
				code = o.Code
			}
		}
		return Token{}, &ErrTokenRefused{Status: status, Code: SafeToken(code)}
	}
	ttl := time.Hour
	if n, ok := number(a.ExpiresIn); ok && n > 0 {
		ttl = time.Duration(n) * time.Second
	} else if n, ok := number(a.ExpiresOn); ok && n > 0 {
		// Managed identity endpoints give an absolute Unix time.
		if t := time.Unix(n, 0); t.After(now) {
			ttl = t.Sub(now)
		}
	}
	return Token{Value: a.AccessToken, Expires: now.Add(ttl)}, nil
}

func number(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	s := strings.Trim(string(raw), `"`)
	var n int64
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil {
		return 0, false
	}
	return n, true
}

// SafeToken returns s when it is a short provider error code of letters,
// digits and a few separators, and "" otherwise, so that text a provider
// controls is never repeated in an error.
func SafeToken(s string) string {
	if len(s) > 64 {
		return ""
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-' && r != '.' {
			return ""
		}
	}
	return s
}

// PostForm sends an OAuth form request and parses the token answer.
func PostForm(ctx context.Context, c *Client, endpoint string, form url.Values, header http.Header) (Token, error) {
	resp, err := c.Do(ctx, func() (*http.Request, error) {
		r, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return nil, err
		}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for k, v := range header {
			r.Header[k] = v
		}
		return r, nil
	})
	if err != nil {
		return Token{}, fmt.Errorf("token request: %w", err)
	}
	body, err := ReadLimited(resp, 1<<20)
	if err != nil {
		return Token{}, fmt.Errorf("token request: %w", err)
	}
	return ParseToken(resp.StatusCode, body, time.Now())
}

// GetToken fetches a token with a GET, as metadata services do.
func GetToken(ctx context.Context, c *Client, endpoint string, header http.Header) (Token, error) {
	resp, err := c.Do(ctx, func() (*http.Request, error) {
		r, err := http.NewRequest(http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		for k, v := range header {
			r.Header[k] = v
		}
		return r, nil
	})
	if err != nil {
		return Token{}, fmt.Errorf("token request: %w", err)
	}
	body, err := ReadLimited(resp, 1<<20)
	if err != nil {
		return Token{}, fmt.Errorf("token request: %w", err)
	}
	return ParseToken(resp.StatusCode, body, time.Now())
}

// SignJWT builds a compact RS256 token. The header and claims are encoded as
// given; the key never leaves the signer.
func SignJWT(s *crypto.RSASigner, header, claims map[string]any) (string, error) {
	enc := base64.RawURLEncoding
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signing := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	sig, err := s.SignRS256([]byte(signing))
	if err != nil {
		return "", err
	}
	return signing + "." + enc.EncodeToString(sig), nil
}
