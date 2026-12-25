package gcs

import (
	"context"
	"encoding/base64"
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
)

// Token audiences and the scopes they ask for. Storage reads need the
// read-only scope; project IAM needs the read-only cloud platform scope.
const (
	audStorage = "storage"
	audCRM     = "crm"

	scopeStorage = "https://www.googleapis.com/auth/devstorage.read_only"
	scopeCRM     = "https://www.googleapis.com/auth/cloud-platform.read-only"
	scopeSTS     = "https://www.googleapis.com/auth/cloud-platform"
)

func scopeOf(aud string) string {
	if aud == audCRM {
		return scopeCRM
	}
	return scopeStorage
}

func (s *session) secret(ctx context.Context, key string) (string, error) {
	if s.cfg.Secrets == nil {
		return "", fmt.Errorf("gcs: secret %s is not available", key)
	}
	v, err := s.cfg.Secrets(ctx, key)
	if err != nil {
		return "", fmt.Errorf("gcs: resolve secret %s: %w", key, err)
	}
	if strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("gcs: secret %s is empty", key)
	}
	return v, nil
}

func (s *session) tokens(aud string) *cloudhttp.Cached {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.tok[aud]; ok {
		return c
	}
	c := &cloudhttp.Cached{Fetch: func(ctx context.Context) (cloudhttp.Token, error) { return s.fetchToken(ctx, aud) }}
	s.tok[aud] = c
	return c
}

// serviceKey is the part of a service account key file that is used.
type serviceKey struct {
	Type        string `json:"type"`
	ClientEmail string `json:"client_email"`
	KeyID       string `json:"private_key_id"`
	PrivateKey  string `json:"private_key"`
}

func (s *session) serviceKey(ctx context.Context) (serviceKey, error) {
	text, err := s.secret(ctx, "service_account_key")
	if err != nil {
		return serviceKey{}, err
	}
	var k serviceKey
	if json.Unmarshal([]byte(text), &k) != nil || k.Type != "service_account" || k.ClientEmail == "" || k.PrivateKey == "" {
		// The text is not repeated: it holds the private key.
		return serviceKey{}, errors.New("gcs: service_account_key is not a service account key file")
	}
	return k, nil
}

func (s *session) fetchToken(ctx context.Context, aud string) (cloudhttp.Token, error) {
	return s.tokenFor(ctx, scopeOf(aud))
}

func (s *session) tokenFor(ctx context.Context, scope string) (cloudhttp.Token, error) {
	set := s.set
	switch set.mode {
	case ModeServiceAccountKey:
		k, err := s.serviceKey(ctx)
		if err != nil {
			return cloudhttp.Token{}, err
		}
		signer, err := crypto.ParseRSASigner([]byte(k.PrivateKey))
		if err != nil {
			return cloudhttp.Token{}, fmt.Errorf("gcs: service_account_key: %w", err)
		}
		now := time.Now()
		hdr := map[string]any{"alg": "RS256", "typ": "JWT"}
		if k.KeyID != "" {
			hdr["kid"] = k.KeyID
		}
		jwt, err := cloudhttp.SignJWT(signer, hdr, map[string]any{"iss": k.ClientEmail, "scope": scope, "aud": set.tokenURL.String(), "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
		if err != nil {
			return cloudhttp.Token{}, err
		}
		return cloudhttp.PostForm(ctx, s.hc, set.tokenURL.String(), url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jwt}}, nil)
	case ModeMetadata:
		u := strings.TrimRight(set.metadata.String(), "/") + "/computeMetadata/v1/instance/service-accounts/default/token?" + url.Values{"scopes": {scope}}.Encode()
		return cloudhttp.GetToken(ctx, s.hc, u, http.Header{"Metadata-Flavor": {"Google"}})
	case ModeFederation:
		return s.federatedToken(ctx, scope)
	}
	return cloudhttp.Token{}, fmt.Errorf("gcs: credential mode %q has no token service", set.mode)
}

// subjectToken reads the token that the platform projected into a file.
func (s *session) subjectToken(ctx context.Context) (string, error) {
	f := s.set.fed
	raw, err := s.cfg.File(ctx, f.tokenFile)
	if err != nil {
		return "", errors.New("gcs: the subject token file cannot be read")
	}
	text := strings.TrimSpace(string(raw))
	if f.format == "json" {
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			return "", errors.New("gcs: the subject token file is not json")
		}
		v, _ := m[f.field].(string)
		text = v
	}
	if text == "" {
		return "", errors.New("gcs: the subject token is empty")
	}
	return text, nil
}

func (s *session) federatedToken(ctx context.Context, scope string) (cloudhttp.Token, error) {
	f := s.set.fed
	sub, err := s.subjectToken(ctx)
	if err != nil {
		return cloudhttp.Token{}, err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "audience": {f.audience}, "scope": {scopeSTS},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"}, "subject_token_type": {f.tokenType}, "subject_token": {sub}}
	sts, err := cloudhttp.PostForm(ctx, s.hc, f.sts.String(), form, nil)
	if err != nil {
		return cloudhttp.Token{}, err
	}
	if f.email == "" {
		return sts, nil
	}
	impersonate := f.iam.String() + "/v1/projects/-/serviceAccounts/" + url.PathEscape(f.email) + ":generateAccessToken"
	body, _ := json.Marshal(map[string]any{"scope": []string{scope}})
	resp, err := s.hc.Do(ctx, func() (*http.Request, error) { //nolint:bodyclose // closed by readError, Drain or ReadLimited on every path
		r, err := http.NewRequest(http.MethodPost, impersonate, strings.NewReader(string(body)))
		if err != nil {
			return nil, err
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+sts.Value)
		return r, nil
	})
	if err != nil {
		return cloudhttp.Token{}, fmt.Errorf("gcs: impersonation request: %w", err)
	}
	b, err := cloudhttp.ReadLimited(resp, 1<<20)
	if err != nil {
		return cloudhttp.Token{}, fmt.Errorf("gcs: impersonation request: %w", err)
	}
	return parseImpersonation(resp.StatusCode, b)
}

// parseImpersonation reads the answer of generateAccessToken.
func parseImpersonation(status int, b []byte) (cloudhttp.Token, error) {
	var a struct {
		AccessToken string `json:"accessToken"`
		ExpireTime  string `json:"expireTime"`
	}
	if status/100 != 2 || json.Unmarshal(b, &a) != nil || a.AccessToken == "" {
		return cloudhttp.Token{}, &cloudhttp.ErrTokenRefused{Status: status, Code: "impersonation_refused"}
	}
	exp, err := time.Parse(time.RFC3339, a.ExpireTime)
	if err != nil {
		exp = time.Now().Add(30 * time.Minute)
	}
	return cloudhttp.Token{Value: a.AccessToken, Expires: exp}, nil
}

func (s *session) authorize(ctx context.Context, req *http.Request, aud string) error {
	if hostCredential(s.set.mode) && !googleHost(req.URL) {
		return errors.New("gcs: a token of the server's own identity goes to hosts of Google only")
	}
	tok, err := s.tokens(aud).Token(ctx)
	if err != nil {
		return fmt.Errorf("gcs: token: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	return nil
}

// identity names the principal the token stands for, without revealing a secret.
func (s *session) identity(ctx context.Context) string {
	switch s.set.mode {
	case ModeServiceAccountKey:
		if k, err := s.serviceKey(ctx); err == nil {
			return "service account " + k.ClientEmail
		}
	case ModeMetadata:
		u := strings.TrimRight(s.set.metadata.String(), "/") + "/computeMetadata/v1/instance/service-accounts/default/email"
		resp, err := s.hc.Do(ctx, func() (*http.Request, error) {
			r, err := http.NewRequest(http.MethodGet, u, nil)
			if r != nil {
				r.Header.Set("Metadata-Flavor", "Google")
			}
			return r, err
		})
		if err == nil && resp.StatusCode/100 == 2 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
			resp.Body.Close()
			if e := strings.TrimSpace(string(b)); e != "" && !strings.ContainsAny(e, " \n<") {
				return "service account " + e + " (metadata server)"
			}
		} else if err == nil {
			cloudhttp.Drain(resp)
		}
	case ModeFederation:
		if s.set.fed.email != "" {
			return "service account " + s.set.fed.email + " (impersonated through workload identity federation)"
		}
		if sub, err := s.subjectToken(ctx); err == nil {
			if c := jwtClaim(sub, "sub"); c != "" {
				return "federated subject " + c + " (audience " + s.set.fed.audience + ")"
			}
		}
		return "federated identity (audience " + s.set.fed.audience + ")"
	}
	return "unknown identity"
}

// jwtClaim reads one string claim of a token for display only; nothing is verified.
func jwtClaim(tok, name string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	if v, ok := m[name].(string); ok && len(v) < 256 {
		return v
	}
	return ""
}

// Tokens gets access tokens with one scope in the ways that this connector
// signs in, for the Google Cloud project connector. settings are those of
// cfg that name the credential.
func Tokens(cfg connector.Config, hc *cloudhttp.Client, scope string) (*cloudhttp.Cached, error) {
	own := map[string]string{"project": "token-only-project"}
	for _, k := range []string{"credential_mode", "audience", "service_account_email", "subject_token_file", "subject_token_format", "subject_token_field", "subject_token_type"} {
		own[k] = cfg.Settings[k]
	}
	c := cfg
	c.Settings = own
	set, err := parseSettings(c)
	if err != nil {
		return nil, err
	}
	s := &session{cfg: c, set: set, hc: hc}
	return &cloudhttp.Cached{Fetch: func(ctx context.Context) (cloudhttp.Token, error) { return s.tokenFor(ctx, scope) }}, nil
}
