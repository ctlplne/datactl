package googleworkspace

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/crypto"
)

// ErrOutOfScope means that something asked to act for a person who is not in
// the configured scope. No token is requested.
var ErrOutOfScope = errors.New("googleworkspace: the person is outside the configured scope; datactl does not act for them")

// ErrDelegation means that domain-wide delegation does not include a scope for
// the person.
var ErrDelegation = errors.New("googleworkspace: domain-wide delegation does not grant this")

// adminScopes are what the administrator may be acted for with, whether or
// not the administrator is in the scope: reading the directory and shared
// drives, and listing labels. Mail and content of the administrator are read
// only when the administrator is in scope like anybody else.
var adminScopes = []string{scopeUsers, scopeGroups, scopeMembers, scopeDomains, scopeDriveMeta, scopeDriveRead, scopeLabels}

// purpose says why a token is wanted.
type purpose int

const (
	forPerson purpose = iota // data of this person
	forAdmin                 // directory and administration, as the administrator
	forChange                // an approved change
)

// token is the only way to a token, and so the only way to act for anybody.
func (s *session) token(ctx context.Context, subject, scope string, why purpose) (string, error) {
	subject = strings.ToLower(subject)
	switch why {
	case forPerson:
		if !s.inScope(subject) {
			return "", ErrOutOfScope
		}
		if scope == scopeDriveWrite {
			return "", errors.New("googleworkspace: the scanning account never asks for a write scope")
		}
	case forAdmin:
		if subject != s.set.admin || !slices.Contains(adminScopes, scope) {
			return "", fmt.Errorf("%w: the administrator is used for directory and drive administration reads only", ErrOutOfScope)
		}
	case forChange:
		if !s.changer || scope != scopeDriveWrite || subject != s.set.changeUser && !s.inScope(subject) {
			return "", ErrOutOfScope
		}
	}
	return s.cache(subject, scope).Token(ctx)
}

func (s *session) cache(subject, scope string) *cloudhttp.Cached {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := subject + " " + scope
	if c, ok := s.tok[k]; ok {
		return c
	}
	c := &cloudhttp.Cached{Fetch: func(ctx context.Context) (cloudhttp.Token, error) { return s.fetchToken(ctx, subject, scope) }}
	s.tok[k] = c
	return c
}

func (s *session) secret(ctx context.Context, key string) (string, error) {
	if s.cfg.Secrets == nil {
		return "", fmt.Errorf("googleworkspace: secret %s is not available", key)
	}
	v, err := s.cfg.Secrets(ctx, key)
	if err != nil {
		return "", fmt.Errorf("googleworkspace: resolve secret %s: %w", key, err)
	}
	return v, nil
}

type serviceKey struct {
	Type        string `json:"type"`
	ClientEmail string `json:"client_email"`
	ClientID    string `json:"client_id"`
	KeyID       string `json:"private_key_id"`
	PrivateKey  string `json:"private_key"`
}

func (s *session) serviceKey(ctx context.Context) (serviceKey, error) {
	text, err := s.secret(ctx, s.keySetting)
	if err != nil {
		return serviceKey{}, err
	}
	var k serviceKey
	if json.Unmarshal([]byte(text), &k) != nil || k.Type != "service_account" || k.ClientEmail == "" || k.PrivateKey == "" {
		// The text is not repeated: it holds the private key.
		return serviceKey{}, fmt.Errorf("googleworkspace: %s is not a service account key file", s.keySetting)
	}
	return k, nil
}

// signedAssertion is the JWT that names the service account and the person it
// acts for. With a key it is signed here; with federation IAM Credentials
// signs it for the federated identity (signJwt).
func (s *session) signedAssertion(ctx context.Context, subject, scope string) (string, error) {
	now := time.Now()
	claims := map[string]any{"scope": scope, "aud": apiBases.token, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "sub": subject}
	if s.set.mode == ModeServiceAccountKey || s.changer {
		k, err := s.serviceKey(ctx)
		if err != nil {
			return "", err
		}
		signer, err := crypto.ParseRSASigner([]byte(k.PrivateKey))
		if err != nil {
			return "", fmt.Errorf("googleworkspace: %s: %w", s.keySetting, err)
		}
		claims["iss"] = k.ClientEmail
		hdr := map[string]any{"alg": "RS256", "typ": "JWT"}
		if k.KeyID != "" {
			hdr["kid"] = k.KeyID
		}
		return cloudhttp.SignJWT(signer, hdr, claims)
	}
	f := s.set.fed
	claims["iss"] = f.email
	federated, err := s.federated.Token(ctx)
	if err != nil {
		return "", err
	}
	payload, _ := json.Marshal(claims)
	body, _ := json.Marshal(map[string]string{"payload": string(payload)})
	resp, err := s.hc.Do(ctx, func() (*http.Request, error) { //nolint:bodyclose // closed by ReadLimited
		r, err := http.NewRequest(http.MethodPost, f.iam.String()+"/v1/projects/-/serviceAccounts/"+url.PathEscape(f.email)+":signJwt", strings.NewReader(string(body)))
		if err != nil {
			return nil, cloudhttp.Scrub(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+federated)
		return r, nil
	})
	if err != nil {
		return "", fmt.Errorf("googleworkspace: signJwt: %w", err)
	}
	b, err := cloudhttp.ReadLimited(resp, 1<<20)
	if err != nil {
		return "", fmt.Errorf("googleworkspace: signJwt: %w", err)
	}
	var out struct {
		SignedJWT string `json:"signedJwt"`
	}
	if resp.StatusCode/100 != 2 || json.Unmarshal(b, &out) != nil || out.SignedJWT == "" {
		return "", fmt.Errorf("googleworkspace: signJwt refused (http %d); the federated identity needs roles/iam.serviceAccountTokenCreator on the service account", resp.StatusCode)
	}
	return out.SignedJWT, nil
}

// federatedToken exchanges the platform's token at the Security Token Service.
func (s *session) federatedToken(ctx context.Context) (cloudhttp.Token, error) {
	f := s.set.fed
	raw, err := s.cfg.File(ctx, f.tokenFile)
	if err != nil {
		return cloudhttp.Token{}, errors.New("googleworkspace: the subject token file cannot be read")
	}
	sub := strings.TrimSpace(string(raw))
	if f.format == "json" {
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			return cloudhttp.Token{}, errors.New("googleworkspace: the subject token file is not json")
		}
		sub, _ = m[f.field].(string)
	}
	if sub == "" {
		return cloudhttp.Token{}, errors.New("googleworkspace: the subject token is empty")
	}
	body, _ := json.Marshal(map[string]string{"grantType": "urn:ietf:params:oauth:grant-type:token-exchange", "audience": f.audience, //nolint:gosec // parameter names and URNs, not credentials
		"scope": "https://www.googleapis.com/auth/cloud-platform", "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
		"subjectTokenType": f.tokenType, "subjectToken": sub})
	resp, err := s.hc.Do(ctx, func() (*http.Request, error) { //nolint:bodyclose // closed by ReadLimited
		r, err := http.NewRequest(http.MethodPost, f.sts.String(), strings.NewReader(string(body)))
		if err != nil {
			return nil, cloudhttp.Scrub(err)
		}
		r.Header.Set("Content-Type", "application/json")
		return r, nil
	})
	if err != nil {
		return cloudhttp.Token{}, fmt.Errorf("googleworkspace: token exchange: %w", err)
	}
	b, err := cloudhttp.ReadLimited(resp, 1<<20)
	if err != nil {
		return cloudhttp.Token{}, fmt.Errorf("googleworkspace: token exchange: %w", err)
	}
	return cloudhttp.ParseToken(resp.StatusCode, b, time.Now())
}

func (s *session) fetchToken(ctx context.Context, subject, scope string) (cloudhttp.Token, error) {
	jwt, err := s.signedAssertion(ctx, subject, scope)
	if err != nil {
		return cloudhttp.Token{}, err
	}
	t, err := cloudhttp.PostForm(ctx, s.hc, apiBases.token, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jwt}}, nil)
	var refused *cloudhttp.ErrTokenRefused
	if errors.As(err, &refused) {
		switch refused.Code {
		case "unauthorized_client", "access_denied", "invalid_scope":
			return t, fmt.Errorf("%w: scope %s (%s)", ErrDelegation, scope, refused.Code)
		case "invalid_grant":
			return t, fmt.Errorf("%w: %w (the key, the clock, or a person that does not exist or is suspended)", ErrCredential, err)
		}
	}
	return t, err
}
