package cloudhttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
)

// Google signs datactl in at Google Cloud in one of three ways that the
// operator chose. Exactly one of Key, SubjectToken and MetadataURL is set.
// There is no default chain: nothing is read from the environment.
type Google struct {
	Client *Client
	Scope  string
	// Key returns the JSON key file of a service account.
	Key      func(ctx context.Context) (string, error)
	TokenURL string
	// SubjectToken returns the token of the platform for workload identity
	// federation. STSURL exchanges it, and IAMURL impersonates Email when set.
	SubjectToken          func(ctx context.Context) (string, error)
	Audience, SubjectType string
	STSURL, IAMURL, Email string
	// MetadataURL is the metadata server of the machine.
	MetadataURL string
	// FederatedScope is what the security token service is asked for. Empty
	// means the cloud platform scope, which impersonation needs.
	FederatedScope string
}

type serviceAccountKey struct {
	Type        string `json:"type"`
	ClientEmail string `json:"client_email"`
	KeyID       string `json:"private_key_id"`
	PrivateKey  string `json:"private_key"`
}

func (g *Google) key(ctx context.Context) (serviceAccountKey, error) {
	var k serviceAccountKey
	text, err := g.Key(ctx)
	if err != nil {
		return k, err
	}
	if json.Unmarshal([]byte(text), &k) != nil || k.Type != "service_account" || k.ClientEmail == "" || k.PrivateKey == "" {
		// The text is not repeated: it holds the private key.
		return k, errors.New("the secret is not a service account key file")
	}
	return k, nil
}

// Fetch gets one access token.
func (g *Google) Fetch(ctx context.Context) (Token, error) {
	switch {
	case g.Key != nil:
		k, err := g.key(ctx)
		if err != nil {
			return Token{}, err
		}
		signer, err := crypto.ParseRSASigner([]byte(k.PrivateKey))
		if err != nil {
			return Token{}, err
		}
		now := time.Now()
		header := map[string]any{"alg": "RS256", "typ": "JWT"}
		if k.KeyID != "" {
			header["kid"] = k.KeyID
		}
		jwt, err := SignJWT(signer, header, map[string]any{"iss": k.ClientEmail, "scope": g.Scope, "aud": g.TokenURL, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
		if err != nil {
			return Token{}, err
		}
		return PostForm(ctx, g.Client, g.TokenURL, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jwt}}, nil)
	case g.MetadataURL != "":
		u := strings.TrimRight(g.MetadataURL, "/") + "/computeMetadata/v1/instance/service-accounts/default/token?" + url.Values{"scopes": {g.Scope}}.Encode()
		return GetToken(ctx, g.Client, u, http.Header{"Metadata-Flavor": {"Google"}})
	case g.SubjectToken != nil:
		return g.federated(ctx)
	}
	return Token{}, errors.New("no way to sign in is configured")
}

func (g *Google) federated(ctx context.Context) (Token, error) {
	subject, err := g.SubjectToken(ctx)
	if err != nil {
		return Token{}, err
	}
	federated := g.FederatedScope
	if federated == "" || g.Email != "" {
		federated = "https://www.googleapis.com/auth/cloud-platform"
	}
	sts, err := PostForm(ctx, g.Client, g.STSURL, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "audience": {g.Audience},
		"scope": {federated}, "requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"subject_token_type": {g.SubjectType}, "subject_token": {subject}}, nil)
	if err != nil || g.Email == "" {
		return sts, err
	}
	body, err := json.Marshal(map[string]any{"scope": []string{g.Scope}})
	if err != nil {
		return Token{}, err
	}
	target := strings.TrimRight(g.IAMURL, "/") + "/v1/projects/-/serviceAccounts/" + url.PathEscape(g.Email) + ":generateAccessToken"
	resp, err := g.Client.Do(ctx, func() (*http.Request, error) { //nolint:bodyclose // closed by ReadLimited
		r, err := http.NewRequest(http.MethodPost, target, strings.NewReader(string(body)))
		if err != nil {
			return nil, err
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+sts.Value)
		return r, nil
	})
	if err != nil {
		return Token{}, err
	}
	b, err := ReadLimited(resp, 1<<20)
	if err != nil {
		return Token{}, err
	}
	return ParseImpersonation(resp.StatusCode, b)
}

// ParseImpersonation reads the answer of generateAccessToken.
func ParseImpersonation(status int, b []byte) (Token, error) {
	var a struct {
		AccessToken string `json:"accessToken"`
		ExpireTime  string `json:"expireTime"`
	}
	if status/100 != 2 || json.Unmarshal(b, &a) != nil || a.AccessToken == "" {
		return Token{}, &ErrTokenRefused{Status: status, Code: "impersonation_refused"}
	}
	expires, err := time.Parse(time.RFC3339, a.ExpireTime)
	if err != nil {
		expires = time.Now().Add(30 * time.Minute)
	}
	return Token{Value: a.AccessToken, Expires: expires}, nil
}

// Who names the identity that signs in, without revealing a secret.
func (g *Google) Who(ctx context.Context) string {
	switch {
	case g.Key != nil:
		if k, err := g.key(ctx); err == nil {
			return "service account " + k.ClientEmail
		}
	case g.MetadataURL != "":
		resp, err := g.Client.Do(ctx, func() (*http.Request, error) {
			r, err := http.NewRequest(http.MethodGet, strings.TrimRight(g.MetadataURL, "/")+"/computeMetadata/v1/instance/service-accounts/default/email", nil)
			if r != nil {
				r.Header.Set("Metadata-Flavor", "Google")
			}
			return r, err
		})
		if err != nil {
			break
		}
		if resp.StatusCode/100 == 2 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
			_ = resp.Body.Close()
			if e := strings.TrimSpace(string(b)); e != "" && !strings.ContainsAny(e, " \n<") {
				return "service account " + e
			}
		} else {
			Drain(resp)
		}
	case g.Email != "":
		return "service account " + g.Email
	case g.SubjectToken != nil:
		return "federated identity (audience " + g.Audience + ")"
	}
	return "unknown identity"
}
