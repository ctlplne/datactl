package azureblob

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/crypto"
)

const apiVersion = "2023-11-03"

// Token audiences.
const (
	audStorage    = "https://storage.azure.com/"
	audManagement = "management"
)

func (s *session) secret(ctx context.Context, key string) (string, error) {
	if s.cfg.Secrets == nil {
		return "", fmt.Errorf("azureblob: secret %s is not available", key)
	}
	v, err := s.cfg.Secrets(ctx, key)
	if err != nil {
		return "", fmt.Errorf("azureblob: resolve secret %s: %w", key, err)
	}
	if strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("azureblob: secret %s is empty", key)
	}
	return v, nil
}

// tokens returns the cached token source for an audience.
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

func (s *session) resource(aud string) string {
	if aud == audManagement {
		return strings.TrimRight(s.set.cloud.management, "/") + "/"
	}
	return audStorage
}

// fetchToken asks the token service of the chosen mode. Secrets are resolved
// here, at the moment of use, and not kept.
func (s *session) fetchToken(ctx context.Context, aud string) (cloudhttp.Token, error) {
	set := s.set
	scope := s.resource(aud) + ".default"
	form := func() map[string][]string {
		return map[string][]string{"grant_type": {"client_credentials"}, "client_id": {set.clientID}, "scope": {scope}}
	}
	endpoint := ""
	if set.authHost != nil {
		endpoint = set.authHost.String() + "/" + set.tenant + "/oauth2/v2.0/token"
	}
	const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	switch set.mode {
	case ModeSPSecret:
		sec, err := s.secret(ctx, "client_secret")
		if err != nil {
			return cloudhttp.Token{}, err
		}
		f := form()
		f["client_secret"] = []string{sec}
		return cloudhttp.PostForm(ctx, s.hc, endpoint, f, nil)
	case ModeSPCertficate:
		pemText, err := s.secret(ctx, "client_certificate")
		if err != nil {
			return cloudhttp.Token{}, err
		}
		jwt, err := certificateAssertion(pemText, endpoint, set.clientID)
		if err != nil {
			return cloudhttp.Token{}, err
		}
		f := form()
		f["client_assertion_type"], f["client_assertion"] = []string{assertionType}, []string{jwt}
		return cloudhttp.PostForm(ctx, s.hc, endpoint, f, nil)
	case ModeWorkloadID:
		b, err := s.cfg.File(ctx, set.tokenFil)
		if err != nil {
			return cloudhttp.Token{}, errors.New("azureblob: the federated token file cannot be read")
		}
		f := form()
		f["client_assertion_type"], f["client_assertion"] = []string{assertionType}, []string{strings.TrimSpace(string(b))}
		return cloudhttp.PostForm(ctx, s.hc, endpoint, f, nil)
	case ModeManagedID:
		q := url.Values{"api-version": {"2018-02-01"}, "resource": {strings.TrimSuffix(s.resource(aud), "/")}}
		if set.clientID != "" {
			q.Set("client_id", set.clientID)
		}
		u := strings.TrimRight(set.imds.String(), "/") + "/metadata/identity/oauth2/token?" + q.Encode()
		return cloudhttp.GetToken(ctx, s.hc, u, http.Header{"Metadata": {"true"}})
	}
	return cloudhttp.Token{}, fmt.Errorf("azureblob: credential mode %q has no token service", set.mode)
}

// certificateAssertion builds the signed client assertion that Microsoft Entra
// ID accepts in place of a secret.
func certificateAssertion(pemText, audience, clientID string) (string, error) {
	signer, err := crypto.ParseRSASigner([]byte(pemText))
	if err != nil {
		return "", fmt.Errorf("azureblob: client_certificate: %w", err)
	}
	t1, t256, err := crypto.CertificateThumbprints([]byte(pemText))
	if err != nil {
		return "", fmt.Errorf("azureblob: client_certificate: %w", err)
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	now := time.Now()
	return cloudhttp.SignJWT(signer,
		map[string]any{"alg": "RS256", "typ": "JWT", "x5t": t1, "x5t#S256": t256},
		map[string]any{"aud": audience, "iss": clientID, "sub": clientID, "jti": hex.EncodeToString(id[:]),
			"nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(10 * time.Minute).Unix()})
}

// authorize adds the credential to a request. Query values of a SAS are merged
// into the URL; they never appear in errors because cloudhttp scrubs them.
func (s *session) authorize(ctx context.Context, req *http.Request, aud string) error {
	if s.set.hostIdentity() && !s.set.cloudHost(req.URL) {
		return errors.New("azureblob: a token of the server's own identity goes to hosts of the chosen cloud only")
	}
	req.Header.Set("x-ms-version", apiVersion)
	switch s.set.mode {
	case ModeSAS:
		sas, err := s.secret(ctx, "sas_token")
		if err != nil {
			return err
		}
		vals, err := url.ParseQuery(strings.TrimPrefix(strings.TrimSpace(sas), "?"))
		if err != nil || vals.Get("sig") == "" {
			return errors.New("azureblob: the SAS token is not a query string with a signature")
		}
		q := req.URL.Query()
		for k, v := range vals {
			q[k] = v
		}
		req.URL.RawQuery = q.Encode()
		return nil
	case ModeAccountKey:
		key, err := s.secret(ctx, "account_key")
		if err != nil {
			return err
		}
		return signSharedKey(req, s.set.account, key)
	}
	tok, err := s.tokens(aud).Token(ctx)
	if err != nil {
		return fmt.Errorf("azureblob: token: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	return nil
}

// signSharedKey implements the SharedKey scheme of the Blob service
// (version 2009-09-19 and later string to sign).
func signSharedKey(req *http.Request, account, keyB64 string) error {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(keyB64))
	if err != nil || len(key) == 0 {
		return errors.New("azureblob: the account key is not base64")
	}
	req.Header.Set("x-ms-date", time.Now().UTC().Format(http.TimeFormat))
	h := req.Header
	cl := ""
	if req.ContentLength > 0 {
		cl = fmt.Sprint(req.ContentLength)
	}
	sts := strings.Join([]string{req.Method, h.Get("Content-Encoding"), h.Get("Content-Language"), cl, h.Get("Content-MD5"), h.Get("Content-Type"),
		"", h.Get("If-Modified-Since"), h.Get("If-Match"), h.Get("If-None-Match"), h.Get("If-Unmodified-Since"), h.Get("Range"),
		canonicalHeaders(h) + canonicalResource(req.URL, account)}, "\n")
	sig := base64.StdEncoding.EncodeToString(crypto.HMACSHA256(key, []byte(sts)))
	h.Set("Authorization", "SharedKey "+account+":"+sig)
	return nil
}

func canonicalHeaders(h http.Header) string {
	var names []string
	for k := range h {
		if lk := strings.ToLower(k); strings.HasPrefix(lk, "x-ms-") {
			names = append(names, lk)
		}
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n + ":" + strings.TrimSpace(strings.Join(h.Values(n), ",")) + "\n")
	}
	return b.String()
}

func canonicalResource(u *url.URL, account string) string {
	var b strings.Builder
	b.WriteString("/" + account + u.EscapedPath())
	q := u.Query()
	names := make([]string, 0, len(q))
	for k := range q {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		b.WriteString("\n" + strings.ToLower(k) + ":" + strings.Join(vals, ","))
	}
	return b.String()
}

// tokenIdentity reads the identity claims of an access token for display. The
// token is not verified: it came from the token service over the checked
// channel and is only described, never trusted for a decision.
func tokenIdentity(tok string) map[string]string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, k := range []string{"oid", "tid", "appid", "azp", "upn", "idtyp"} {
		if v := jsonString(b, k); v != "" {
			out[k] = v
		}
	}
	return out
}

// CertificateAssertion signs the client assertion that Microsoft Entra accepts
// instead of a client secret. The Azure subscription connector signs in the
// same ways as this one.
func CertificateAssertion(pemText, audience, clientID string) (string, error) {
	return certificateAssertion(pemText, audience, clientID)
}
