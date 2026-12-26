package opensearch

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/crypto"
)

// maxAnswer bounds one answer of the cluster.
const maxAnswer = 64 << 20

// allowed is a method and the shape of a path that a client may send.
type allowed struct {
	method string
	path   *regexp.Regexp
}

func rule(method, path string) allowed {
	return allowed{method, regexp.MustCompile("^(?:" + path + ")$")}
}

const segment = `[^/]+`

// readRequests is everything that a scan sends. Nothing on it changes data or
// settings; a point in time is a read handle that expires by itself.
var readRequests = []allowed{
	rule("GET", `/`),
	rule("GET", `/_cat/indices`),
	rule("GET", `/_data_stream`),
	rule("GET", `/_alias`),
	rule("GET", `/`+segment+`/_mapping`),
	rule("GET", `/_snapshot`),
	rule("GET", `/_xpack`),
	rule("GET", `/_plugins/_security/authinfo`),
	rule("GET", `/_plugins/_security/api/(internalusers|roles|rolesmapping|actiongroups|securityconfig)`),
	rule("GET", `/_security/(_authenticate|user|role|role_mapping|api_key)`),
	rule("POST", `/_security/user/_has_privileges`),
	rule("POST", `/`+segment+`/_search/point_in_time`),
	rule("DELETE", `/_search/point_in_time`),
	rule("POST", `/`+segment+`/_pit`),
	rule("DELETE", `/_pit`),
	rule("POST", `/_search`),
	rule("POST", `/`+segment+`/_search`),
}

// apiError is a refusal or a failure of the cluster. It never holds what the
// cluster wrote, which can quote documents and queries.
type apiError struct {
	status int
	kind   string // the type of the error, such as security_exception
	what   string // method and shape of the path
}

func (e *apiError) Error() string {
	out := fmt.Sprintf("%s answered %d", e.what, e.status)
	if e.kind != "" {
		out += " (" + e.kind + ")"
	}
	return out
}

func (e *apiError) Unwrap() error {
	switch e.status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return connector.ErrDenied
	case http.StatusNotFound:
		return connector.ErrNotFound
	}
	return nil
}

func status(err error) int {
	var e *apiError
	if errors.As(err, &e) {
		return e.status
	}
	return 0
}

var errorType = regexp.MustCompile(`^[a-z_]{1,60}$`)

type client struct {
	http  *cloudhttp.Client
	bases []string
	at    atomic.Uint32 // the host that answered last
	allow []allowed
	sign  func(ctx context.Context, r *http.Request, body []byte) error
}

// newClient signs in as user with the secret of the setting passwordKey. With
// an empty passwordKey no credential is sent.
func newClient(ctx context.Context, cfg connector.Config, set settings, user, passwordKey string, allow []allowed) (*client, error) {
	if cfg.Net == nil {
		return nil, errors.New("opensearch: no network policy; refusing to connect")
	}
	tr := cfg.Net.Transport()
	scheme := "http://"
	if set.tls {
		scheme = "https://"
		if set.caFile != "" {
			roots, err := cfg.Authorities(ctx, set.caFile)
			if err != nil {
				return nil, fmt.Errorf("opensearch: tls_ca: %w", err)
			}
			tr.TLSClientConfig = tlsWith(roots)
		}
	}
	c := &client{http: cloudhttp.New(tr, cfg.Budget, 4, 20), allow: allow}
	for _, h := range set.hosts {
		c.bases = append(c.bases, scheme+h)
	}
	secret := func(key string) (string, error) {
		if cfg.Secrets == nil {
			return "", fmt.Errorf("opensearch: the secret %s cannot be read here", key)
		}
		v, err := cfg.Secrets(ctx, key)
		if err != nil {
			return "", fmt.Errorf("opensearch: read the secret %s: %w", key, err)
		}
		return v, nil
	}
	auth := set.auth
	if passwordKey == "" {
		auth = "none"
	}
	switch auth {
	case "none":
		c.sign = func(context.Context, *http.Request, []byte) error { return nil }
	case "basic":
		pw, err := secret(passwordKey)
		if err != nil {
			return nil, err
		}
		head := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pw))
		c.sign = func(_ context.Context, r *http.Request, _ []byte) error {
			r.Header.Set("Authorization", head)
			return nil
		}
	case "api_key":
		key, err := secret("api_key")
		if err != nil {
			return nil, err
		}
		c.sign = func(_ context.Context, r *http.Request, _ []byte) error {
			r.Header.Set("Authorization", "ApiKey "+strings.TrimSpace(key))
			return nil
		}
	case "aws_sigv4":
		key, err := secret("secret_access_key")
		if err != nil {
			return nil, err
		}
		creds := aws.Credentials{AccessKeyID: set.keyID, SecretAccessKey: key}
		if cfg.Settings["session_token"] != "" {
			if creds.SessionToken, err = secret("session_token"); err != nil {
				return nil, err
			}
		}
		signer := v4.NewSigner()
		c.sign = func(ctx context.Context, r *http.Request, body []byte) error {
			sum := strings.TrimPrefix(crypto.Digest(body), "sha256:")
			r.Header.Set("X-Amz-Content-Sha256", sum)
			return signer.SignHTTP(ctx, creds, r, sum, "es", set.region, time.Now())
		}
	}
	return c, nil
}

func (c *client) close() { c.http.Close() }

// shape is the path without the names of indices and roles in it, for errors
// and notes.
func shape(path string) string {
	parts := strings.Split(path, "/")
	for i, p := range parts {
		name := i == 1 && p != "" && !strings.HasPrefix(p, "_")
		if i > 1 && (parts[i-1] == "role" || parts[i-1] == "rolesmapping") {
			name = true
		}
		if name {
			parts[i] = "{name}"
		}
	}
	return strings.Join(parts, "/")
}

// do sends one request and decodes the answer into out. A host that cannot be
// reached is followed by the next configured one.
func (c *client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	ok := false
	for _, a := range c.allow {
		ok = ok || a.method == method && a.path.MatchString(path)
	}
	if !ok {
		return fmt.Errorf("opensearch: %s %s is not a request that datactl sends", method, shape(path))
	}
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return fmt.Errorf("opensearch: encode a request: %w", err)
		}
	}
	what := method + " " + shape(path)
	var last error
	first := int(c.at.Load())
	for i := range c.bases {
		n := (first + i) % len(c.bases)
		u := c.bases[n] + path
		if len(query) > 0 {
			u += "?" + query.Encode()
		}
		resp, err := c.http.Do(ctx, func() (*http.Request, error) { //nolint:bodyclose // Drain closes it
			var rd io.Reader
			if raw != nil {
				rd = bytes.NewReader(raw)
			}
			r, err := http.NewRequestWithContext(ctx, method, u, rd)
			if err != nil {
				return nil, errors.New("opensearch: the request could not be built")
			}
			if raw != nil {
				r.Header.Set("Content-Type", "application/json")
			}
			return r, c.sign(ctx, r, raw)
		})
		if err != nil {
			last = fmt.Errorf("opensearch: %s: %w", what, cloudhttp.Scrub(err))
			if ctx.Err() != nil {
				break
			}
			continue
		}
		c.at.Store(uint32(n))
		defer cloudhttp.Drain(resp)
		data, err := cloudhttp.ReadLimited(resp, maxAnswer)
		if err != nil {
			return fmt.Errorf("opensearch: %s: %w", what, err)
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			var e struct {
				Error json.RawMessage `json:"error"`
			}
			var typed struct {
				Type string `json:"type"`
			}
			out := &apiError{status: resp.StatusCode, what: what}
			if json.Unmarshal(data, &e) == nil && json.Unmarshal(e.Error, &typed) == nil && errorType.MatchString(typed.Type) {
				out.kind = typed.Type
			}
			return out
		}
		if out == nil {
			return nil
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(out); err != nil {
			return fmt.Errorf("opensearch: %s: the answer is not the expected JSON", what)
		}
		return nil
	}
	return last
}

func (c *client) get(ctx context.Context, path string, query url.Values, out any) error {
	return c.do(ctx, http.MethodGet, path, query, nil, out)
}
