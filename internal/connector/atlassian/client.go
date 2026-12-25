package atlassian

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/version"
)

// Errors a caller can test for.
var (
	ErrThrottled  = fmt.Errorf("atlassian: %w", cloudhttp.ErrThrottled)
	ErrCredential = errors.New("atlassian: the credential was refused")
)

// hostSet are Atlassian's hosts. Tests replace them.
type hostSet struct{ api, auth, media string }

var hosts = hostSet{api: "https://api.atlassian.com", auth: "https://auth.atlassian.com", media: "https://api.media.atlassian.com"}

const (
	maxJSON  = 32 << 20
	maxPages = 100_000
	maxItems = 2_000_000
)

type client struct {
	cfg     connector.Config
	product string // confluence or jira
	cloud   string
	email   string
	secret  string // name of the secret
	tokens  cloudhttp.TokenSource
	hc      *cloudhttp.Client
}

func newClient(cfg connector.Config, product, cloud, email, clientID, secret string) *client {
	hc := cloudhttp.New(cfg.Net.Transport(), cfg.Budget, 2, 10)
	c := &client{cfg: cfg, product: product, cloud: cloud, email: email, secret: secret, hc: hc}
	if clientID != "" {
		// OAuth 2.0 client credentials of a service account; tokens last an hour.
		c.tokens = &cloudhttp.Cached{Fetch: func(ctx context.Context) (cloudhttp.Token, error) {
			v, err := c.resolve(ctx)
			if err != nil {
				return cloudhttp.Token{}, err
			}
			return cloudhttp.PostForm(ctx, hc, hosts.auth+"/oauth/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {v}}, nil)
		}}
	}
	return c
}

func (c *client) resolve(ctx context.Context) (string, error) {
	if c.cfg.Secrets == nil {
		return "", fmt.Errorf("atlassian: secret %s is not available", c.secret)
	}
	v, err := c.cfg.Secrets(ctx, c.secret)
	if err != nil {
		return "", fmt.Errorf("atlassian: resolve secret %s: %w", c.secret, err)
	}
	if v = strings.TrimSpace(v); v == "" {
		return "", fmt.Errorf("atlassian: secret %s is empty", c.secret)
	}
	return v, nil
}

// authorize signs a request: a service account's OAuth token, basic
// authentication of an account token with its address, or a bearer token.
func (c *client) authorize(ctx context.Context, req *http.Request) error {
	if c.tokens != nil {
		t, err := c.tokens.Token(ctx)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrCredential, cloudhttp.Scrub(err))
		}
		req.Header.Set("Authorization", "Bearer "+t)
		return nil
	}
	v, err := c.resolve(ctx)
	if err != nil {
		return err
	}
	if c.email != "" {
		req.SetBasicAuth(c.email, v)
	} else {
		req.Header.Set("Authorization", "Bearer "+v)
	}
	return nil
}

func (c *client) base() string {
	return hosts.api + "/ex/" + c.product + "/" + url.PathEscape(c.cloud)
}

// send performs one request and returns the response of a success. retry is
// false for writes.
func (c *client) send(ctx context.Context, method, path string, q url.Values, retry bool) (*http.Response, error) {
	address := c.base() + path
	if len(q) > 0 {
		address += "?" + q.Encode()
	}
	build := func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, method, address, nil)
		if err != nil {
			return nil, errors.New("atlassian: the request could not be built")
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "datactl/"+version.Get().Version)
		return req, c.authorize(ctx, req)
	}
	var resp *http.Response
	var err error
	if retry {
		resp, err = c.hc.Do(ctx, build) //nolint:bodyclose // returned to the caller
	} else {
		var req *http.Request
		if req, err = build(); err == nil {
			if resp, err = c.hc.HC.Do(req); err != nil { //nolint:bodyclose // returned to the caller
				err = fmt.Errorf("%w: %w", connector.ErrUncertain, cloudhttp.Scrub(err))
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("atlassian %s: %w", c.product, err)
	}
	var kind error
	switch {
	case resp.StatusCode < 300:
		return resp, nil
	case resp.StatusCode == http.StatusUnauthorized:
		kind = ErrCredential
	case resp.StatusCode == http.StatusForbidden:
		kind = connector.ErrDenied
	case resp.StatusCode == http.StatusNotFound:
		kind = connector.ErrNotFound
	case resp.StatusCode == http.StatusTooManyRequests:
		kind = ErrThrottled
	case resp.StatusCode >= 500 && !retry:
		kind = connector.ErrUncertain
	default:
		kind = errors.New("unexpected answer")
	}
	cloudhttp.Drain(resp)
	return nil, fmt.Errorf("atlassian %s: %w (http %d)", c.product, kind, resp.StatusCode)
}

// get decodes a JSON answer. The path never goes into an error.
func (c *client) get(ctx context.Context, path string, q url.Values, into any) error {
	resp, err := c.send(ctx, http.MethodGet, path, q, true) //nolint:bodyclose // closed by the caller below
	if err != nil {
		return err
	}
	b, err := cloudhttp.ReadLimited(resp, maxJSON)
	if err != nil {
		return fmt.Errorf("atlassian %s: %w", c.product, err)
	}
	if json.Unmarshal(b, into) != nil {
		return fmt.Errorf("atlassian %s: the answer could not be parsed", c.product)
	}
	return nil
}

func (c *client) write(ctx context.Context, method, path string, q url.Values) error {
	resp, err := c.send(ctx, method, path, q, false) //nolint:bodyclose // drained below
	if err != nil {
		return err
	}
	cloudhttp.Drain(resp)
	return nil
}

var errShape = errors.New("atlassian: the answer lacks a field that this connector relies on; see the connector's documentation")

// cursored walks a Confluence v2 or CQL listing. Only the cursor is taken from
// the next link: the link's host and path are never followed.
func cursored[T any](ctx context.Context, c *client, path string, q url.Values, fn func(T) error) error {
	q = cloneValues(q)
	seen := map[string]bool{}
	for range maxPages {
		var a struct {
			Results *[]T `json:"results"`
			Links   struct {
				Next string `json:"next"`
			} `json:"_links"`
		}
		if err := c.get(ctx, path, q, &a); err != nil {
			return err
		}
		if a.Results == nil {
			return errShape
		}
		for _, x := range *a.Results {
			if err := fn(x); err != nil {
				return err
			}
		}
		if a.Links.Next == "" {
			return nil
		}
		u, err := url.Parse(a.Links.Next)
		cursor := ""
		if err == nil {
			cursor = u.Query().Get("cursor")
		}
		if cursor == "" || seen[cursor] {
			return errors.New("atlassian: a listing did not say how to go on")
		}
		seen[cursor] = true
		q.Set("cursor", cursor)
	}
	return errors.New("atlassian: a listing has too many pages")
}

// numbered walks a listing paged by start position. names are the query
// parameters for the position and the page size, field holds the items.
func numbered[T any](ctx context.Context, c *client, path string, q url.Values, start, size, field string, fn func(T) error) error {
	q = cloneValues(q)
	q.Set(size, "50")
	at := 0
	for range maxPages {
		q.Set(start, strconv.Itoa(at))
		var raw map[string]json.RawMessage
		if err := c.get(ctx, path, q, &raw); err != nil {
			return err
		}
		var list []T
		if v, ok := raw[field]; !ok || json.Unmarshal(v, &list) != nil {
			return errShape
		}
		for _, x := range list {
			if err := fn(x); err != nil {
				return err
			}
		}
		at += len(list)
		var last bool
		var total *int
		_ = json.Unmarshal(raw["isLast"], &last)
		if v, ok := raw["total"]; ok {
			_ = json.Unmarshal(v, &total)
		} else if v, ok := raw["totalSize"]; ok {
			_ = json.Unmarshal(v, &total)
		}
		// A short page is not the end; an empty one, isLast or the total is.
		if len(list) == 0 || last || total != nil && at >= *total {
			return nil
		}
	}
	return errors.New("atlassian: a listing has too many pages")
}

func cloneValues(q url.Values) url.Values {
	out := url.Values{}
	for k, v := range q {
		out[k] = v
	}
	return out
}

func rule(raw, purpose string) (netx.Rule, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return netx.Rule{}, err
	}
	port := 443
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	} else if u.Scheme == "http" {
		port = 80
	}
	return netx.Rule{Host: u.Hostname(), Port: port, Purpose: purpose}, nil
}

func digest(parts ...string) string { return crypto.Digest([]byte(strings.Join(parts, "\n"))) }

// content streams the body of a download, cut at limit.
func (c *client) content(ctx context.Context, path string, q url.Values, limit int64) (io.ReadCloser, error) {
	resp, err := c.send(ctx, http.MethodGet, path, q, true) //nolint:bodyclose // closed by the caller below
	if err != nil {
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, limit), resp.Body}, nil
}
