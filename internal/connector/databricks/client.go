package databricks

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
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
)

const (
	answerLimit = 64 << 20
	maxPages    = 10000
)

// ErrCredential says that the workspace refused the sign-in.
var ErrCredential = errors.New("databricks: the workspace refused the credential")

// apiError is a refusal. Only its status and code are kept: messages can quote
// statements and names.
type apiError struct {
	status int
	code   string
}

func (e *apiError) Error() string {
	return "databricks: request refused: " + strconv.Itoa(e.status) + " " + e.code
}

func (e *apiError) Unwrap() error {
	switch e.status {
	case http.StatusUnauthorized:
		return ErrCredential
	case http.StatusForbidden:
		return connector.ErrDenied
	case http.StatusNotFound:
		return connector.ErrNotFound
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return cloudhttp.ErrThrottled
	}
	return nil
}

var codeRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

func safeCode(s string) string {
	if codeRE.MatchString(s) {
		return s
	}
	return ""
}

type client struct {
	set   *settings
	http  *cloudhttp.Client
	token cloudhttp.TokenSource
}

func newClient(ctx context.Context, cfg connector.Config, set *settings, clientID, secretKey string) (*client, error) {
	secret, err := cfg.Secrets(ctx, secretKey)
	if err != nil {
		return nil, err
	}
	if secret = strings.TrimSpace(secret); secret == "" {
		return nil, fmt.Errorf("%s is required", secretKey)
	}
	c := &client{set: set, http: cloudhttp.New(cfg.Net.Transport(), cfg.Budget, 4, 10)}
	if secretKey == "token" {
		if cloudhttp.SafeToken(secret) == "" {
			return nil, errors.New("token is not a token")
		}
		c.token = cloudhttp.Static(secret)
		return c, nil
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(clientID)+":"+url.QueryEscape(secret)))
	c.token = &cloudhttp.Cached{Fetch: func(ctx context.Context) (cloudhttp.Token, error) {
		t, err := cloudhttp.PostForm(ctx, c.http, set.base.String()+"/oidc/v1/token",
			url.Values{"grant_type": {"client_credentials"}, "scope": {set.scopes}}, http.Header{"Authorization": {basic}})
		if err != nil {
			return t, fmt.Errorf("%w: %w", ErrCredential, err)
		}
		return t, nil
	}}
	return c, nil
}

// send makes one request below the workspace. path is already escaped.
func (c *client) send(ctx context.Context, method, path string, query url.Values, body any, header http.Header) (*http.Response, error) {
	token, err := c.token.Token(ctx)
	if err != nil {
		return nil, err
	}
	var payload []byte
	if body != nil {
		if payload, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	u := c.set.base.String() + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	resp, err := c.http.Do(ctx, func() (*http.Request, error) {
		req, err := http.NewRequest(method, u, bytes.NewReader(payload))
		if err != nil {
			return nil, errors.New("databricks: a name cannot be put into a request")
		}
		for k, v := range header {
			req.Header[k] = v
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	})
	if err != nil {
		return nil, fmt.Errorf("databricks: %w", err)
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		var e struct {
			Code string `json:"error_code"`
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = json.Unmarshal(b, &e)
		return nil, &apiError{resp.StatusCode, safeCode(e.Code)}
	}
	return resp, nil
}

func (c *client) call(ctx context.Context, method, path string, query url.Values, body, out any) error {
	resp, err := c.send(ctx, method, path, query, body, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := cloudhttp.ReadLimited(resp, answerLimit)
	if err != nil {
		return fmt.Errorf("databricks: %w", err)
	}
	if out != nil && json.Unmarshal(b, out) != nil {
		return errors.New("databricks: the answer is not the documented JSON")
	}
	return nil
}

func (c *client) get(ctx context.Context, path string, query url.Values, out any) error {
	return c.call(ctx, http.MethodGet, path, query, nil, out)
}

// list reads every page of a listing. A page may be empty and still have a
// successor; only a missing token ends the listing.
func list[T any](ctx context.Context, c *client, path string, query url.Values, field string, each func(T) error) error {
	q := url.Values{}
	for k, v := range query {
		q[k] = v
	}
	seen := map[string]bool{}
	for range maxPages {
		var page map[string]json.RawMessage
		if err := c.get(ctx, path, q, &page); err != nil {
			return err
		}
		if raw, ok := page[field]; ok {
			var items []T
			if json.Unmarshal(raw, &items) != nil {
				return errors.New("databricks: the answer is not the documented JSON")
			}
			for _, it := range items {
				if err := each(it); err != nil {
					return err
				}
			}
		}
		var next string
		if raw, ok := page["next_page_token"]; ok && json.Unmarshal(raw, &next) != nil {
			return errors.New("databricks: the answer is not the documented JSON")
		}
		if next == "" {
			return nil
		}
		if seen[next] {
			break
		}
		seen[next] = true
		q.Set("page_token", next)
	}
	return fmt.Errorf("%w: a listing did not end", connector.ErrIncomplete)
}

const uc = "/api/2.1/unity-catalog/"

func paged(kv ...string) url.Values {
	q := url.Values{"max_results": {"0"}}
	for i := 0; i+1 < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	return q
}

// quote writes a name as a quoted identifier of Databricks SQL.
func quote(name string) string { return "`" + strings.ReplaceAll(name, "`", "``") + "`" }

func qualified(names ...string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = quote(n)
	}
	return strings.Join(q, ".")
}

// escapePath escapes each part of a file path.
func escapePath(p string) string {
	parts := strings.Split(p, "/")
	for i, x := range parts {
		parts[i] = url.PathEscape(x)
	}
	return strings.Join(parts, "/")
}

type param struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Type  string `json:"type,omitempty"`
}

type statement struct {
	sql      string
	params   []param
	rows     int64
	maxBytes int64
}

type statementResponse struct {
	ID     string `json:"statement_id"`
	Status struct {
		State string `json:"state"`
		Error *struct {
			Code     string `json:"error_code"`
			SQLState string `json:"sql_state"`
		} `json:"error"`
	} `json:"status"`
	Manifest struct {
		Truncated bool  `json:"truncated"`
		Chunks    int64 `json:"total_chunk_count"`
	} `json:"manifest"`
	Result *chunk `json:"result"`
}

type chunk struct {
	Rows [][]*string `json:"data_array"`
	Next *int64      `json:"next_chunk_index"`
}

var statementID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// run executes one statement on the warehouse and hands over its rows. It
// reports whether the result was cut.
func (c *client) run(ctx context.Context, st statement, each func([]*string) error) (truncated bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.set.timeout)*time.Second)
	defer cancel()
	body := map[string]any{"statement": st.sql, "warehouse_id": c.set.warehouse, "wait_timeout": "30s", "on_wait_timeout": "CONTINUE", "format": "JSON_ARRAY", "disposition": "INLINE"}
	if len(st.params) > 0 {
		body["parameters"] = st.params
	}
	if st.rows > 0 {
		body["row_limit"] = st.rows
	}
	if st.maxBytes > 0 {
		body["byte_limit"] = st.maxBytes
	}
	var r statementResponse
	if err := c.call(ctx, http.MethodPost, "/api/2.0/sql/statements", nil, body, &r); err != nil {
		return false, err
	}
	if !statementID.MatchString(r.ID) {
		return false, errors.New("databricks: the answer names no statement")
	}
	at := "/api/2.0/sql/statements/" + r.ID
	wait := 100 * time.Millisecond
	for r.Status.State == "PENDING" || r.Status.State == "RUNNING" {
		select {
		case <-ctx.Done():
			// The statement would go on and be billed.
			stop, done := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer done()
			_ = c.call(stop, http.MethodPost, at+"/cancel", nil, map[string]any{}, nil)
			return false, ctx.Err()
		case <-time.After(wait):
		}
		wait = min(2*wait, 5*time.Second)
		id := r.ID
		r = statementResponse{}
		if err := c.get(ctx, at, nil, &r); err != nil {
			if ctx.Err() != nil {
				r.ID, r.Status.State = id, "RUNNING"
				continue
			}
			return false, err
		}
		r.ID = id
	}
	if r.Status.State != "SUCCEEDED" {
		e := &statementError{state: safeCode(r.Status.State)}
		if r.Status.Error != nil {
			e.code, e.sqlState = safeCode(r.Status.Error.Code), safeCode(r.Status.Error.SQLState)
			if len(r.Status.Error.SQLState) == 5 {
				e.sqlState = r.Status.Error.SQLState
			}
		}
		return false, e
	}
	part := r.Result
	for i := int64(0); part != nil; i++ {
		for _, row := range part.Rows {
			if err := each(row); err != nil {
				return false, err
			}
		}
		if part.Next == nil {
			break
		}
		// The next chunk is asked for by its number. Links in the answer are not
		// followed.
		if *part.Next <= i || i >= maxPages {
			return false, errors.New("databricks: the chunks of the result are out of order")
		}
		next := *part.Next
		part = &chunk{}
		if err := c.get(ctx, at+"/result/chunks/"+strconv.FormatInt(next, 10), nil, part); err != nil {
			return false, err
		}
	}
	return r.Manifest.Truncated, nil
}

type statementError struct{ state, code, sqlState string }

func (e *statementError) Error() string {
	return "databricks: the statement did not succeed: " + e.state + " " + e.code + " " + e.sqlState
}

// Unwrap tells the refusals that Databricks SQL marks with these states.
func (e *statementError) Unwrap() error {
	switch e.sqlState {
	case "42501":
		return connector.ErrDenied
	case "42P01", "42704":
		return connector.ErrNotFound
	}
	return nil
}
