package snowflake

import (
	"compress/gzip"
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
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/ids"
)

// ErrCredential means that Snowflake rejected the credential itself.
var ErrCredential = errors.New("snowflake: the credential was rejected")

// ErrThrottled means that Snowflake kept refusing for load.
var ErrThrottled = fmt.Errorf("snowflake: %w", cloudhttp.ErrThrottled)

// ErrTimeout means that a statement ran longer than its timeout and was cancelled.
var ErrTimeout = fmt.Errorf("snowflake: the statement exceeded its timeout: %w", context.DeadlineExceeded)

// ErrTooLarge means that a result is larger than the connector accepts.
var ErrTooLarge = errors.New("snowflake: the result is larger than the connector accepts")

// Limits of one answer and of one result.
const (
	maxResponse   = 64 << 20
	maxPartitions = 2000
	maxResultRows = 2_000_000
)

type session struct {
	cfg  connector.Config
	set  *settings
	who  identity
	mode string
	hc   *cloudhttp.Client
	tok  *cloudhttp.Cached
	// pollFirst is the first wait for a statement that runs on. Tests shorten it.
	pollFirst time.Duration

	mu       sync.Mutex
	policies *policies // loaded once
	// the grants of the account, for ReadObjectAccess
	access     []connector.AccessFact
	accessGap  error
	accessRead bool
}

// retryBase is the first backoff delay. Tests shorten it.
var retryBase = 500 * time.Millisecond

// testTransport replaces the transport in tests. It is nil in the product.
var testTransport func(*http.Transport)

func newSession(cfg connector.Config, set *settings, who identity, mode string) *session {
	tr := cfg.Net.Transport()
	if testTransport != nil {
		testTransport(tr)
	}
	hc := cloudhttp.New(tr, cfg.Budget, defaultConcurrency, defaultRPS)
	hc.RetryBase = retryBase
	s := &session{cfg: cfg, set: set, who: who, mode: mode, hc: hc, pollFirst: retryBase}
	s.tok = &cloudhttp.Cached{Fetch: s.fetchToken}
	return s
}

func (s *session) Close() error { s.hc.Close(); return nil }

func (s *session) secret(ctx context.Context, key string) (string, error) {
	if s.cfg.Secrets == nil {
		return "", fmt.Errorf("snowflake: secret %s is not available", key)
	}
	v, err := s.cfg.Secrets(ctx, key)
	if err != nil {
		return "", fmt.Errorf("snowflake: resolve secret %s: %w", key, err)
	}
	if strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("snowflake: secret %s is empty", key)
	}
	return v, nil
}

// fetchToken signs a key pair token or exchanges the refresh token.
func (s *session) fetchToken(ctx context.Context) (cloudhttp.Token, error) {
	if s.mode == ModeKeyPair {
		pem, err := s.secret(ctx, s.who.keySetting)
		if err != nil {
			return cloudhttp.Token{}, err
		}
		signer, err := crypto.ParseRSASigner([]byte(pem))
		if err != nil {
			return cloudhttp.Token{}, fmt.Errorf("snowflake: %s: %w", s.who.keySetting, err)
		}
		fp, err := signer.PublicKeyFingerprint()
		if err != nil {
			return cloudhttp.Token{}, err
		}
		subject := s.set.account + "." + strings.ToUpper(s.who.user)
		now := time.Now()
		end := now.Add(59 * time.Minute) // the service accepts at most an hour
		jwt, err := cloudhttp.SignJWT(signer, map[string]any{"alg": "RS256", "typ": "JWT"},
			map[string]any{"iss": subject + "." + fp, "sub": subject, "iat": now.Unix(), "exp": end.Unix()})
		if err != nil {
			return cloudhttp.Token{}, err
		}
		return cloudhttp.Token{Value: jwt, Expires: end}, nil
	}
	secret, err := s.secret(ctx, "oauth_client_secret")
	if err != nil {
		return cloudhttp.Token{}, err
	}
	refresh, err := s.secret(ctx, "oauth_refresh_token")
	if err != nil {
		return cloudhttp.Token{}, err
	}
	// client_secret_basic: both parts are URL encoded first (oauth-custom).
	basic := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(s.set.clientID) + ":" + url.QueryEscape(secret)))
	t, err := cloudhttp.PostForm(ctx, s.hc, s.set.base.String()+"/oauth/token-request",
		url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}, http.Header{"Authorization": {"Basic " + basic}})
	if err != nil {
		var refused *cloudhttp.ErrTokenRefused
		if errors.As(err, &refused) {
			return cloudhttp.Token{}, fmt.Errorf("%w: %w", ErrCredential, err)
		}
		return cloudhttp.Token{}, err
	}
	return t, nil
}

// statement is one request to the SQL API.
type statement struct {
	sql  string
	args []string // bound to the ? placeholders in order, as TEXT
	// noWarehouse leaves the warehouse out, for commands that need none.
	noWarehouse bool
	// write marks a statement that changes something. Its lost answer is not
	// the same as a refusal.
	write bool
	// maxBytes stops further partitions once this much was read.
	maxBytes int64
}

type rowType struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type response struct {
	Code              string      `json:"code"`
	SQLState          string      `json:"sqlState"`
	StatementHandle   string      `json:"statementHandle"`
	CreatedOn         int64       `json:"createdOn"`
	ResultSetMetaData *meta       `json:"resultSetMetaData"`
	Data              [][]*string `json:"data"`
}

type meta struct {
	NumRows       int64     `json:"numRows"`
	RowType       []rowType `json:"rowType"`
	PartitionInfo []struct {
		RowCount         int64 `json:"rowCount"`
		UncompressedSize int64 `json:"uncompressedSize"`
	} `json:"partitionInfo"`
}

// result is what a statement returned. Truncated means that further rows exist
// and were not read.
type result struct {
	columns   map[string]int // lower-cased column name to position
	createdOn int64
	rows      int64
	bytes     int64
	truncated bool
}

type row struct {
	res  *result
	vals []*string
}

func (r row) str(col string) string {
	if i, ok := r.res.columns[col]; ok && i < len(r.vals) && r.vals[i] != nil {
		return *r.vals[i]
	}
	return ""
}

func (r row) num(col string) int64 {
	n, _ := strconv.ParseInt(r.str(col), 10, 64)
	return n
}

// apiError is a refused statement or request. The message of the service is
// not kept: it can quote names and values.
type apiError struct {
	status   int
	code     string
	sqlState string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("snowflake: refused (http %d, code %s, sqlstate %s)", e.status, e.code, e.sqlState)
}

// Unwrap says what kind of refusal it is. The SQL API pages do not list the
// statement error codes. 003001 and sqlstate 42501 are the access control
// errors, 002003 and 42S02 mean "does not exist or not authorized".
func (e *apiError) Unwrap() error {
	switch {
	case e.status == http.StatusUnauthorized:
		return ErrCredential
	case e.status == http.StatusForbidden, e.code == "003001", e.sqlState == "42501", e.code == "002003", e.sqlState == "42S02":
		return connector.ErrDenied
	case e.status == http.StatusTooManyRequests, e.status == http.StatusServiceUnavailable:
		return ErrThrottled
	case e.status == http.StatusRequestTimeout:
		return ErrTimeout
	}
	return nil
}

var handleForm = regexp.MustCompile(`^[A-Za-z0-9-]{8,100}$`)

// send makes one request and renews an expired token once.
func (s *session) send(ctx context.Context, method, path string, query url.Values, body []byte, retryFlag bool) (int, []byte, error) {
	renewed := false
	for {
		attempt := 0
		resp, err := s.hc.Do(ctx, func() (*http.Request, error) { //nolint:bodyclose // closed by ReadLimited or Drain on every path
			q := url.Values{}
			for k, v := range query {
				q[k] = v
			}
			// A resubmission with the same requestId runs the statement at most
			// once (submitting-requests).
			if retryFlag && (attempt > 0 || renewed) {
				q.Set("retry", "true")
			}
			attempt++
			u := s.set.base.String() + path
			if len(q) > 0 {
				u += "?" + q.Encode()
			}
			var r io.Reader
			if body != nil {
				r = strings.NewReader(string(body))
			}
			req, err := http.NewRequest(method, u, r)
			if err != nil {
				return nil, cloudhttp.Scrub(err)
			}
			tok, err := s.tok.Token(ctx)
			if err != nil {
				return nil, fmt.Errorf("snowflake: token: %w", err)
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			kind := "KEYPAIR_JWT"
			if s.mode == ModeOAuth {
				kind = "OAUTH"
			}
			req.Header.Set("X-Snowflake-Authorization-Token-Type", kind)
			req.Header.Set("Accept", "application/json")
			req.Header.Set("User-Agent", "datactl/1.0")
			if body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			return req, nil
		})
		if err != nil {
			return 0, nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && !renewed {
			renewed = true
			cloudhttp.Drain(resp)
			s.tok.Invalidate()
			continue
		}
		if resp.Header.Get("Content-Encoding") == "gzip" {
			z, err := gzip.NewReader(resp.Body)
			if err != nil {
				cloudhttp.Drain(resp)
				return 0, nil, errors.New("snowflake: unreadable compressed answer")
			}
			resp.Body = struct {
				io.Reader
				io.Closer
			}{z, resp.Body}
		}
		b, err := cloudhttp.ReadLimited(resp, maxResponse)
		if err != nil {
			return 0, nil, fmt.Errorf("snowflake: %w", err)
		}
		return resp.StatusCode, b, nil
	}
}

func decode(status int, b []byte) (*response, error) {
	var r response
	perr := json.Unmarshal(b, &r)
	switch status {
	case http.StatusOK, http.StatusAccepted:
		if perr != nil {
			return nil, errors.New("snowflake: unreadable answer")
		}
		return &r, nil
	}
	return nil, &apiError{status: status, code: cloudhttp.SafeToken(r.Code), sqlState: cloudhttp.SafeToken(r.SQLState)}
}

// run executes one statement and calls each for every row.
func (s *session) run(ctx context.Context, st statement, each func(row) error) (*result, error) {
	bindings := map[string]map[string]string{}
	for i, a := range st.args {
		bindings[strconv.Itoa(i+1)] = map[string]string{"type": "TEXT", "value": a}
	}
	req := map[string]any{
		"statement": st.sql, "timeout": s.set.timeout, "role": s.who.role,
		"parameters": map[string]string{"query_tag": "datactl:" + s.cfg.SourceID, "timezone": "UTC"},
	}
	if !st.noWarehouse {
		req["warehouse"] = s.set.warehouse
	}
	if len(bindings) > 0 {
		req["bindings"] = bindings
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	status, b, err := s.send(ctx, http.MethodPost, "/api/v2/statements", url.Values{"requestId": {ids.New().String()}}, body, true)
	if err != nil {
		if st.write && !errors.Is(err, ErrCredential) {
			return nil, fmt.Errorf("%w: %w", connector.ErrUncertain, err)
		}
		return nil, err
	}
	r, err := decode(status, b)
	if err != nil {
		if st.write && status >= 500 {
			return nil, fmt.Errorf("%w: %w", connector.ErrUncertain, err)
		}
		return nil, err
	}
	if status == http.StatusAccepted {
		if r, err = s.wait(ctx, r.StatementHandle); err != nil {
			if st.write {
				var refused *apiError
				if !errors.As(err, &refused) || refused.status != http.StatusUnprocessableEntity {
					return nil, fmt.Errorf("%w: %w", connector.ErrUncertain, err)
				}
			}
			return nil, err
		}
	}
	if r.ResultSetMetaData == nil {
		return nil, errors.New("snowflake: the answer has no result description")
	}
	return s.rows(ctx, st, r, each)
}

// wait polls a statement that is still running and cancels it when the caller
// gives up.
func (s *session) wait(ctx context.Context, handle string) (*response, error) {
	if !handleForm.MatchString(handle) {
		return nil, errors.New("snowflake: unreadable statement handle")
	}
	// The path is built from the handle. The URL in the answer is not followed.
	path := "/api/v2/statements/" + handle
	ctx, stop := context.WithTimeout(ctx, time.Duration(s.set.timeout+60)*time.Second)
	defer stop()
	cancel := func() {
		c, done := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer done()
		_, _, _ = s.send(c, http.MethodPost, path+"/cancel", nil, nil, false)
	}
	delay := s.pollFirst
	for {
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			cancel()
			return nil, ctx.Err()
		case <-t.C:
		}
		delay = min(2*delay, 5*time.Second)
		status, b, err := s.send(ctx, http.MethodGet, path, nil, nil, false)
		if err != nil {
			cancel()
			return nil, err
		}
		if status == http.StatusAccepted {
			continue
		}
		return decode(status, b)
	}
}

// rows hands over the rows of the first answer and fetches the further
// partitions one by one.
func (s *session) rows(ctx context.Context, st statement, first *response, each func(row) error) (*result, error) {
	m := first.ResultSetMetaData
	res := &result{columns: map[string]int{}, createdOn: first.CreatedOn}
	for i, c := range m.RowType {
		res.columns[strings.ToLower(c.Name)] = i
	}
	parts := len(m.PartitionInfo)
	if parts > maxPartitions || m.NumRows > maxResultRows {
		res.truncated = true
	}
	emit := func(data [][]*string) error {
		for _, vals := range data {
			if len(vals) != len(m.RowType) {
				return errors.New("snowflake: a row does not match the result description")
			}
			if res.rows >= maxResultRows {
				res.truncated = true
				return nil
			}
			res.rows++
			for _, v := range vals {
				if v != nil {
					res.bytes += int64(len(*v))
				}
			}
			if each != nil {
				if err := each(row{res, vals}); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := emit(first.Data); err != nil {
		return nil, err
	}
	for p := 1; p < parts; p++ {
		if p >= maxPartitions || res.rows >= maxResultRows || st.maxBytes > 0 && res.bytes+m.PartitionInfo[p].UncompressedSize > st.maxBytes {
			res.truncated = true
			break
		}
		if !handleForm.MatchString(first.StatementHandle) {
			return nil, errors.New("snowflake: unreadable statement handle")
		}
		status, b, err := s.send(ctx, http.MethodGet, "/api/v2/statements/"+first.StatementHandle, url.Values{"partition": {strconv.Itoa(p)}}, nil, false)
		if err != nil {
			return nil, err
		}
		r, err := decode(status, b)
		if err != nil {
			return nil, err
		}
		if err := emit(r.Data); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// all runs a metadata query. A result that was cut is an error: nothing may be
// concluded from what is not in it.
func (s *session) all(ctx context.Context, st statement, each func(row) error) error {
	res, err := s.run(ctx, st, each)
	if err == nil && res.truncated {
		return fmt.Errorf("%w: %w", connector.ErrIncomplete, ErrTooLarge)
	}
	return err
}
