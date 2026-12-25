package mcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// Transport opens connections to a server.
type Transport interface {
	Connect(ctx context.Context) (Conn, error)
}

// HTTPError is a non-protocol HTTP failure. The body is kept for era
// detection and is never included in the error text.
type HTTPError struct {
	Status int
	Body   []byte
}

func (e *HTTPError) Error() string { return "mcp: http status " + strconv.Itoa(e.Status) }

// StreamableClientOptions configure the Streamable HTTP client.
type StreamableClientOptions struct {
	// URL of the MCP endpoint.
	URL string
	// RoundTripper carries every request. It is required: this package never
	// falls back to http.DefaultTransport, so a gateway's egress control
	// cannot be bypassed.
	RoundTripper http.RoundTripper
	// Header is added to every request (for example Authorization).
	Header http.Header
	Limits Limits
	// MaxReconnects bounds stream resumptions after a broken connection.
	// Default 5.
	MaxReconnects int
	// ReconnectDelay is the wait before a resumption when the server gave no
	// retry hint. Default 500ms.
	ReconnectDelay time.Duration
	// Sleep waits for d or until ctx ends; tests inject a fast one.
	Sleep func(ctx context.Context, d time.Duration) error
	// DisableStandaloneStream skips the GET stream for server messages.
	DisableStandaloneStream bool
	// Hook, when set, wraps the connection (see Intercept).
	Hook Hook
}

// StreamableClient is a Transport for Streamable HTTP. It speaks the legacy
// session form (2025-03-26 to 2025-11-25) and the stateless form (2026-07-28)
// depending on what each message declares.
type StreamableClient struct {
	o      StreamableClientOptions
	client *http.Client
}

var errRedirect = errors.New("mcp: redirects are not followed")

// NewStreamableClient validates the options.
func NewStreamableClient(o StreamableClientOptions) (*StreamableClient, error) {
	if o.RoundTripper == nil {
		return nil, errors.New("mcp: StreamableClientOptions.RoundTripper is required")
	}
	u, err := url.Parse(o.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("mcp: invalid endpoint URL")
	}
	o.Limits = o.Limits.norm()
	if o.MaxReconnects <= 0 {
		o.MaxReconnects = 5
	}
	if o.ReconnectDelay <= 0 {
		o.ReconnectDelay = 500 * time.Millisecond
	}
	if o.Sleep == nil {
		o.Sleep = sleepCtx
	}
	return &StreamableClient{o: o, client: &http.Client{
		Transport:     o.RoundTripper,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
	}}, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Connect implements Transport. It does not touch the network; the first
// message sent does.
func (c *StreamableClient) Connect(ctx context.Context) (Conn, error) {
	hc := &httpConn{t: c, recv: make(chan *Message, 64), inflight: map[string]context.CancelFunc{}}
	hc.ctx, hc.cancel = context.WithCancel(context.WithoutCancel(ctx))
	return Intercept(hc, RoleClient, c.o.Hook), nil
}

type httpConn struct {
	t      *StreamableClient
	ctx    context.Context
	cancel context.CancelFunc
	recv   chan *Message

	mu       sync.Mutex
	sid      string
	rev      Revision
	fatal    error
	inflight map[string]context.CancelFunc
	getting  bool
}

func (c *httpConn) Info() Info {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Info{Transport: "streamable-http", SessionID: c.sid, Revision: c.rev}
}

func (c *httpConn) err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fatal != nil {
		return c.fatal
	}
	return io.EOF
}

func (c *httpConn) fail(err error) {
	c.mu.Lock()
	if c.fatal == nil {
		c.fatal = err
	}
	c.mu.Unlock()
	c.cancel()
}

func (c *httpConn) Recv(ctx context.Context) (*Message, error) {
	select {
	case m := <-c.recv:
		return m, nil
	default:
	}
	select {
	case m := <-c.recv:
		return m, nil
	case <-c.ctx.Done():
		select {
		case m := <-c.recv:
			return m, nil
		default:
			return nil, c.err()
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *httpConn) deliver(m *Message) {
	select {
	case c.recv <- m:
	case <-c.ctx.Done():
	}
}

func (c *httpConn) synthError(id ID, msg string) { c.synthErrorData(id, msg, nil) }

func (c *httpConn) synthErrorData(id ID, msg string, data any) {
	if e, err := NewErrorResponse(id, -32000, msg, data); err == nil {
		e.Related = id
		c.deliver(e)
	}
}

func (c *httpConn) SetRevision(r Revision) {
	c.mu.Lock()
	c.rev = r
	start := !c.getting && r.HasStreamableHTTP() && r.Legacy() && c.sid != "" && !c.t.o.DisableStandaloneStream
	if start {
		c.getting = true
	}
	c.mu.Unlock()
	if start {
		go c.standalone()
	}
}

func (c *httpConn) headers(h http.Header, m *Message) (modern bool) {
	for k, v := range c.t.o.Header {
		h[http.CanonicalHeaderKey(k)] = append([]string(nil), v...)
	}
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json, text/event-stream")
	c.mu.Lock()
	sid, rev := c.sid, c.rev
	c.mu.Unlock()
	if m != nil {
		if decl, ok := m.DeclaredRevision(); ok {
			h.Set(HeaderProtocolVersion, string(decl))
			if m.Kind == KindRequest {
				h.Set(HeaderMethod, m.Method)
				if n := m.MethodName(); n != "" {
					h.Set(HeaderName, EncodeHeaderValue(n))
				}
			}
			return true
		}
	}
	if rev.Modern() {
		return true
	}
	if sid != "" {
		h.Set(HeaderSessionID, sid)
	}
	if rev != "" && (m == nil || m.Method != MethodInitialize) {
		h.Set(HeaderProtocolVersion, string(rev))
	}
	return false
}

func (c *httpConn) Send(ctx context.Context, m *Message) error {
	select {
	case <-c.ctx.Done():
		return c.err()
	default:
	}
	c.mu.Lock()
	modernRev := c.rev.Modern()
	c.mu.Unlock()
	_, declared := m.DeclaredRevision()
	if m.Kind == KindNotification && m.Method == NotifCancelled && (modernRev || declared || c.statelessCancel()) {
		// On the stateless transport, closing the response stream is the cancellation.
		if p, err := Unmarshal[CancelledParams](m.Params); err == nil {
			c.mu.Lock()
			cancel := c.inflight[p.RequestID.Key()]
			c.mu.Unlock()
			if cancel != nil {
				cancel()
			}
		}
		return nil
	}
	isReq := m.Kind == KindRequest
	postCtx, postCancel := context.WithCancel(c.ctx)
	if !isReq {
		stop := context.AfterFunc(ctx, postCancel)
		defer stop()
	} else {
		c.mu.Lock()
		c.inflight[m.ID.Key()] = postCancel
		c.mu.Unlock()
	}
	cleanup := func() {
		if isReq {
			c.mu.Lock()
			delete(c.inflight, m.ID.Key())
			c.mu.Unlock()
		}
		postCancel()
	}
	req, err := http.NewRequestWithContext(postCtx, http.MethodPost, c.t.o.URL, bytes.NewReader(m.Bytes()))
	if err != nil {
		cleanup()
		return err
	}
	modern := c.headers(req.Header, m)
	if isReq {
		// A request returns at once: the answer may be minutes away and the
		// caller must stay free to cancel it. Failures arrive as an error
		// response for the same id.
		go func() {
			defer cleanup()
			if err := c.roundTrip(postCtx, req, m, modern); err != nil && postCtx.Err() == nil {
				var he *HTTPError
				if errors.As(err, &he) {
					c.synthErrorData(m.ID, "http status "+strconv.Itoa(he.Status), map[string]int{"httpStatus": he.Status})
				} else if !errors.Is(err, ErrSessionExpired) {
					c.synthError(m.ID, "transport error")
				}
			}
		}()
		return nil
	}
	defer cleanup()
	err = c.roundTrip(postCtx, req, m, modern)
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (c *httpConn) roundTrip(ctx context.Context, req *http.Request, m *Message, modern bool) error {
	isReq := m.Kind == KindRequest
	resp, err := c.t.client.Do(req)
	if err != nil {
		if c.ctx.Err() != nil {
			return c.err()
		}
		return fmt.Errorf("mcp: post: %w", scrub(err))
	}
	if isReq && m.Method == MethodInitialize {
		if sid := resp.Header.Get(HeaderSessionID); sid != "" {
			c.mu.Lock()
			c.sid = sid
			c.mu.Unlock()
		}
	}
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	ok := resp.StatusCode >= 200 && resp.StatusCode < 300
	switch {
	case ok && !isReq:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil
	case ok && mt == "text/event-stream":
		c.readSSE(ctx, resp, m.ID, false, modern)
		return nil
	case ok && mt == "application/json":
		return c.readJSON(resp, m.ID)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound && !modern && c.sessionID() != "" {
		c.fail(ErrSessionExpired)
		return ErrSessionExpired
	}
	if e, err := Parse(body, c.t.o.Limits); err == nil && e.Kind == KindError && !e.ID.IsZero() && !e.ID.IsNull() && isReq {
		e.Related = m.ID
		c.deliver(e)
		return nil
	}
	return &HTTPError{Status: resp.StatusCode, Body: body}
}

// statelessCancel is true for a connection with no session and no negotiated
// legacy revision, where closing the request's stream is the only way to
// cancel (a gateway relaying 2026-07-28 traffic never calls SetRevision).
func (c *httpConn) statelessCancel() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sid == "" && c.rev == ""
}

func (c *httpConn) sessionID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sid
}

// scrub removes the URL (which may carry credentials) from transport errors.
func scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

func (c *httpConn) readJSON(resp *http.Response, id ID) error {
	defer resp.Body.Close()
	lim := c.t.o.Limits
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(lim.MaxMessageBytes)+1))
	if err != nil {
		return fmt.Errorf("mcp: read response: %w", scrub(err))
	}
	rev := c.Info().Revision
	if rev == "" {
		rev = Rev20250326 // batches may only appear before a revision is known
	}
	msgs, _, err := ParseBatch(body, rev, lim)
	if err != nil {
		return fmt.Errorf("mcp: bad response: %w", err)
	}
	for _, m := range msgs {
		m.Related = id
		c.deliver(m)
	}
	return nil
}

func (c *httpConn) getStream(ctx context.Context, lastID string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.t.o.URL, nil)
	if err != nil {
		return nil, err
	}
	c.headers(req.Header, nil)
	req.Header.Del("Content-Type")
	req.Header.Set("Accept", "text/event-stream")
	if lastID != "" {
		req.Header.Set(HeaderLastEventID, lastID)
	}
	return c.t.client.Do(req)
}

// readSSE pumps one event stream into the receive queue and resumes it with
// Last-Event-ID when it breaks. For a POST stream it ends with the response to
// id; if the stream dies first the caller's request fails instead of hanging.
func (c *httpConn) readSSE(ctx context.Context, resp *http.Response, id ID, standalone, modern bool) {
	lim := c.t.o.Limits
	var lastID string
	delay := c.t.o.ReconnectDelay
	attempts := 0
	completed := false
	for {
		rd := newSSEReader(resp.Body, lim.MaxMessageBytes)
		for {
			ev, err := rd.next()
			if err != nil {
				break
			}
			attempts = 0
			if ev.HasID && ev.ID != "" {
				lastID = ev.ID
			}
			if ev.Retry > 0 {
				delay = time.Duration(ev.Retry) * time.Millisecond
			}
			if len(ev.Data) == 0 || (ev.Name != "" && ev.Name != "message") {
				continue
			}
			m, err := Parse(ev.Data, lim)
			if err != nil {
				continue // a malformed event does not poison the stream
			}
			if !id.IsZero() {
				m.Related = id
			}
			c.deliver(m)
			if !standalone && (m.Kind == KindResponse || m.Kind == KindError) && m.ID == id {
				completed = true
			}
		}
		_ = resp.Body.Close()
		if completed || ctx.Err() != nil {
			return
		}
		if (!standalone && (lastID == "" || modern)) || attempts >= c.t.o.MaxReconnects {
			if !standalone {
				c.synthError(id, "stream ended before the response")
			}
			return
		}
		for {
			attempts++
			if err := c.t.o.Sleep(ctx, delay); err != nil {
				return
			}
			r, err := c.getStream(ctx, lastID)
			if err == nil && r.StatusCode == http.StatusOK {
				resp = r
				break
			}
			if err == nil {
				if r.StatusCode == http.StatusNotFound {
					c.fail(ErrSessionExpired)
				}
				_ = r.Body.Close()
			}
			if attempts >= c.t.o.MaxReconnects || ctx.Err() != nil || (err == nil && r.StatusCode < 500 && r.StatusCode != http.StatusConflict) {
				if !standalone {
					c.synthError(id, "stream could not be resumed")
				}
				return
			}
		}
	}
}

func (c *httpConn) standalone() {
	resp, err := c.getStream(c.ctx, "")
	if err != nil {
		return
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound {
			c.fail(ErrSessionExpired)
		}
		_ = resp.Body.Close()
		return
	}
	c.readSSE(c.ctx, resp, ID{}, true, false)
}

func (c *httpConn) Close() error {
	c.mu.Lock()
	sid, rev := c.sid, c.rev
	c.mu.Unlock()
	if sid != "" && !rev.Modern() && c.ctx.Err() == nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(c.ctx), 5*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.t.o.URL, nil)
		if err == nil {
			c.headers(req.Header, nil)
			req.Header.Del("Content-Type")
			if resp, err := c.t.client.Do(req); err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
			}
		}
		cancel()
	}
	c.cancel()
	return nil
}
