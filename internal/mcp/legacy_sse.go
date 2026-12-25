package mcp

// LEGACY: the HTTP+SSE transport of protocol revision 2024-11-05. It was
// replaced by Streamable HTTP in 2025-03-26 and is classified Deprecated by
// 2026-07-28. It exists so a gateway can serve and reach old clients and
// servers; do not build new integrations on it.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
)

// LegacySSEServerOptions configure the legacy server.
type LegacySSEServerOptions struct {
	Limits         Limits
	AllowedOrigins []string
	// MaxSessions bounds concurrent event streams. Default 1000.
	MaxSessions int
	// QueueSize bounds server messages queued for one client. Default 64.
	QueueSize int
	// EndpointPath is the path announced in the endpoint event. Default is
	// the path of the GET request, which is wrong behind a prefix-stripping
	// proxy; set it there.
	EndpointPath string
	Hook         Hook
}

// LegacySSEServer serves the 2024-11-05 transport: GET opens an event stream
// whose first event names the POST endpoint, and POSTs to that endpoint
// deliver client messages. Deprecated; see the file comment.
type LegacySSEServer struct {
	h  Handler
	o  LegacySSEServerOptions
	mu sync.Mutex
	ss map[string]*legacySession
}

// NewLegacySSEServer builds the handler.
func NewLegacySSEServer(h Handler, o LegacySSEServerOptions) *LegacySSEServer {
	o.Limits = o.Limits.norm()
	if o.MaxSessions <= 0 {
		o.MaxSessions = 1000
	}
	if o.QueueSize <= 0 {
		o.QueueSize = 64
	}
	return &LegacySSEServer{h: h, o: o, ss: map[string]*legacySession{}}
}

// SessionCount reports live event streams.
func (s *LegacySSEServer) SessionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.ss)
}

type legacySession struct {
	id      string
	ctx     context.Context
	cancel  context.CancelFunc
	inbound chan *Message
	out     chan *Message
	remote  string
}

type legacyConn struct{ s *legacySession }

func (c legacyConn) Recv(ctx context.Context) (*Message, error) {
	select {
	case m := <-c.s.inbound:
		return m, nil
	case <-c.s.ctx.Done():
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c legacyConn) Send(ctx context.Context, m *Message) error {
	select {
	case c.s.out <- m:
		return nil
	case <-c.s.ctx.Done():
		return ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c legacyConn) Close() error { c.s.cancel(); return nil }

func (c legacyConn) Info() Info {
	return Info{Transport: "http+sse", SessionID: c.s.id, Revision: Rev20241105, RemoteAddr: c.s.remote}
}

func (s *LegacySSEServer) originOK(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" || slices.Contains(s.o.AllowedOrigins, o) {
		return true
	}
	u, err := url.Parse(o)
	return err == nil && strings.EqualFold(u.Host, r.Host)
}

// ServeHTTP implements http.Handler.
func (s *LegacySSEServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.originOK(r) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.stream(w, r)
	case http.MethodPost:
		s.post(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *LegacySSEServer) stream(w http.ResponseWriter, r *http.Request) {
	if !parseAccept(r.Header.Values("Accept")).sse {
		http.Error(w, "client must accept text/event-stream", http.StatusNotAcceptable)
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	ls := &legacySession{id: hex.EncodeToString(b[:]), inbound: make(chan *Message, s.o.QueueSize), out: make(chan *Message, s.o.QueueSize), remote: r.RemoteAddr}
	ls.ctx, ls.cancel = context.WithCancel(r.Context())
	defer ls.cancel()
	s.mu.Lock()
	if len(s.ss) >= s.o.MaxSessions {
		s.mu.Unlock()
		w.Header().Set("Retry-After", "5")
		http.Error(w, "too many sessions", http.StatusServiceUnavailable)
		return
	}
	s.ss[ls.id] = ls
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.ss, ls.id)
		s.mu.Unlock()
	}()
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	path := s.o.EndpointPath
	if path == "" {
		path = r.URL.Path
	}
	_ = writeSSE(w, "endpoint", "", []byte(path+"?sessionId="+ls.id))
	fl.Flush()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.h.Serve(ls.ctx, Intercept(legacyConn{ls}, RoleServer, s.o.Hook))
		ls.cancel()
	}()
	for {
		select {
		case m := <-ls.out:
			if err := writeSSE(w, "message", "", m.Bytes()); err != nil {
				ls.cancel()
				<-done
				return
			}
			fl.Flush()
		case <-ls.ctx.Done():
			<-done
			return
		}
	}
}

func (s *LegacySSEServer) post(w http.ResponseWriter, r *http.Request) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		http.Error(w, "content type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	s.mu.Lock()
	ls := s.ss[r.URL.Query().Get("sessionId")]
	s.mu.Unlock()
	if ls == nil {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(s.o.Limits.MaxMessageBytes)))
	if err != nil {
		http.Error(w, "message too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	msgs, _, err := ParseBatch(body, Rev20241105, s.o.Limits)
	if err != nil {
		http.Error(w, "invalid message", http.StatusBadRequest)
		return
	}
	meta := transportMeta(r)
	for _, m := range msgs {
		m.Meta = meta
		select {
		case ls.inbound <- m:
		case <-ls.ctx.Done():
			http.Error(w, "session closed", http.StatusGone)
			return
		case <-r.Context().Done():
			return
		}
	}
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte("Accepted"))
}

// LegacySSEClientOptions configure the legacy client.
type LegacySSEClientOptions struct {
	URL          string
	RoundTripper http.RoundTripper
	Header       http.Header
	Limits       Limits
	Hook         Hook
}

// LegacySSEClient is a Transport for the 2024-11-05 HTTP+SSE transport.
// Deprecated; see the file comment.
type LegacySSEClient struct {
	o      LegacySSEClientOptions
	client *http.Client
}

// NewLegacySSEClient validates the options.
func NewLegacySSEClient(o LegacySSEClientOptions) (*LegacySSEClient, error) {
	if o.RoundTripper == nil {
		return nil, errors.New("mcp: LegacySSEClientOptions.RoundTripper is required")
	}
	if u, err := url.Parse(o.URL); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("mcp: invalid endpoint URL")
	}
	o.Limits = o.Limits.norm()
	return &LegacySSEClient{o: o, client: &http.Client{Transport: o.RoundTripper, CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect }}}, nil
}

// Connect opens the event stream and waits for the endpoint event.
func (c *LegacySSEClient) Connect(ctx context.Context) (Conn, error) {
	cctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, c.o.URL, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	for k, v := range c.o.Header {
		req.Header[http.CanonicalHeaderKey(k)] = v
	}
	req.Header.Set("Accept", "text/event-stream")
	stop := context.AfterFunc(ctx, cancel)
	resp, err := c.client.Do(req) //nolint:bodyclose // closed by the reader goroutine below
	if err != nil {
		stop()
		cancel()
		return nil, fmt.Errorf("mcp: open event stream: %w", scrub(err))
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		stop()
		cancel()
		return nil, &HTTPError{Status: resp.StatusCode, Body: body}
	}
	lc := &legacyClientConn{t: c, ctx: cctx, cancel: cancel, recv: make(chan *Message, 64)}
	rd := newSSEReader(resp.Body, c.o.Limits.MaxMessageBytes)
	endpoint := make(chan string, 1)
	go func() {
		defer resp.Body.Close()
		defer cancel()
		sent := false
		for {
			ev, err := rd.next()
			if err != nil {
				return
			}
			switch ev.Name {
			case "endpoint":
				if !sent {
					sent = true
					endpoint <- string(ev.Data)
				}
			case "message", "":
				m, err := Parse(ev.Data, c.o.Limits)
				if err != nil {
					continue
				}
				select {
				case lc.recv <- m:
				case <-cctx.Done():
					return
				}
			}
		}
	}()
	select {
	case ep := <-endpoint:
		stop()
		base, _ := url.Parse(c.o.URL)
		ref, err := url.Parse(ep)
		if err != nil {
			cancel()
			return nil, errors.New("mcp: invalid endpoint event")
		}
		u := base.ResolveReference(ref)
		// The endpoint must stay on the origin we connected to; a server must
		// not be able to redirect our POSTs (and their credentials) elsewhere.
		if u.Scheme != base.Scheme || !strings.EqualFold(u.Host, base.Host) {
			cancel()
			return nil, errors.New("mcp: endpoint event points to another origin")
		}
		lc.endpoint = u.String()
	case <-cctx.Done():
		stop()
		cancel()
		return nil, errors.New("mcp: event stream ended before the endpoint event")
	}
	return Intercept(lc, RoleClient, c.o.Hook), nil
}

type legacyClientConn struct {
	t        *LegacySSEClient
	ctx      context.Context
	cancel   context.CancelFunc
	recv     chan *Message
	endpoint string
}

func (c *legacyClientConn) Info() Info {
	return Info{Transport: "http+sse", Revision: Rev20241105}
}

func (c *legacyClientConn) Recv(ctx context.Context) (*Message, error) {
	select {
	case m := <-c.recv:
		return m, nil
	default:
	}
	select {
	case m := <-c.recv:
		return m, nil
	case <-c.ctx.Done():
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *legacyClientConn) Send(ctx context.Context, m *Message) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(m.Bytes()))
	if err != nil {
		return err
	}
	for k, v := range c.t.o.Header {
		req.Header[http.CanonicalHeaderKey(k)] = v
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.t.client.Do(req)
	if err != nil {
		return fmt.Errorf("mcp: post: %w", scrub(err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &HTTPError{Status: resp.StatusCode, Body: body}
	}
	return nil
}

func (c *legacyClientConn) Close() error { c.cancel(); return nil }
