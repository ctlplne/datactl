package mcp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Header names.
const (
	HeaderSessionID       = "Mcp-Session-Id"
	HeaderProtocolVersion = "MCP-Protocol-Version"
	HeaderMethod          = "Mcp-Method"
	HeaderName            = "Mcp-Name"
	HeaderLastEventID     = "Last-Event-ID"
)

// StreamableServerOptions configure the Streamable HTTP server. Zero values
// are safe defaults.
type StreamableServerOptions struct {
	Limits Limits
	// Revisions the endpoint serves; default all of Supported.
	Revisions []Revision
	// AllowedOrigins lists exact Origin values accepted from browsers. A
	// request with no Origin header is accepted (not a browser). A request
	// whose Origin host equals its Host header is accepted as same-origin.
	AllowedOrigins []string
	// AllowedHosts, when set, restricts the Host header (DNS rebinding).
	AllowedHosts []string
	// MaxSessions bounds live sessions; the next initialize gets 503. Default 10000.
	MaxSessions int
	// SessionIdleTimeout expires sessions without client activity. Default 30m.
	SessionIdleTimeout time.Duration
	// ReplayEvents and ReplayBytes bound each stream's resume buffer.
	// Defaults 128 events and 256 KiB.
	ReplayEvents int
	ReplayBytes  int
	// MaxStreamsPerSession bounds retained streams per session. Default 8.
	MaxStreamsPerSession int
	// MaxInboundPerSession bounds queued client messages per session. Default 64.
	MaxInboundPerSession int
	// StreamRetention keeps a finished-but-undelivered stream resumable.
	// Default 5m.
	StreamRetention time.Duration
	// ForceSSE answers every request with an event stream, even when one JSON
	// body would do.
	ForceSSE bool
	// LenientVersionHeader treats a missing MCP-Protocol-Version header as
	// 2025-03-26 instead of rejecting it (for 2025-06-18+ sessions).
	LenientVersionHeader bool
	// DisableDelete answers DELETE with 405.
	DisableDelete bool
	// Hook, when set, wraps every connection (see Intercept).
	Hook Hook
	// Now is the clock; default time.Now. Tests inject a fake.
	Now func() time.Time
}

func (o *StreamableServerOptions) norm() {
	o.Limits = o.Limits.norm()
	if len(o.Revisions) == 0 {
		o.Revisions = slices.Clone(Supported)
	}
	if o.MaxSessions <= 0 {
		o.MaxSessions = 10000
	}
	if o.SessionIdleTimeout <= 0 {
		o.SessionIdleTimeout = 30 * time.Minute
	}
	if o.ReplayEvents <= 0 {
		o.ReplayEvents = 128
	}
	if o.ReplayBytes <= 0 {
		o.ReplayBytes = 256 << 10
	}
	if o.MaxStreamsPerSession <= 0 {
		o.MaxStreamsPerSession = 8
	}
	if o.MaxInboundPerSession <= 0 {
		o.MaxInboundPerSession = 64
	}
	if o.StreamRetention <= 0 {
		o.StreamRetention = 2 * time.Minute
	}
	if o.Now == nil {
		o.Now = time.Now
	}
}

// StreamableServer is an http.Handler for the MCP endpoint of the Streamable
// HTTP transport (2025-03-26 through 2026-07-28). It serves both eras on one
// endpoint: a request that carries 2026-07-28 per-request metadata is served
// statelessly, anything else follows the session rules of the legacy
// revisions.
type StreamableServer struct {
	h    Handler
	o    StreamableServerOptions
	base context.Context
	stop context.CancelFunc

	mu       sync.Mutex
	sessions map[string]*srvSession
	nstream  uint64
}

// NewStreamableServer builds the endpoint. Close it to end all sessions.
func NewStreamableServer(h Handler, o StreamableServerOptions) *StreamableServer {
	o.norm()
	s := &StreamableServer{h: h, o: o, sessions: map[string]*srvSession{}}
	s.base, s.stop = context.WithCancel(context.Background())
	return s
}

// Close terminates every session.
func (s *StreamableServer) Close() {
	s.stop()
	s.mu.Lock()
	all := make([]*srvSession, 0, len(s.sessions))
	for _, x := range s.sessions {
		all = append(all, x)
	}
	s.mu.Unlock()
	for _, x := range all {
		x.terminate()
	}
}

// SessionCount reports live sessions.
func (s *StreamableServer) SessionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// CloseSession ends one session, for example after a policy revocation.
func (s *StreamableServer) CloseSession(id string) bool {
	s.mu.Lock()
	x := s.sessions[id]
	s.mu.Unlock()
	if x == nil {
		return false
	}
	x.terminate()
	return true
}

// Sweep expires idle sessions and old finished streams now. It runs lazily on
// every initialize as well; call it from a ticker for steady cleanup.
func (s *StreamableServer) Sweep() {
	now := s.o.Now()
	s.mu.Lock()
	all := make([]*srvSession, 0, len(s.sessions))
	for _, x := range s.sessions {
		all = append(all, x)
	}
	s.mu.Unlock()
	for _, x := range all {
		if x.expired(now) {
			x.terminate()
			continue
		}
		x.pruneStreams(now)
	}
}

func (s *StreamableServer) newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (s *StreamableServer) writeErr(w http.ResponseWriter, status, code int, msg string, data any) {
	e, err := NewErrorResponse(ID{}, code, msg, data)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err == nil {
		_, _ = w.Write(e.Bytes())
	}
}

func (s *StreamableServer) originOK(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	if slices.Contains(s.o.AllowedOrigins, o) {
		return true
	}
	u, err := url.Parse(o)
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
}

// ServeHTTP implements http.Handler.
func (s *StreamableServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.originOK(r) {
		s.writeErr(w, http.StatusForbidden, CodeInvalidRequest, "origin not allowed", nil)
		return
	}
	if len(s.o.AllowedHosts) > 0 && !slices.Contains(s.o.AllowedHosts, r.Host) {
		s.writeErr(w, http.StatusForbidden, CodeInvalidRequest, "host not allowed", nil)
		return
	}
	switch r.Method {
	case http.MethodPost:
		s.post(w, r)
	case http.MethodGet:
		s.get(w, r)
	case http.MethodDelete:
		s.del(w, r)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *StreamableServer) serves(r Revision) bool { return slices.Contains(s.o.Revisions, r) }

func (s *StreamableServer) supportedList() []Revision { return slices.Clone(s.o.Revisions) }

func transportMeta(r *http.Request) *TransportMeta {
	return &TransportMeta{Header: r.Header.Clone(), RemoteAddr: r.RemoteAddr, Path: r.URL.Path}
}

func (s *StreamableServer) post(w http.ResponseWriter, r *http.Request) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		s.writeErr(w, http.StatusUnsupportedMediaType, CodeInvalidRequest, "content type must be application/json", nil)
		return
	}
	acc := parseAccept(r.Header.Values("Accept"))
	if !acc.json && !acc.sse {
		s.writeErr(w, http.StatusNotAcceptable, CodeInvalidRequest, "client must accept application/json or text/event-stream", nil)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(s.o.Limits.MaxMessageBytes)))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			s.writeErr(w, http.StatusRequestEntityTooLarge, CodeInvalidRequest, "message too large", nil)
		} else {
			s.writeErr(w, http.StatusBadRequest, CodeParseError, "could not read body", nil)
		}
		return
	}
	hdrRev := Revision(r.Header.Get(HeaderProtocolVersion))
	sid := r.Header.Get(HeaderSessionID)

	var sess *srvSession
	var first *Message
	trimmed := strings.TrimSpace(string(body))
	if !strings.HasPrefix(trimmed, "[") {
		m, err := Parse(body, s.o.Limits)
		if err != nil {
			s.parseFailure(w, err)
			return
		}
		first = m
		if decl, ok := m.DeclaredRevision(); hdrRev.Modern() || ok {
			s.postModern(w, r, m, decl, acc)
			return
		}
		if m.Kind == KindRequest && m.Method == MethodInitialize {
			sess = s.createSession(w)
			if sess == nil {
				return
			}
		}
	}
	if sess == nil {
		if sid == "" {
			s.writeErr(w, http.StatusBadRequest, CodeInvalidRequest, "missing "+HeaderSessionID, nil)
			return
		}
		if sess = s.lookup(sid); sess == nil {
			s.writeErr(w, http.StatusNotFound, CodeInvalidRequest, "session not found", nil)
			return
		}
		if !s.checkVersionHeader(w, sess, hdrRev) {
			return
		}
	}
	var msgs []*Message
	batch := false
	if first != nil {
		msgs = []*Message{first}
	} else if msgs, batch, err = ParseBatch(body, sess.getRev(), s.o.Limits); err != nil {
		s.parseFailure(w, err)
		return
	}
	sess.touch(s.o.Now())
	meta := transportMeta(r)
	var reqIDs []ID
	for _, m := range msgs {
		m.Meta = meta
		if m.Kind == KindRequest {
			reqIDs = append(reqIDs, m.ID)
		}
	}
	if len(reqIDs) == 0 {
		for _, m := range msgs {
			if !sess.deliver(r.Context(), m) {
				s.writeErr(w, http.StatusServiceUnavailable, CodeInternalError, "session closed", nil)
				return
			}
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	st, err := sess.openPostStream(reqIDs, s)
	if err != nil {
		s.writeErr(w, http.StatusTooManyRequests, CodeInternalError, "too many open streams", nil)
		return
	}
	for _, m := range msgs {
		if !sess.deliver(r.Context(), m) {
			sess.dropStream(st)
			s.writeErr(w, http.StatusServiceUnavailable, CodeInternalError, "session closed", nil)
			return
		}
	}
	// A stream answered as one JSON body can never be resumed and is released
	// at once. An event stream is kept (bounded, and for StreamRetention) even
	// after it finished: the client may have lost its tail, and the server
	// cannot tell.
	if !s.respond(w, r, st, batch, acc, sess, true) {
		sess.dropStream(st)
	}
	sess.pruneStreams(s.o.Now())
}

func (s *StreamableServer) parseFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrTooLarge):
		s.writeErr(w, http.StatusRequestEntityTooLarge, CodeInvalidRequest, "message too large", nil)
	case errors.Is(err, ErrBatchNotAllowed), errors.Is(err, ErrBatchTooLarge), errors.Is(err, ErrEmptyBatch):
		s.writeErr(w, http.StatusBadRequest, CodeInvalidRequest, "batch not accepted", nil)
	default:
		s.writeErr(w, http.StatusBadRequest, CodeParseError, "invalid message", nil)
	}
}

func (s *StreamableServer) checkVersionHeader(w http.ResponseWriter, sess *srvSession, hdr Revision) bool {
	rev := sess.getRev()
	if hdr == "" {
		if rev.RequiresVersionHeader() && !s.o.LenientVersionHeader {
			s.writeErr(w, http.StatusBadRequest, CodeInvalidRequest, "missing "+HeaderProtocolVersion, nil)
			return false
		}
		return true
	}
	if !hdr.Known() || !s.serves(hdr) || (rev != "" && hdr != rev) {
		s.writeErr(w, http.StatusBadRequest, CodeInvalidRequest, "unsupported or mismatched "+HeaderProtocolVersion, UnsupportedVersionData{Supported: s.supportedList(), Requested: hdr})
		return false
	}
	return true
}

// respond answers the POST that owns st, as one JSON body or an event stream.
func (s *StreamableServer) respond(w http.ResponseWriter, r *http.Request, st *stream, batch bool, acc accepts, sess *srvSession, legacy bool) (streamed bool) {
	ctx := r.Context()
	// Wait until the answer is decidable: finished, or a non-response event
	// (progress, server request) means we must stream.
	for {
		evs, done, ch := st.snapshot(0)
		stream := false
		for _, e := range evs {
			if !e.response {
				stream = true
			}
		}
		if done && !stream && acc.json && !s.o.ForceSSE {
			s.writeJSON(w, evs, batch, sess, legacy)
			return false
		}
		if stream || done || s.o.ForceSSE {
			break
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return true
		}
	}
	if !acc.sse {
		s.writeErr(w, http.StatusNotAcceptable, CodeInvalidRequest, "response needs text/event-stream", nil)
		return false
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("X-Accel-Buffering", "no")
	if sess != nil && legacy {
		s.setSessionHeader(w, sess)
	}
	w.WriteHeader(http.StatusOK)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	if legacy && sess != nil && sess.getRev() >= Rev20251125 && sess.getRev().Known() {
		_ = writeSSE(w, "", eventID(st.id, 0), nil) // priming event: id with empty data
	}
	s.tail(ctx, w, st, 0, st.resumable)
	return true
}

func (s *StreamableServer) setSessionHeader(w http.ResponseWriter, sess *srvSession) {
	if sess.announce {
		w.Header().Set(HeaderSessionID, sess.id)
	}
}

func (s *StreamableServer) writeJSON(w http.ResponseWriter, evs []event, batch bool, sess *srvSession, legacy bool) {
	w.Header().Set("Content-Type", "application/json")
	status := http.StatusOK
	if sess != nil && legacy {
		s.setSessionHeader(w, sess)
	}
	if !legacy && len(evs) == 1 {
		if m, err := Parse(evs[0].data, Limits{MaxMessageBytes: len(evs[0].data) + 1, MaxDepth: 1 << 10}); err == nil && m.Kind == KindError && m.Error != nil {
			switch m.Error.Code {
			case CodeMethodNotFound:
				status = http.StatusNotFound
			case CodeHeaderMismatch, CodeUnsupportedProtocol, CodeMissingClientCap:
				status = http.StatusBadRequest
			}
		}
	}
	w.WriteHeader(status)
	if batch {
		_, _ = w.Write([]byte("["))
		for i, e := range evs {
			if i > 0 {
				_, _ = w.Write([]byte(","))
			}
			_, _ = w.Write(e.data)
		}
		_, _ = w.Write([]byte("]"))
		return
	}
	for _, e := range evs {
		_, _ = w.Write(e.data)
	}
}

// tail writes events of st after the given sequence until it finishes or the
// connection goes away.
func (s *StreamableServer) tail(ctx context.Context, w http.ResponseWriter, st *stream, after uint64, ids bool) {
	st.mu.Lock()
	st.gen++
	gen := st.gen
	st.attached = true
	st.mu.Unlock()
	defer func() {
		st.mu.Lock()
		if st.gen == gen {
			st.attached = false
		}
		st.mu.Unlock()
	}()
	fl, _ := w.(http.Flusher)
	for {
		evs, done, ch := st.snapshot(after)
		for _, e := range evs {
			id := ""
			if ids {
				id = eventID(st.id, e.seq)
			}
			if err := writeSSE(w, "message", id, e.data); err != nil {
				return
			}
			after = e.seq
			st.mu.Lock()
			if e.seq > st.consumed {
				st.consumed = e.seq
			}
			st.mu.Unlock()
		}
		if fl != nil && len(evs) > 0 {
			fl.Flush()
		}
		st.mu.Lock()
		superseded := st.gen != gen
		st.mu.Unlock()
		if superseded {
			return
		}
		if done && len(evs) == 0 {
			return
		}
		if len(evs) > 0 {
			continue
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return
		}
	}
}

func (s *StreamableServer) get(w http.ResponseWriter, r *http.Request) {
	hdrRev := Revision(r.Header.Get(HeaderProtocolVersion))
	if hdrRev.Modern() {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !parseAccept(r.Header.Values("Accept")).sse {
		s.writeErr(w, http.StatusNotAcceptable, CodeInvalidRequest, "client must accept text/event-stream", nil)
		return
	}
	sid := r.Header.Get(HeaderSessionID)
	if sid == "" {
		s.writeErr(w, http.StatusBadRequest, CodeInvalidRequest, "missing "+HeaderSessionID, nil)
		return
	}
	sess := s.lookup(sid)
	if sess == nil {
		s.writeErr(w, http.StatusNotFound, CodeInvalidRequest, "session not found", nil)
		return
	}
	if !s.checkVersionHeader(w, sess, hdrRev) {
		return
	}
	sess.touch(s.o.Now())
	var st *stream
	var after uint64
	if last := r.Header.Get(HeaderLastEventID); last != "" {
		stid, seq, ok := parseEventID(last)
		if ok {
			st = sess.findStream(stid)
		}
		if !ok || st == nil || !st.canResume(seq) {
			s.writeErr(w, http.StatusConflict, CodeInvalidRequest, "stream cannot be resumed", nil)
			return
		}
		after = seq
	} else {
		st = sess.standaloneStream(s)
		st.mu.Lock()
		busy := st.attached
		after = st.consumed
		st.mu.Unlock()
		if busy {
			s.writeErr(w, http.StatusConflict, CodeInvalidRequest, "a stream is already open", nil)
			return
		}
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	s.tail(r.Context(), w, st, after, true)
}

func (s *StreamableServer) del(w http.ResponseWriter, r *http.Request) {
	if s.o.DisableDelete || Revision(r.Header.Get(HeaderProtocolVersion)).Modern() {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	sid := r.Header.Get(HeaderSessionID)
	sess := s.lookup(sid)
	if sess == nil {
		s.writeErr(w, http.StatusNotFound, CodeInvalidRequest, "session not found", nil)
		return
	}
	sess.terminate()
	w.WriteHeader(http.StatusNoContent)
}

func (s *StreamableServer) lookup(id string) *srvSession {
	s.mu.Lock()
	x := s.sessions[id]
	s.mu.Unlock()
	if x == nil {
		return nil
	}
	if x.expired(s.o.Now()) {
		x.terminate()
		return nil
	}
	return x
}

func (s *StreamableServer) createSession(w http.ResponseWriter) *srvSession {
	s.Sweep()
	s.mu.Lock()
	if len(s.sessions) >= s.o.MaxSessions || s.base.Err() != nil {
		s.mu.Unlock()
		w.Header().Set("Retry-After", "5")
		s.writeErr(w, http.StatusServiceUnavailable, CodeInternalError, "too many sessions", nil)
		return nil
	}
	x := &srvSession{srv: s, id: s.newID(), announce: true, inbound: make(chan *Message, s.o.MaxInboundPerSession), streams: map[string]*stream{}, routes: map[string]*stream{}, last: s.o.Now()}
	x.ctx, x.cancel = context.WithCancel(s.base)
	s.sessions[x.id] = x
	s.mu.Unlock()
	conn := Conn(&sessConn{x: x})
	go func() {
		s.h.Serve(x.ctx, Intercept(conn, RoleServer, s.o.Hook))
		x.terminate()
	}()
	return x
}

func (s *StreamableServer) nextStreamID() string {
	s.mu.Lock()
	s.nstream++
	n := s.nstream
	s.mu.Unlock()
	return strconv.FormatUint(n, 36)
}

// srvSession is one legacy-era session.
type srvSession struct {
	srv      *StreamableServer
	id       string
	announce bool
	ctx      context.Context
	cancel   context.CancelFunc
	inbound  chan *Message

	mu         sync.Mutex
	rev        Revision
	initKey    string
	closed     bool
	last       time.Time
	streams    map[string]*stream
	routes     map[string]*stream // request id -> owning POST stream
	standalone *stream
}

func (x *srvSession) getRev() Revision {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.rev
}

func (x *srvSession) touch(t time.Time) {
	x.mu.Lock()
	x.last = t
	x.mu.Unlock()
}

func (x *srvSession) expired(now time.Time) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return true
	}
	if len(x.routes) > 0 {
		return false
	}
	if x.standalone != nil {
		x.standalone.mu.Lock()
		att := x.standalone.attached
		x.standalone.mu.Unlock()
		if att {
			return false
		}
	}
	return now.Sub(x.last) > x.srv.o.SessionIdleTimeout
}

func (x *srvSession) terminate() {
	x.mu.Lock()
	if x.closed {
		x.mu.Unlock()
		return
	}
	x.closed = true
	streams := make([]*stream, 0, len(x.streams)+1)
	for _, s := range x.streams {
		streams = append(streams, s)
	}
	if x.standalone != nil {
		streams = append(streams, x.standalone)
	}
	x.mu.Unlock()
	x.cancel()
	for _, s := range streams {
		s.finish(x.srv.o.Now())
	}
	x.srv.mu.Lock()
	delete(x.srv.sessions, x.id)
	x.srv.mu.Unlock()
}

func (x *srvSession) pruneStreams(now time.Time) {
	x.mu.Lock()
	defer x.mu.Unlock()
	for id, s := range x.streams {
		s.mu.Lock()
		old := s.done && now.Sub(s.doneAt) > x.srv.o.StreamRetention
		s.mu.Unlock()
		if old {
			delete(x.streams, id)
		}
	}
}

func (x *srvSession) deliver(ctx context.Context, m *Message) bool {
	select {
	case x.inbound <- m:
		return true
	case <-x.ctx.Done():
		return false
	case <-ctx.Done():
		return false
	}
}

func (x *srvSession) openPostStream(ids []ID, s *StreamableServer) (*stream, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return nil, ErrClosed
	}
	if len(x.streams) >= s.o.MaxStreamsPerSession {
		// make room by dropping the oldest finished stream
		var oldest string
		var ot time.Time
		for id, st := range x.streams {
			st.mu.Lock()
			if st.done && (oldest == "" || st.doneAt.Before(ot)) {
				oldest, ot = id, st.doneAt
			}
			st.mu.Unlock()
		}
		if oldest == "" {
			return nil, errors.New("mcp: too many open streams")
		}
		delete(x.streams, oldest)
	}
	st := newStream(s.nextStreamID(), true, s.o.ReplayEvents, s.o.ReplayBytes)
	st.resumable = true
	for _, id := range ids {
		st.pending[id.Key()] = struct{}{}
		x.routes[id.Key()] = st
	}
	x.streams[st.id] = st
	return st, nil
}

func (x *srvSession) dropStream(st *stream) {
	x.mu.Lock()
	delete(x.streams, st.id)
	x.mu.Unlock()
}

func (x *srvSession) findStream(id string) *stream {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.standalone != nil && x.standalone.id == id {
		return x.standalone
	}
	return x.streams[id]
}

func (x *srvSession) standaloneStream(s *StreamableServer) *stream {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.standalone == nil {
		x.standalone = newStream("g", false, s.o.ReplayEvents, s.o.ReplayBytes)
		x.standalone.resumable = true
	}
	return x.standalone
}

// sessConn is the server-side Conn of one session.
type sessConn struct{ x *srvSession }

func (c *sessConn) Recv(ctx context.Context) (*Message, error) {
	select {
	case m := <-c.x.inbound:
		return m, nil
	case <-c.x.ctx.Done():
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *sessConn) Info() Info {
	return Info{Transport: "streamable-http", SessionID: c.x.id, Revision: c.x.getRev()}
}

func (c *sessConn) SetRevision(r Revision) {
	c.x.mu.Lock()
	c.x.rev = r
	c.x.mu.Unlock()
}

func (c *sessConn) Close() error { c.x.terminate(); return nil }

func (c *sessConn) Send(ctx context.Context, m *Message) error {
	x := c.x
	now := x.srv.o.Now()
	x.mu.Lock()
	if x.closed {
		x.mu.Unlock()
		return ErrClosed
	}
	var st *stream
	switch m.Kind {
	case KindResponse, KindError:
		st = x.routes[m.ID.Key()]
		if st == nil {
			x.mu.Unlock()
			return ErrUnknownRequest
		}
		delete(x.routes, m.ID.Key())
		if x.initKey == "" && x.rev == "" && m.Kind == KindResponse {
			// the first response on a session answers initialize
			if r, err := Unmarshal[InitializeResult](m.Result); err == nil && r.ProtocolVersion.Known() {
				x.rev = r.ProtocolVersion
			}
		}
		if x.rev == "" && m.Kind == KindError {
			// initialize failed: the session never existed
			x.mu.Unlock()
			st.push(m, now)
			go x.terminate()
			return nil
		}
	default:
		if !m.Related.IsZero() {
			st = x.routes[m.Related.Key()]
		}
		if st == nil {
			if x.standalone == nil {
				x.standalone = newStream("g", false, x.srv.o.ReplayEvents, x.srv.o.ReplayBytes)
				x.standalone.resumable = true
			}
			st = x.standalone
		}
	}
	x.last = now
	x.mu.Unlock()
	if !st.push(m, now) {
		return ErrClosed
	}
	return nil
}

// ---- revision 2026-07-28: stateless requests ----

func decodeHeaderValue(v string) (string, bool) {
	if strings.HasPrefix(v, "=?base64?") && strings.HasSuffix(v, "?=") && len(v) >= 11 {
		b, err := base64.StdEncoding.DecodeString(v[len("=?base64?") : len(v)-2])
		if err != nil {
			return "", false
		}
		return string(b), true
	}
	return v, true
}

// EncodeHeaderValue encodes a value for Mcp-Name or Mcp-Param-* headers.
func EncodeHeaderValue(v string) string {
	safe := v == strings.TrimSpace(v)
	for i := 0; i < len(v) && safe; i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			safe = false
		}
	}
	if safe && strings.HasPrefix(v, "=?base64?") && strings.HasSuffix(v, "?=") {
		safe = false
	}
	if safe {
		return v
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(v)) + "?="
}

// ValidateModernHeaders checks the mirrored headers of a 2026-07-28 request
// against its body. It returns a message suitable for a HeaderMismatch error.
func ValidateModernHeaders(h http.Header, m *Message, declared Revision) error {
	hv := h.Get(HeaderProtocolVersion)
	if hv == "" {
		return errors.New("missing " + HeaderProtocolVersion)
	}
	if Revision(hv) != declared {
		return errors.New(HeaderProtocolVersion + " does not match the request")
	}
	if m.Kind != KindRequest {
		return nil
	}
	if h.Get(HeaderMethod) != m.Method {
		return errors.New(HeaderMethod + " does not match the request")
	}
	switch m.Method {
	case MethodToolsCall, MethodResourcesRead, MethodPromptsGet:
		v, ok := decodeHeaderValue(h.Get(HeaderName))
		if !ok || v != m.MethodName() || h.Get(HeaderName) == "" {
			return errors.New(HeaderName + " does not match the request")
		}
	}
	return nil
}

func (s *StreamableServer) postModern(w http.ResponseWriter, r *http.Request, m *Message, decl Revision, acc accepts) {
	if decl == "" {
		s.writeErr(w, http.StatusBadRequest, CodeInvalidParams, "request is missing "+MetaProtocolVersion, nil)
		return
	}
	if err := ValidateModernHeaders(r.Header, m, decl); err != nil {
		s.writeErr(w, http.StatusBadRequest, CodeHeaderMismatch, "header mismatch: "+err.Error(), nil)
		return
	}
	if !decl.Known() || !s.serves(decl) {
		e, _ := NewErrorResponse(m.ID, CodeUnsupportedProtocol, "Unsupported protocol version", UnsupportedVersionData{Supported: s.supportedList(), Requested: decl})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write(e.Bytes())
		return
	}
	m.Meta = transportMeta(r)
	if m.Kind != KindRequest {
		ec := newModernConn(m, s, nil)
		go s.h.Serve(s.base, Intercept(ec, RoleServer, s.o.Hook))
		w.WriteHeader(http.StatusAccepted)
		return
	}
	st := newStream("m", true, s.o.ReplayEvents, s.o.ReplayBytes)
	st.pending[m.ID.Key()] = struct{}{}
	ctx, cancel := context.WithCancel(s.base)
	defer cancel()
	ec := newModernConn(m, s, st)
	go func() {
		s.h.Serve(ctx, Intercept(ec, RoleServer, s.o.Hook))
		st.finish(s.o.Now())
	}()
	go func() {
		select {
		case <-r.Context().Done():
			ec.disconnect()
		case <-ctx.Done():
		}
	}()
	s.respond(w, r, st, false, acc, nil, false)
	st.finish(s.o.Now())
	ec.finished()
}

// modernConn carries exactly one client message and its answers.
type modernConn struct {
	srv  *StreamableServer
	st   *stream
	msg  *Message
	mu   sync.Mutex
	gave bool
	gone chan struct{} // closed when the client disconnects
	fin  chan struct{} // closed when the request is finished
	once sync.Once
	fonc sync.Once
	canc bool
}

func newModernConn(m *Message, s *StreamableServer, st *stream) *modernConn {
	return &modernConn{srv: s, st: st, msg: m, gone: make(chan struct{}), fin: make(chan struct{})}
}

func (c *modernConn) disconnect() { c.once.Do(func() { close(c.gone) }) }
func (c *modernConn) finished()   { c.fonc.Do(func() { close(c.fin) }) }

func (c *modernConn) Recv(ctx context.Context) (*Message, error) {
	c.mu.Lock()
	if !c.gave {
		c.gave = true
		c.mu.Unlock()
		return c.msg, nil
	}
	c.mu.Unlock()
	if c.st == nil {
		return nil, io.EOF
	}
	select {
	case <-c.gone:
		c.mu.Lock()
		first := !c.canc
		c.canc = true
		c.mu.Unlock()
		if first && c.msg.Kind == KindRequest {
			n, err := NewNotification(NotifCancelled, CancelledParams{RequestID: c.msg.ID, Reason: "client disconnected"})
			if err == nil {
				return n, nil
			}
		}
		return nil, io.EOF
	case <-c.fin:
		return nil, io.EOF
	case <-ctx.Done():
		return nil, io.EOF
	}
}

func (c *modernConn) Send(ctx context.Context, m *Message) error {
	if c.st == nil {
		return ErrClosed
	}
	if !c.st.push(m, c.srv.o.Now()) {
		return ErrClosed
	}
	return nil
}

func (c *modernConn) Close() error { c.finished(); return nil }

func (c *modernConn) Info() Info {
	return Info{Transport: "streamable-http", Revision: Rev20260728}
}
