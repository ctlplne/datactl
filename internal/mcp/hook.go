package mcp

import (
	"context"
	"errors"
	"io"
	"strconv"
	"sync"
	"sync/atomic"
)

// Direction is the way a message travels.
type Direction uint8

// Directions.
const (
	ToServer Direction = iota + 1 // from the client toward the server
	ToClient                      // from the server toward the client
)

func (d Direction) String() string {
	if d == ToServer {
		return "to-server"
	}
	return "to-client"
}

// Role is which end of the protocol a Conn is.
type Role uint8

// Roles.
const (
	RoleServer Role = iota + 1 // a connection that accepted a client
	RoleClient                 // a connection that reached a server
)

// Event is one message about to cross a Conn.
type Event struct {
	Dir  Direction
	Msg  *Message
	Conn Info
	// Scope is unique per intercepted connection. A request and its answer
	// share it, also on stateless connections that have no session ID, so a
	// hook can pair them by Scope and message id.
	Scope string
}

// Hook sees every message crossing a Conn, in both directions. It is how a
// gateway enforces policy without owning the protocol.
//
// Intercept may block: blocking holds the message (for example while a human
// approves it), and ctx is cancelled when the connection closes or, for a
// held request, when the peer cancels it. Messages in one direction are
// delivered in arrival order even when a hook holds an earlier one.
//
// A hook must not retain ev.Msg after it returns unless it is read-only.
// Returning an error fails closed: a request is answered with a generic
// internal error, any other message is dropped. Panics are treated the same
// way.
type Hook interface {
	Intercept(ctx context.Context, ev *Event) (Verdict, error)
}

// HookFunc adapts a function to Hook.
type HookFunc func(ctx context.Context, ev *Event) (Verdict, error)

// Intercept implements Hook.
func (f HookFunc) Intercept(ctx context.Context, ev *Event) (Verdict, error) { return f(ctx, ev) }

type verdictKind uint8

const (
	vPass verdictKind = iota
	vReplace
	vReply
)

// Verdict is the hook's decision.
type Verdict struct {
	kind verdictKind
	msgs []*Message
}

// Pass forwards the message unchanged.
func Pass() Verdict { return Verdict{} }

// Replace forwards msgs instead of the original message, in order. Splitting
// is Replace with several messages; dropping a notification or response is
// Replace with none. Contract: replacing a request needs exactly one request
// carrying the same id (plus any notifications); replacing a response needs at
// most one response with the same id. A violation is a hook failure.
func Replace(msgs ...*Message) Verdict { return Verdict{kind: vReplace, msgs: msgs} }

// Drop discards a notification or response.
func Drop() Verdict { return Replace() }

// Reply answers toward the origin of the message, without forwarding it. For
// a request the reply must be the response with the same id (use
// Event.Refuse). Replies are not offered to the hook again.
func Reply(msgs ...*Message) Verdict { return Verdict{kind: vReply, msgs: msgs} }

// Refuse answers a request with a JSON-RPC error carrying the same id and
// drops any other kind of message. data may be nil.
func (e *Event) Refuse(code int, message string, data any) (Verdict, error) {
	if e.Msg.Kind != KindRequest {
		return Drop(), nil
	}
	r, err := e.Msg.ReplyError(code, message, data)
	if err != nil {
		return Verdict{}, err
	}
	return Reply(r), nil
}

// ErrHookContract marks a verdict that would corrupt ids or ordering.
var ErrHookContract = errors.New("mcp: hook verdict violates the id contract")

func checkVerdict(orig *Message, v Verdict) error {
	switch v.kind {
	case vPass:
		return nil
	case vReply:
		if orig.Kind == KindRequest {
			n := 0
			for _, m := range v.msgs {
				if (m.Kind == KindResponse || m.Kind == KindError) && m.ID == orig.ID {
					n++
				}
			}
			if n != 1 {
				return ErrHookContract
			}
		}
		return nil
	}
	reqs, resps := 0, 0
	for _, m := range v.msgs {
		switch m.Kind {
		case KindRequest:
			reqs++
			if orig.Kind != KindRequest || m.ID != orig.ID {
				return ErrHookContract
			}
		case KindResponse, KindError:
			resps++
			if (orig.Kind != KindResponse && orig.Kind != KindError) || m.ID != orig.ID {
				return ErrHookContract
			}
		}
	}
	switch orig.Kind {
	case KindRequest:
		if reqs != 1 {
			return ErrHookContract
		}
	case KindResponse, KindError:
		if resps > 1 {
			return ErrHookContract
		}
	default:
		if reqs+resps > 0 {
			return ErrHookContract
		}
	}
	return nil
}

// run evaluates the hook and converts failures into a safe verdict.
func run(ctx context.Context, h Hook, ev *Event) (v Verdict) {
	defer func() {
		if r := recover(); r != nil {
			v = failClosed(ev.Msg)
		}
	}()
	v, err := h.Intercept(ctx, ev)
	if err != nil || checkVerdict(ev.Msg, v) != nil {
		return failClosed(ev.Msg)
	}
	return v
}

func failClosed(orig *Message) Verdict {
	if orig.Kind == KindRequest {
		if r, err := orig.ReplyError(CodeInternalError, "request could not be processed", nil); err == nil {
			return Reply(r)
		}
	}
	return Drop()
}

type slot struct {
	msg    *Message
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	state  int // 0 running, 1 finished, 2 cancelled by peer
	verdct Verdict
}

// Intercept wraps c so that h sees every message in both directions.
//
// Inbound messages (Recv) are inspected concurrently, so a held request does
// not block a later cancellation, but they are delivered in arrival order. A
// notifications/cancelled for a request still held is applied to the hold
// (its context is cancelled, the request is never delivered and no reply is
// sent) and is itself dropped. Outbound messages (Send) are inspected
// synchronously in the caller's goroutine.
func Intercept(c Conn, role Role, h Hook) Conn {
	if h == nil {
		return c
	}
	hc := &hookConn{Conn: c, h: h, in: ToServer, out: ToClient, recv: make(chan *Message, 1), inject: make(chan *Message, 16), slots: make(chan *slot, 256), pending: map[string]*slot{}}
	if role == RoleClient {
		hc.in, hc.out = ToClient, ToServer
	}
	hc.scope = strconv.FormatUint(scopes.Add(1), 36)
	hc.ctx, hc.stop = context.WithCancel(context.Background())
	return hc
}

var scopes atomic.Uint64

type hookConn struct {
	Conn
	scope   string
	h       Hook
	in, out Direction
	ctx     context.Context
	stop    context.CancelFunc
	once    sync.Once
	recv    chan *Message
	inject  chan *Message
	slots   chan *slot
	mu      sync.Mutex
	pending map[string]*slot
	err     error
	errMu   sync.Mutex
}

func (h *hookConn) start() {
	h.once.Do(func() {
		go h.pump()
		go h.deliver()
	})
}

func (h *hookConn) setErr(err error) {
	h.errMu.Lock()
	if h.err == nil {
		h.err = err
	}
	h.errMu.Unlock()
}

func (h *hookConn) pump() {
	defer close(h.slots)
	for {
		m, err := h.Conn.Recv(h.ctx)
		if err != nil {
			h.setErr(err)
			return
		}
		if m.Kind == KindNotification && m.Method == "notifications/cancelled" {
			if h.cancelHeld(m) {
				continue
			}
		}
		s := &slot{msg: m, done: make(chan struct{})}
		ctx, cancel := context.WithCancel(h.ctx)
		s.cancel = cancel
		if m.Kind == KindRequest {
			h.mu.Lock()
			h.pending[m.ID.Key()] = s
			h.mu.Unlock()
		}
		select {
		case h.slots <- s:
		case <-h.ctx.Done():
			cancel()
			return
		}
		go func() {
			v := run(ctx, h.h, &Event{Dir: h.in, Msg: m, Conn: h.Info(), Scope: h.scope})
			s.mu.Lock()
			if s.state == 0 {
				s.state = 1
				s.verdct = v
			}
			s.mu.Unlock()
			cancel()
			close(s.done)
		}()
	}
}

func (h *hookConn) cancelHeld(n *Message) bool {
	p, err := Unmarshal[struct {
		RequestID ID `json:"requestId"`
	}](n.Params)
	if err != nil || p.RequestID.IsZero() {
		return false
	}
	h.mu.Lock()
	s := h.pending[p.RequestID.Key()]
	h.mu.Unlock()
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != 0 {
		return false
	}
	s.state = 2
	s.cancel()
	return true
}

func (h *hookConn) deliver() {
	defer func() {
		h.errMu.Lock()
		err := h.err
		h.errMu.Unlock()
		if err == nil {
			err = io.EOF
		}
		h.setErr(err)
		close(h.recv)
	}()
	for s := range h.slots {
		select {
		case <-s.done:
		case <-h.ctx.Done():
			return
		}
		if s.msg.Kind == KindRequest {
			h.mu.Lock()
			delete(h.pending, s.msg.ID.Key())
			h.mu.Unlock()
		}
		s.mu.Lock()
		state, v := s.state, s.verdct
		s.mu.Unlock()
		if state == 2 {
			continue
		}
		switch v.kind {
		case vPass:
			if !h.push(s.msg) {
				return
			}
		case vReplace:
			for _, m := range v.msgs {
				if m.Related.IsZero() {
					m.Related = s.msg.Related
				}
				if !h.push(m) {
					return
				}
			}
		case vReply:
			for _, m := range v.msgs {
				if m.Related.IsZero() {
					m.Related = s.msg.Related
					if s.msg.Kind == KindRequest {
						m.Related = s.msg.ID
					}
				}
				if err := h.Conn.Send(h.ctx, m); err != nil {
					h.setErr(err)
					return
				}
			}
		}
	}
}

func (h *hookConn) push(m *Message) bool {
	select {
	case h.recv <- m:
		return true
	case <-h.ctx.Done():
		return false
	}
}

func (h *hookConn) Recv(ctx context.Context) (*Message, error) {
	h.start()
	select {
	case m := <-h.inject:
		return m, nil
	default:
	}
	select {
	case m, ok := <-h.recv:
		if !ok {
			h.errMu.Lock()
			defer h.errMu.Unlock()
			return nil, h.err
		}
		return m, nil
	case m := <-h.inject:
		return m, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (h *hookConn) Send(ctx context.Context, m *Message) error {
	v := run(ctx, h.h, &Event{Dir: h.out, Msg: m, Conn: h.Info(), Scope: h.scope})
	switch v.kind {
	case vPass:
		return h.Conn.Send(ctx, m)
	case vReplace:
		for _, r := range v.msgs {
			if r.Related.IsZero() {
				r.Related = m.Related
			}
			if err := h.Conn.Send(ctx, r); err != nil {
				return err
			}
		}
	case vReply:
		for _, r := range v.msgs {
			select {
			case h.inject <- r:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return nil
}

func (h *hookConn) Close() error {
	h.stop()
	return h.Conn.Close()
}

// SetRevision forwards to the wrapped connection when it cares.
func (h *hookConn) SetRevision(r Revision) {
	if s, ok := h.Conn.(RevisionSetter); ok {
		s.SetRevision(r)
	}
}
