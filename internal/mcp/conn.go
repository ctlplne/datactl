package mcp

import (
	"context"
	"errors"
	"io"
)

// Errors shared by transports.
var (
	ErrClosed         = errors.New("mcp: connection closed")
	ErrSessionExpired = errors.New("mcp: session expired or unknown")
	ErrUnknownRequest = errors.New("mcp: no pending request for this response")
)

// Info describes a connection at one moment.
type Info struct {
	Transport  string // "streamable-http", "http+sse", "stdio"
	SessionID  string // empty for stateless connections
	Revision   Revision
	RemoteAddr string
}

// Conn is a message-oriented connection to the peer, implemented by every
// transport in both roles. For a server-side Conn, Recv yields client
// messages and Send writes to the client; for a client-side Conn it is the
// other way round. Recv and Send are safe for concurrent use; Recv returns
// io.EOF when the peer or the connection ends.
//
// Responses are routed by id. A message that belongs to a client request (a
// progress notification, or a server-initiated request issued while the
// request runs) should have Related set to that request's id so that it
// travels on the request's own stream.
type Conn interface {
	Recv(ctx context.Context) (*Message, error)
	Send(ctx context.Context, m *Message) error
	Close() error
	Info() Info
}

// RevisionSetter is implemented by connections that need the negotiated
// revision (for the MCP-Protocol-Version header, for example). The client
// calls it once the handshake finishes.
type RevisionSetter interface{ SetRevision(Revision) }

// Handler serves one connection. For stateful revisions it runs once per
// session and returns when the session ends. For revision 2026-07-28 over
// HTTP it runs once per POST request with a connection that carries exactly
// one client message.
type Handler interface {
	Serve(ctx context.Context, c Conn)
}

// HandlerFunc adapts a function to Handler.
type HandlerFunc func(ctx context.Context, c Conn)

// Serve implements Handler.
func (f HandlerFunc) Serve(ctx context.Context, c Conn) { f(ctx, c) }

// pipeConn is an in-memory Conn pair, used by tests and by in-process links.
type pipeConn struct {
	in   chan *Message
	out  chan *Message
	done chan struct{}
	peer *pipeConn
	info Info
}

// Pipe returns two connected in-memory connections.
func Pipe() (Conn, Conn) {
	a := &pipeConn{in: make(chan *Message, 64), done: make(chan struct{}), info: Info{Transport: "pipe"}}
	b := &pipeConn{in: make(chan *Message, 64), done: make(chan struct{}), info: Info{Transport: "pipe"}}
	a.out, b.out = b.in, a.in
	a.peer, b.peer = b, a
	return a, b
}

func (p *pipeConn) Recv(ctx context.Context) (*Message, error) {
	select {
	case m := <-p.in:
		return m, nil
	default:
	}
	select {
	case m := <-p.in:
		return m, nil
	case <-p.done:
		return nil, io.EOF
	case <-p.peer.done:
		select {
		case m := <-p.in:
			return m, nil
		default:
			return nil, io.EOF
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *pipeConn) Send(ctx context.Context, m *Message) error {
	select {
	case <-p.done:
		return ErrClosed
	case <-p.peer.done:
		return ErrClosed
	default:
	}
	select {
	case p.out <- m:
		return nil
	case <-p.done:
		return ErrClosed
	case <-p.peer.done:
		return ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *pipeConn) Close() error {
	select {
	case <-p.done:
	default:
		close(p.done)
	}
	return nil
}

func (p *pipeConn) Info() Info { return p.info }
