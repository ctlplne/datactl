package mcp

import (
	"context"
	"errors"
	"sync"
)

// Proxy is the reference pass-through gateway: it serves each downstream
// connection by opening one upstream connection and relaying messages both
// ways, unchanged. Attach hooks to either side (ServerOptions.Hook on the
// listener, Hook in the client transport options) to inspect or change what
// crosses. A production gateway will usually write its own loop, but the
// contract is the same: ids, Related and ordering are preserved.
type Proxy struct {
	Upstream Transport
}

// Serve implements Handler.
func (p *Proxy) Serve(ctx context.Context, down Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	up, err := p.Upstream.Connect(ctx)
	if err != nil {
		p.refuseAll(ctx, down)
		return
	}
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			cancel()
			_ = up.Close()
			_ = down.Close()
		})
	}
	defer closeBoth()
	done := make(chan struct{}, 2)

	go func() { // client -> server
		defer func() { done <- struct{}{} }()
		for {
			m, err := down.Recv(ctx)
			if err != nil {
				if errors.Is(err, ErrBadFrame) {
					continue
				}
				return
			}
			if err := up.Send(ctx, m); err != nil {
				if m.Kind == KindRequest {
					if r, rerr := m.ReplyError(CodeInternalError, "upstream unavailable", nil); rerr == nil {
						_ = down.Send(ctx, r)
					}
					continue
				}
				if ctx.Err() != nil {
					return
				}
			}
		}
	}()
	go func() { // server -> client
		defer func() { done <- struct{}{} }()
		for {
			m, err := up.Recv(ctx)
			if err != nil {
				if errors.Is(err, ErrBadFrame) {
					continue
				}
				return
			}
			if m.Kind == KindResponse {
				if r, err := Unmarshal[InitializeResult](m.Result); err == nil && r.ProtocolVersion.Known() && r.ProtocolVersion.Legacy() {
					if rs, ok := up.(RevisionSetter); ok {
						rs.SetRevision(r.ProtocolVersion)
					}
				}
			}
			if err := down.Send(ctx, m); err != nil && ctx.Err() != nil {
				return
			}
		}
	}()
	<-done
}

func (p *Proxy) refuseAll(ctx context.Context, down Conn) {
	for {
		m, err := down.Recv(ctx)
		if err != nil {
			if errors.Is(err, ErrBadFrame) {
				continue
			}
			return
		}
		if m.Kind == KindRequest {
			if r, err := m.ReplyError(CodeInternalError, "upstream unavailable", nil); err == nil {
				_ = down.Send(ctx, r)
			}
		}
	}
}
