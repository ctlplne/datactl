//go:build connectors

package mysql

import (
	"io"
	"net"
	"sync"
	"testing"
)

// proxy forwards TCP to a server and can be taken away and brought back, to
// stand in for a restart, and can hide the server's TLS support.
type proxy struct {
	t        testing.TB
	target   string
	mu       sync.Mutex
	ln       net.Listener
	addr     string
	conns    map[net.Conn]struct{}
	noTLS    bool // guarded by mu
	accepted int
}

func newProxy(t testing.TB, target string) *proxy {
	t.Helper()
	p := &proxy{t: t, target: target, conns: map[net.Conn]struct{}{}}
	p.up("127.0.0.1:0")
	t.Cleanup(p.close)
	return p
}

func (p *proxy) up(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		p.t.Fatal(err)
	}
	p.mu.Lock()
	p.ln, p.addr = ln, ln.Addr().String()
	p.mu.Unlock()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			p.conns[c] = struct{}{}
			p.accepted++
			p.mu.Unlock()
			go p.serve(c)
		}
	}()
}

// down closes the listener and every connection: the server is gone.
func (p *proxy) down() {
	p.mu.Lock()
	ln := p.ln
	p.ln = nil
	conns := p.conns
	p.conns = map[net.Conn]struct{}{}
	p.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
	for c := range conns {
		c.Close()
	}
}

// restore listens again on the same address.
func (p *proxy) restore() { p.up(p.addr) }

func (p *proxy) close() { p.down() }

// hideTLS makes the proxy tell clients that the server has no TLS.
func (p *proxy) hideTLS() {
	p.mu.Lock()
	p.noTLS = true
	p.mu.Unlock()
}

func (p *proxy) serve(c net.Conn) {
	p.mu.Lock()
	noTLS := p.noTLS
	p.mu.Unlock()
	up, err := net.Dial("tcp", p.target)
	if err != nil {
		c.Close()
		return
	}
	p.mu.Lock()
	p.conns[up] = struct{}{}
	p.mu.Unlock()
	go func() {
		defer c.Close()
		defer up.Close()
		_, _ = io.Copy(up, c)
	}()
	defer c.Close()
	defer up.Close()
	if noTLS {
		// The first packet from the server is its greeting. Clear the TLS
		// capability bit so the client believes the server has no TLS.
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(up, hdr); err != nil {
			return
		}
		n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		body := make([]byte, n)
		if _, err := io.ReadFull(up, body); err != nil {
			return
		}
		// protocol byte, NUL-terminated version, 4 bytes thread id, 8 bytes scramble, 1 filler, then 2 bytes of capabilities.
		i := 1
		for i < len(body) && body[i] != 0 {
			i++
		}
		off := i + 1 + 4 + 8 + 1
		if off+1 < len(body) {
			body[off+1] &^= 0x08 // CLIENT_SSL is 0x0800
		}
		_, _ = c.Write(hdr)
		_, _ = c.Write(body)
	}
	_, _ = io.Copy(c, up)
}
