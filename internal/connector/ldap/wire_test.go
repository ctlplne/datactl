package ldap

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

// A small LDAP responder for protocol-level tests. It decodes real BER from
// the client, records the kind of every request, and answers through a
// handler a test supplies. It evaluates no filters: the handler decides what a
// search returns, which keeps these tests about the connector's reading of
// responses (paging, ranges, limits, referrals, failures) and not about
// reimplementing a directory.

type srvAttr struct {
	name string
	vals [][]byte
}

type srvEntry struct {
	dn    string
	attrs []srvAttr
}

func attr(name string, vals ...string) srvAttr {
	a := srvAttr{name: name}
	for _, v := range vals {
		a.vals = append(a.vals, []byte(v))
	}
	return a
}

func battr(name string, vals ...[]byte) srvAttr { return srvAttr{name: name, vals: vals} }

type srvSearch struct {
	base      string
	scope     int
	sizeLimit int
	filter    string
	attrs     []string
	controls  []string
	pageSize  int
	cookie    []byte
	hasPaging bool
}

type srvReply struct {
	entries []srvEntry
	refs    []string
	code    int
	diag    string
	cookie  []byte // paging response cookie
	// dropAfter closes the connection after that many entries have been sent
	// (0 = off), simulating a server that goes away in the middle.
	dropAfter int
	// raw lets a test send bytes that are not LDAP after the entries.
	garbage []byte
}

type fakeServer struct {
	t  *testing.T
	ln net.Listener

	mu  sync.Mutex
	ops []string

	// handlers
	bind     func(dn, pw string) (code int, diag string, controls []byte)
	search   func(r srvSearch) srvReply
	extended func(oid string) (code int, name string, value []byte)

	tlsConfig *tls.Config // set for an LDAPS listener
	startTLS  *tls.Config // set to answer the StartTLS extended request
}

func newFakeServer(t *testing.T) *fakeServer {
	t.Helper()
	s := &fakeServer{t: t}
	s.bind = func(string, string) (int, string, []byte) { return 0, "", nil }
	s.extended = func(oid string) (int, string, []byte) {
		if oid == oidWhoAmI {
			return 0, "", []byte("dn:cn=reader,dc=example,dc=org")
		}
		return 2, "unsupported", nil
	}
	return s
}

func (s *fakeServer) start() string {
	s.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		s.t.Fatal(err)
	}
	if s.tlsConfig != nil {
		ln = tls.NewListener(ln, s.tlsConfig)
	}
	s.ln = ln
	s.t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return ln.Addr().String()
}

func (s *fakeServer) record(op string) {
	s.mu.Lock()
	s.ops = append(s.ops, op)
	s.mu.Unlock()
}

func (s *fakeServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.ops...)
}

func (s *fakeServer) serve(c net.Conn) {
	defer c.Close()
	for {
		p, err := ber.ReadPacket(c)
		if err != nil {
			return
		}
		if len(p.Children) < 2 {
			return
		}
		id, _ := p.Children[0].Value.(int64)
		op := p.Children[1]
		var controls *ber.Packet
		if len(p.Children) > 2 {
			controls = p.Children[2]
		}
		if op.ClassType != ber.ClassApplication {
			return
		}
		switch op.Tag {
		case 0:
			s.record("bind")
			dn := op.Children[1].Data.String()
			pw := ""
			if len(op.Children) > 2 {
				pw = op.Children[2].Data.String()
			}
			code, diag, ctl := s.bind(dn, pw)
			write(c, id, resultPacket(1, code, diag), ctl)
		case 2:
			s.record("unbind")
			return
		case 3:
			if !s.handleSearch(c, id, op, controls) {
				return
			}
		case 16:
			s.record("abandon")
		case 23:
			oid := op.Children[0].Data.String()
			s.record("extended:" + oid)
			if oid == oidStartTLS && s.startTLS != nil {
				write(c, id, extPacket(0, "", oidStartTLS, nil), nil)
				tc := tls.Server(c, s.startTLS)
				if err := tc.Handshake(); err != nil {
					return
				}
				c = tc
				continue
			}
			code, name, val := s.extended(oid)
			write(c, id, extPacket(code, "", "", val), nil)
			_ = name
		default:
			s.record(fmt.Sprintf("other:%d", op.Tag))
			write(c, id, resultPacket(int64(op.Tag)+1, 53, "unwilling to perform"), nil)
		}
	}
}

func (s *fakeServer) handleSearch(c net.Conn, id int64, op, controls *ber.Packet) bool {
	s.record("search")
	if len(op.Children) < 8 {
		return false
	}
	scope, _ := op.Children[1].Value.(int64)
	size, _ := op.Children[3].Value.(int64)
	filter, err := goldap.DecompileFilter(op.Children[6])
	if err != nil {
		write(c, id, resultPacket(5, 87, "bad filter"), nil)
		return true
	}
	r := srvSearch{base: op.Children[0].Data.String(), scope: int(scope), sizeLimit: int(size), filter: filter}
	for _, a := range op.Children[7].Children {
		r.attrs = append(r.attrs, a.Data.String())
	}
	if controls != nil {
		for _, ctl := range controls.Children {
			oid := ctl.Children[0].Data.String()
			r.controls = append(r.controls, oid)
			if oid == oidPaging && len(ctl.Children) > 1 {
				v := ctl.Children[len(ctl.Children)-1]
				inner, err := ber.DecodePacketErr(v.Data.Bytes())
				if err == nil && len(inner.Children) == 2 {
					n, _ := inner.Children[0].Value.(int64)
					r.pageSize, r.cookie, r.hasPaging = int(n), inner.Children[1].Data.Bytes(), true
				}
			}
		}
	}
	rep := s.search(r)
	for i, e := range rep.entries {
		if rep.dropAfter > 0 && i >= rep.dropAfter {
			return false
		}
		write(c, id, entryPacket(e), nil)
	}
	if rep.dropAfter > 0 && len(rep.entries) >= rep.dropAfter {
		return false
	}
	for _, ref := range rep.refs {
		write(c, id, refPacket(ref), nil)
	}
	if rep.garbage != nil {
		_, _ = c.Write(rep.garbage)
		return false
	}
	var ctl *ber.Packet
	if r.hasPaging {
		ctl = pagingControl(rep.cookie)
	}
	write(c, id, resultPacket(5, rep.code, rep.diag), ctl)
	return true
}

func write(w io.Writer, id int64, op *ber.Packet, controls any) {
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	env.AppendChild(op)
	switch c := controls.(type) {
	case *ber.Packet:
		if c != nil {
			env.AppendChild(c)
		}
	case []byte:
		if len(c) > 0 {
			if p, err := ber.DecodePacketErr(c); err == nil {
				env.AppendChild(p)
			}
		}
	}
	_, _ = w.Write(env.Bytes())
}

func resultPacket(tag int64, code int, diag string) *ber.Packet {
	p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(tag), nil, "")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), ""))
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, diag, ""))
	return p
}

func extPacket(code int, diag, name string, val []byte) *ber.Packet {
	p := resultPacket(24, code, diag)
	if name != "" {
		p.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 10, name, ""))
	}
	if val != nil {
		p.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 11, string(val), ""))
	}
	return p
}

func entryPacket(e srvEntry) *ber.Packet {
	p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "")
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.dn, ""))
	attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	for _, a := range e.attrs {
		ap := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		ap.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, a.name, ""))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		for _, v := range a.vals {
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(v), ""))
		}
		ap.AppendChild(set)
		attrs.AppendChild(ap)
	}
	p.AppendChild(attrs)
	return p
}

func refPacket(uri string) *ber.Packet {
	p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 19, nil, "")
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, uri, ""))
	return p
}

func pagingControl(cookie []byte) *ber.Packet {
	ctls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
	ctl := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	ctl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, oidPaging, ""))
	inner := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	inner.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, ""))
	inner.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(cookie), ""))
	ctl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(inner.Bytes()), ""))
	ctls.AppendChild(ctl)
	return ctls
}

// page serves a list of entries as a paged search: the cookie is the offset.
func page(r srvSearch, all []srvEntry) srvReply {
	if !r.hasPaging || r.pageSize == 0 {
		return srvReply{entries: all}
	}
	off := 0
	if len(r.cookie) > 0 {
		off, _ = strconv.Atoi(string(r.cookie))
	}
	end := min(off+r.pageSize, len(all))
	rep := srvReply{entries: all[off:end]}
	if end < len(all) {
		rep.cookie = []byte(strconv.Itoa(end))
	}
	return rep
}

// wireOps checks that a recording holds only operations a read-only client may
// send, and returns the offending ones.
func forbiddenOps(ops []string) []string {
	var bad []string
	for _, op := range ops {
		switch op {
		case "bind", "search", "unbind", "abandon", "extended:" + oidStartTLS, "extended:" + oidWhoAmI:
		default:
			bad = append(bad, op)
		}
	}
	return bad
}
