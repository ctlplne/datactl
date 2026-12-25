package netx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// ErrPrivate means a configured name resolved to a loopback, private or
// link-local address that the destination was not allowed to reach.
var ErrPrivate = errors.New("netx: the destination resolves to a loopback, private or link-local address")

var specialPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "64:ff9b::/96", "2001:db8::/32"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// Internal reports addresses that only an explicit decision may reach: loopback,
// private, link-local, multicast and reserved ranges, which include the
// metadata addresses of cloud hosts.
func Internal(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return true
	}
	for _, p := range specialPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// GuardedTransport returns a transport for a destination that a tenant named,
// so that the name is on the allowlist, every address it resolves to is
// checked at the moment of connecting, and the connection goes to the checked
// address. A name that changes its answer cannot lead into the internal
// network unless allowInternal is set.
func (p *Policy) GuardedTransport(allowInternal bool) *http.Transport {
	t := p.Transport()
	t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, portText, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("netx: address: %w", err)
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			return nil, fmt.Errorf("netx: port: %w", err)
		}
		purpose, ok := p.Check(host, port)
		if !ok {
			return p.DialContext(ctx, network, address) // reports the refusal
		}
		var addrs []netip.Addr
		if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			addrs = []netip.Addr{ip}
		} else if addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host); err != nil {
			return nil, fmt.Errorf("netx: resolve: %w", err)
		}
		last, tried := errors.New("netx: the name has no address"), false
		for _, a := range addrs {
			if !allowInternal && Internal(a) {
				continue
			}
			tried = true
			one := NewPolicy(Rule{Host: a.Unmap().String(), Port: port, Purpose: purpose})
			one.dialer.ControlContext = p.dialer.ControlContext // a shield holds here too
			if o := p.observer.Load(); o != nil {
				one.Observe(*o)
			}
			c, err := one.DialContext(ctx, network, net.JoinHostPort(a.Unmap().String(), portText))
			if err == nil {
				return c, nil
			}
			last = err
		}
		if !tried && len(addrs) > 0 {
			return nil, ErrPrivate
		}
		return nil, last
	}
	return t
}
