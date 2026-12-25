// Package netx is the only way product code opens outbound connections. A
// connection succeeds only when its destination was configured by an operator.
// Every attempt, allowed or refused, is reported to an observer so that the
// egress record is complete.
package netx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	// Root certificates for a system that has none, such as the container image,
	// which has no files besides the programs. The standard library uses them only
	// when it finds no roots of the system, so a host with its own roots is not
	// affected. See docs/operators/install.md for how to add a private authority.
	_ "golang.org/x/crypto/x509roots/fallback"
)

// ErrNotAllowed means the destination is not on the allowlist.
var ErrNotAllowed = errors.New("netx: destination is not configured")

// Rule permits connections to one host pattern and port.
type Rule struct {
	// Host is an exact name, an IP address, a CIDR prefix or a pattern such as
	// "*.example.com" that covers subdomains only.
	Host string
	// Port 0 permits any port on the host.
	Port int
	// Purpose explains why the destination exists, for example "source src_1".
	Purpose string
}

func (r Rule) matches(host string, port int) bool {
	if r.Port != 0 && r.Port != port {
		return false
	}
	rh := strings.ToLower(strings.TrimSuffix(r.Host, "."))
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if suffix, ok := strings.CutPrefix(rh, "*."); ok {
		return strings.HasSuffix(h, "."+suffix) && len(h) > len(suffix)+1
	}
	if prefix, err := netip.ParsePrefix(rh); err == nil {
		addr, err := netip.ParseAddr(h)
		return err == nil && prefix.Contains(addr.Unmap())
	}
	return rh == h
}

// Covers reports whether everything that other permits is permitted by r too.
func (r Rule) Covers(other Rule) bool {
	if r.Port != 0 && r.Port != other.Port {
		return false
	}
	a, b := strings.ToLower(strings.TrimSuffix(r.Host, ".")), strings.ToLower(strings.TrimSuffix(other.Host, "."))
	if a == b {
		return true
	}
	if suffix, ok := strings.CutPrefix(a, "*."); ok {
		return strings.HasSuffix(strings.TrimPrefix(b, "*."), "."+suffix)
	}
	wide, err := netip.ParsePrefix(a)
	if err != nil {
		return false
	}
	if narrow, err := netip.ParsePrefix(b); err == nil {
		return narrow.Bits() >= wide.Bits() && wide.Contains(narrow.Addr())
	}
	addr, err := netip.ParseAddr(b)
	return err == nil && wide.Contains(addr.Unmap())
}

// Attempt describes one outbound connection attempt.
type Attempt struct {
	At      time.Time
	Network string
	Address string
	Purpose string
	Allowed bool
	Err     error
}

// Observer receives attempts. It must be fast and safe for concurrent use.
type Observer func(Attempt)

// Policy is a dynamic allowlist. The zero value refuses everything.
type Policy struct {
	rules    atomic.Pointer[[]Rule]
	observer atomic.Pointer[Observer]
	dialer   net.Dialer
}

// NewPolicy returns a policy with the given rules.
func NewPolicy(rules ...Rule) *Policy {
	p := &Policy{dialer: net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}}
	p.Set(rules)
	return p
}

// Set replaces every rule.
func (p *Policy) Set(rules []Rule) {
	cp := append([]Rule(nil), rules...)
	p.rules.Store(&cp)
}

// Shield refuses addresses after a name was resolved, at the moment of
// connecting, so that no name can lead to them. Call it before the policy is
// used.
func (p *Policy) Shield(refuse func(netip.Addr) bool) {
	p.dialer.ControlContext = func(_ context.Context, _, address string, _ syscall.RawConn) error {
		a, err := netip.ParseAddrPort(address)
		if err != nil || refuse(a.Addr()) {
			return fmt.Errorf("%w: the name leads to an address that is closed here", ErrNotAllowed)
		}
		return nil
	}
}

// OfTheHost reports addresses that mean the host itself: loopback, where
// programs of the host listen and often ask for no password, and the addresses
// where cloud providers hand out the identity of a machine.
func OfTheHost(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	return a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() ||
		slices.ContainsFunc(metadata, func(p netip.Prefix) bool { return p.Contains(a) })
}

// metadata services outside the link-local range: Amazon over IPv6, Alibaba.
var metadata = []netip.Prefix{netip.MustParsePrefix("fd00:ec2::/32"), netip.MustParsePrefix("100.100.100.200/32")}

// Observe installs the attempt observer.
func (p *Policy) Observe(o Observer) { p.observer.Store(&o) }

// Check reports the purpose of the rule that permits host and port.
func (p *Policy) Check(host string, port int) (string, bool) {
	rules := p.rules.Load()
	if rules == nil {
		return "", false
	}
	for _, r := range *rules {
		if r.matches(host, port) {
			return r.Purpose, true
		}
	}
	return "", false
}

// DialContext refuses destinations that are not on the allowlist. It checks
// the name the caller asked for, before resolution, so that DNS cannot widen
// access. Redirects dial again and are therefore checked too.
func (p *Policy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("netx: address: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, fmt.Errorf("netx: port: %w", err)
	}
	purpose, ok := p.Check(host, port)
	at := Attempt{At: time.Now().UTC(), Network: network, Address: net.JoinHostPort(host, portText), Purpose: purpose, Allowed: ok}
	if !ok {
		at.Err = ErrNotAllowed
		p.report(at)
		return nil, fmt.Errorf("%w: %s", ErrNotAllowed, at.Address)
	}
	conn, err := p.dialer.DialContext(ctx, network, address)
	at.Err = err
	p.report(at)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", at.Address, err)
	}
	return conn, nil
}

func (p *Policy) report(a Attempt) {
	if o := p.observer.Load(); o != nil && *o != nil {
		(*o)(a)
	}
}

// Transport returns an HTTP transport that uses the policy and ignores proxy
// environment variables. A configured proxy must itself be a rule.
func (p *Policy) Transport() *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           p.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}
