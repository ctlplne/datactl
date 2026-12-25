package bundle

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/ctlplne/datactl/internal/secretref"
)

// The control plane refuses to save a mail route that anybody outside could
// use, and a gateway that already holds one keeps it closed. Both ask here.

// privateRanges are the networks that are not reachable from outside an
// organisation. Carrier shared space (100.64.0.0/10) is not one of them: other
// customers of a provider are on it.
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}

// ParseNetwork reads a network in CIDR form or a single address.
func ParseNetwork(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// Private reports whether every address of the network is private.
func Private(p netip.Prefix) bool {
	for _, r := range privateRanges {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// publicNetworks lists the networks of a route that reach beyond private
// addresses.
func (c *ChannelSettings) publicNetworks() []string {
	var out []string
	for _, n := range c.Networks {
		if p, ok := ParseNetwork(n); ok && !Private(p) {
			out = append(out, p.String())
		}
	}
	return out
}

// OwnSendersOnly reports whether only envelope senders in the organisation's
// own domains are accepted: as set, and otherwise whenever a network of the
// route is not private.
func (c *ChannelSettings) OwnSendersOnly() bool {
	if c.OnlyOwnSenders != nil {
		return *c.OnlyOwnSenders
	}
	return len(c.publicNetworks()) > 0
}

// MailProblem says why a mail route must not serve, empty when it may. It
// never repeats a value that could be a secret.
func (c *ChannelSettings) MailProblem() string {
	for _, n := range c.Networks {
		if _, ok := ParseNetwork(n); !ok {
			return fmt.Sprintf("the network %q is not an address or a range in CIDR form", n)
		}
	}
	switch {
	case c.SenderHeader == "" && len(c.SenderSecrets) > 0:
		return "sender_secrets are set and sender_header is not: name the header that carries the secret"
	case c.SenderHeader != "" && len(c.SenderSecrets) == 0:
		return "sender_header is set and sender_secrets is empty: name the secret that the header must carry"
	case c.SenderHeader != "" && !proofHeaderName(c.SenderHeader):
		return "sender_header must be a header name of its own that starts with X-"
	case len(c.SenderSecrets) > 2:
		return "sender_secrets holds at most two values, so that one can be changed"
	}
	for _, ref := range c.SenderSecrets {
		if !strings.HasPrefix(ref, "env:"+secretref.EnvPrefix) && !strings.HasPrefix(ref, "file:/") {
			return "give each sender secret as env:" + secretref.EnvPrefix + "NAME or file:/path; the gateway reads it on its own host"
		}
	}
	if public := c.publicNetworks(); len(public) > 0 && c.SenderHeader == "" && len(c.ClientNames) == 0 {
		return fmt.Sprintf("the networks %s are not private and nothing proves who hands mail over from them: set sender_header with sender_secrets, or require client certificates with client_names", strings.Join(public, ", "))
	}
	if c.OwnSendersOnly() && len(c.OwnDomains) == 0 {
		return "only your own senders are accepted and own_domains is empty: list your mail domains in own_domains"
	}
	return ""
}

func proofHeaderName(n string) bool {
	if len(n) < 3 || !strings.EqualFold(n[:2], "x-") {
		return false
	}
	for _, r := range n {
		if r != '-' && r != '_' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return true
}
