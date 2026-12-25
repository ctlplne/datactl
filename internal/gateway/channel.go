package gateway

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/ids"
)

// The web and mail channels differ from the application channel in who
// speaks: a proxy or a mail system states who the person is and where the data
// goes, and the gateway believes it only as far as the route's settings say.
// Everything after that is the same: facts, one policy, one record format.

// networks parses CIDRs and bare addresses. An entry that does not parse is
// skipped, which can only make fewer clients trusted.
func networks(list []string) []netip.Prefix {
	var out []netip.Prefix
	for _, e := range list {
		e = strings.TrimSpace(e)
		if p, err := netip.ParsePrefix(e); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(e); err == nil {
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		}
	}
	return out
}

func inNetworks(addr net.Addr, list []string) bool {
	var ip netip.Addr
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip, _ = netip.AddrFromSlice(a.IP)
	default:
		h, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			return false
		}
		ip, _ = netip.ParseAddr(h)
	}
	ip = ip.Unmap()
	return ip.IsValid() && slices.ContainsFunc(networks(list), func(p netip.Prefix) bool { return p.Contains(ip) })
}

// channelSettings returns the settings of a route, never nil.
func (r *route) channel() *bundle.ChannelSettings {
	if r.Settings.Channel == nil {
		return &bundle.ChannelSettings{}
	}
	return r.Settings.Channel
}

// cleanIdentity makes a name that a client sent safe to put in a record and a
// decision: bounded, printable, without control characters or line breaks.
func cleanIdentity(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return -1
		}
		return r
	}, s)
	return clip(strings.TrimSpace(s), 200)
}

// groupsOf finds groups for a user, an address or its domain.
func groupsOf(m map[string][]string, names ...string) []string {
	var out []string
	for _, n := range names {
		n = strings.ToLower(n)
		if n == "" {
			continue
		}
		out = append(out, m[n]...)
		if _, dom, ok := strings.Cut(n, "@"); ok {
			out = append(out, m["@"+dom]...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// channelRequest starts a decision request for a channel whose subject is not
// an agent with a token.
func (g *Gateway) channelRequest(s *state, action decision.Action, ch decision.Channel, subject decision.Subject, dest decision.Destination, resource string) *decision.Request {
	req := &decision.Request{Schema: decision.Schema, ID: ids.Format("req", ids.New()), Tenant: s.b.Tenant, Action: action, Channel: ch, Subject: subject,
		Delegation: &decision.Delegation{Status: "missing"}, Destination: dest, Context: decision.Context{Time: g.now()}}
	if resource != "" {
		req.Resources = []decision.Resource{{Ref: clip(resource, 300), Kind: "message"}}
	}
	return req
}

// unfulfillable names an obligation that a channel cannot perform on content
// it only passes on or blocks. Rewriting web uploads or mail is not offered:
// the policy that wants it gets a refusal, never a message that still holds
// the value.
func unfulfillable(obs []decision.Obligation) string {
	for _, o := range obs {
		switch o.Type {
		case "minimize", "redact", "tokenize":
			return o.Type
		}
	}
	return ""
}
