package gateway

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"net"
	"net/netip"
	"strings"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/crypto"
)

// Who hands mail to the relay is proven by more than an address: a cloud mail
// service sends every customer's mail from the same ones. The operator's own
// mail system adds a header with a secret before it routes a message here. The
// relay checks it and takes it out at once, so that it is never inspected,
// recorded, held or passed on.

const minSenderSecret = 16

// senderSecrets reads the secrets of a route. They are read for each message,
// so that a changed file counts without a restart.
func (g *Gateway) senderSecrets(cs *bundle.ChannelSettings) ([]string, error) {
	var out []string
	for _, ref := range cs.SenderSecrets {
		v, err := g.cfg.Secrets.Resolve(ref)
		if err != nil {
			continue // one of two may be missing while a secret is changed
		}
		v = strings.TrimSpace(v)
		if len(v) >= minSenderSecret && !strings.ContainsAny(v, " \t\r\n") {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no sender secret can be read on this host, or it is shorter than 16 characters")
	}
	return out, nil
}

// mailProblem says why this gateway keeps a mail route closed, empty when it
// serves it.
func (g *Gateway) mailProblem(rt *route) string {
	cs := rt.channel()
	if p := cs.MailProblem(); p != "" {
		return p
	}
	if cs.SenderHeader != "" {
		if _, err := g.senderSecrets(cs); err != nil {
			return err.Error()
		}
	}
	return ""
}

// stripHeader takes every field of one name out of the message's own header
// and returns their values, unfolded and without white space. Everything else
// stays byte for byte; fields of an attached message are content and stay.
func stripHeader(data []byte, name string) (out []byte, values []string) {
	type span struct{ start, end int }
	var cut []span
	var field span
	open := false
	closeField := func() {
		if !open {
			return
		}
		open = false
		raw := data[field.start:field.end]
		colon := bytes.IndexByte(raw, ':')
		if colon < 0 || !strings.EqualFold(string(bytes.TrimRight(raw[:colon], " \t")), name) {
			return
		}
		values = append(values, strings.Join(strings.Fields(string(raw[colon+1:])), ""))
		cut = append(cut, field)
	}
	for at := 0; at < len(data); {
		end := bytes.Index(data[at:], []byte("\r\n"))
		if end < 0 {
			end = len(data)
		} else {
			end += at + 2
		}
		line := data[at:end]
		if bytes.Equal(line, []byte("\r\n")) {
			break // the header ends here
		}
		if (line[0] == ' ' || line[0] == '\t') && open {
			field.end = end
		} else {
			closeField()
			field, open = span{at, end}, true
		}
		at = end
	}
	closeField()
	if len(cut) == 0 {
		return data, nil
	}
	out = make([]byte, 0, len(data))
	last := 0
	for _, c := range cut {
		out = append(out, data[last:c.start]...)
		last = c.end
	}
	return append(out, data[last:]...), values
}

// provesSender compares every value with every secret in constant time.
func provesSender(values, secrets []string) bool {
	found := 0
	for _, v := range values {
		hv := crypto.HashBytes([]byte(v))
		for _, s := range secrets {
			found |= subtle.ConstantTimeCompare(hv, crypto.HashBytes([]byte(s)))
		}
	}
	return found == 1
}

// admittedByNetwork reports whether the client's address alone admits it.
// Where client certificates are the only proof, an address from outside is not
// enough.
func admittedByNetwork(cs *bundle.ChannelSettings, addr net.Addr) bool {
	if !inNetworks(addr, cs.Networks) {
		return false
	}
	if cs.SenderHeader != "" || len(cs.ClientNames) == 0 {
		return true
	}
	h, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && bundle.Private(netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
}

// ownDomain reports whether an address is in one of the organisation's own
// domains.
func ownDomain(cs *bundle.ChannelSettings, address string) bool {
	at := strings.LastIndexByte(address, '@')
	if at < 0 {
		return false
	}
	for _, d := range cs.OwnDomains {
		if strings.EqualFold(d, address[at+1:]) {
			return true
		}
	}
	return false
}

// unwelcome is the one answer to a sender that is not accepted. It does not
// say what was missing.
const unwelcome = "This relay does not accept mail from this sender"
