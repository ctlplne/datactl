// Package gateway is the enforcement point. It decides with a signed bundle
// on its own, performs the obligations, releases only what was decided and
// records what happened. It keeps working when the control plane is away.
package gateway

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/policy"
)

// state is one applied bundle, compiled. It is immutable; a new bundle
// replaces it as a whole, so one request sees one consistent revision.
type state struct {
	b       *bundle.Bundle
	pol     *policy.Policy // nil before the first deployment
	eng     *classify.Engine
	routes  map[string]*route
	agents  map[string]*bundle.Agent // by token hash
	dests   map[string]*bundle.Destination
	keys    []crypto.PublicKey
	revoked map[string]bool
}

type route struct {
	bundle.Route
	dest     *bundle.Destination
	upstream *url.URL
}

func sum(b []byte) [32]byte { return [32]byte(crypto.HashBytes(b)) }

// compile prepares a verified bundle for use.
func compile(b *bundle.Bundle, detectors []classify.Detector, bundleRule classify.BundleFunc) (*state, error) {
	s := &state{b: b, routes: map[string]*route{}, agents: map[string]*bundle.Agent{}, dests: map[string]*bundle.Destination{}, revoked: map[string]bool{}}
	if len(b.Policy) > 0 {
		doc, err := policy.Parse(b.Policy)
		if err != nil {
			return nil, fmt.Errorf("policy: %w", err)
		}
		// The group decides the mode and how staleness is handled, so that
		// changing them does not need a new policy revision.
		doc.Mode = b.Mode
		doc.MaxAge = time.Duration(b.StaleAfter) * time.Second
		if b.OnStale == "continue" {
			doc.MaxAge = 0
		}
		if s.pol, err = policy.Compile(doc, policy.CompileOptions{}); err != nil {
			return nil, fmt.Errorf("policy: %w", err)
		}
	}
	var err error
	if s.eng, err = classifiers.BuildEngine(&b.Rules, detectors, bundleRule); err != nil {
		return nil, fmt.Errorf("classification rules: %w", err)
	}
	for i := range b.Destinations {
		s.dests[b.Destinations[i].ID] = &b.Destinations[i]
	}
	for i := range b.Routes {
		r := b.Routes[i]
		d := s.dests[r.DestinationID]
		u, err := url.Parse(r.Upstream)
		if d == nil || err != nil {
			return nil, fmt.Errorf("route %s has no usable destination", r.Name)
		}
		s.routes[r.Name] = &route{Route: r, dest: d, upstream: u}
	}
	for i := range b.Agents {
		s.agents[b.Agents[i].TokenHash] = &b.Agents[i]
	}
	for _, k := range b.GrantKeys {
		pub, err := crypto.ParsePublicKey(k)
		if err != nil {
			return nil, fmt.Errorf("grant key: %w", err)
		}
		s.keys = append(s.keys, pub)
	}
	for _, g := range b.RevokedGrants {
		s.revoked[g] = true
	}
	return s, nil
}

// egress returns the network rules the bundle's destinations allow.
func (s *state) egress() []netx.Rule {
	var out []netx.Rule
	for _, d := range s.b.Destinations {
		for _, h := range d.Hosts {
			out = append(out, netx.Rule{Host: h.Host, Port: h.Port, Purpose: "destination " + d.ID})
		}
	}
	return out
}

func (s *state) freshness(confirmed time.Time) policy.Freshness {
	return policy.Freshness{Sequence: s.b.Sequence, FetchedAt: confirmed, NotBefore: s.b.IssuedAt.Add(-5 * time.Minute), NotAfter: s.b.NotAfter}
}

// decide evaluates a request with the active policy.
func (s *state) decide(req *decision.Request, confirmed time.Time) decision.Decision {
	if s.pol == nil {
		return policy.NoPolicy(req, policy.FailDenyAll, "")
	}
	return s.pol.EvaluateBundle(req, s.freshness(confirmed))
}

// hostPort returns the upstream address with a port.
func hostPort(u *url.URL) (string, int) {
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = map[string]int{"http": 80, "https": 443}[strings.ToLower(u.Scheme)]
	}
	return u.Hostname(), port
}

// permitted reports whether the destination still lists the upstream host.
func (r *route) permitted() bool {
	host, port := hostPort(r.upstream)
	for _, h := range r.dest.Hosts {
		if strings.EqualFold(h.Host, host) && h.Port == port {
			return true
		}
	}
	return false
}

func addr(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }
