// Package gateway is the enforcement point. It decides with a signed bundle
// on its own, performs the obligations, releases only what was decided and
// records what happened. It keeps working when the control plane is away.
package gateway

import (
	"fmt"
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
	names   map[string]names // by agent: field names of every tool the agent may use
	keys    []crypto.PublicKey
	revoked map[string]bool
}

type route struct {
	bundle.Route
	dest     *bundle.Destination
	upstream *url.URL
}

// compile prepares a verified bundle for use.
func compile(b *bundle.Bundle, detectors []classify.Detector, bundleRule classify.BundleFunc) (*state, error) {
	eng, err := classifiers.BuildEngine(&b.Rules, detectors, bundleRule)
	if err != nil {
		return nil, fmt.Errorf("classification rules: %w", err)
	}
	return compileWith(b, eng)
}

// compileWith prepares a bundle around a classification engine that exists.
func compileWith(b *bundle.Bundle, eng *classify.Engine) (*state, error) {
	s := &state{eng: eng, b: b, routes: map[string]*route{}, agents: map[string]*bundle.Agent{}, dests: map[string]*bundle.Destination{}, names: map[string]names{}, revoked: map[string]bool{}}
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
		a := &b.Agents[i]
		s.agents[a.TokenHash] = a
		// A record keeps the shape of the tool it came from when the agent
		// passes it on to a model or another destination.
		var maps []map[string]string
		for _, name := range a.Routes {
			if r := s.routes[name]; r != nil {
				for _, t := range r.Settings.Bindings {
					maps = append(maps, t.Fields)
				}
			}
		}
		s.names[a.ID] = newNames(maps...)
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
		port = map[string]int{"http": 80, "https": 443, "smtp": 25, "smtps": 465, "icap": 1344}[strings.ToLower(u.Scheme)]
	}
	return u.Hostname(), port
}

// fields returns the policy names of one tool's result fields.
func (r *route) fields(tool string) names {
	var maps []map[string]string
	for _, b := range r.Settings.Bindings {
		if b.Tool == tool {
			maps = append(maps, b.Fields)
		}
	}
	return newNames(maps...)
}

// permitted reports whether the destination still lists the upstream host.
func (r *route) permitted() bool {
	if r.Kind == "icap" {
		return true
	}
	host, port := hostPort(r.upstream)
	for _, h := range r.dest.Hosts {
		if strings.EqualFold(h.Host, host) && h.Port == port {
			return true
		}
	}
	return false
}

// normalizeHost lower-cases a host, drops a port and a trailing dot.
func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if u, err := url.Parse("//" + h); err == nil && u.Hostname() != "" {
		h = u.Hostname()
	}
	return strings.TrimSuffix(h, ".")
}

// matchHost finds the registered destination that lists a host. A host that
// two destinations list matches none: the caller must name the destination.
// With a port in the reference only that port matches.
func (s *state) matchHost(ref string) (*bundle.Destination, bool) {
	host, port := normalizeHost(ref), 0
	if u, err := url.Parse("//" + strings.TrimSpace(ref)); err == nil {
		port, _ = strconv.Atoi(u.Port())
	}
	var found *bundle.Destination
	for _, d := range s.dests {
		for _, h := range d.Hosts {
			if strings.EqualFold(h.Host, host) && (port == 0 || port == h.Port) {
				if found != nil && found != d {
					return nil, true
				}
				found = d
			}
		}
	}
	return found, false
}
