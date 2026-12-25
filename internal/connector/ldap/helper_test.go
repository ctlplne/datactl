package ldap

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/netx"
)

const testPassword = "pw-for-tests-only"

// cfgFor builds a configuration for servers at addrs, in clear text because
// the fake server has no certificate unless a test sets one up.
func cfgFor(t testing.TB, kind string, addrs []string, extra map[string]string) connector.Config {
	t.Helper()
	var urls []string
	var rules []netx.Rule
	for _, a := range addrs {
		host, port, err := net.SplitHostPort(a)
		if err != nil {
			t.Fatal(err)
		}
		p, _ := strconv.Atoi(port)
		urls = append(urls, "ldap://"+a)
		rules = append(rules, netx.Rule{Host: host, Port: p, Purpose: "test"})
	}
	s := map[string]string{"servers": strings.Join(urls, ","), "tls_mode": "none", "allow_cleartext": "true",
		"bind_dn": "cn=reader,dc=example,dc=org", "base_dns": "dc=example,dc=org"}
	if kind == KindAD {
		s["bind_dn"], s["base_dns"] = "svc@corp.example.org", "DC=corp,DC=example,DC=org"
	}
	for k, v := range extra {
		s[k] = v
	}
	return connector.Config{SourceID: "src_test", Settings: s, Net: netx.NewPolicy(rules...), ReadFile: connectortest.ReadFile,
		Secrets: func(context.Context, string) (string, error) { return testPassword, nil }}
}

// openAgainst opens a session against fake servers with no retry delay.
func openAgainst(t testing.TB, kind string, extra map[string]string, servers ...*fakeServer) (*session, error) {
	t.Helper()
	var addrs []string
	for _, s := range servers {
		if s.ln == nil {
			addrs = append(addrs, s.start())
		} else {
			addrs = append(addrs, s.ln.Addr().String())
		}
	}
	c := New(kind).(driver)
	s, err := c.open(context.Background(), cfgFor(t, kind, addrs, extra), &hooks{backoff: func(int) int { return 0 }, now: func() time.Time { return testNow }})
	if s != nil {
		t.Cleanup(func() { _ = s.Close() })
	}
	return s, err
}

var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// collected holds what ReadAccess emitted.
type collected struct {
	gaps        map[string]string               // group to why its members are not all known
	principals  map[string]*connector.Principal // last version by ID
	order       []string                        // IDs in first-emission order
	memberships []connector.Membership
	firstEdge   int // position of the first membership in the stream
	stream      []string
}

func collect(t testing.TB, s *session, scope connector.Scope) (*collected, error) {
	t.Helper()
	c := &collected{principals: map[string]*connector.Principal{}, firstEdge: -1}
	err := s.ReadAccess(context.Background(), scope, c.add)
	return c, err
}

func (c *collected) add(f connector.AccessFact) error {
	switch {
	case f.Gap != nil:
		if c.gaps == nil {
			c.gaps = map[string]string{}
		}
		if _, known := c.principals[f.Gap.Group]; !known {
			return fmt.Errorf("a gap before its group: %s", f.Gap.Group)
		}
		c.gaps[f.Gap.Group] = f.Gap.Reason
	case f.Principal != nil:
		cp := *f.Principal
		if _, ok := c.principals[cp.Ref.ID]; !ok {
			c.order = append(c.order, cp.Ref.ID)
		}
		c.principals[cp.Ref.ID] = &cp
		c.stream = append(c.stream, "p:"+cp.Ref.ID)
	case f.Membership != nil:
		c.memberships = append(c.memberships, *f.Membership)
		if c.firstEdge < 0 {
			c.firstEdge = len(c.stream)
		}
		c.stream = append(c.stream, "m:"+f.Membership.Member+">"+f.Membership.Group)
	}
	return nil
}

// edges returns "member>group" pairs sorted.
func (c *collected) edges() []string {
	out := make([]string, len(c.memberships))
	for i, m := range c.memberships {
		out[i] = m.Member + ">" + m.Group
	}
	sort.Strings(out)
	return out
}

func (c *collected) hasEdge(member, group string) bool {
	for _, m := range c.memberships {
		if m.Member == member && m.Group == group {
			return true
		}
	}
	return false
}

// byName finds a principal by display name.
func (c *collected) byName(t testing.TB, name string) *connector.Principal {
	t.Helper()
	for _, p := range c.principals {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no principal named %q among %d", name, len(c.principals))
	return nil
}

// assertPrincipalsFirst checks the ordering the scan pipeline needs: every
// principal named by a membership was emitted before that membership.
func (c *collected) assertPrincipalsFirst(t testing.TB) {
	t.Helper()
	seen := map[string]bool{}
	for _, e := range c.stream {
		switch {
		case strings.HasPrefix(e, "p:"):
			seen[e[2:]] = true
		case strings.HasPrefix(e, "m:"):
			m, g, _ := strings.Cut(e[2:], ">")
			if !seen[m] || !seen[g] {
				t.Fatalf("membership %s was emitted before its principals (member %v, group %v)", e, seen[m], seen[g])
			}
		}
	}
}

// miniDir is a tiny in-memory directory behind the fake server.
type miniDir struct {
	mu        sync.Mutex
	root      srvEntry
	users     []srvEntry
	groups    []srvEntry
	foreign   []srvEntry
	rangeSize int // values per ranged reply, 0 for no ranges
	// backlinks answers (memberOf=DN) probes: DN of group -> has members
	backlinks map[string]bool
	// failRange makes follow-up range requests fail with a drop
	failRange bool
	// sizeLimitAfter ends the group listing with sizeLimitExceeded
	sizeLimitUsers int
	rangeCalls     int
}

func (d *miniDir) handler(r srvSearch) srvReply {
	d.mu.Lock()
	defer d.mu.Unlock()
	f := r.filter
	switch {
	case r.base == "" && r.scope == 0:
		return srvReply{entries: []srvEntry{d.root}}
	case strings.Contains(f, "(memberOf="):
		for dn, has := range d.backlinks {
			if has && strings.Contains(strings.ToLower(f), strings.ToLower(escapeForFilter(dn))) {
				return srvReply{entries: []srvEntry{{dn: "cn=x"}}}
			}
		}
		return srvReply{}
	case r.scope == 0 && len(r.attrs) == 1 && strings.Contains(r.attrs[0], ";range="):
		d.rangeCalls++
		if d.failRange {
			return srvReply{entries: []srvEntry{{dn: r.base}}, dropAfter: 1}
		}
		return d.rangeReply(r)
	case strings.Contains(f, "foreignSecurityPrincipal"):
		return page(r, d.foreign)
	case strings.Contains(f, "(objectClass=group)") && !strings.Contains(f, "objectClass=user"):
		return page(r, d.withRanges(d.groups, r))
	case strings.Contains(f, "objectClass=user"):
		rep := page(r, d.users)
		if d.sizeLimitUsers > 0 && len(rep.entries) > d.sizeLimitUsers {
			rep.entries = rep.entries[:d.sizeLimitUsers]
			rep.code, rep.cookie = 4, nil
		}
		return rep
	}
	return srvReply{code: 87, diag: "the fake directory does not understand " + f}
}

func escapeForFilter(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '(' || c == ')' || c == '*' || c == '\\' || c == 0 || c > 0x7f {
			fmt.Fprintf(&sb, "\\%02x", c)
		} else {
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

func (d *miniDir) withRanges(groups []srvEntry, r srvSearch) []srvEntry {
	if d.rangeSize == 0 {
		return groups
	}
	out := make([]srvEntry, len(groups))
	for i, g := range groups {
		out[i] = srvEntry{dn: g.dn}
		for _, a := range g.attrs {
			if strings.EqualFold(a.name, "member") && len(a.vals) > d.rangeSize {
				out[i].attrs = append(out[i].attrs, srvAttr{name: fmt.Sprintf("member;range=0-%d", d.rangeSize-1), vals: a.vals[:d.rangeSize]})
				continue
			}
			out[i].attrs = append(out[i].attrs, a)
		}
	}
	return out
}

func (d *miniDir) rangeReply(r srvSearch) srvReply {
	var from int
	if _, err := fmt.Sscanf(strings.SplitN(r.attrs[0], "range=", 2)[1], "%d-*", &from); err != nil {
		return srvReply{code: 2}
	}
	for _, g := range d.groups {
		if !strings.EqualFold(g.dn, r.base) {
			continue
		}
		for _, a := range g.attrs {
			if !strings.EqualFold(a.name, "member") {
				continue
			}
			if from >= len(a.vals) {
				return srvReply{entries: []srvEntry{{dn: g.dn}}}
			}
			end := from + d.rangeSize
			name := fmt.Sprintf("member;range=%d-%d", from, end-1)
			if end >= len(a.vals) {
				end, name = len(a.vals), fmt.Sprintf("member;range=%d-*", from)
			}
			return srvReply{entries: []srvEntry{{dn: g.dn, attrs: []srvAttr{{name: name, vals: a.vals[from:end]}}}}}
		}
	}
	return srvReply{code: 32}
}
