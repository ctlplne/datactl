//go:build connectors

package ldap

import (
	"context"
	"hash/fnv"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ctlplne/datactl/internal/connector"
)

func envInt(name string, def int) int {
	if v := os.Getenv(name); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// heapSampler records the highest live heap while a read runs.
type heapSampler struct {
	peak atomic.Uint64
	stop chan struct{}
	done chan struct{}
}

func startHeapSampler() *heapSampler {
	h := &heapSampler{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(h.done)
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > h.peak.Load() {
				h.peak.Store(m.HeapAlloc)
			}
			select {
			case <-h.stop:
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
	return h
}

func (h *heapSampler) finish() uint64 {
	close(h.stop)
	<-h.done
	return h.peak.Load()
}

// TestOpenLDAPScale reads a generated directory from a real OpenLDAP server.
// The size comes from DATACTL_LDAP_SCALE_USERS, _GROUPS and _BIG (the members
// of the one big group), so the same test runs at the size a machine can carry.
func TestOpenLDAPScale(t *testing.T) {
	users, groups, big := envInt("DATACTL_LDAP_SCALE_USERS", 20000), envInt("DATACTL_LDAP_SCALE_GROUPS", 5000), envInt("DATACTL_LDAP_SCALE_BIG", 10000)
	if big > users {
		big = users
	}
	o := startOpenLDAPWith(t, "4g")
	o.modifyConfig(`dn: olcDatabase={1}mdb,cn=config
changetype: modify
replace: olcDbMaxSize
olcDbMaxSize: 8589934592
-
add: olcDbNoSync
olcDbNoSync: TRUE
`)
	gen := generate(users, groups, big)
	t0 := time.Now()
	o.load(t, gen)
	t.Logf("loaded %d users and %d groups (the big group has %d members) in %s", users, len(gen.groups), big, time.Since(t0).Round(time.Second))
	o.grantReader(readerDN, readerPW, true)

	// Streaming read: nothing is kept, so the peak heap is what the connector needs.
	s := o.open(t, map[string]string{"page_size": "1000"})
	// A low GC target keeps uncollected garbage from inflating the figure: the
	// peak then approximates what is live.
	old := debug.SetGCPercent(10)
	defer debug.SetGCPercent(old)
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	sampler := startHeapSampler()
	var nP, nM int
	var maxGroupEdges int
	perGroup := map[string]int{}
	start := time.Now()
	err := s.ReadAccess(context.Background(), connector.Scope{}, func(f connector.AccessFact) error {
		switch {
		case f.Principal != nil:
			nP++
		case f.Membership != nil:
			nM++
			if f.Membership.Group == "" {
				t.Error("empty group")
			}
		}
		return nil
	})
	elapsed := time.Since(start)
	peak := sampler.finish()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	_ = perGroup
	_ = maxGroupEdges
	t.Logf("SCALE streaming read: %d principal facts and %d membership facts in %s (%.0f facts/s); peak live heap %d MiB with %d MiB already live from the test's own model, so the read itself needed about %d MiB; GOMAXPROCS %d",
		nP, nM, elapsed.Round(time.Millisecond), float64(nP+nM)/elapsed.Seconds(), peak>>20, before.HeapAlloc>>20, (peak-before.HeapAlloc)>>20, runtime.GOMAXPROCS(0))

	// Verify the content against the generated truth with a second, collecting read.
	view := o.serverView(t)
	truth := map[uint64]bool{}
	pair := func(m, g string) uint64 { h := fnv.New64a(); _, _ = h.Write([]byte(m + ">" + g)); return h.Sum64() }
	for member, gs := range gen.edges {
		for g := range gs {
			mid := view.id[normDN(member)]
			if mid == "" {
				mid = "dn:" + normDN(member)
			}
			truth[pair(mid, view.id[normDN(g)])] = true
		}
	}
	for _, u := range gen.users {
		for _, g := range gen.groups {
			if g.class == "posixGroup" && g.gid == u.gid {
				truth[pair(view.id[normDN(u.dn)], view.id[normDN(g.dn)])] = true
			}
		}
	}
	got := map[uint64]bool{}
	bigID := view.id[normDN("cn=everyone,ou=groups,"+ldapBaseDN)]
	bigEdges, bigComplete := 0, ""
	err = o.open(t, map[string]string{"page_size": "1000"}).ReadAccess(context.Background(), connector.Scope{}, func(f connector.AccessFact) error {
		switch {
		case f.Membership != nil:
			got[pair(f.Membership.Member, f.Membership.Group)] = true
			if f.Membership.Group == bigID {
				bigEdges++
			}
		case f.Principal != nil && f.Principal.Ref.ID == bigID && f.Principal.Attributes["members_complete"] != "unknown":
			bigComplete = f.Principal.Attributes["members_complete"]
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	missing, extra := 0, 0
	for k := range truth {
		if !got[k] {
			missing++
		}
	}
	for k := range got {
		if !truth[k] {
			extra++
		}
	}
	t.Logf("SCALE check against the generated truth: %d edges expected, %d read, missing %d, extra %d; the big group has %d edges and is complete=%q", len(truth), len(got), missing, extra, bigEdges, bigComplete)
	if missing != 0 || extra != 0 || bigEdges != big || bigComplete != "true" {
		t.Errorf("the scale read differs from the truth")
	}
	if want := users + len(gen.groups) + 1 + 2; nP < want { // plus the bind account and two unresolved references (the group principals are emitted twice)
		t.Errorf("principal facts %d, want at least %d", nP, want)
	}
	_ = goldap.ScopeBaseObject
}
