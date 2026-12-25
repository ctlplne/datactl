package ldap

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const invA = "11111111-2222-4333-8444-555555555555"
const invB = "99999999-2222-4333-8444-555555555555"

type deltaRecorder struct {
	facts     collected
	removed   []string
	snapshots []string
}

func newRecorder() *deltaRecorder {
	return &deltaRecorder{facts: collected{principals: map[string]*connector.Principal{}, firstEdge: -1}}
}

func (r *deltaRecorder) sink() DeltaSink {
	return DeltaSink{Fact: r.facts.add, Removed: func(id string) error { r.removed = append(r.removed, id); return nil },
		GroupSnapshot: func(id string) error { r.snapshots = append(r.snapshots, id); return nil }}
}

// deltaServer wraps the AD fixture with the entries an incremental read asks for.
func deltaServer(t *testing.T, invocation string, usn string, tombstones func() srvReply) (*fakeServer, *[]string) {
	d, objs := adFixture(t)
	for i := range d.root.attrs {
		if d.root.attrs[i].name == "highestCommittedUSN" {
			d.root.attrs[i] = attr("highestCommittedUSN", usn)
		}
	}
	srv := newFakeServer(t)
	var filters []string
	srv.search = func(r srvSearch) srvReply {
		filters = append(filters, r.filter)
		switch {
		case strings.HasPrefix(r.base, "CN=NTDS Settings"):
			return srvReply{entries: []srvEntry{{dn: r.base, attrs: []srvAttr{battr("invocationId", mkGUID(t, invocation))}}}}
		case strings.HasPrefix(r.base, "CN=Deleted Objects"):
			if !slices.Contains(r.controls, oidShowDel) {
				t.Errorf("the deleted objects search must carry the show-deleted control")
			}
			return tombstones()
		case strings.Contains(r.filter, "uSNChanged>="):
			// Only Bob changed, and the HR group.
			switch {
			case strings.Contains(r.filter, "objectClass=user"):
				return srvReply{entries: []srvEntry{objs["bob"].entry(t)}}
			case strings.Contains(r.filter, "(objectClass=group)"):
				return srvReply{entries: []srvEntry{objs["payroll"].entry(t)}}
			}
			return srvReply{}
		}
		return d.handler(r)
	}
	return srv, &filters
}

func tombstone(t *testing.T, n int) srvEntry {
	return srvEntry{dn: "CN=Old\\0ADEL:" + guidFor(n) + ",CN=Deleted Objects," + adBase, attrs: []srvAttr{battr("objectGUID", mkGUID(t, guidFor(n)))}}
}

func TestDeltaActiveDirectory(t *testing.T) {
	srv, filters := deltaServer(t, invA, "5000", func() srvReply { return srvReply{entries: []srvEntry{tombstone(t, 3), tombstone(t, 42)}} })
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	// First call: everything, and a cursor taken before the read.
	rec := newRecorder()
	cur, err := s.ReadAccessDelta(context.Background(), connector.Scope{}, "", nil, rec.sink())
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.facts.principals) < 15 || len(rec.removed) != 0 {
		t.Fatalf("baseline read: %d principals, %d removals", len(rec.facts.principals), len(rec.removed))
	}
	c, err := decodeCursor(cur)
	if err != nil || c.Mode != "usn" || c.USN != 5000 || c.Invocation != invA {
		t.Fatalf("cursor %s: %+v %v", cur, c, err)
	}

	// Second call with the cursor: only what changed, and the deletions.
	*filters = nil
	rec = newRecorder()
	next, err := s.ReadAccessDelta(context.Background(), connector.Scope{}, cur, nil, rec.sink())
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := decodeCursor(next); n == nil || n.USN != 5000 || n.Invocation != invA {
		t.Errorf("next cursor %s", next)
	}
	if len(rec.facts.principals) != 2 || rec.facts.principals[gid(2)] == nil || rec.facts.principals[gid(24)] == nil {
		var names []string
		for _, p := range rec.facts.principals {
			names = append(names, p.Name)
		}
		t.Fatalf("an incremental read must return only the changed user and group, got %v", names)
	}
	if !slices.Equal(rec.snapshots, []string{gid(24)}) {
		t.Errorf("snapshots = %v", rec.snapshots)
	}
	if !rec.facts.hasEdge(gid(2), gid(24)) || !rec.facts.hasEdge(gid(23), gid(24)) || !rec.facts.hasEdge(gid(2), gid(20)) {
		t.Errorf("edges = %v", rec.facts.edges())
	}
	if !slices.Equal(rec.removed, []string{"guid:" + guidFor(3), "guid:" + guidFor(42)}) {
		t.Errorf("tombstones gave %v", rec.removed)
	}
	sawChange := false
	for _, f := range *filters {
		if strings.Contains(f, "(uSNChanged>=5000)") {
			sawChange = true
		}
	}
	if !sawChange {
		t.Errorf("no change filter was sent: %v", *filters)
	}
	if bad := forbiddenOps(srv.seen()); len(bad) != 0 {
		t.Errorf("forbidden operations %v", bad)
	}
}

func TestDeltaCursorFromAnotherDomainControllerExpires(t *testing.T) {
	srv, _ := deltaServer(t, invA, "5000", func() srvReply { return srvReply{} })
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := s.ReadAccessDelta(context.Background(), connector.Scope{}, "", nil, newRecorder().sink())
	if err != nil {
		t.Fatal(err)
	}
	// A different controller answers: same domain, different invocation ID
	// and its own USN counter.
	other, _ := deltaServer(t, invB, "812", func() srvReply { return srvReply{} })
	s2, err := openAgainst(t, KindAD, nil, other)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s2.ReadAccessDelta(context.Background(), connector.Scope{}, cur, nil, newRecorder().sink())
	if !errors.Is(err, connector.ErrCursorExpired) || !strings.Contains(err.Error(), "different domain controller") {
		t.Fatalf("err = %v", err)
	}
	// The same controller restored from a backup: lower USN, same invocation
	// is impossible, but a lower USN alone must also be refused.
	restored, _ := deltaServer(t, invA, "100", func() srvReply { return srvReply{} })
	s3, err := openAgainst(t, KindAD, nil, restored)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s3.ReadAccessDelta(context.Background(), connector.Scope{}, cur, nil, newRecorder().sink()); !errors.Is(err, connector.ErrCursorExpired) {
		t.Fatalf("err = %v", err)
	}
	// Changed bases: also expired.
	s4, err := openAgainst(t, KindAD, map[string]string{"base_dns": "OU=Staff," + adBase}, srv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s4.ReadAccessDelta(context.Background(), connector.Scope{}, cur, nil, newRecorder().sink()); !errors.Is(err, connector.ErrCursorExpired) {
		t.Fatalf("err = %v", err)
	}
}

func TestDeltaWithoutReadableTombstonesComparesIdentifiers(t *testing.T) {
	srv, _ := deltaServer(t, invA, "5000", func() srvReply { return srvReply{code: 50} })
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := s.ReadAccessDelta(context.Background(), connector.Scope{}, "", nil, newRecorder().sink())
	if err != nil {
		t.Fatal(err)
	}
	// Without a list of known principals deletions cannot be seen.
	_, err = s.ReadAccessDelta(context.Background(), connector.Scope{}, cur, nil, newRecorder().sink())
	if !errors.Is(err, connector.ErrCursorExpired) {
		t.Fatalf("an unreadable deleted-objects container and no known list must expire the cursor: %v", err)
	}
	known := slices.Values([]string{gid(1), gid(2), "guid:" + guidFor(99)})
	rec := newRecorder()
	if _, err := s.ReadAccessDelta(context.Background(), connector.Scope{}, cur, known, rec.sink()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rec.removed, []string{"guid:" + guidFor(99)}) {
		t.Errorf("full comparison removed %v", rec.removed)
	}
	// An old cursor never trusts tombstones, even when readable.
	srv2, _ := deltaServer(t, invA, "5000", func() srvReply { return srvReply{entries: []srvEntry{tombstone(t, 3)}} })
	s2, err := openAgainst(t, KindAD, nil, srv2)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := decodeCursor(cur)
	c.At = testNow.Add(-90 * 24 * time.Hour)
	old := encodeCursor(c)
	rec = newRecorder()
	if _, err := s2.ReadAccessDelta(context.Background(), connector.Scope{}, old, slices.Values([]string{gid(1)}), rec.sink()); err != nil {
		t.Fatal(err)
	}
	// Tombstones are ignored, so the deleted user 3 is not named; the full
	// comparison names only what is in the known list and not in the directory.
	if len(rec.removed) != 0 {
		t.Errorf("gid(1) is still in the directory, nothing else was known: %v", rec.removed)
	}
}

func TestDeltaTimeModeAndReplicaGate(t *testing.T) {
	users := []srvEntry{person(1, "alice", "Alice Smith")}
	root := srvEntry{attrs: []srvAttr{attr("objectClass", "top", "OpenLDAProotDSE"), attr("namingContexts", ldBase), attr("supportedControl", oidPaging)}}
	csn := "20260601115900.000000Z#000000#001#000000"
	var filters []string
	srv := newFakeServer(t)
	h := ldapHandler(users, nil, root)
	srv.search = func(r srvSearch) srvReply {
		filters = append(filters, r.filter)
		if r.base == ldBase && r.scope == 0 {
			return srvReply{entries: []srvEntry{{dn: ldBase, attrs: []srvAttr{attr("contextCSN", csn)}}}}
		}
		return h(r)
	}
	s, err := openAgainst(t, KindLDAP, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := s.ReadAccessDelta(context.Background(), connector.Scope{}, "", nil, newRecorder().sink())
	if err != nil {
		t.Fatal(err)
	}
	c, _ := decodeCursor(cur)
	if c.Mode != "time" || c.CSN["001"] != csn || !strings.HasPrefix(c.TS, "20260601115800") {
		t.Fatalf("cursor = %+v (the time must be the server's, minus the overlap)", c)
	}
	// A delta read selects by entryCSN.
	filters = nil
	rec := newRecorder()
	if _, err := s.ReadAccessDelta(context.Background(), connector.Scope{}, cur, slices.Values([]string{"uuid:" + uuidFor(1), "uuid:" + uuidFor(9)}), rec.sink()); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(filters, func(f string) bool { return strings.Contains(f, "(entryCSN>="+csn+")") }) {
		t.Errorf("filters %v", filters)
	}
	if !slices.Equal(rec.removed, []string{"uuid:" + uuidFor(9)}) {
		t.Errorf("removed %v", rec.removed)
	}
	// A replica that has not yet received the changes the cursor covers.
	behind := newFakeServer(t)
	behind.search = func(r srvSearch) srvReply {
		if r.base == ldBase && r.scope == 0 {
			return srvReply{entries: []srvEntry{{dn: ldBase, attrs: []srvAttr{attr("contextCSN", "20260601110000.000000Z#000000#001#000000")}}}}
		}
		return h(r)
	}
	s2, err := openAgainst(t, KindLDAP, nil, behind)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.ReadAccessDelta(context.Background(), connector.Scope{}, cur, nil, newRecorder().sink()); !errors.Is(err, connector.ErrCursorExpired) {
		t.Fatalf("a replica behind the cursor must expire it: %v", err)
	}
}

func TestDeltaIncompleteKeepsCursor(t *testing.T) {
	srv, _ := deltaServer(t, invA, "5000", func() srvReply { return srvReply{} })
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := s.ReadAccessDelta(context.Background(), connector.Scope{}, "", nil, newRecorder().sink())
	if err != nil {
		t.Fatal(err)
	}
	// The changed group's member list cannot be read to the end.
	base := srv.search
	srv.search = func(r srvSearch) srvReply {
		if strings.Contains(r.filter, "(objectClass=group)") && strings.Contains(r.filter, "uSNChanged") && !strings.Contains(r.filter, "isDeleted") {
			return srvReply{code: 4}
		}
		return base(r)
	}
	next, err := s.ReadAccessDelta(context.Background(), connector.Scope{}, cur, nil, newRecorder().sink())
	if !errors.Is(err, connector.ErrIncomplete) || next != cur {
		t.Fatalf("an incomplete delta must keep the cursor so the next call covers the same range: next=%q err=%v", next, err)
	}
}
