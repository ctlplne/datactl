package ldap

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ctlplne/datactl/internal/connector"
)

// DeltaSink receives the result of an incremental read.
type DeltaSink struct {
	// Fact receives principals and memberships, principals first.
	Fact func(connector.AccessFact) error
	// Removed receives the ID of a principal that no longer exists. Its
	// memberships, as member and as group, end with it.
	Removed func(id string) error
	// GroupSnapshot is called before the memberships of a changed group. They
	// are its complete set of direct members, so the consumer replaces every
	// direct edge of that group, except edges with primary_group=true, which
	// belong to the user and are replaced when the user is emitted.
	GroupSnapshot func(groupID string) error
}

// tombstoneSafeAge is how old a cursor may be before deletions are no longer
// trusted to be visible as tombstones. Active Directory keeps them 180 days
// by default and can be configured shorter; 60 days is a conservative bound.
const tombstoneSafeAge = 60 * 24 * time.Hour

// timeOverlap is subtracted from the time cursor so that a change committed
// just before the cursor on a replica that was a little behind is still read.
const timeOverlap = 60 * time.Second

// clockAllowance is used as the server's time when it cannot be learnt from
// the server: the local clock minus this allowance.
const clockAllowance = 10 * time.Minute

type deltaCursor struct {
	V          int               `json:"v"`
	Mode       string            `json:"mode"` // usn or time
	Bases      []string          `json:"bases"`
	Filters    string            `json:"filters"`
	At         time.Time         `json:"at"`
	Invocation string            `json:"invocation,omitempty"` // Active Directory: invocationId of the answering domain controller
	USN        uint64            `json:"usn,omitempty"`        // highestCommittedUSN when the read started
	TS         string            `json:"ts,omitempty"`         // generalized time the next read starts from
	CSN        map[string]string `json:"csn,omitempty"`        // contextCSN by replica ID
}

func (s *session) cursorScope() ([]string, string) {
	b := make([]string, len(s.st.bases))
	for i, x := range s.st.bases {
		b[i] = normDN(x)
	}
	return b, s.st.userFilter + "|" + s.st.groupFilter + "|" + s.st.idAttr
}

func expired(format string, a ...any) error {
	return fmt.Errorf("%w: %s", connector.ErrCursorExpired, fmt.Sprintf(format, a...))
}

// capture reads the state a later incremental read starts from. It is taken
// before any entry is read, so a change made while this read runs is read
// again next time.
func (s *session) capture(ctx context.Context, root *rootDSE) (*deltaCursor, error) {
	b, f := s.cursorScope()
	c := &deltaCursor{V: 1, Bases: b, Filters: f, At: s.now()}
	if root.isAD() {
		usn, err := strconv.ParseUint(root.first("highestCommittedUSN"), 10, 64)
		if err != nil {
			return nil, newErr(KindMalformed, "search", s.server.String(), 0, "the root DSE has no usable highestCommittedUSN", nil)
		}
		inv, err := s.invocationID(ctx, root)
		if err != nil {
			return nil, err
		}
		c.Mode, c.USN, c.Invocation = "usn", usn, inv
		return c, nil
	}
	c.Mode = "time"
	c.CSN = s.contextCSNs(ctx, root)
	t := s.serverTime(ctx, root, c.CSN)
	c.TS = formatGeneralized(t.Add(-timeOverlap))
	return c, nil
}

// invocationID returns the invocationId of the domain controller that answers.
// It changes when a different controller answers and when one is restored from
// a backup, which are the two cases in which a USN cursor means nothing.
func (s *session) invocationID(ctx context.Context, root *rootDSE) (string, error) {
	dn := root.first("dsServiceName")
	if dn == "" {
		return "", newErr(KindMalformed, "search", s.server.String(), 0, "the root DSE has no dsServiceName", nil)
	}
	var out string
	err := s.retrying(ctx, func() error {
		_, err := s.search(ctx, searchReq{base: dn, scope: goldap.ScopeBaseObject, filter: "(objectClass=*)", attrs: []string{"invocationId"}}, func(e *goldap.Entry) error {
			if b := newView(e).raw("invocationId"); len(b) == 16 {
				out, _ = guidString(b)
			}
			return nil
		})
		return err
	})
	if err != nil {
		return "", err
	}
	if out == "" {
		return "", newErr(KindInsufficientAccess, "search", s.server.String(), 0, "invocationId of the domain controller is not readable, so an incremental read cannot be trusted across controllers", nil)
	}
	return out, nil
}

// contextCSNs reads the replication state of the naming contexts of an
// OpenLDAP server: one contextCSN value per replica ID.
func (s *session) contextCSNs(ctx context.Context, root *rootDSE) map[string]string {
	out := map[string]string{}
	for _, nc := range root.all("namingContexts") {
		inUse := false
		for _, b := range s.st.bases {
			inUse = inUse || dnUnder(b, nc)
		}
		if !inUse {
			continue
		}
		_ = s.retrying(ctx, func() error {
			_, err := s.search(ctx, searchReq{base: nc, scope: goldap.ScopeBaseObject, filter: "(objectClass=*)", attrs: []string{"contextCSN"}}, func(e *goldap.Entry) error {
				for _, c := range newView(e).strs("contextCSN") {
					if sid, ok := csnReplica(c); ok && c > out[sid] {
						out[sid] = c
					}
				}
				return nil
			})
			return err
		})
	}
	return out
}

// csnReplica returns the replica ID of an entryCSN or contextCSN such as
// 20260102150405.123456Z#000000#001#000000.
func csnReplica(csn string) (string, bool) {
	// A CSN ends up inside a filter, so it must be exactly this shape.
	if !csnShape.MatchString(csn) {
		return "", false
	}
	parts := strings.Split(csn, "#")
	if _, ok := generalizedTime(parts[0]); !ok {
		return "", false
	}
	return parts[2], true
}

var csnShape = regexp.MustCompile(`^[0-9]{14}\.[0-9]{6}Z#[0-9a-f]{6}#[0-9a-f]{3}#[0-9a-f]{6}$`)

// serverTime is the best available idea of the server's current time: its own
// statement, the newest replication timestamp, or the local clock minus an
// allowance for skew.
func (s *session) serverTime(ctx context.Context, root *rootDSE, csn map[string]string) time.Time {
	if t, ok := generalizedTime(root.first("currentTime")); ok {
		return t
	}
	var best time.Time
	for _, c := range csn {
		if t, ok := generalizedTime(strings.SplitN(c, "#", 2)[0]); ok && t.After(best) {
			best = t
		}
	}
	if !best.IsZero() {
		return best
	}
	var mon time.Time
	_ = s.retrying(ctx, func() error {
		_, err := s.search(ctx, searchReq{base: "cn=monitor", scope: goldap.ScopeBaseObject, filter: "(objectClass=*)", attrs: []string{"currentTime"}}, func(e *goldap.Entry) error {
			if t, ok := generalizedTime(newView(e).str("currentTime")); ok {
				mon = t
			}
			return nil
		})
		return err
	})
	if !mon.IsZero() {
		return mon
	}
	return s.now().Add(-clockAllowance)
}

func encodeCursor(c *deltaCursor) string {
	b, _ := json.Marshal(c)
	return string(b)
}

func decodeCursor(s string) (*deltaCursor, error) {
	if s == "" {
		return nil, nil
	}
	var c deltaCursor
	dec := json.NewDecoder(strings.NewReader(s))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil || c.V != 1 || (c.Mode != "usn" && c.Mode != "time") {
		return nil, expired("the cursor is not one this connector wrote")
	}
	if c.Mode == "time" {
		if _, ok := generalizedTime(c.TS); !ok {
			return nil, expired("the cursor has no valid time")
		}
		for k, v := range c.CSN {
			if r, ok := csnReplica(v); !ok || r != k {
				return nil, expired("the cursor has an invalid replication state")
			}
		}
	}
	if c.Mode == "usn" {
		if c.Invocation == "" {
			return nil, expired("the cursor names no domain controller")
		}
		if _, err := guidBytes(c.Invocation); err != nil {
			return nil, expired("the cursor names no valid domain controller")
		}
	}
	return &c, nil
}

// ReadAccessDelta reads what changed since cursor and returns the cursor for
// the next call. An empty cursor reads everything and returns the first
// cursor. known lists the IDs of the principals the consumer holds, leaving out
// those of kind external (unresolved references are not entries of the
// directory); it is used to
// find deletions when the server's deleted-objects container is not readable
// (always, outside Active Directory).
//
// It returns an error wrapping connector.ErrCursorExpired when the cursor
// cannot be trusted: a different domain controller answered (its USNs and
// invocation ID differ), the answering OpenLDAP replica is behind the cursor,
// the bases or filters changed, or the cursor is older than deletions can be
// seen. The caller then reads everything again.
//
// A read that ends with connector.ErrIncomplete returns the cursor it was
// given, so that the next call covers the same range again.
func (s *session) ReadAccessDelta(ctx context.Context, scope connector.Scope, cursor string, known iter.Seq[string], sink DeltaSink) (string, error) {
	prev, err := decodeCursor(cursor)
	if err != nil {
		return "", err
	}
	root, err := s.rootDSE(ctx)
	if err != nil {
		return "", err
	}
	next, err := s.capture(ctx, root)
	if err != nil {
		return "", err
	}
	if prev == nil {
		if err := s.ReadAccess(ctx, scope, sink.Fact); err != nil {
			return "", err
		}
		return encodeCursor(next), nil
	}
	if err := s.validateCursor(prev, next); err != nil {
		return "", err
	}
	s.incomplete, s.incompleteN, s.incompleteGroups = nil, 0, 0

	ix, err := s.indexPass(ctx, scope)
	if err != nil {
		return "", err
	}
	now := s.now()
	attrs := s.principalAttrs()
	resolve := func(dn string) string {
		if i, ok := ix.lookupDN(dn); ok {
			return ix.ids[i]
		}
		return ""
	}
	changed := map[int32]struct{}{}
	groups := map[string]struct{}{}
	for _, base := range s.st.bases {
		for _, q := range s.queries() {
			filter := "(&" + q.filter + s.changedFilter(prev) + ")"
			err := s.runPass(ctx, "reading changed principals under "+base, searchReq{base: base, scope: goldap.ScopeWholeSubtree, filter: filter, attrs: attrs, page: s.pageSize}, func(e *goldap.Entry) error {
				i, ok := ix.lookupDN(e.DN)
				if ok && ix.excluded[i] {
					return nil
				}
				if !ok && !inScope(scope, e.DN) {
					return nil
				}
				if q.role == roleGroup {
					groups[normDN(e.DN)] = struct{}{}
					return nil // emitted by the group pass, with its members
				}
				if ok {
					changed[i] = struct{}{}
				}
				p := s.principalOf(newView(e), q.role, base, now, resolve)
				return sink.Fact(connector.AccessFact{Principal: &p})
			})
			if err != nil {
				return "", err
			}
		}
	}
	if len(groups) > 0 {
		if err := s.groupPass(ctx, ix, scope, sink.Fact, &groupOpts{only: groups, onGroup: sink.GroupSnapshot}); err != nil {
			return "", err
		}
	}
	if err := s.primaryGroupEdges(ix, sink.Fact, changed); err != nil {
		return "", err
	}
	if err := s.deletions(ctx, root, ix, prev, known, sink); err != nil {
		return "", err
	}
	if s.incompleteN > 0 {
		return cursor, &IncompleteError{Reasons: s.incomplete, Groups: s.incompleteGroups}
	}
	return encodeCursor(next), nil
}

func (s *session) validateCursor(prev, cur *deltaCursor) error {
	if prev.Mode != cur.Mode {
		return expired("the server is a different kind of directory than when the cursor was written")
	}
	if !slices.Equal(prev.Bases, cur.Bases) || prev.Filters != cur.Filters {
		return expired("the search bases or filters changed")
	}
	if prev.At.After(cur.At.Add(time.Minute)) {
		return expired("the cursor is from the future; the clock or the source changed")
	}
	switch prev.Mode {
	case "usn":
		if prev.Invocation != cur.Invocation {
			return expired("a different domain controller answered (invocation ID differs): update sequence numbers are local to each controller")
		}
		if prev.USN > cur.USN {
			return expired("the domain controller's highest USN is lower than the cursor: it was restored from a backup")
		}
	case "time":
		for sid, c := range prev.CSN {
			have, ok := cur.CSN[sid]
			if len(cur.CSN) > 0 && (!ok || have < c) {
				return expired("the answering replica has not yet received the changes of replica %s up to the cursor", sid)
			}
		}
	}
	return nil
}

// changedFilter is the condition that selects entries changed since the cursor.
func (s *session) changedFilter(prev *deltaCursor) string {
	if prev.Mode == "usn" {
		return "(uSNChanged>=" + strconv.FormatUint(prev.USN, 10) + ")"
	}
	if len(prev.CSN) > 0 {
		var lowest string
		for _, c := range prev.CSN {
			if lowest == "" || c < lowest {
				lowest = c
			}
		}
		return "(entryCSN>=" + goldap.EscapeFilter(lowest) + ")"
	}
	return "(modifyTimestamp>=" + goldap.EscapeFilter(prev.TS) + ")"
}

// deletions finds principals that no longer exist.
func (s *session) deletions(ctx context.Context, root *rootDSE, ix *index, prev *deltaCursor, known iter.Seq[string], sink DeltaSink) error {
	if prev.Mode == "usn" && s.now().Sub(prev.At) < tombstoneSafeAge {
		ok, err := s.tombstones(ctx, root, prev, sink)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	if known == nil {
		return expired("deletions cannot be seen (no readable deleted-objects container) and no list of known principals was given for a full comparison")
	}
	current := make(map[string]struct{}, ix.len())
	for _, id := range ix.ids {
		current[id] = struct{}{}
	}
	// A truncated index would make everything look deleted.
	if s.incompleteN > 0 {
		return nil
	}
	for id := range known {
		if _, ok := current[id]; !ok {
			if err := sink.Removed(id); err != nil {
				return err
			}
		}
	}
	return nil
}

// tombstones reads deleted principals from the Deleted Objects container of
// each naming context. It reports false when the container is not readable.
func (s *session) tombstones(ctx context.Context, root *rootDSE, prev *deltaCursor, sink DeltaSink) (bool, error) {
	seen := map[string]bool{}
	var ncs []string
	for _, b := range s.st.bases {
		for _, nc := range append(root.all("namingContexts"), root.first("defaultNamingContext")) {
			if nc != "" && dnUnder(b, nc) && !seen[normDN(nc)] {
				seen[normDN(nc)] = true
				ncs = append(ncs, nc)
			}
		}
	}
	if len(ncs) == 0 {
		return false, nil
	}
	ctl := goldap.NewControlString(oidShowDel, true, "")
	filter := "(&(isDeleted=TRUE)(|(objectClass=user)(objectClass=group)(objectClass=foreignSecurityPrincipal))(uSNChanged>=" + strconv.FormatUint(prev.USN, 10) + "))"
	for _, nc := range ncs {
		base := "CN=Deleted Objects," + nc
		var ids []string
		err := s.retrying(ctx, func() error {
			ids = ids[:0]
			_, err := s.search(ctx, searchReq{base: base, scope: goldap.ScopeSingleLevel, filter: filter, attrs: []string{"objectGUID", "objectSid"}, controls: []goldap.Control{ctl}, page: s.pageSize}, func(e *goldap.Entry) error {
				if b := newView(e).raw("objectGUID"); len(b) == 16 {
					g, _ := guidString(b)
					ids = append(ids, "guid:"+g)
				}
				return nil
			})
			return err
		})
		switch KindOf(err) {
		case "":
		case KindNoSuchObject, KindInsufficientAccess, KindUnwilling, KindProtocol:
			return false, nil
		case KindSizeLimit, KindAdminLimit:
			s.markIncomplete("the deleted objects of " + nc + " were cut off at a server limit")
		default:
			return false, err
		}
		for _, id := range ids {
			if err := sink.Removed(id); err != nil {
				return false, err
			}
		}
	}
	return true, nil
}
