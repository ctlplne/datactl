package ldap

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ctlplne/datactl/internal/connector"
)

func (s *session) now() time.Time {
	if s.hooks.now != nil {
		return s.hooks.now()
	}
	return time.Now().UTC()
}

// Membership source labels, shared across edges so a group of 100,000 members
// does not allocate 100,000 maps.
var (
	srcMember        = map[string]string{"source": "member"}
	srcUniqueMember  = map[string]string{"source": "uniqueMember"}
	srcMemberUID     = map[string]string{"source": "memberUid"}
	srcPrimaryGroup  = map[string]string{"source": "primaryGroupID", "primary_group": "true"}
	srcPosixGID      = map[string]string{"source": "gidNumber", "primary_group": "true"}
	srcMemberCustom  = map[string]string{"source": "custom"}
	uniqueMemberTail = regexp.MustCompile(`#'[01]*'B$`)
)

// maxRangeSteps bounds the follow-up requests for one group: 5,000 requests of
// 1,500 values is 7.5 million members.
const maxRangeSteps = 5000

// maxEmptyProbes bounds the checks that tell an empty group from one whose
// member list the account may not read.
const maxEmptyProbes = 20000

func (s *session) markIncomplete(reason string) {
	if slices.Contains(s.incomplete, reason) {
		return // the same gap is met by several passes
	}
	if len(s.incomplete) < 50 {
		s.incomplete = append(s.incomplete, reason)
	}
	s.incompleteN++
}

// ReadAccess emits every principal, then every membership, so that a consumer
// that stores facts in batches never meets a membership before the principals
// it names.
//
// Principals: users, computers, service accounts, groups and (Active
// Directory) foreign security principals, each with a stable provider ID.
//
// Memberships are the direct edges as the server stores them: member,
// uniqueMember, memberUid, and the primary group. Nesting is not flattened.
// A member that is not in the directory read (another domain, outside the
// search bases, deleted) is emitted as a principal of kind "external" with
// attribute resolution=unresolved, and the edge to it is kept.
//
// A group whose members could not all be read carries members_complete=false
// with members_incomplete_reason, and is reported as a gap: what was known of
// its members stays and everything else is read as usual. Only a search that
// the server cut short makes the whole read connector.ErrIncomplete, and then
// the caller must not end any fact it did not see again.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	s.incomplete, s.incompleteN = nil, 0
	if _, err := s.rootDSE(ctx); err != nil {
		return err
	}
	ix, err := s.indexPass(ctx, scope)
	if err != nil {
		return err
	}
	if err := s.principalPass(ctx, ix, scope, emit); err != nil {
		return err
	}
	if err := s.groupPass(ctx, ix, scope, emit, nil); err != nil {
		return err
	}
	if err := s.primaryGroupEdges(ix, emit, nil); err != nil {
		return err
	}
	if s.incompleteN > 0 {
		return &IncompleteError{Reasons: s.incomplete, Groups: s.incompleteGroups}
	}
	return nil
}

// queries lists the searches that make up the principals of one base.
func (s *session) queries() []struct {
	role   byte
	filter string
} {
	q := []struct {
		role   byte
		filter string
	}{{roleUser, s.st.userFilter}, {roleGroup, s.st.groupFilter}}
	for _, f := range s.st.preset.extraFilters {
		q = append(q, struct {
			role   byte
			filter string
		}{roleForeign, f})
	}
	return q
}

func inScope(scope connector.Scope, dn string) bool {
	if len(scope.Include) == 0 && len(scope.Exclude) == 0 {
		return true
	}
	ok, _ := scope.Match(dnPath(dn))
	return ok
}

// runPass runs one search with retries. A size or administrative limit is not
// fatal for the whole read: the entries delivered are kept and the gap is
// recorded.
func (s *session) runPass(ctx context.Context, what string, r searchReq, fn func(*goldap.Entry) error) error {
	err := s.retrying(ctx, func() error {
		st, err := s.search(ctx, r, fn)
		if err == nil && st.sizeLimit {
			return newErr(KindSizeLimit, "search", s.server.String(), goldap.LDAPResultSizeLimitExceeded, "", nil)
		}
		return err
	})
	switch KindOf(err) {
	case KindSizeLimit, KindAdminLimit:
		s.markIncomplete(what + ": the server stopped the result at a limit (" + string(KindOf(err)) + ")")
		return nil
	}
	return err
}

// indexPass reads the identifier of every principal under the bases.
func (s *session) indexPass(ctx context.Context, scope connector.Scope) (*index, error) {
	ix := newIndex()
	attrs := appendUnique([]string{"objectClass", "entryUUID", "nsUniqueId", "objectGUID", "objectSid", "primaryGroupID", "gidNumber", "sAMAccountName", "uid"}, s.st.idAttr)
	attrs = appendUnique(attrs, s.st.loginAttr)
	for _, base := range s.st.bases {
		for _, q := range s.queries() {
			err := s.runPass(ctx, "listing principals under "+base, searchReq{base: base, scope: goldap.ScopeWholeSubtree, filter: q.filter, attrs: attrs, page: s.pageSize}, func(e *goldap.Entry) error {
				if ix.len() >= s.st.maxPrinc {
					return errPrincipalLimit
				}
				v := newView(e)
				id, _ := s.idOf(v)
				i, fresh := ix.add(e.DN, id, q.role, !inScope(scope, e.DN))
				if !fresh {
					return nil
				}
				if sid := v.sidOf(); sid != "" {
					ix.setDomain(i, sid)
					if q.role == roleGroup || q.role == roleForeign {
						ix.groupBySID[sid] = i
					}
				}
				switch q.role {
				case roleUser:
					if n, ok := parseUint(v.str("primaryGroupID")); ok && n < 1<<32 {
						ix.pgid[i] = uint32(n)
					} else if n, ok := parseUint(v.str("gidNumber")); ok && n < 1<<32 && !s.st.preset.ad {
						ix.pgid[i] = uint32(n)
					}
					ix.addLogin(v.str(s.st.loginAttr), i)
				case roleGroup:
					ix.dnOf[i] = e.DN
					if n, ok := parseUint(v.str("gidNumber")); ok && n < 1<<32 && !s.st.preset.ad {
						ix.groupByGID[uint32(n)] = append(ix.groupByGID[uint32(n)], i)
					}
				}
				return nil
			})
			if errors.Is(err, errPrincipalLimit) {
				s.markIncomplete(fmt.Sprintf("the directory has more than max_principals (%d) principals; raise the setting", s.st.maxPrinc))
				return ix, nil
			}
			if err != nil {
				return nil, err
			}
		}
	}
	return ix, nil
}

var errPrincipalLimit = fmt.Errorf("principal limit reached")

// principalPass emits the principal facts.
func (s *session) principalPass(ctx context.Context, ix *index, scope connector.Scope, emit func(connector.AccessFact) error) error {
	now := s.now()
	attrs := s.principalAttrs()
	resolve := func(dn string) string {
		if i, ok := ix.lookupDN(dn); ok {
			return ix.ids[i]
		}
		return ""
	}
	for _, base := range s.st.bases {
		for _, q := range s.queries() {
			err := s.runPass(ctx, "reading principals under "+base, searchReq{base: base, scope: goldap.ScopeWholeSubtree, filter: q.filter, attrs: attrs, page: s.pageSize}, func(e *goldap.Entry) error {
				i, ok := ix.lookupDN(e.DN)
				if ok && (ix.excluded[i] || ix.emitted[i]) {
					return nil
				}
				if !ok && !inScope(scope, e.DN) {
					return nil
				}
				if ok {
					ix.emitted[i] = true
				}
				p := s.principalOf(newView(e), q.role, base, now, resolve)
				return emit(connector.AccessFact{Principal: &p})
			})
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// memberAttrOf returns the membership source of an attribute name and, for a
// ranged name, its range.
func (s *session) memberAttrOf(name string) (base string, rng rangeAttr, ranged, ok bool) {
	base = name
	if r, isR := parseRangeAttr(name); isR {
		base, rng, ranged = r.base, r, true
	} else if i := strings.IndexByte(name, ';'); i >= 0 {
		base = name[:i]
	}
	for _, m := range s.st.memberAttrs {
		if strings.EqualFold(m, base) {
			return m, rng, ranged, true
		}
	}
	return "", rng, false, false
}

func memberSource(attr string) map[string]string {
	switch strings.ToLower(attr) {
	case "member":
		return srcMember
	case "uniquemember":
		return srcUniqueMember
	case "memberuid":
		return srcMemberUID
	}
	return srcMemberCustom
}

// groupState tracks what one group's member read found.
type groupState struct {
	gi         int32
	id         string
	dn         string
	seen       map[int32]struct{}
	count      int
	incomplete []string
}

// groupOpts narrows a group pass for an incremental read.
type groupOpts struct {
	only    map[string]struct{} // normalised DNs of the groups to read
	onGroup func(id string) error
}

// groupPass emits every group principal again with its completeness and then
// its memberships. With options, only the named groups are read, which is how
// an incremental read re-reads changed groups.
func (s *session) groupPass(ctx context.Context, ix *index, scope connector.Scope, emit func(connector.AccessFact) error, o *groupOpts) error {
	var only map[string]struct{}
	var onGroup func(id string) error
	if o != nil {
		only, onGroup = o.only, o.onGroup
	}
	now := s.now()
	attrs := append(s.principalAttrs(), s.st.memberAttrs...)
	resolve := func(dn string) string {
		if i, ok := ix.lookupDN(dn); ok {
			return ix.ids[i]
		}
		return ""
	}
	unresolved := map[string]struct{}{}
	probes := 0
	for _, base := range s.st.bases {
		err := s.runPass(ctx, "reading groups under "+base, searchReq{base: base, scope: goldap.ScopeWholeSubtree, filter: s.st.groupFilter, attrs: attrs, page: s.pageSize}, func(e *goldap.Entry) error {
			gi, ok := ix.lookupDN(e.DN)
			if ok && ix.excluded[gi] {
				return nil
			}
			if !ok && !inScope(scope, e.DN) {
				return nil
			}
			if only != nil {
				if _, want := only[normDN(e.DN)]; !want {
					return nil
				}
			}
			v := newView(e)
			p := s.principalOf(v, roleGroup, base, now, resolve)
			gs := &groupState{gi: gi, id: p.Ref.ID, dn: e.DN, seen: map[int32]struct{}{}}
			if !ok {
				// A group created after the index was read: its principal must
				// reach the consumer before any edge that names it.
				gs.gi = -1
				if err := emit(connector.AccessFact{Principal: &p}); err != nil {
					return err
				}
			}
			if onGroup != nil {
				if err := onGroup(p.Ref.ID); err != nil {
					return err
				}
			}
			// Edges stream out as they are read, so memory does not grow with
			// the group. The group principal was sent in the principals pass
			// with members_complete=unknown; it is sent again after its
			// edges, once completeness is known.
			err := s.readGroupMembers(ctx, ix, v, gs, unresolved, func(m connector.Membership, x *connector.Principal) error {
				if x != nil {
					if err := emit(connector.AccessFact{Principal: x}); err != nil {
						return err
					}
				}
				return emit(connector.AccessFact{Membership: &m})
			})
			if err != nil {
				return err
			}
			if gs.count == 0 && len(gs.incomplete) == 0 && s.root != nil && s.root.isAD() && !v.has("member") && !hasRangeAttr(v, "member") {
				if probes < maxEmptyProbes {
					probes++
					if hidden, perr := s.membersHidden(ctx, e.DN); perr != nil {
						gs.incomplete = append(gs.incomplete, "the group shows no members and the check for hidden members failed")
					} else if hidden {
						gs.incomplete = append(gs.incomplete, "the group has members that this account may not read")
					}
				} else {
					gs.incomplete = append(gs.incomplete, "the group shows no members and was not checked for hidden members (probe limit)")
				}
			}
			if len(p.Attributes) > 0 {
				if len(gs.incomplete) > 0 {
					p.Attributes["members_complete"] = "false"
					p.Attributes["members_incomplete_reason"] = clip(strings.Join(gs.incomplete, "; "), 500)
					if o != nil {
						// An incremental read keeps its place until it can tell.
						s.markIncomplete("group " + clip(p.Name, 100) + ": " + gs.incomplete[0])
						s.incompleteGroups++
					}
				} else {
					p.Attributes["members_complete"] = "true"
				}
				p.Attributes["members_read"] = strconv.Itoa(gs.count)
			}
			if err := emit(connector.AccessFact{Principal: &p}); err != nil {
				return err
			}
			// The members of this group are not all known. What was known stays;
			// the rest of the directory was read.
			if o == nil && len(gs.incomplete) > 0 {
				return emit(connector.AccessFact{Gap: &connector.Gap{Group: p.Ref.ID, Reason: clip(gs.incomplete[0], 200)}})
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func hasRangeAttr(v *view, base string) bool {
	for k := range v.by {
		if r, ok := parseRangeAttr(k); ok && strings.EqualFold(r.base, base) {
			return true
		}
	}
	return false
}

// membersHidden asks whether any entry says it is a member of the group
// through the memberOf back-link, which an account that cannot read the
// group's member attribute can usually still read.
func (s *session) membersHidden(ctx context.Context, groupDN string) (bool, error) {
	filter := "(memberOf=" + goldap.EscapeFilter(groupDN) + ")"
	found := false
	for _, base := range s.st.bases {
		err := s.retrying(ctx, func() error {
			_, err := s.search(ctx, searchReq{base: base, scope: goldap.ScopeWholeSubtree, filter: filter, attrs: []string{"1.1"}, limit: 1}, func(*goldap.Entry) error {
				found = true
				return nil
			})
			return err
		})
		if err != nil {
			return false, err
		}
		if found {
			return true, nil
		}
	}
	return false, nil
}

// readGroupMembers turns the member attributes of one group entry, and the
// follow-up requests for ranged values, into membership edges.
func (s *session) readGroupMembers(ctx context.Context, ix *index, v *view, gs *groupState, unresolved map[string]struct{}, out func(connector.Membership, *connector.Principal) error) error {
	type pending struct {
		attr string
		next int
	}
	var more []pending
	handle := func(a *goldap.EntryAttribute, attr string) error {
		src := memberSource(attr)
		vals := a.Values
		if len(a.ByteValues) > len(vals) {
			vals = make([]string, len(a.ByteValues))
			for i, b := range a.ByteValues {
				vals[i] = string(b)
			}
		}
		for _, raw := range vals {
			if err := s.memberEdge(ix, gs, attr, src, raw, unresolved, out); err != nil {
				return err
			}
		}
		return nil
	}
	for _, a := range v.e.Attributes {
		attr, rng, ranged, ok := s.memberAttrOf(a.Name)
		if !ok {
			continue
		}
		if err := handle(a, attr); err != nil {
			return err
		}
		if ranged && rng.high >= 0 {
			more = append(more, pending{attr, rng.high + 1})
		}
	}
	if len(v.strs("memberURL")) > 0 && gs.count == 0 {
		gs.incomplete = append(gs.incomplete, "dynamic group (memberURL) that the server did not resolve into members")
	}
	for _, p := range more {
		next := p.next
		for step := 0; ; step++ {
			if step >= maxRangeSteps {
				gs.incomplete = append(gs.incomplete, fmt.Sprintf("member list stopped after %d range requests", maxRangeSteps))
				break
			}
			want := rangeRequest(p.attr, next)
			var got *goldap.EntryAttribute
			var gotRange rangeAttr
			err := s.retrying(ctx, func() error {
				got = nil
				_, err := s.search(ctx, searchReq{base: gs.dn, scope: goldap.ScopeBaseObject, filter: "(objectClass=*)", attrs: []string{want}}, func(e *goldap.Entry) error {
					for _, a := range e.Attributes {
						if base, r, ranged, ok := s.memberAttrOf(a.Name); ok && strings.EqualFold(base, p.attr) && ranged {
							got, gotRange = a, r
						}
					}
					return nil
				})
				return err
			})
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				gs.incomplete = append(gs.incomplete, fmt.Sprintf("member list interrupted after %d members (%s)", gs.count, KindOf(err)))
				break
			}
			if got == nil {
				gs.incomplete = append(gs.incomplete, fmt.Sprintf("member list ended early: the server returned no values from position %d", next))
				break
			}
			if gotRange.low != next {
				gs.incomplete = append(gs.incomplete, fmt.Sprintf("member list returned values from position %d, not %d", gotRange.low, next))
				break
			}
			if err := handle(got, p.attr); err != nil {
				return err
			}
			if gotRange.high < 0 {
				break
			}
			next = gotRange.high + 1
		}
	}
	return nil
}

// memberEdge resolves one member value and emits the edge.
func (s *session) memberEdge(ix *index, gs *groupState, attr string, src map[string]string, raw string, unresolved map[string]struct{}, out func(connector.Membership, *connector.Principal) error) error {
	// The raw value is used for lookups: repairing invalid UTF-8 first would
	// make a member whose DN holds such bytes impossible to find.
	if raw == "" {
		return nil
	}
	var mi int32
	var ext *connector.Principal
	switch strings.ToLower(attr) {
	case "memberuid":
		login := strings.ToLower(strings.TrimSpace(raw))
		if i, ok := ix.byLogin[login]; ok && i >= 0 {
			mi = i
		} else {
			id := "uid:" + idSafe(login)
			reason := "no principal has this login name under the search bases"
			if ok && i < 0 {
				reason = "more than one principal has this login name, so the member cannot be resolved"
			}
			if _, seen := unresolved[id]; !seen && len(unresolved) < 1_000_000 {
				unresolved[id] = struct{}{}
				shown, _ := validText(login)
				ext = &connector.Principal{Ref: connector.Ref{ID: id, Path: shown}, Kind: "external", Name: clip(shown, 300),
					Attributes: map[string]string{"resolution": "unresolved", "reason": reason, "identity_class": "external", "login": clip(shown, 300)}}
			}
			return s.emitEdge(gs, id, src, ext, out)
		}
	default:
		dn := uniqueMemberTail.ReplaceAllString(raw, "")
		if i, ok := ix.lookupDN(dn); ok {
			mi = i
		} else {
			id := dnID(dn)
			if _, seen := unresolved[id]; !seen && len(unresolved) < 1_000_000 {
				unresolved[id] = struct{}{}
				shown, _ := validText(dn)
				ext = &connector.Principal{Ref: connector.Ref{ID: id, Path: shown}, Kind: "external", Name: clip(rdnValue(shown), 300),
					Attributes: map[string]string{"resolution": "unresolved", "dn": clip(shown, 1000), "identity_class": "external",
						"reason": "not found under the search bases: another domain or forest, outside the bases, or deleted"}}
			}
			return s.emitEdge(gs, id, src, ext, out)
		}
	}
	if mi < 0 || ix.excluded[mi] {
		return nil
	}
	if _, dup := gs.seen[mi]; dup {
		return nil
	}
	gs.seen[mi] = struct{}{}
	return s.emitEdge(gs, ix.ids[mi], src, nil, out)
}

func (s *session) emitEdge(gs *groupState, member string, src map[string]string, ext *connector.Principal, out func(connector.Membership, *connector.Principal) error) error {
	gs.count++
	return out(connector.Membership{Member: member, Group: gs.id, Inherits: true, Attributes: src}, ext)
}

// primaryGroupEdges emits the primary group of every user: primaryGroupID
// in Active Directory, gidNumber in POSIX directories. The group is not in
// the member attribute of AD, so without this edge every user would appear to
// lack Domain Users.
func (s *session) primaryGroupEdges(ix *index, emit func(connector.AccessFact) error, only map[int32]struct{}) error {
	unresolved := map[string]struct{}{}
	for i := range ix.ids {
		if ix.role[i] != roleUser || ix.excluded[i] || ix.pgid[i] == 0 {
			continue
		}
		if only != nil {
			if _, ok := only[int32(i)]; !ok {
				continue
			}
		}
		if s.st.preset.ad {
			sid := ix.doms[ix.dom[i]] + "-" + strconv.FormatUint(uint64(ix.pgid[i]), 10)
			gi, ok := ix.groupBySID[sid]
			if !ok {
				id := "sid:" + sid
				if _, seen := unresolved[id]; !seen {
					unresolved[id] = struct{}{}
					if err := emit(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{ID: id, Path: sid}, Kind: "external", Name: sid,
						Attributes: map[string]string{"resolution": "unresolved", "sid": sid, "identity_class": "external", "reason": "the primary group is not under the search bases"}}}); err != nil {
						return err
					}
				}
				if err := emit(connector.AccessFact{Membership: &connector.Membership{Member: ix.ids[i], Group: id, Inherits: true, Attributes: srcPrimaryGroup}}); err != nil {
					return err
				}
				continue
			}
			if ix.excluded[gi] {
				continue
			}
			if err := emit(connector.AccessFact{Membership: &connector.Membership{Member: ix.ids[i], Group: ix.ids[gi], Inherits: true, Attributes: srcPrimaryGroup}}); err != nil {
				return err
			}
			continue
		}
		for _, gi := range ix.groupByGID[ix.pgid[i]] {
			if ix.excluded[gi] {
				continue
			}
			if err := emit(connector.AccessFact{Membership: &connector.Membership{Member: ix.ids[i], Group: ix.ids[gi], Inherits: true, Attributes: srcPosixGID}}); err != nil {
				return err
			}
		}
	}
	return nil
}
