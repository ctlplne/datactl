package ldap

import (
	"strings"
)

// index is what one read remembers about every principal: enough to turn a
// member DN, a login name or a primary group number into a principal ID, and
// nothing else. It is the only part of a read whose memory grows with the
// directory, measured at about 800 bytes per principal for the whole read at 250,000 principals (index, one page, the largest group entry); max_principals bounds it.
type index struct {
	byDN       map[string]int32
	ids        []string
	role       []byte
	excluded   []bool
	emitted    []bool // the principal fact was sent in the principals pass
	pgid       []uint32
	dom        []uint16 // index into doms, the domain SID of an AD user
	doms       []string
	domIdx     map[string]uint16
	groupBySID map[string]int32
	groupByGID map[uint32][]int32
	byLogin    map[string]int32 // -1 marks a login name used by more than one principal
	dnOf       []string         // original DN, kept for groups only (their range follow-ups need it)
}

func newIndex() *index {
	return &index{byDN: map[string]int32{}, domIdx: map[string]uint16{}, groupBySID: map[string]int32{}, groupByGID: map[uint32][]int32{}, byLogin: map[string]int32{}}
}

func (ix *index) len() int { return len(ix.ids) }

// add registers an entry and returns its index, or -1 with false when the DN
// is already known.
func (ix *index) add(dn, id string, role byte, excluded bool) (int32, bool) {
	key := normDN(dn)
	if i, ok := ix.byDN[key]; ok {
		return i, false
	}
	i := int32(len(ix.ids))
	ix.byDN[key] = i
	ix.ids = append(ix.ids, id)
	ix.role = append(ix.role, role)
	ix.excluded = append(ix.excluded, excluded)
	ix.emitted = append(ix.emitted, false)
	ix.pgid = append(ix.pgid, 0)
	ix.dom = append(ix.dom, 0)
	ix.dnOf = append(ix.dnOf, "")
	return i, true
}

func (ix *index) lookupDN(dn string) (int32, bool) {
	i, ok := ix.byDN[normDN(dn)]
	return i, ok
}

func (ix *index) setDomain(i int32, sid string) {
	dom, _, ok := sidParts(sid)
	if !ok {
		return
	}
	d, found := ix.domIdx[dom]
	if !found {
		d = uint16(len(ix.doms))
		if len(ix.doms) >= 65535 {
			return
		}
		ix.doms = append(ix.doms, dom)
		ix.domIdx[dom] = d
	}
	ix.dom[i] = d
}

func (ix *index) addLogin(login string, i int32) {
	if login == "" {
		return
	}
	k := strings.ToLower(login)
	if prev, ok := ix.byLogin[k]; ok && prev != i {
		ix.byLogin[k] = -1
		return
	}
	ix.byLogin[k] = i
}
