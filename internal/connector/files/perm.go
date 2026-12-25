package files

import "slices"

// tri is a three-valued answer. Unknown is never treated as allowed.
type tri uint8

const (
	no tri = iota
	yes
	unknown
)

func (t tri) and(o tri) tri {
	switch {
	case t == no || o == no:
		return no
	case t == unknown || o == unknown:
		return unknown
	}
	return yes
}

func fromBool(b bool) tri {
	if b {
		return yes
	}
	return no
}

// ident is an identity whose access is evaluated. uid is -1 for an identity
// that is no particular user: a group, or "everyone else".
type ident struct {
	uid         int64
	gids        []uint32
	groupsKnown bool
}

func (id ident) inGroup(gid uint32) tri {
	if slices.Contains(id.gids, gid) {
		return yes
	}
	if id.groupsKnown {
		return no
	}
	return unknown
}

// permNode is what the permission model needs of a file or directory.
type permNode struct {
	st  statInfo
	acl *aclInfo
}

// rights reports whether the identity may read, write and execute (or list,
// add entries and search, for a directory) according to the mode bits and the
// ACL. The kernel's own order is followed: macOS ACL entries first, POSIX ACL
// classes, then plain mode bits. The owner of a file is not helped by group or
// other bits.
func (n permNode) rights(id ident) [3]tri {
	var out [3]tri
	bits := [3]uint32{4, 2, 1}
	if n.acl != nil && n.acl.undecoded() && (id.uid < 0 || uint32(id.uid) != n.st.uid) {
		return [3]tri{unknown, unknown, unknown} // an ACL that is not decoded can allow or deny
	}
	if n.acl != nil && n.acl.flavor == "posix" {
		return n.posixRights(id)
	}
	for i, b := range bits {
		if n.acl != nil && n.acl.flavor == "macos" {
			if t, decided := n.macACL(id, b); decided {
				out[i] = t
				continue
			}
		}
		out[i] = n.modeRight(id, b)
	}
	return out
}

func (n permNode) modeRight(id ident, bit uint32) tri {
	perm := n.st.perm()
	owner, group, other := (perm>>6)&bit != 0, (perm>>3)&bit != 0, perm&bit != 0
	if id.uid >= 0 && uint32(id.uid) == n.st.uid {
		return fromBool(owner)
	}
	switch id.inGroup(n.st.gid) {
	case yes:
		return fromBool(group)
	case unknown:
		if group == other {
			return fromBool(other)
		}
		return unknown
	}
	return fromBool(other)
}

// macACL evaluates entries in order for one right. The first entry that
// names the identity and mentions the right decides.
func (n permNode) macACL(id ident, bit uint32) (t tri, decided bool) {
	for _, a := range n.acl.entries {
		if a.rights&bit == 0 {
			continue
		}
		var m tri
		switch a.kind {
		case "everyone":
			m = yes
		case "user":
			m = fromBool(id.uid >= 0 && uint32(id.uid) == a.id)
		case "group":
			m = id.inGroup(a.id)
		default:
			m = unknown // a directory-service identity cannot be resolved here
		}
		switch m {
		case yes:
			return fromBool(!a.deny), true
		case unknown:
			return unknown, true
		}
	}
	return no, false
}

func (n permNode) posixRights(id ident) [3]tri {
	var owner, ownerGroup, other, mask uint32 = 0, 0, 0, 7
	var users, groups []ace
	for _, a := range n.acl.entries {
		switch a.kind {
		case "owner":
			owner = a.rights
		case "owner_group":
			ownerGroup = a.rights
		case "other":
			other = a.rights
		case "mask":
			mask = a.rights
		case "user":
			users = append(users, a)
		case "group":
			groups = append(groups, a)
		}
	}
	var out [3]tri
	for i, bit := range [3]uint32{4, 2, 1} {
		out[i] = n.posixRight(id, bit, owner, ownerGroup, other, mask, users, groups)
	}
	return out
}

func (n permNode) posixRight(id ident, bit, owner, ownerGroup, other, mask uint32, users, groups []ace) tri {
	if id.uid >= 0 && uint32(id.uid) == n.st.uid {
		return fromBool(owner&bit != 0)
	}
	for _, u := range users {
		if id.uid >= 0 && uint32(id.uid) == u.id {
			return fromBool(u.rights&mask&bit != 0)
		}
	}
	type cand struct {
		m      tri
		rights uint32
	}
	cands := []cand{{id.inGroup(n.st.gid), ownerGroup}}
	for _, g := range groups {
		cands = append(cands, cand{id.inGroup(g.id), g.rights})
	}
	granted, deniedByMatch, maybe := false, false, false
	for _, c := range cands {
		switch c.m {
		case yes:
			if c.rights&mask&bit != 0 {
				granted = true
			} else {
				deniedByMatch = true
			}
		case unknown:
			maybe = true
		}
	}
	switch {
	case granted:
		return yes
	case maybe:
		// Membership is unknown: the answer is certain only if both
		// possibilities agree. If a group entry might grant, or other does.
		possible := false
		for _, c := range cands {
			if c.m == unknown && c.rights&mask&bit != 0 {
				possible = true
			}
		}
		if !possible && other&bit == 0 && !deniedByMatch {
			return no
		}
		return unknown
	case deniedByMatch:
		return no
	}
	return fromBool(other&bit != 0)
}

// traverse is whether the identity may search every directory of the chain.
func traverse(chain []permNode, id ident) (t tri, blockedAt int) {
	t = yes
	for i, d := range chain {
		x := d.rights(id)[2]
		if x == no {
			return no, i
		}
		if x == unknown {
			t = unknown
			if blockedAt == 0 {
				blockedAt = i
			}
		}
	}
	return t, blockedAt
}

// effective computes the normalised actions of an identity on one object.
// parent is the directory that holds it. Actions that are certain are in
// allowed; those that depend on unknown membership or undecoded ACLs are in
// uncertain.
func effective(n permNode, parent *permNode, id ident) (allowed, uncertain []string) {
	r := n.rights(id)
	add := func(t tri, action string) {
		switch t {
		case yes:
			allowed = append(allowed, action)
		case unknown:
			uncertain = append(uncertain, action)
		}
	}
	if n.st.isDir() {
		add(r[0], "list")
		add(r[1].and(r[2]), "write")
	} else {
		add(r[0], "read")
		add(r[1], "write")
	}
	if parent != nil {
		pr := parent.rights(id)
		del := pr[1].and(pr[2])
		if parent.st.mode&sISVTX != 0 && del != no {
			// A sticky directory lets only the file's or the directory's owner delete.
			if id.uid < 0 || (uint32(id.uid) != n.st.uid && uint32(id.uid) != parent.st.uid) {
				del = no
			}
		}
		add(del, "delete")
	}
	if id.uid >= 0 && uint32(id.uid) == n.st.uid {
		allowed = append(allowed, "admin")
	}
	slices.Sort(allowed)
	slices.Sort(uncertain)
	return allowed, uncertain
}
