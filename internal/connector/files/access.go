package files

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// accessState carries what ReadAccess has already reported.
type accessState struct {
	s       *session
	emit    func(connector.AccessFact) error
	seen    map[string]bool
	members map[[2]string]bool
}

func uidID(uid uint32) string { return "files:uid:" + strconv.FormatUint(uint64(uid), 10) }
func gidID(gid uint32) string { return "files:gid:" + strconv.FormatUint(uint64(gid), 10) }

const everyoneID = "files:everyone"

func (a *accessState) user(uid uint32) error {
	id := uidID(uid)
	if a.seen[id] {
		return nil
	}
	a.seen[id] = true
	name := a.s.ownerName(uid)
	attrs := map[string]string{"uid": strconv.FormatUint(uint64(uid), 10)}
	if err := a.emit(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{ID: id, Path: name}, Kind: "user", Name: name, Attributes: attrs}}); err != nil {
		return err
	}
	// Group memberships of a user that appears in the data. The system may
	// know only the groups of users it can enumerate; known tells which.
	gids, known := a.s.dir.groupsOf(uid)
	for _, g := range gids {
		if err := a.group(g); err != nil {
			return err
		}
		key := [2]string{id, gidID(g)}
		if !a.members[key] {
			a.members[key] = true
			if err := a.emit(connector.AccessFact{Membership: &connector.Membership{Member: id, Group: gidID(g), Inherits: true}}); err != nil {
				return err
			}
		}
	}
	if !known {
		attrs["groups_known"] = "false"
	}
	return nil
}

func (a *accessState) group(gid uint32) error {
	id := gidID(gid)
	if a.seen[id] {
		return nil
	}
	a.seen[id] = true
	name := a.s.dir.groupName(gid)
	if name == "" {
		name = "gid:" + strconv.FormatUint(uint64(gid), 10)
	}
	if err := a.emit(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{ID: id, Path: name}, Kind: "group", Name: name,
		Attributes: map[string]string{"gid": strconv.FormatUint(uint64(gid), 10)}}}); err != nil {
		return err
	}
	// Members named in the group database, where it lists them.
	members, found := membersOf(gid)
	if !found {
		return nil
	}
	for _, m := range members {
		u, ok := lookupName(m)
		if !ok {
			continue
		}
		if err := a.user(u); err != nil {
			return err
		}
		key := [2]string{uidID(u), id}
		if !a.members[key] {
			a.members[key] = true
			if err := a.emit(connector.AccessFact{Membership: &connector.Membership{Member: uidID(u), Group: id, Inherits: true}}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *accessState) everyone() error {
	if a.seen[everyoneID] {
		return nil
	}
	a.seen[everyoneID] = true
	return a.emit(connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{ID: everyoneID, Path: "everyone"}, Kind: "everyone", Name: "Everyone else (other class)",
		Attributes: map[string]string{"note": "any local or network user that is neither the owner nor in the owning group"}}})
}

// ReadAccess reports the owners, groups and ACL entries that appear in the
// scope and what each of them can do to every entry. An action is reported only
// when the mode bits, the ACL and the search permission of every directory on
// the path allow it. Actions that depend on a group membership the system
// cannot list are reported with traverse=unknown rather than guessed.
func (s *session) ReadAccess(ctx context.Context, scope connector.Scope, emit func(connector.AccessFact) error) error {
	a := &accessState{s: s, emit: emit, seen: map[string]bool{}, members: map[[2]string]bool{}}
	for _, root := range s.set.roots {
		w, err := s.openRoot(root)
		if err != nil {
			return err
		}
		w.scope = scope
		w.visit = func(ctx context.Context, n *node, fr *frame) error {
			if n.dup || n.kind == "symlink" || n.kind == "special" || n.state == connector.StateDenied && n.st.mode == 0 {
				return nil
			}
			return a.object(w, n, fr)
		}
		// The root directory itself.
		rootNode := &node{rel: "", name: root, st: w.rootFrame.st, kind: "folder", state: connector.StatePresent}
		err = a.object(w, rootNode, nil)
		if err == nil {
			err = w.run(ctx, nil, false)
		}
		w.close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (a *accessState) object(w *walker, n *node, fr *frame) error {
	pn := permNode{st: n.st}
	var parent *permNode
	var chain []permNode
	if fr != nil {
		if a.s.set.acls {
			pn.acl = loadACL(fr.fd, n.name, n.st)
		}
		p := fr.permNode()
		parent = &p
		chain = fr.chain(w.rootChain)
	} else {
		pn.acl = w.rootFrame.acl
		chain = w.rootChain
	}
	resource := idFor(n.st)
	type cand struct {
		id     ident
		pid    string
		class  string
		native string
		ensure func() error
	}
	st := n.st
	ownerGids, ownerKnown := a.s.dir.groupsOf(st.uid)
	cands := []cand{
		{ident{uid: int64(st.uid), gids: ownerGids, groupsKnown: ownerKnown}, uidID(st.uid), "owner", "owner", func() error { return a.user(st.uid) }},
		{ident{uid: -1, gids: []uint32{st.gid}, groupsKnown: true}, gidID(st.gid), "group", "group", func() error { return a.group(st.gid) }},
		{ident{uid: -1, groupsKnown: true}, everyoneID, "other", "other", a.everyone},
	}
	if pn.acl != nil {
		for _, e := range pn.acl.entries {
			switch {
			case e.kind == "user" && e.hasID:
				gids, known := a.s.dir.groupsOf(e.id)
				uid := e.id
				cands = append(cands, cand{ident{uid: int64(e.id), gids: gids, groupsKnown: known}, uidID(e.id), "acl_user", "ACL user", func() error { return a.user(uid) }})
			case e.kind == "group" && e.hasID:
				gid := e.id
				cands = append(cands, cand{ident{uid: -1, gids: []uint32{e.id}, groupsKnown: true}, gidID(e.id), "acl_group", "ACL group", func() error { return a.group(gid) }})
			}
		}
	}
	done := map[string]bool{}
	for _, c := range cands {
		if done[c.pid] {
			continue
		}
		done[c.pid] = true
		allowed, uncertain := effective(pn, parent, c.id)
		if len(allowed) == 0 && len(uncertain) == 0 {
			continue
		}
		trav, blockedAt := traverse(chain, c.id)
		if trav == no {
			continue // the path cannot be searched: no access, which is a fact and not a gap
		}
		if err := c.ensure(); err != nil {
			return err
		}
		attrs := map[string]string{"class": c.class, "mode": fmt.Sprintf("%04o", st.perm()), "traverse": map[tri]string{yes: "ok", unknown: "unknown"}[trav]}
		if trav == unknown {
			attrs["traverse_uncertain_at"] = strconv.Itoa(blockedAt)
		}
		if c.class == "group" || c.class == "other" {
			attrs["excludes_owner"] = "true" // the owner is judged by the owner bits only
		}
		if pn.acl != nil {
			attrs["acl"] = pn.acl.flavor
		}
		if len(uncertain) > 0 {
			attrs["uncertain_actions"] = strings.Join(uncertain, ",")
			attrs["uncertain_reason"] = "group membership or ACL could not be resolved"
		}
		if len(allowed) == 0 {
			// Only uncertain actions: report them as the grant so they are not lost.
			allowed = uncertain
		}
		if err := a.emit(connector.AccessFact{Grant: &connector.Grant{
			Resource: resource, Principal: c.pid, Actions: allowed, Effect: "allow",
			Native: fmt.Sprintf("%s %s %s", c.native, modeString(st), n.kind), Attributes: attrs,
		}}); err != nil {
			return err
		}
	}
	return nil
}
