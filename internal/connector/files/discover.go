package files

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// Discover walks the configured roots in order and reports every entry that
// is in scope. The cursor names the last reported entry.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Object) error, checkpoint func(string) error) error {
	start, err := parseCursor(cur)
	if err != nil {
		return err
	}
	startIdx := 0
	if start.Root != "" {
		startIdx = indexOf(s.set.roots, start.Root)
		if startIdx < 0 {
			return fmt.Errorf("files: cursor refers to root %q, which is no longer configured; start a full listing", start.Root)
		}
	}
	for i := startIdx; i < len(s.set.roots); i++ {
		root := s.set.roots[i]
		var resume []string
		resumeDir := false
		if i == startIdx && start.Done {
			continue
		}
		if i == startIdx && start.Root != "" {
			if start.Path != "" {
				resume = strings.Split(start.Path, "/")
			}
			resumeDir = start.Dir
		}
		if err := s.discoverRoot(ctx, scope, root, resume, resumeDir, emit, checkpoint); err != nil {
			return err
		}
	}
	return nil
}

func indexOf(l []string, v string) int {
	for i, x := range l {
		if x == v {
			return i
		}
	}
	return -1
}

func (s *session) discoverRoot(ctx context.Context, scope connector.Scope, root string, resume []string, resumeDir bool, emit func(connector.Object) error, checkpoint func(string) error) error {
	w, err := s.openRoot(root)
	if err != nil {
		if len(resume) == 0 {
			// An unreachable root is reported, never silently empty.
			state := connector.StateUnsupported
			if isPermission(unwrapErr(err)) {
				state = connector.StateDenied
			}
			if e := emit(connector.Object{Ref: connector.Ref{Namespace: root, ID: "files:root:" + root, Path: ""}, Kind: "folder", Name: path.Base(root), State: state,
				StateNote: "the root could not be opened: " + reasonOf(unwrapErr(err))}); e != nil {
				return e
			}
			return nil
		}
		return err
	}
	defer w.close()
	w.scope = scope
	count := 0
	emitted := func(o connector.Object, n *node) error {
		if err := emit(o); err != nil {
			return err
		}
		count++
		if count%s.set.page == 0 && n != nil {
			return checkpoint(cursor{Root: root, Path: n.rel, Dir: n.kind == "folder"}.String())
		}
		return nil
	}
	if len(resume) == 0 {
		rootNode := &node{rel: "", name: root, st: w.rootFrame.st, kind: "folder", state: connector.StatePresent}
		o := s.object(w, rootNode, nil)
		o.Name, o.Ref.Path = root, ""
		if err := emit(o); err != nil {
			return err
		}
	}
	w.visit = func(ctx context.Context, n *node, fr *frame) error {
		if n.dup {
			return nil
		}
		return emitted(s.object(w, n, fr), n)
	}
	if err := w.run(ctx, resume, resumeDir); err != nil {
		return err
	}
	return checkpoint(cursor{Root: root, Done: true}.String())
}

func unwrapErr(err error) error {
	for {
		u, ok := err.(interface{ Unwrap() error })
		if !ok || u.Unwrap() == nil {
			return err
		}
		err = u.Unwrap()
	}
}

// object converts a walked entry into an inventory object.
func (s *session) object(w *walker, n *node, fr *frame) connector.Object {
	st := n.st
	parentID := ""
	if fr != nil {
		parentID = fr.id
	}
	o := connector.Object{
		Ref:    connector.Ref{Namespace: w.root, ID: idFor(st), Path: n.rel, Revision: revisionOf(st)},
		Parent: parentID, Kind: n.kind, Name: n.name, Size: st.size, Modified: st.mtime, Created: st.btime,
		State: n.state, StateNote: n.note, Owner: s.ownerName(st.uid),
		Protection: map[string]string{"mode": fmt.Sprintf("%04o", st.perm()), "permissions": modeString(st)},
		Attributes: map[string]string{"uid": strconv.FormatUint(uint64(st.uid), 10), "gid": strconv.FormatUint(uint64(st.gid), 10), "owner_id": uidID(st.uid), "group_id": gidID(st.gid)},
	}
	if n.kind == "folder" {
		o.Size = 0
	}
	if g := s.dir.groupName(st.gid); g != "" {
		o.Attributes["group"] = g
	}
	if fr != nil && fr.fsType != "" {
		o.Protection["fs_type"] = fr.fsType
	}
	if st.nlink > 1 && n.kind == "file" {
		o.Attributes["hard_links"] = strconv.FormatUint(st.nlink, 10)
	}
	if st.mode&0o4000 != 0 {
		o.Protection["setuid"] = "true"
	}
	if st.mode&0o2000 != 0 {
		o.Protection["setgid"] = "true"
	}
	if st.mode&sISVTX != 0 {
		o.Protection["sticky"] = "true"
	}
	if n.kind == "symlink" {
		o.Attributes["link_target"] = n.target
		o.Attributes["link_target_inside_root"] = strconv.FormatBool(linkInside(n))
	}
	if fr != nil && (n.kind == "file" || n.kind == "folder") && n.state != connector.StateDenied {
		s.enrich(fr, n, &o)
	}
	return o
}

// linkInside reports whether a link's target stays under the walked root when
// resolved textually. It is informational: the link is not followed.
func linkInside(n *node) bool {
	if strings.HasPrefix(n.target, "/") {
		return false
	}
	p := path.Clean(path.Join(path.Dir(n.rel), n.target))
	return p != ".." && !strings.HasPrefix(p, "../")
}

func (s *session) ownerName(uid uint32) string {
	if n := s.dir.userName(uid); n != "" {
		return n
	}
	return "uid:" + strconv.FormatUint(uint64(uid), 10)
}

func modeString(st statInfo) string {
	b := []byte("----------")
	switch st.typ() {
	case sIFDIR:
		b[0] = 'd'
	case sIFLNK:
		b[0] = 'l'
	case sIFIFO:
		b[0] = 'p'
	case sIFSOCK:
		b[0] = 's'
	case sIFCHR:
		b[0] = 'c'
	case sIFBLK:
		b[0] = 'b'
	}
	for i, c := range "rwxrwxrwx" {
		if st.mode&(1<<(8-uint(i))) != 0 {
			b[i+1] = byte(c)
		}
	}
	return string(b)
}

// enrich adds the ACL and extended attributes of an entry.
func (s *session) enrich(fr *frame, n *node, o *connector.Object) {
	if s.set.acls {
		acl, err := readPlatformACL(fr.fd, n.name, n.st)
		switch {
		case err != nil:
			o.Protection["acl"] = "unknown: " + reasonOf(err)
		case acl != nil:
			o.Protection["acl"] = acl.flavor + ": " + acl.text
		default:
			o.Protection["acl"] = "none"
		}
	}
	if !s.set.xattrs {
		return
	}
	names, get, err := listXattrs(fr.fd, n.name)
	if err != nil {
		if !isNotExist(err) && !isUnsupported(err) {
			o.Attributes["xattrs"] = "unknown: " + reasonOf(err)
		}
		return
	}
	if len(names) == 0 {
		return
	}
	sort.Strings(names)
	o.Attributes["xattrs"] = strings.Join(names, ",")
	for _, name := range names {
		switch lower := strings.ToLower(name); {
		case name == "com.apple.quarantine":
			if v, err := get(name, 128); err == nil {
				o.Attributes["quarantine"] = quarantineSummary(string(v))
			}
		case strings.Contains(lower, "label") || strings.Contains(lower, "classification"):
			if v, err := get(name, 200); err == nil {
				o.Attributes["label."+name] = printable(v)
			}
		}
	}
}

// quarantineSummary keeps the flags and the downloading application and drops
// the rest of the value.
func quarantineSummary(v string) string {
	parts := strings.Split(v, ";")
	out := "flags=" + printable([]byte(parts[0]))
	if len(parts) > 2 {
		out += " agent=" + printable([]byte(parts[2]))
	}
	return out
}

func printable(b []byte) string {
	var sb strings.Builder
	for _, r := range string(b) {
		if r >= 0x20 && r != 0x7f && r != 0xfffd {
			sb.WriteRune(r)
		} else {
			sb.WriteRune('?')
		}
	}
	return sb.String()
}

// Estimate cannot count entries without walking them.
func (s *session) Estimate(context.Context, connector.Scope) (connector.Estimate, error) {
	return connector.Estimate{}, nil
}
