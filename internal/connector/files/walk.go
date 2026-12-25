package files

import (
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

type session struct {
	cfg     connector.Config
	set     *settings
	own     map[inoKey]bool // files and folders of datactl itself, by identity
	dir     *directory
	entries *limiter
	bytes   int64
}

func (s *session) Close() error { return nil }

// refusal is a reason of the connector itself for not opening something.
type refusal string

func (r refusal) Error() string { return string(r) }

const (
	refuseOwn    refusal = "it belongs to datactl itself and is never read"
	refuseKernel refusal = "it is a view of the running system, not files"
)

// kernelFS are file systems that show the state of the machine. The environment
// of processes is among it, with the credentials that some of them hold.
var kernelFS = map[string]bool{"proc": true, "sysfs": true, "cgroup": true, "cgroup2": true, "devpts": true, "debugfs": true, "tracefs": true, "securityfs": true, "bpf": true,
	"pstore": true, "configfs": true, "selinuxfs": true, "binfmt_misc": true, "nsfs": true, "efivarfs": true, "mqueue": true, "fuse-ctl": true, "devfs": true}

// allowed refuses an open directory or file that is not for sources.
func (s *session) allowed(fd int, st statInfo) error {
	if s.own[inoKey{st.dev, st.ino}] {
		return refuseOwn
	}
	if typ, _, err := fsTypeOf(fd); err == nil && kernelFS[typ] {
		return refuseKernel
	}
	return nil
}

// raceHook lets tests change the file system between listing an entry and
// opening it, which is where a symbolic link swap would matter.
var raceHook func(stage, path string)

const cursorPrefix = "files1:"

// cursor names the last entry that was emitted. Walk order is depth-first with
// names sorted at every level, so everything before it is done.
type cursor struct {
	Root string `json:"r"`
	Path string `json:"p"`
	Dir  bool   `json:"d,omitempty"`
	Done bool   `json:"x,omitempty"` // the root is finished
}

func parseCursor(c string) (cursor, error) {
	var cur cursor
	if c == "" {
		return cur, nil
	}
	body, ok := strings.CutPrefix(c, cursorPrefix)
	if !ok || json.Unmarshal([]byte(body), &cur) != nil || cur.Root == "" {
		return cursor{}, errors.New("files: unreadable discovery cursor; start a full listing")
	}
	return cur, nil
}

func (c cursor) String() string {
	b, _ := json.Marshal(c)
	return cursorPrefix + string(b)
}

// objectKind is the connector kind of a listed entry.
type node struct {
	rel    string // slash-separated, relative to the root; empty for the root
	name   string
	st     statInfo
	kind   string // folder, file, symlink or special
	state  connector.ObjectState
	note   string
	target string // symlink target as stored
	parent *frame
	dup    bool // another hard link to this inode was already reported
	scoped bool // matched the scope; false for folders that only lead to matches
}

// frame is an open directory on the walk's stack.
type frame struct {
	fd     int
	rel    string
	id     string
	st     statInfo
	acl    *aclInfo
	parent *frame
	depth  int
	fsType string
}

func (f *frame) permNode() permNode { return permNode{st: f.st, acl: f.acl} }

// chain lists the permission nodes from the file system root down to and
// including this directory.
func (f *frame) chain(rootChain []permNode) []permNode {
	var rev []permNode
	for x := f; x != nil; x = x.parent {
		rev = append(rev, x.permNode())
	}
	out := append([]permNode(nil), rootChain...)
	for i := len(rev) - 1; i >= 0; i-- {
		out = append(out, rev[i])
	}
	return out
}

type inoKey struct{ dev, ino uint64 }

const hardLinkTrackLimit = 1 << 20

type walker struct {
	s         *session
	scope     connector.Scope
	root      string
	rootFrame *frame
	rootChain []permNode
	visit     func(ctx context.Context, n *node, fr *frame) error
	links     map[inoKey]struct{}
	linksFull bool
}

func scopePath(root, rel string) string {
	p := strings.TrimPrefix(root, "/")
	switch {
	case rel == "":
		return p
	case p == "":
		return rel
	}
	return p + "/" + rel
}

func idFor(st statInfo) string {
	if st.btime.IsZero() {
		return fmt.Sprintf("files:%d:%d", st.dev, st.ino)
	}
	return fmt.Sprintf("files:%d:%d:%d", st.dev, st.ino, st.btime.UnixNano())
}

func revisionOf(st statInfo) string {
	return fmt.Sprintf("s%d.m%d.c%d", st.size, st.mtime.UnixNano(), st.ctime.UnixNano())
}

func (s *session) statNode(p string) permNode {
	st, err := statPath(p)
	if err != nil {
		return permNode{st: statInfo{mode: sIFDIR}}
	}
	n := permNode{st: st}
	if s.set.acls {
		n.acl = orUnreadable(rootACL(p))
	}
	return n
}

// openRoot opens a root and prepares its frame and ancestor chain.
func (s *session) openRoot(root string) (*walker, error) {
	fd, err := openRootDir(root)
	if err != nil {
		return nil, fmt.Errorf("files: open root: %w", pathErr(root, err))
	}
	st, err := statFd(fd)
	if err != nil {
		closeFD(fd)
		return nil, fmt.Errorf("files: stat root: %w", err)
	}
	if err := s.allowed(fd, st); err != nil {
		closeFD(fd)
		return nil, fmt.Errorf("files: open root %s: %w", root, err)
	}
	fr := &frame{fd: fd, st: st, id: idFor(st)}
	fr.fsType, _, _ = fsTypeOf(fd)
	w := &walker{s: s, root: root, rootFrame: fr, links: map[inoKey]struct{}{}}
	// The root's own ACL is read by path: the operator named it.
	if s.set.acls {
		fr.acl = orUnreadable(rootACL(root))
	}
	// Ancestors of the root: "/", "/a", "/a/b" for root /a/b/c.
	parts := strings.Split(strings.Trim(root, "/"), "/")
	p := ""
	w.rootChain = append(w.rootChain, s.statNode("/"))
	for i := 0; i < len(parts)-1; i++ {
		p += "/" + parts[i]
		w.rootChain = append(w.rootChain, s.statNode(p))
	}
	if root == "/" {
		w.rootChain = nil
	}
	return w, nil
}

func pathErr(p string, err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return err
	}
	return &os.PathError{Op: "open", Path: p, Err: err}
}

func (w *walker) close() { closeFD(w.rootFrame.fd) }

// run walks the root from the resume point, calling visit for every entry.
func (w *walker) run(ctx context.Context, resume []string, resumeDir bool) error {
	return w.walkDir(ctx, w.rootFrame, resume, resumeDir)
}

// nameHeap keeps the smallest names in a bounded set.
type nameHeap []string

func (h nameHeap) Len() int           { return len(h) }
func (h nameHeap) Less(i, j int) bool { return h[i] > h[j] } // max-heap on name
func (h nameHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *nameHeap) Push(x any)        { *h = append(*h, x.(string)) }
func (h *nameHeap) Pop() any {
	o := *h
	v := o[len(o)-1]
	*h = o[:len(o)-1]
	return v
}

// readSorted returns up to limit names of a directory that sort after (or at,
// when inclusive) the given name, in order. more reports whether larger names
// exist. Memory is limited to limit names; a larger directory is read again
// for each further chunk.
func readSorted(fd int, after string, inclusive bool, limit int) (names []string, more bool, err error) {
	// A duplicate handle keeps the original offset untouched.
	dup, err := openDirAt(fd, ".")
	if err != nil {
		return nil, false, err
	}
	f := os.NewFile(uintptr(dup), "dir")
	defer func() { _ = f.Close() }()
	h := &nameHeap{}
	for {
		batch, rerr := f.Readdirnames(1024)
		for _, n := range batch {
			if n == "." || n == ".." {
				continue
			}
			if n < after || (n == after && !inclusive) {
				continue
			}
			if h.Len() < limit {
				heap.Push(h, n)
				continue
			}
			more = true
			if n < (*h)[0] {
				(*h)[0] = n
				heap.Fix(h, 0)
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return nil, false, rerr
		}
	}
	names = []string(*h)
	sort.Strings(names)
	return names, more, nil
}

func (w *walker) walkDir(ctx context.Context, fr *frame, resume []string, resumeDir bool) error {
	after, inclusive := "", false
	if len(resume) > 0 {
		after, inclusive = resume[0], true
	}
	for {
		names, more, err := readSorted(fr.fd, after, inclusive, w.s.set.chunk)
		if err != nil {
			return w.visitDenied(ctx, fr, err)
		}
		for _, name := range names {
			if err := w.s.entries.wait(ctx); err != nil {
				return err
			}
			var sub []string
			cursorEntry := false
			if len(resume) > 0 && name == resume[0] {
				cursorEntry, sub, resume = true, resume[1:], nil
			}
			if err := w.entry(ctx, fr, name, cursorEntry, sub, resumeDir); err != nil {
				return err
			}
		}
		if !more || len(names) == 0 {
			return nil
		}
		after, inclusive = names[len(names)-1], false
	}
}

// visitDenied reports a directory that cannot be listed.
func (w *walker) visitDenied(ctx context.Context, fr *frame, err error) error {
	n := &node{rel: fr.rel, name: path.Base(fr.rel), st: fr.st, kind: "folder", state: connector.StateDenied, parent: fr.parent}
	n.note = "the directory could not be listed: " + reasonOf(err)
	if fr.parent == nil {
		return fmt.Errorf("files: list root: %w", err)
	}
	if !isPermission(err) {
		n.state = connector.StateUnsupported
	}
	return w.visit(ctx, n, fr.parent)
}

func reasonOf(err error) string {
	var r refusal
	switch {
	case errors.As(err, &r):
		return r.Error()
	case isPermission(err):
		return "permission denied"
	case isNotExist(err):
		return "it disappeared"
	}
	return "i/o error"
}

func (w *walker) entry(ctx context.Context, fr *frame, name string, cursorEntry bool, sub []string, resumeDir bool) error {
	if strings.ContainsRune(name, '/') || name == "" {
		return nil // cannot happen on a real directory; refuse rather than build a path
	}
	st, err := statAt(fr.fd, name)
	if err != nil {
		if isNotExist(err) {
			return nil // removed since it was listed
		}
		n := &node{rel: join(fr.rel, name), name: name, kind: "file", state: connector.StateDenied, note: "metadata could not be read: " + reasonOf(err), parent: fr}
		if cursorEntry {
			return nil
		}
		return w.visit(ctx, n, fr)
	}
	rel := join(fr.rel, name)
	abs := scopePath(w.root, rel)
	n := &node{rel: rel, name: name, st: st, state: connector.StatePresent, parent: fr}
	switch st.typ() {
	case sIFDIR:
		n.kind = "folder"
	case sIFREG:
		n.kind = "file"
	case sIFLNK:
		n.kind = "symlink"
		n.state = connector.StateUnsupported
		if t, err := readlinkAt(fr.fd, name); err == nil {
			n.target = t
		}
		n.note = "symbolic link; recorded and never followed"
	default:
		n.kind = "special"
		n.state = connector.StateUnsupported
		n.note = specialName(st.typ()) + "; not a regular file"
	}
	matched, _ := w.scope.Match(abs)
	n.scoped = matched
	if n.kind != "folder" && !matched {
		return nil
	}
	if n.kind == "folder" && !matched && !w.scope.MayContain(abs) {
		return nil
	}
	if n.kind == "file" && st.nlink > 1 {
		key := inoKey{st.dev, st.ino}
		if _, seen := w.links[key]; seen {
			n.dup = true
		} else if len(w.links) < hardLinkTrackLimit {
			w.links[key] = struct{}{}
		} else {
			w.linksFull = true
		}
	}
	descend := false
	if n.kind == "folder" {
		switch {
		case fr.depth+1 > w.s.set.maxDepth:
			n.state, n.note = connector.StateExcluded, fmt.Sprintf("deeper than max_depth %d; not entered", w.s.set.maxDepth)
		case st.dev != w.rootFrame.st.dev && !w.s.set.crossDevices:
			n.state, n.note = connector.StateExcluded, "mount point of another file system; not entered (set cross_devices to walk it)"
		case w.onStack(fr, st):
			n.state, n.note = connector.StateExcluded, "directory is already being walked above this path (mount loop)"
		case w.s.own[inoKey{st.dev, st.ino}]:
			n.state, n.note = connector.StateExcluded, refuseOwn.Error()
		default:
			descend = true
		}
	}
	if n.kind == "file" && w.s.own[inoKey{st.dev, st.ino}] {
		n.state, n.note = connector.StateExcluded, refuseOwn.Error()
	}
	if cursorEntry && len(sub) == 0 && (n.kind != "folder" || !resumeDir) {
		return nil // the resume point itself, already reported
	}
	if cursorEntry && len(sub) > 0 && n.kind != "folder" {
		return nil
	}
	reported := !cursorEntry
	if reported {
		if err := w.visit(ctx, n, fr); err != nil {
			return err
		}
	}
	if !descend {
		return nil
	}
	return w.enter(ctx, fr, n, sub, resumeDir)
}

func (w *walker) onStack(fr *frame, st statInfo) bool {
	for x := fr; x != nil; x = x.parent {
		if x.st.dev == st.dev && x.st.ino == st.ino {
			return true
		}
	}
	return false
}

// enter opens a directory that was listed and walks it. The opened handle
// must be the very directory that was listed; a swap in between is reported
// instead of followed.
func (w *walker) enter(ctx context.Context, fr *frame, n *node, sub []string, resumeDir bool) error {
	if raceHook != nil {
		raceHook("before-open-dir", filepath.Join(w.root, filepath.FromSlash(n.rel)))
	}
	fd, err := openDirAt(fr.fd, n.name)
	if err != nil {
		out := *n
		switch {
		case isLoop(err) || isNotDir(err):
			out.state, out.note = connector.StateExcluded, "replaced by a symbolic link or a file while walking; not entered"
		case isPermission(err):
			out.state, out.note = connector.StateDenied, "the directory cannot be opened: permission denied"
		case isNotExist(err):
			return nil
		default:
			out.state, out.note = connector.StateUnsupported, "the directory cannot be opened"
		}
		return w.visit(ctx, &out, fr)
	}
	st2, err := statFd(fd)
	if err != nil || st2.dev != n.st.dev || st2.ino != n.st.ino {
		closeFD(fd)
		out := *n
		out.state, out.note = connector.StateExcluded, "replaced by another directory while walking; not entered"
		return w.visit(ctx, &out, fr)
	}
	if err := w.s.allowed(fd, st2); err != nil {
		closeFD(fd)
		out := *n
		out.state, out.note = connector.StateExcluded, reasonOf(err)
		return w.visit(ctx, &out, fr)
	}
	child := &frame{fd: fd, rel: n.rel, id: idFor(st2), st: st2, parent: fr, depth: fr.depth + 1, fsType: fr.fsType}
	if st2.dev != fr.st.dev {
		child.fsType, _, _ = fsTypeOf(fd)
	}
	if w.s.set.acls {
		child.acl = loadACL(fr.fd, n.name, st2)
	}
	defer closeFD(fd)
	return w.walkDir(ctx, child, sub, resumeDir)
}

func join(rel, name string) string {
	if rel == "" {
		return name
	}
	return rel + "/" + name
}

func specialName(t uint32) string {
	switch t {
	case sIFIFO:
		return "named pipe"
	case sIFSOCK:
		return "socket"
	case sIFCHR:
		return "character device"
	case sIFBLK:
		return "block device"
	}
	return "special file"
}

// loadACL reads the ACL of an entry. An ACL that cannot be read is not the
// same as no ACL: it is kept as an undecoded one so that access that depends
// on it is reported as unknown.
func loadACL(dirfd int, name string, st statInfo) *aclInfo {
	return orUnreadable(readPlatformACL(dirfd, name, st))
}

func orUnreadable(acl *aclInfo, err error) *aclInfo {
	if err != nil {
		return &aclInfo{flavor: "unreadable", text: "unreadable: " + reasonOf(err)}
	}
	return acl
}
