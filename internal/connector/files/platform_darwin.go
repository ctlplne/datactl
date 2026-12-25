//go:build darwin

package files

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func toStat(st *unix.Stat_t) statInfo {
	s := statInfo{dev: uint64(uint32(st.Dev)), ino: st.Ino, rdev: uint64(uint32(st.Rdev)), mode: uint32(st.Mode), nlink: uint64(st.Nlink), uid: st.Uid, gid: st.Gid, size: st.Size,
		mtime: time.Unix(st.Mtim.Unix()).UTC(), ctime: time.Unix(st.Ctim.Unix()).UTC()}
	if st.Btim.Sec != 0 || st.Btim.Nsec != 0 {
		s.btime = time.Unix(st.Btim.Unix()).UTC()
	}
	return s
}

// statAt is lstat relative to a directory handle.
func statAt(dirfd int, name string) (statInfo, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return statInfo{}, err
	}
	return toStat(&st), nil
}

func statFd(fd int) (statInfo, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return statInfo{}, err
	}
	return toStat(&st), nil
}

func statPath(path string) (statInfo, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return statInfo{}, err
	}
	return toStat(&st), nil
}

func fsTypeOf(fd int) (string, bool, error) {
	var sf unix.Statfs_t
	if err := unix.Fstatfs(fd, &sf); err != nil {
		return "", false, err
	}
	n := 0
	for n < len(sf.Fstypename) && sf.Fstypename[n] != 0 {
		n++
	}
	return string(sf.Fstypename[:n]), sf.Flags&unix.MNT_RDONLY != 0, nil
}

// openForMeta opens an object only to read its metadata. O_EVTONLY needs no
// read permission.
func openForMeta(dirfd int, name string) (int, error) {
	return retryEINTR(func() (int, error) { return unix.Openat(dirfd, name, unix.O_EVTONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0) })
}

// listXattrs returns extended attribute names and a reader for their values.
func listXattrs(dirfd int, name string) (names []string, get func(string, int) ([]byte, error), err error) {
	fd, err := openForMeta(dirfd, name)
	if err != nil {
		return nil, nil, err
	}
	defer closeFD(fd)
	sz, err := unix.Flistxattr(fd, nil)
	if err != nil || sz == 0 {
		return nil, nil, err
	}
	buf := make([]byte, sz)
	if sz, err = unix.Flistxattr(fd, buf); err != nil {
		return nil, nil, err
	}
	for _, n := range strings.Split(string(buf[:sz]), "\x00") {
		if n != "" {
			names = append(names, n)
		}
	}
	// Values are read while the names are listed so the handle can be closed.
	vals := map[string][]byte{}
	for _, n := range names {
		v := make([]byte, 256)
		got, err := unix.Fgetxattr(fd, n, v)
		if err == nil {
			vals[n] = v[:min(got, len(v))]
		}
	}
	return names, func(n string, max int) ([]byte, error) {
		v, ok := vals[n]
		if !ok {
			return nil, unix.ENOATTR
		}
		return v[:min(len(v), max)], nil
	}, nil
}

type attrlist struct {
	bitmapcount uint16
	reserved    uint16
	commonattr  uint32
	volattr     uint32
	dirattr     uint32
	fileattr    uint32
	forkattr    uint32
}

const fsoptNoFollow = 0x1

// readACL reads the macOS ACL without cgo: getattrlistat returns the
// extended security attribute, a kauth_filesec structure that holds the same
// entries acl_get_file returns. Nothing is executed.
func readACL(dirfd int, name string) (*aclInfo, error) {
	al := attrlist{bitmapcount: unix.ATTR_BIT_MAP_COUNT, commonattr: unix.ATTR_CMN_EXTENDED_SECURITY}
	buf := make([]byte, 8192)
	p, err := unix.BytePtrFromString(name)
	if err != nil {
		return nil, err
	}
	// There is no libSystem wrapper for getattrlistat in x/sys and cgo is not
	// allowed; the raw system call is deprecated by Apple but works on every
	// release the tests ran on, and a failure is reported as an unreadable ACL.
	_, _, e := unix.Syscall6(unix.SYS_GETATTRLISTAT, uintptr(dirfd), uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&al)), //nolint:gosec,staticcheck // system call arguments
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), fsoptNoFollow) //nolint:gosec // system call arguments
	if e != 0 {
		if e == unix.ENOTSUP || e == unix.EINVAL {
			return nil, nil //nolint:nilerr // the file system has no ACLs
		}
		return nil, e
	}
	return parseFilesec(buf)
}

// readACLPath reads the ACL of an ancestor of a root by path. The path was
// supplied by the operator.
func readACLPath(path string) (*aclInfo, error) {
	al := attrlist{bitmapcount: unix.ATTR_BIT_MAP_COUNT, commonattr: unix.ATTR_CMN_EXTENDED_SECURITY}
	buf := make([]byte, 8192)
	p, err := unix.BytePtrFromString(path)
	if err != nil {
		return nil, err
	}
	_, _, e := unix.Syscall6(unix.SYS_GETATTRLIST, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&al)), //nolint:gosec,staticcheck // system call arguments
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), fsoptNoFollow, 0) //nolint:gosec // system call arguments
	if e != 0 {
		if e == unix.ENOTSUP || e == unix.EINVAL {
			return nil, nil
		}
		return nil, e
	}
	return parseFilesec(buf)
}

// KAUTH_VNODE rights, from <sys/kauth.h>.
const (
	kvRead   = 0x2
	kvWrite  = 0x4
	kvSearch = 0x8
)

const filesecMagic = 0x012CC16D

// parseFilesec decodes the buffer getattrlist returned: a length, an
// attrreference and the kauth_filesec it points to.
func parseFilesec(buf []byte) (*aclInfo, error) {
	if len(buf) < 12 {
		return nil, errors.New("short attribute buffer")
	}
	total := int(binary.LittleEndian.Uint32(buf[0:4]))
	if total > len(buf) || total < 12 {
		return nil, errors.New("attribute buffer is inconsistent")
	}
	off := int(int32(binary.LittleEndian.Uint32(buf[4:8]))) + 4
	ln := int(binary.LittleEndian.Uint32(buf[8:12]))
	if ln == 0 {
		return nil, nil // no extended security: no ACL
	}
	if off < 4 || off+ln > total || ln < 44 {
		return nil, errors.New("security attribute is inconsistent")
	}
	fs := buf[off : off+ln]
	if binary.LittleEndian.Uint32(fs[0:4]) != filesecMagic {
		return nil, errors.New("security attribute has an unknown format")
	}
	count := binary.LittleEndian.Uint32(fs[36:40])
	if count == 0 || count == 0xffffffff {
		return nil, nil
	}
	if int(count) > (len(fs)-44)/24 {
		return nil, errors.New("ACL entry count is inconsistent")
	}
	acl := &aclInfo{flavor: "macos"}
	var text []string
	for i := range int(count) {
		e := fs[44+24*i : 44+24*(i+1)]
		guid := e[0:16]
		flags := binary.LittleEndian.Uint32(e[16:20])
		rights := binary.LittleEndian.Uint32(e[20:24])
		a := ace{raw: rights, deny: flags&0xf == 2}
		switch flags & 0xf {
		case 1, 2:
		default:
			return nil, fmt.Errorf("ACL entry %d has kind %d", i, flags&0xf)
		}
		kind, id := classifyGUID(guid)
		a.kind, a.hasID, a.id = kind, kind == "user" || kind == "group", id
		if kind == "everyone" {
			a.hasID = false
		}
		if kind == "guid" {
			a.guid = formatGUID(guid)
		}
		if rights&kvRead != 0 {
			a.rights |= 4
		}
		if rights&kvWrite != 0 {
			a.rights |= 2
		}
		if rights&kvSearch != 0 {
			a.rights |= 1
		}
		a.flags = inheritFlags(flags)
		acl.entries = append(acl.entries, a)
		text = append(text, fmt.Sprintf("%d: %s %s %s", i, aceWho(a), map[bool]string{false: "allow", true: "deny"}[a.deny], rightsNames(rights)))
	}
	acl.text = strings.Join(text, "\n")
	return acl, nil
}

func aceWho(a ace) string {
	switch a.kind {
	case "user":
		return fmt.Sprintf("user:%d", a.id)
	case "group":
		return fmt.Sprintf("group:%d", a.id)
	case "guid":
		return "guid:" + a.guid
	}
	return a.kind
}

func inheritFlags(f uint32) string {
	var s []string
	for _, x := range []struct {
		bit  uint32
		name string
	}{{0x10, "inherited"}, {0x20, "file_inherit"}, {0x40, "directory_inherit"}, {0x80, "limit_inherit"}, {0x100, "only_inherit"}} {
		if f&x.bit != 0 {
			s = append(s, x.name)
		}
	}
	return strings.Join(s, ",")
}

func rightsNames(r uint32) string {
	var s []string
	for _, x := range []struct {
		bit  uint32
		name string
	}{{0x2, "read"}, {0x4, "write"}, {0x8, "search"}, {0x10, "delete"}, {0x20, "append"}, {0x40, "delete_child"}, {0x80, "readattr"}, {0x100, "writeattr"},
		{0x200, "readextattr"}, {0x400, "writeextattr"}, {0x800, "readsecurity"}, {0x1000, "writesecurity"}, {0x2000, "chown"}} {
		if r&x.bit != 0 {
			s = append(s, x.name)
		}
	}
	return strings.Join(s, ",")
}

// classifyGUID maps the GUID forms macOS uses for local users, local groups
// and "everyone". Anything else is a directory-service identity.
func classifyGUID(g []byte) (kind string, id uint32) {
	userPrefix := []byte{0xff, 0xff, 0xee, 0xee, 0xdd, 0xdd, 0xcc, 0xcc, 0xbb, 0xbb, 0xaa, 0xaa}
	groupPrefix := []byte{0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef}
	switch {
	case string(g[:12]) == string(groupPrefix):
		id = binary.BigEndian.Uint32(g[12:16])
		if id == 12 {
			return "everyone", 0
		}
		return "group", id
	case string(g[:12]) == string(userPrefix):
		return "user", binary.BigEndian.Uint32(g[12:16])
	}
	return "guid", 0
}

func formatGUID(g []byte) string {
	return fmt.Sprintf("%X-%X-%X-%X-%X", g[0:4], g[4:6], g[6:8], g[8:10], g[10:16])
}

func readPlatformACL(dirfd int, name string, st statInfo) (*aclInfo, error) {
	return readACL(dirfd, name)
}

func rootACL(path string) (*aclInfo, error) { return readACLPath(path) }
