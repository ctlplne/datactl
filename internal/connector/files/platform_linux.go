//go:build linux

package files

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func fromStatx(s *unix.Statx_t) statInfo {
	st := statInfo{dev: unix.Mkdev(s.Dev_major, s.Dev_minor), ino: s.Ino, rdev: unix.Mkdev(s.Rdev_major, s.Rdev_minor), mode: uint32(s.Mode),
		nlink: uint64(s.Nlink), uid: s.Uid, gid: s.Gid, size: int64(s.Size),
		mtime: time.Unix(s.Mtime.Sec, int64(s.Mtime.Nsec)).UTC(), ctime: time.Unix(s.Ctime.Sec, int64(s.Ctime.Nsec)).UTC()}
	if s.Mask&unix.STATX_BTIME != 0 {
		st.btime = time.Unix(s.Btime.Sec, int64(s.Btime.Nsec)).UTC()
	}
	return st
}

const statxMask = unix.STATX_BASIC_STATS | unix.STATX_BTIME

func fromStat(st *unix.Stat_t) statInfo {
	return statInfo{dev: st.Dev, ino: st.Ino, rdev: st.Rdev, mode: st.Mode, nlink: uint64(st.Nlink), uid: st.Uid, gid: st.Gid, //nolint:unconvert // Nlink is 32 bits on arm64
		size: st.Size, mtime: time.Unix(st.Mtim.Unix()).UTC(), ctime: time.Unix(st.Ctim.Unix()).UTC()}
}

// statAt is lstat relative to a directory handle. Statx also reports the
// creation time where the file system keeps one.
func statAt(dirfd int, name string) (statInfo, error) {
	var s unix.Statx_t
	err := unix.Statx(dirfd, name, unix.AT_SYMLINK_NOFOLLOW, statxMask, &s)
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) { // old kernel or seccomp filter
		var st unix.Stat_t
		if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return statInfo{}, err
		}
		return fromStat(&st), nil
	}
	if err != nil {
		return statInfo{}, err
	}
	return fromStatx(&s), nil
}

func statFd(fd int) (statInfo, error) {
	var s unix.Statx_t
	err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, statxMask, &s)
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return statInfo{}, err
		}
		return fromStat(&st), nil
	}
	if err != nil {
		return statInfo{}, err
	}
	return fromStatx(&s), nil
}

func statPath(path string) (statInfo, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return statInfo{}, err
	}
	return fromStat(&st), nil
}

var fsMagic = map[int64]string{
	0xEF53: "ext4", 0x58465342: "xfs", 0x9123683E: "btrfs", 0x6969: "nfs", 0xFF534D42: "cifs", 0xFE534D42: "smb2", 0x01021994: "tmpfs",
	0x794C7630: "overlay", 0x65735546: "fuse", 0x2FC12FC1: "zfs", 0x4D44: "vfat", 0x5346544E: "ntfs", 0xF15F: "ecryptfs", 0x73717368: "squashfs",
	0x137F: "minix", 0x3153464A: "jfs", 0x52654973: "reiserfs", 0x858458F6: "ramfs", 0x9FA0: "proc", 0x62656572: "sysfs", 0x65735543: "fuse-ctl",
	0x7461636F: "ocfs2", 0x47504653: "gpfs", 0x00C36400: "ceph", 0x1021997: "v9fs", 0x19800202: "mqueue", 0x01B4: "f2fs-legacy", 0xF2F52010: "f2fs",
	0x27E0EB: "cgroup", 0x63677270: "cgroup2", 0x1CD1: "devpts", 0x64626720: "debugfs", 0x74726163: "tracefs", 0x73636673: "securityfs", 0xCAFE4A11: "bpf", 0x6165676C: "pstore",
	0x62656570: "configfs", 0xF97CFF8C: "selinuxfs", 0x42494E4D: "binfmt_misc", 0x6E736673: "nsfs", 0xDE5E81E4: "efivarfs", 0x958458F6: "hugetlbfs",
}

func fsTypeOf(fd int) (string, bool, error) {
	var sf unix.Statfs_t
	if err := unix.Fstatfs(fd, &sf); err != nil {
		return "", false, err
	}
	name, ok := fsMagic[sf.Type&0xFFFFFFFF]
	if !ok {
		name = "unknown(0x" + strconv.FormatInt(sf.Type&0xFFFFFFFF, 16) + ")"
	}
	return name, sf.Flags&unix.ST_RDONLY != 0, nil
}

// procPath turns a handle that cannot be read, opened with O_PATH, into a
// path that the extended attribute calls accept.
func withPathFD(dirfd int, name string, f func(path string) error) error {
	fd, err := retryEINTR(func() (int, error) { return unix.Openat(dirfd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0) })
	if err != nil {
		return err
	}
	defer closeFD(fd)
	return f("/proc/self/fd/" + strconv.Itoa(fd))
}

func listXattrs(dirfd int, name string) (names []string, get func(string, int) ([]byte, error), err error) {
	vals := map[string][]byte{}
	err = withPathFD(dirfd, name, func(p string) error {
		sz, err := unix.Listxattr(p, nil)
		if err != nil || sz == 0 {
			return err
		}
		buf := make([]byte, sz)
		if sz, err = unix.Listxattr(p, buf); err != nil {
			return err
		}
		for _, n := range strings.Split(string(buf[:sz]), "\x00") {
			if n == "" {
				continue
			}
			names = append(names, n)
			// ACL attributes are read by readPlatformACL; values of the others
			// are read only when the caller needs them, but the handle is
			// short-lived, so read the small ones here.
			v := make([]byte, 256)
			if got, err := unix.Getxattr(p, n, v); err == nil {
				vals[n] = v[:min(got, len(v))]
			}
		}
		return nil
	})
	return names, func(n string, max int) ([]byte, error) {
		v, ok := vals[n]
		if !ok {
			return nil, unix.ENODATA
		}
		return v[:min(len(v), max)], nil
	}, err
}

func readXattrFull(dirfd int, name, attr string) ([]byte, error) {
	var out []byte
	err := withPathFD(dirfd, name, func(p string) error {
		sz, err := unix.Getxattr(p, attr, nil)
		if err != nil {
			return err
		}
		out = make([]byte, sz)
		sz, err = unix.Getxattr(p, attr, out)
		out = out[:max(sz, 0)]
		return err
	})
	return out, err
}

// readPlatformACL reads POSIX ACLs. NFSv4 and SMB ACLs are detected by the
// presence of their attributes and reported as not decoded.
func readPlatformACL(dirfd int, name string, st statInfo) (*aclInfo, error) {
	if st.typ() == sIFLNK {
		return nil, nil
	}
	var acl *aclInfo
	b, err := readXattrFull(dirfd, name, "system.posix_acl_access")
	switch {
	case err == nil:
		ents, text, perr := parsePosixACL(b)
		if perr != nil {
			return nil, perr
		}
		acl = &aclInfo{flavor: "posix", entries: ents, text: text}
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.ENOTSUP):
	default:
		return nil, err
	}
	if st.isDir() {
		if d, err := readXattrFull(dirfd, name, "system.posix_acl_default"); err == nil {
			_, text, perr := parsePosixACL(d)
			if perr != nil {
				return nil, perr
			}
			if acl == nil {
				acl = &aclInfo{flavor: "posix"}
			}
			acl.text += " default[" + text + "]"
		}
	}
	if acl == nil {
		for _, a := range []struct{ attr, flavor string }{{"system.nfs4_acl", "nfs4"}, {"system.cifs_acl", "smb"}} {
			if _, err := readXattrFull(dirfd, name, a.attr); err == nil {
				return &aclInfo{flavor: a.flavor, text: "present, not decoded"}, nil
			}
		}
	}
	return acl, nil
}

func rootACL(path string) (*aclInfo, error) {
	var out *aclInfo
	var oerr error
	fd, err := openRootDir(path)
	if err != nil {
		return nil, err
	}
	defer closeFD(fd)
	b, err := unix.Getxattr("/proc/self/fd/"+strconv.Itoa(fd), "system.posix_acl_access", nil)
	if err == nil && b > 0 {
		buf := make([]byte, b)
		if _, err := unix.Getxattr("/proc/self/fd/"+strconv.Itoa(fd), "system.posix_acl_access", buf); err == nil {
			ents, text, perr := parsePosixACL(buf)
			if perr != nil {
				oerr = perr
			} else {
				out = &aclInfo{flavor: "posix", entries: ents, text: text}
			}
		}
	}
	return out, oerr
}
