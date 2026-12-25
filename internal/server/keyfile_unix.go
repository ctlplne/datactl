//go:build unix

package server

import (
	"io/fs"
	"os"
	"syscall"
)

// keyFileAllowed decides whether a key file may be read, from what the system
// says about it and about this process.
func keyFileAllowed(st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return st.Mode().Perm()&0o077 == 0
	}
	groups, _ := os.Getgroups()
	in := make([]uint32, 0, len(groups)+1)
	for _, g := range groups {
		in = append(in, uint32(g)) //nolint:gosec // group ids are small non-negative numbers
	}
	in = append(in, uint32(os.Getgid())) //nolint:gosec // see above
	return keyFileModeAllowed(st.Mode().Perm(), sys.Uid, sys.Gid, in)
}

// keyFileModeAllowed is the rule itself. A key file is fine when only its
// owner can touch it. It is also fine when root owns it, its group is one of
// the groups of this process, others have no access and the group cannot
// write: that is how an orchestrator hands a read-only secret to a service
// that runs as an ordinary user. Everything else is refused.
func keyFileModeAllowed(perm fs.FileMode, uid, gid uint32, groups []uint32) bool {
	if perm&0o077 == 0 {
		return true
	}
	if uid != 0 || perm&0o007 != 0 || perm&0o020 != 0 || perm&0o040 == 0 {
		return false
	}
	for _, g := range groups {
		if g == gid {
			return true
		}
	}
	return false
}
