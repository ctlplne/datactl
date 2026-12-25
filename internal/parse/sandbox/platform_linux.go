//go:build linux

package sandbox

import (
	"encoding/binary"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// wrapCommand returns the program and arguments that start the child. On
// Linux the child sandboxes itself, so nothing wraps it.
func wrapCommand(exe string) (string, []string, string) {
	return exe, []string{ChildCommand}, ""
}

var _ = exec.Command

// applyMemoryRlimit caps the writable address space. RLIMIT_DATA counts only
// private writable mappings, which suits the Go heap: the runtime's reserved
// but untouched arenas do not count. RLIMIT_AS would trip over those.
func applyMemoryRlimit(mem int64) []string {
	limit := uint64(mem) + 512<<20
	if setRlimit(unix.RLIMIT_DATA, limit, limit) == nil {
		return []string{"rlimit_data"}
	}
	return nil
}

// Landlock constants (include/uapi/linux/landlock.h).
const (
	sysLandlockCreateRuleset = 444
	sysLandlockRestrictSelf  = 446

	landlockCreateRulesetVersion = 1 << 0

	landlockAccessNetBindTCP    = 1 << 0
	landlockAccessNetConnectTCP = 1 << 1
)

// landlockFSMask returns the filesystem access rights known to an ABI.
func landlockFSMask(abi int) uint64 {
	mask := uint64(1<<13) - 1 // execute .. make_sym (ABI 1)
	if abi >= 2 {
		mask |= 1 << 13 // refer
	}
	if abi >= 3 {
		mask |= 1 << 14 // truncate
	}
	if abi >= 5 {
		mask |= 1 << 15 // ioctl_dev
	}
	return mask
}

// applyKernelSandbox restricts the whole process. Landlock applies to one
// thread, so the Go runtime's AllThreadsSyscall covers every thread, including
// those started later. That call does not exist in programs built with cgo;
// such builds get the system call filter only, which the kernel itself spreads
// to all threads.
func applyKernelSandbox() []string {
	runtime.LockOSThread() // the filter is installed from the thread that gave up privileges
	defer runtime.UnlockOSThread()
	var tokens []string
	all := true
	if _, _, e := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); e != 0 {
		all = false
		if unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil {
			return tokens // without it neither filter below may be installed
		}
	}
	tokens = append(tokens, "no_new_privs")
	if !all {
		if seccompDenySockets() {
			tokens = append(tokens, "seccomp_sockets")
		}
		return tokens
	}
	abi, _, e := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if e == 0 && int(abi) >= 1 {
		// attr: handled_access_fs, handled_access_net (ABI 4)
		attr := make([]byte, 16)
		binary.LittleEndian.PutUint64(attr, landlockFSMask(int(abi)))
		size := 8
		net := false
		if int(abi) >= 4 {
			binary.LittleEndian.PutUint64(attr[8:], landlockAccessNetBindTCP|landlockAccessNetConnectTCP)
			size = 16
			net = true
		}
		fd, _, e := syscall.Syscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr[0])), uintptr(size), 0) //nolint:gosec // the kernel interface takes a pointer to attr, kept alive below
		runtime.KeepAlive(attr)
		if e == 0 {
			// No rules are added: every handled access is denied.
			if _, _, e := syscall.AllThreadsSyscall(sysLandlockRestrictSelf, fd, 0, 0); e == 0 {
				tokens = append(tokens, "landlock_fs")
				if net {
					tokens = append(tokens, "landlock_net_tcp")
				}
			}
			_ = syscall.Close(int(fd))
		}
	}
	if seccompDenySockets() {
		tokens = append(tokens, "seccomp_sockets")
	}
	return tokens
}

// seccompDenySockets installs a filter that makes socket creation fail with
// EPERM. It covers UDP and Unix sockets, which Landlock's network rules do
// not. Other system calls are untouched, so an error here cannot break
// parsing; only amd64 and arm64 are handled.
func seccompDenySockets() bool {
	var arch, sysSocket, sysSocketpair uint32
	switch runtime.GOARCH {
	case "amd64":
		arch, sysSocket, sysSocketpair = 0xC000003E, 41, 53
	case "arm64":
		arch, sysSocket, sysSocketpair = 0xC00000B7, 198, 199
	default:
		return false
	}
	const (
		bpfLD  = 0x00
		bpfW   = 0x00
		bpfABS = 0x20
		bpfJMP = 0x05
		bpfJEQ = 0x10
		bpfK   = 0x00
		bpfRET = 0x06

		retAllow = 0x7fff0000
		retErrno = 0x00050000 | uint32(unix.EPERM)
	)
	prog := []unix.SockFilter{
		{Code: bpfLD | bpfW | bpfABS, Jt: 0, Jf: 0, K: 4},              // arch
		{Code: bpfJMP | bpfJEQ | bpfK, Jt: 1, Jf: 0, K: arch},          // matches: continue
		{Code: bpfRET | bpfK, Jt: 0, Jf: 0, K: retAllow},               // other architectures are not filtered
		{Code: bpfLD | bpfW | bpfABS, Jt: 0, Jf: 0, K: 0},              // syscall number
		{Code: bpfJMP | bpfJEQ | bpfK, Jt: 2, Jf: 0, K: sysSocket},     // socket
		{Code: bpfJMP | bpfJEQ | bpfK, Jt: 1, Jf: 0, K: sysSocketpair}, // socketpair
		{Code: bpfRET | bpfK, Jt: 0, Jf: 0, K: retAllow},
		{Code: bpfRET | bpfK, Jt: 0, Jf: 0, K: retErrno},
	}
	fp := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	// With this flag the kernel applies the filter to every thread or to none
	// and names a thread it could not change.
	bad, _, e := syscall.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fp))) //nolint:gosec // the kernel interface takes a pointer to fp, kept alive below
	runtime.KeepAlive(prog)
	return e == 0 && bad == 0
}

var _ = os.Getpid
