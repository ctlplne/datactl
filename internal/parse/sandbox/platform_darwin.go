//go:build darwin

package sandbox

import (
	"os/exec"
	"sync"
)

const sandboxExec = "/usr/bin/sandbox-exec"

// profile denies network access and every file write. Reads stay allowed
// because the child must load its own executable and shared libraries.
const profile = `(version 1)
(allow default)
(deny network*)
(deny file-write*)`

var (
	probeOnce sync.Once
	probeOK   bool
)

// sandboxUsable reports whether sandbox-exec can be applied here. It cannot
// when the caller is itself inside a sandbox, so this is tested, not assumed.
func sandboxUsable() bool {
	probeOnce.Do(func() {
		probeOK = exec.Command(sandboxExec, "-p", profile, "/usr/bin/true").Run() == nil
	})
	return probeOK
}

// wrapCommand runs the child through sandbox-exec when it works. The wrapper
// name reaches the child so that it can report it next to what it verified.
func wrapCommand(exe string) (string, []string, string) {
	if sandboxUsable() {
		return sandboxExec, []string{"-p", profile, exe, ChildCommand}, "sandbox-exec"
	}
	return exe, []string{ChildCommand}, ""
}

// applyMemoryRlimit does nothing on macOS: RLIMIT_AS and RLIMIT_DATA are not
// enforced by the kernel. The soft Go memory limit and the parent's deadline
// are the protection there.
func applyMemoryRlimit(int64) []string { return nil }

// applyKernelSandbox has nothing to add: the wrapper applied the profile.
func applyKernelSandbox() []string { return nil }
