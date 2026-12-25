//go:build unix

package recognize

import (
	"os/exec"
	"syscall"
)

// setProcessGroup puts the program in its own group so that a timeout kills
// helpers it started as well.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
