//go:build unix && !linux && !darwin

package sandbox

func wrapCommand(exe string) (string, []string, string) {
	return exe, []string{ChildCommand}, ""
}

func applyMemoryRlimit(int64) []string { return nil }

func applyKernelSandbox() []string { return nil }
