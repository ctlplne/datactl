//go:build !unix

package recognize

import "os/exec"

func setProcessGroup(*exec.Cmd) {}
