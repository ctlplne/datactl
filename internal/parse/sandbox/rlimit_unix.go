//go:build unix

package sandbox

import "golang.org/x/sys/unix"

const (
	rlimitCPU    = unix.RLIMIT_CPU
	rlimitNOFILE = unix.RLIMIT_NOFILE
	rlimitFSIZE  = unix.RLIMIT_FSIZE
	rlimitCORE   = unix.RLIMIT_CORE
)

func setRlimit(res int, soft, hard uint64) error {
	return unix.Setrlimit(res, &unix.Rlimit{Cur: soft, Max: hard})
}
