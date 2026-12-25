//go:build unix

package detect

import (
	"syscall"
	"time"
)

// cpuTime returns the process CPU time (user plus system). The benchmarks
// report throughput against CPU time as well as wall time because the shared
// build machine can be heavily loaded, which inflates wall time.
func cpuTime() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
