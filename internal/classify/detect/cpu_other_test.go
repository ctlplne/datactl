//go:build !unix

package detect

import "time"

// cpuTime falls back to wall time where getrusage is unavailable.
func cpuTime() time.Duration { return time.Duration(time.Now().UnixNano()) }
