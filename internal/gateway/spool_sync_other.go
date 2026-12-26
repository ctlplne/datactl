//go:build !linux

package gateway

import "os"

// datasync makes a file durable with the system's full flush.
func datasync(f *os.File) error { return f.Sync() }
