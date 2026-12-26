package gateway

import (
	"errors"
	"os"
	"syscall"
)

// datasync persists appends and the size needed to recover them without
// waiting for unrelated metadata such as the modification time.
func datasync(f *os.File) error {
	for {
		if err := syscall.Fdatasync(int(f.Fd())); !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}
