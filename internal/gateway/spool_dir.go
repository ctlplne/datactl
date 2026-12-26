//go:build !windows

package gateway

import (
	"errors"
	"os"
)

// A successful file flush alone does not make its directory entry durable.
func syncDirectory(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
