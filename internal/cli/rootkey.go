package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ctlplne/datactl/internal/server"
)

// rootKey creates the root key file of a server that runs against its own
// PostgreSQL. It never replaces a file and never prints the key.
func rootKey(_ context.Context, args []string) error {
	fs := flags("root-key", "Creates the root key of a server: 32 random bytes in a file that only you can read.\nIt never replaces a file and prints nothing secret. Keep a copy of the file in a safe place.")
	out := fs.String("out", "", "file to create (mode 0600)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("give --out FILE")
	}
	path, err := filepath.Abs(*out)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s exists; it is not replaced. Delete it yourself if you are sure that nothing was ever encrypted with it", path)
	}
	if _, created, err := server.RootKey(path, true); err != nil {
		return err
	} else if !created {
		return fmt.Errorf("%s exists; it is not replaced", path)
	}
	fmt.Printf("Created %s (mode 0600). Keep a copy in a safe place.\n", path)
	return nil
}
