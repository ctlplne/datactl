package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/crypto"
)

// Only an explicit operator command can send the code to a terminal or a
// private pipe. Starting the service must be safe with log collection enabled.
func setupCode(_ context.Context, args []string) error {
	fs := flags("setup-code", "Show the first administrator's one-time setup code on this host. Use a private terminal. The code expires after 24 hours and is removed after setup.")
	dir := fs.String("data", dataHome(), "the server's data directory")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	return writeSetupCode(*dir, os.Stdout)
}

func writeSetupCode(dir string, dst io.Writer) error {
	unavailable := errors.New("no private setup code available. Check the data directory, service user and whether setup is complete")
	root, err := os.OpenRoot(dir)
	if err != nil {
		return unavailable
	}
	defer func() { _ = root.Close() }()
	const name = "setup-code"
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return unavailable
	}
	f, err := root.Open(name)
	if err != nil {
		return unavailable
	}
	defer func() { _ = f.Close() }()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) || current.Mode().Perm()&0o077 != 0 {
		return unavailable
	}
	const maxBytes = 256
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || len(b) > maxBytes {
		return unavailable
	}
	code := strings.TrimSuffix(string(b), "\n")
	if !crypto.ValidToken(authn.TokenClaim, code) {
		return unavailable
	}
	_, err = fmt.Fprintln(dst, code)
	return err
}
