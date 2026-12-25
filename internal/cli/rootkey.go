package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ctlplne/datactl/internal/backup"
	"github.com/ctlplne/datactl/internal/server"
)

// rootKey creates the root key file of a server that runs against its own
// PostgreSQL, or puts a new one in the place of an old one. It never destroys a
// key and never prints one.
func rootKey(_ context.Context, args []string) error {
	if len(args) > 0 && args[0] == "rotate" {
		return rotateRootKey(args[1:])
	}
	fs := flags("root-key", "Creates the root key of a server: 32 random bytes in a file that only you can read.\nIt never replaces a file and prints nothing secret. Keep a copy of the file in a safe place.\n\n\"datactl root-key rotate\" replaces the root key of a server.")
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
		return fmt.Errorf("%s exists; it is not replaced. \"datactl root-key rotate\" replaces a root key and keeps the old one", path)
	}
	if _, created, err := server.RootKey(path, true); err != nil {
		return err
	} else if !created {
		return fmt.Errorf("%s exists; it is not replaced", path)
	}
	fmt.Printf("Created %s (mode 0600). Keep a copy in a safe place.\n", path)
	return nil
}

// rotateRootKey puts a new key into the place of the root key and keeps the old
// one beside it. After every step the files that are there are enough to start
// the server, so it can be cut off anywhere and repeated.
func rotateRootKey(args []string) error {
	fl := flags("root-key rotate", "Puts a new root key in the place of the old one and keeps the old one as FILE.old.\nThe server takes over the new key when it starts: it opens the keys of every organisation with the old one and wraps them with the new one. Nothing else has to be encrypted again.")
	file := fl.String("file", "", "root key file of the server, for example /etc/datactl/root.key; the file in --data when empty")
	data := fl.String("data", dataHome(), "data directory of \"datactl start\"")
	prepare := fl.Bool("prepare", false, "only create FILE.next. For several servers with one database: copy it to all of them and restart each, then rotate on each")
	if err := parseFlags(fl, args); err != nil {
		return err
	}
	if *file == "" {
		*file = filepath.Join(*data, "root.key")
	}
	path, err := filepath.Abs(*file)
	if err != nil {
		return err
	}
	now, _, err := server.RootKey(path, false)
	if err != nil {
		return err
	}
	old, next := path+server.OldRootKey, path+server.NextRootKey
	kept := false
	switch k, _, err := server.RootKey(old, false); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case k.ID() != now.ID():
		return fmt.Errorf("%s is there from the last time. Start datactl once with it, so that the present key takes over, and delete it when datactl says that it is not needed any more", old)
	default:
		kept = true // cut off after the old key was kept
	}
	if _, _, err := server.RootKey(next, true); err != nil {
		return err
	}
	if *prepare {
		fmt.Printf("Created %s (mode 0600).\nCopy it beside the root key of every server that uses this database and restart them one after the other. Then run \"datactl root-key rotate\" without --prepare on each and restart them again.\n", next)
		return nil
	}
	if !kept {
		if err := os.Link(path, old); err != nil {
			return fmt.Errorf("keep the old key: %w", err)
		}
	}
	if err := os.Rename(next, path); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return err
	}
	k, _, err := server.RootKey(path, false)
	if err != nil {
		return err
	}
	signer, err := backup.SignerOf(k)
	if err != nil {
		return err
	}
	fmt.Printf(`%s holds a new root key; the old one is kept as %s.

1. Restart datactl now. It takes over the new key when it starts and says when the old file is not needed any more.
2. Make a backup and keep a copy of the new key in a safe place.
3. Backups are signed with a key that belongs to the root key. A restore of backups from now on needs this signer; keep the old one for older backups:
%s
4. Delete %s when datactl said so.
`, path, old, signer.Public().Text(), old)
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
