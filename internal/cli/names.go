package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/ctlplne/datactl/internal/remote"
	"github.com/ctlplne/datactl/internal/server"
)

// namesCommand is for the people at a site that keeps its names to itself.
func namesCommand(_ context.Context, args []string) error {
	about := "For a site that keeps its names: its workers seal the names of objects, columns and people with a key that only the site has, and the server never sees them.\n\n" +
		"  datactl names new-key --out FILE            make the key of a site\n" +
		"  datactl names reveal --key FILE [FILE...]   print a text with its sealed names in clear\n" +
		"  datactl names seal --key FILE NAME...       print what a name is called at the server, to look for it there"
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, about)
		return errUsage
	}
	switch args[0] {
	case "new-key":
		return newNamesKey(args[1:])
	case "reveal":
		return revealNames(args[1:], os.Stdin, os.Stdout)
	case "seal":
		return sealNames(args[1:], os.Stdout)
	}
	fmt.Fprintf(os.Stderr, "unknown command %q\n%s\n", args[0], about)
	return errUsage
}

func newNamesKey(args []string) error {
	fs := flags("names new-key", "Creates the key of a site: 32 random bytes in a file that only you can read. It never replaces a file and prints nothing secret.\nEvery worker of the site needs a copy of this file. Without it nobody can read the names that the server knows only as seals, so keep one more copy in a safe place at the site.")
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
		return fmt.Errorf("%s exists; it is not replaced. With another key everything at the site would get a second name", path)
	}
	if _, created, err := server.RootKey(path, true); err != nil {
		return err
	} else if !created {
		return fmt.Errorf("%s exists; it is not replaced", path)
	}
	fmt.Printf("Created %s (mode 0600). Copy it to every worker of the site and start them with --names-key. Keep one more copy at the site.\n", path)
	return nil
}

// veilFrom reads the key of a site.
func veilFrom(path string) (*remote.Veil, error) {
	if path == "" {
		return nil, errors.New("give --key FILE")
	}
	k, _, err := server.RootKey(path, false)
	if err != nil {
		return nil, fmt.Errorf("the key for names: %w", err)
	}
	return remote.NewVeil(k), nil
}

func revealNames(args []string, in io.Reader, out io.Writer) error {
	fs := flagsFor("names reveal", "--key FILE [flags] [FILE...]", "Prints a text with every sealed name of the site in clear: a page copied from the console, an export or an answer of the API. Reads the files, or the standard input without any.\nRun it at the site. What it prints names people and data.")
	key := fs.String("key", os.Getenv("DATACTL_WORKER_NAMES_KEY"), "file with the key of the site")
	inJSON := fs.Bool("json", false, "the text is JSON; names are written so that it stays valid")
	if err := fs.Parse(args); err != nil {
		return parseError(err)
	}
	v, err := veilFrom(*key)
	if err != nil {
		return err
	}
	var write func(string) string
	if *inJSON {
		write = func(s string) string { b, _ := json.Marshal(s); return string(b[1 : len(b)-1]) }
	}
	print := func(r io.Reader) error {
		text, err := io.ReadAll(io.LimitReader(r, maxReveal+1))
		if err != nil {
			return err
		}
		if len(text) > maxReveal {
			return fmt.Errorf("the text has more than %d MiB; split it", maxReveal>>20)
		}
		_, err = io.WriteString(out, v.Reveal(string(text), write))
		return err
	}
	if fs.NArg() == 0 {
		return print(in)
	}
	for _, name := range fs.Args() {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		err = print(f)
		_ = f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

const maxReveal = 256 << 20

func sealNames(args []string, out io.Writer) error {
	fs := flagsFor("names seal", "--key FILE NAME...", "Prints what a name of the site is called at the server, one on each line. Look for the seal in the console to find the folder, the table or the person. A path is sealed step by step.")
	key := fs.String("key", os.Getenv("DATACTL_WORKER_NAMES_KEY"), "file with the key of the site")
	if err := fs.Parse(args); err != nil {
		return parseError(err)
	}
	if fs.NArg() == 0 {
		return errors.New("give a name")
	}
	v, err := veilFrom(*key)
	if err != nil {
		return err
	}
	for _, name := range fs.Args() {
		if _, err := fmt.Fprintln(out, v.Seal(name)); err != nil {
			return err
		}
	}
	return nil
}

// sentFile keeps a copy of what leaves a site. It holds at most twice limit
// bytes: a full file becomes FILE.old, and the one before it is gone.
type sentFile struct {
	path  string
	limit int64

	mu   sync.Mutex
	f    *os.File
	size int64
}

func openSent(path string, limit int64) (*sentFile, error) {
	s := &sentFile{path: path, limit: limit}
	return s, s.open()
}

func (s *sentFile) open() error {
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return fmt.Errorf("%s is no file", s.path)
	}
	s.f, s.size = f, st.Size()
	return nil
}

func (s *sentFile) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.size > 0 && s.size+int64(len(b)) > s.limit {
		_ = s.f.Close()
		if err := os.Rename(s.path, s.path+".old"); err != nil {
			return 0, err
		}
		if err := s.open(); err != nil {
			return 0, err
		}
	}
	n, err := s.f.Write(b)
	s.size += int64(n)
	return n, err
}

func (s *sentFile) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.Close()
}
