package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Store keeps backups.
type Store interface {
	// Place names the store for people, without credentials.
	Place() string
	// Create starts a file that appears under its name only after Commit.
	Create(ctx context.Context, name string) (Pending, error)
	Open(ctx context.Context, name string) (io.ReadCloser, error)
	List(ctx context.Context) ([]Stored, error)
	Delete(ctx context.Context, name string) error
}

// Pending is a file that is being written.
type Pending interface {
	io.Writer
	Commit() error
	Abort() // does nothing after Commit
}

// Stored is a complete backup in a store.
type Stored struct {
	Name     string
	Instance string // the end of the installation's identifier
	At       time.Time
	Bytes    int64
}

var nameRule = regexp.MustCompile(`^datactl-([0-9a-z]{10})-(\d{8}T\d{6}Z)-[0-9a-z]{8}\.dbk$`)

func instanceTail(instance string) string { return instance[max(0, len(instance)-10):] }

func fileName(instance string, at time.Time, id string) string {
	return "datactl-" + instanceTail(instance) + "-" + at.UTC().Format("20060102T150405Z") + "-" + id[len(id)-8:] + ".dbk"
}

func parseName(name string) (Stored, bool) {
	m := nameRule.FindStringSubmatch(name)
	if m == nil {
		return Stored{}, false
	}
	at, err := time.Parse("20060102T150405Z", m[2])
	return Stored{Name: name, Instance: m[1], At: at}, err == nil
}

// Dir keeps backups in a directory, ideally on another system.
type Dir struct{ Path string }

// Place implements Store.
func (d Dir) Place() string { return d.Path }

type pendingFile struct {
	f    *os.File
	path string
	done bool
}

// Create implements Store.
func (d Dir) Create(_ context.Context, name string) (Pending, error) {
	st, err := os.Stat(d.Path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", d.Path)
	}
	f, err := os.OpenFile(filepath.Join(d.Path, "."+name+".partial"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &pendingFile{f: f, path: filepath.Join(d.Path, name)}, nil
}

func (p *pendingFile) Write(b []byte) (int, error) { return p.f.Write(b) }

func (p *pendingFile) Commit() error {
	if err := errors.Join(p.f.Sync(), p.f.Close()); err != nil {
		return err
	}
	if err := os.Rename(p.f.Name(), p.path); err != nil {
		return err
	}
	p.done = true
	dir, err := os.Open(filepath.Dir(p.path))
	if err != nil {
		return err
	}
	err = dir.Sync()
	_ = dir.Close()
	if errors.Is(err, errors.ErrUnsupported) || errors.Is(err, os.ErrInvalid) {
		return nil // some network file systems cannot do this
	}
	return err
}

func (p *pendingFile) Abort() {
	if !p.done {
		_ = p.f.Close()
		_ = os.Remove(p.f.Name())
	}
}

// Open implements Store.
func (d Dir) Open(_ context.Context, name string) (io.ReadCloser, error) {
	return os.Open(filepath.Join(d.Path, filepath.Base(name)))
}

// List implements Store. Files with other names are not touched or shown.
func (d Dir) List(context.Context) ([]Stored, error) {
	entries, err := os.ReadDir(d.Path)
	if err != nil {
		return nil, err
	}
	var out []Stored
	for _, e := range entries {
		s, ok := parseName(e.Name())
		if !ok || !e.Type().IsRegular() {
			continue
		}
		if st, err := e.Info(); err == nil {
			s.Bytes = st.Size()
		}
		out = append(out, s)
	}
	newestFirst(out)
	return out, nil
}

func newestFirst(all []Stored) {
	slices.SortFunc(all, func(a, b Stored) int {
		if c := b.At.Compare(a.At); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
}

// Delete implements Store.
func (d Dir) Delete(_ context.Context, name string) error {
	if _, ok := parseName(name); !ok {
		return fmt.Errorf("%s is not a backup of datactl", name)
	}
	return os.Remove(filepath.Join(d.Path, name))
}

// atLeast is how many backups of an installation always stay, however old.
const atLeast = 3

// Prune deletes the backups of one installation that are older than keep. It
// always leaves the newest ones, so that a clock that jumps or a job that has
// not run for months cannot delete the last backup.
func Prune(ctx context.Context, s Store, instance string, keep time.Duration, now time.Time) ([]string, error) {
	if keep <= 0 {
		return nil, nil
	}
	all, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	var gone []string
	seen := 0
	for _, b := range all { // newest first
		if b.Instance != instanceTail(instance) {
			continue
		}
		if seen++; seen <= atLeast || now.Sub(b.At) <= keep {
			continue
		}
		if err := s.Delete(ctx, b.Name); err != nil {
			return gone, err
		}
		gone = append(gone, b.Name)
	}
	return gone, nil
}
