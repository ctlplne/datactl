package activity

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/secretref"
)

// maxFiles bounds one listing and maxExpanded one compressed file.
const (
	maxFiles    = 20000
	maxExpanded = 1 << 30
	headBytes   = 4096
)

// logDir is where a feed finds its files: a folder of the host or a bucket.
type logDir interface {
	list(ctx context.Context) (files []connector.LogFile, more bool, err error)
	open(ctx context.Context, name string) (io.ReadCloser, error)
	// whole says that files never grow: each is read once.
	whole(name string) bool
	close()
}

// cannotRead is why a feed cannot see its records. Code is stable and Detail is
// safe to show; neither quotes a record.
type cannotRead struct{ code, detail string }

func (c *cannotRead) Error() string { return "activity: " + c.code + ": " + c.detail }

type folderDir struct {
	place   secretref.Place
	dir     string // resolved
	pattern string
}

func openFolder(place secretref.Place, folder, pattern string) (*folderDir, error) {
	if err := place.Folder(folder); err != nil {
		return nil, &cannotRead{"host_refused", clip(err.Error(), 300)}
	}
	dir, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return nil, readError(err)
	}
	if err := place.Folder(dir); err != nil {
		return nil, &cannotRead{"host_refused", clip(err.Error(), 300)}
	}
	return &folderDir{place: place, dir: dir, pattern: pattern}, nil
}

func readError(err error) error {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return &cannotRead{"access_lost", "the files may not be read by the account that datactl runs as"}
	case errors.Is(err, fs.ErrNotExist):
		return &cannotRead{"missing", "the folder or file does not exist on this host"}
	}
	return &cannotRead{"unreadable", "the files cannot be read on this host"}
}

// inside resolves a name and refuses one that leads out of the folder.
func (f *folderDir) inside(name string) (string, error) {
	path, err := filepath.EvalSymlinks(filepath.Join(f.dir, name))
	if err != nil {
		return "", readError(err)
	}
	if rel, err := filepath.Rel(f.dir, path); err != nil || !filepath.IsLocal(rel) {
		return "", &cannotRead{"host_refused", "a file in the folder is a link to another place"}
	}
	if err := f.place.Folder(filepath.Dir(path)); err != nil {
		return "", &cannotRead{"host_refused", "a file in the folder belongs to datactl itself"}
	}
	return path, nil
}

func (f *folderDir) list(context.Context) ([]connector.LogFile, bool, error) {
	entries, err := os.ReadDir(f.dir)
	if err != nil {
		return nil, false, readError(err)
	}
	var out []connector.LogFile
	for _, e := range entries {
		if ok, _ := filepath.Match(f.pattern, e.Name()); !ok || e.IsDir() {
			continue
		}
		path, err := f.inside(e.Name())
		if err != nil {
			return nil, false, err
		}
		info, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue // rotated away while listing
		}
		if err != nil {
			return nil, false, readError(err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if len(out) == maxFiles {
			return out, true, nil
		}
		out = append(out, connector.LogFile{Name: e.Name(), Size: info.Size(), Modified: info.ModTime()})
	}
	// Oldest first, so that a rotated file is finished before its successor.
	slices.SortFunc(out, func(a, b connector.LogFile) int {
		if c := a.Modified.Compare(b.Modified); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, false, nil
}

func (f *folderDir) open(_ context.Context, name string) (io.ReadCloser, error) {
	path, err := f.inside(name)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, readError(err)
	}
	return file, nil
}

func (f *folderDir) whole(name string) bool { return strings.HasSuffix(name, ".gz") }
func (f *folderDir) close()                 {}

type bucketDir struct {
	store          connector.LogStore
	session        connector.Session
	bucket, prefix string
}

func (b *bucketDir) list(ctx context.Context) ([]connector.LogFile, bool, error) {
	files, more, err := b.store.LogFiles(ctx, b.bucket, b.prefix, maxFiles)
	if err != nil {
		return nil, false, providerError(err)
	}
	// Delivery order, so that what is known advances with time.
	slices.SortStableFunc(files, func(a, b connector.LogFile) int {
		return a.Modified.Truncate(time.Second).Compare(b.Modified.Truncate(time.Second))
	})
	return files, more, nil
}

func (b *bucketDir) open(ctx context.Context, name string) (io.ReadCloser, error) {
	r, err := b.store.OpenLog(ctx, b.bucket, name)
	if err != nil {
		return nil, providerError(err)
	}
	return r, nil
}

func (b *bucketDir) whole(string) bool { return true }
func (b *bucketDir) close()            { _ = b.session.Close() }

func providerError(err error) error {
	switch {
	case errors.Is(err, connector.ErrDenied):
		return &cannotRead{"access_lost", "the source refused to list or read the log files"}
	case errors.Is(err, connector.ErrNotFound):
		return &cannotRead{"missing", "the bucket or a log file does not exist"}
	}
	return &cannotRead{"unreachable", "the log files could not be read from the source"}
}

// expanded opens a compressed file, bounded so that a bomb ends.
func expanded(name string, r io.Reader) (io.Reader, error) {
	if !strings.HasSuffix(name, ".gz") {
		return r, nil
	}
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, ProblemMalformed
	}
	return io.LimitReader(z, maxExpanded), nil
}
