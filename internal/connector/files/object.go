package files

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// OpenObject opens a regular file for reading. Every path component is
// opened with O_NOFOLLOW relative to the previous one, so a symbolic link
// swapped in anywhere on the path is refused rather than followed. The handle
// is checked against the listed identity and revision, and the file is checked
// again at the end of the read so that a change is reported, not hidden.
func (s *session) OpenObject(ctx context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var zero connector.ObjectVersion
	if !contains(s.set.roots, ref.Namespace) {
		return nil, zero, fmt.Errorf("files: %q is not a configured root", ref.Namespace)
	}
	parts, err := splitRel(ref.Path)
	if err != nil {
		return nil, zero, err
	}
	if len(parts) == 0 {
		return nil, zero, errors.New("files: a directory has no content to read")
	}
	dirfd, err := openRootDir(ref.Namespace)
	if err != nil {
		return nil, zero, mapErr("open root", err)
	}
	if err := s.refused(dirfd); err != nil {
		closeFD(dirfd)
		return nil, zero, err
	}
	for i, p := range parts[:len(parts)-1] {
		if raceHook != nil {
			raceHook("before-open-parent", ref.Namespace+"/"+strings.Join(parts[:i+1], "/"))
		}
		next, err := openDirAt(dirfd, p)
		closeFD(dirfd)
		if err != nil {
			return nil, zero, mapErr("open directory", err)
		}
		dirfd = next
		if err := s.refused(dirfd); err != nil {
			closeFD(dirfd)
			return nil, zero, err
		}
	}
	last := parts[len(parts)-1]
	if raceHook != nil {
		raceHook("before-open-file", ref.Namespace+"/"+ref.Path)
	}
	fd, err := openFileAt(dirfd, last)
	closeFD(dirfd)
	if err != nil {
		return nil, zero, mapErr("open file", err)
	}
	st, err := statFd(fd)
	if err != nil {
		closeFD(fd)
		return nil, zero, mapErr("stat file", err)
	}
	if st.typ() != sIFREG {
		closeFD(fd)
		return nil, zero, fmt.Errorf("files: not a regular file: %w", ErrChanged)
	}
	if s.own[inoKey{st.dev, st.ino}] {
		closeFD(fd)
		return nil, zero, fmt.Errorf("files: %s: %w", refuseOwn, connector.ErrDenied)
	}
	if want, ok := idDevIno(ref.ID); ok && (want.dev != st.dev || want.ino != st.ino) {
		closeFD(fd)
		return nil, zero, fmt.Errorf("files: the file at this path is not the one that was listed: %w", connector.ErrNotFound)
	}
	if ref.Revision != "" && ref.Revision != revisionOf(st) {
		closeFD(fd)
		return nil, zero, ErrChanged
	}
	f := os.NewFile(uintptr(fd), "file")
	var r io.Reader = f
	if plan.MaxBytes > 0 {
		r = io.LimitReader(r, plan.MaxBytes)
	}
	if s.bytes > 0 {
		r = &paced{r: r, bps: s.bytes, start: time.Now(), ctx: ctx}
	}
	return &guard{r: r, f: f, fd: fd, want: st, limit: plan.MaxBytes}, connector.ObjectVersion{Revision: revisionOf(st), Size: st.size}, nil
}

// refused checks a directory on the way to a file.
func (s *session) refused(fd int) error {
	st, err := statFd(fd)
	if err != nil {
		return mapErr("stat directory", err)
	}
	if err := s.allowed(fd, st); err != nil {
		return fmt.Errorf("files: %s: %w", err, connector.ErrDenied)
	}
	return nil
}

type devIno struct{ dev, ino uint64 }

// idDevIno reads the device and inode back out of a stable ID.
func idDevIno(id string) (devIno, bool) {
	p := strings.Split(id, ":")
	if len(p) < 3 || p[0] != "files" {
		return devIno{}, false
	}
	d, err1 := strconv.ParseUint(p[1], 10, 64)
	i, err2 := strconv.ParseUint(p[2], 10, 64)
	return devIno{d, i}, err1 == nil && err2 == nil
}

func splitRel(rel string) ([]string, error) {
	if rel == "" {
		return nil, nil
	}
	if strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, 0) {
		return nil, errors.New("files: path must be relative to the root")
	}
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, errors.New("files: path must not contain empty, . or .. elements")
		}
	}
	return parts, nil
}

func mapErr(op string, err error) error {
	switch {
	case isLoop(err) || isNotDir(err):
		return fmt.Errorf("files: %s: replaced by a symbolic link or a file: %w", op, ErrChanged)
	case isPermission(err):
		return fmt.Errorf("files: %s: %w", op, connector.ErrDenied)
	case isNotExist(err):
		return fmt.Errorf("files: %s: %w", op, connector.ErrNotFound)
	}
	return fmt.Errorf("files: %s: %w", op, err)
}

// guard compares the file with the revision that was opened when the stream
// ends and again when it is closed.
type guard struct {
	r       io.Reader
	f       *os.File
	fd      int
	want    statInfo
	limit   int64
	read    int64
	checked bool
	closed  bool
}

func (g *guard) Read(b []byte) (int, error) {
	n, err := g.r.Read(b)
	g.read += int64(n)
	if err == io.EOF || (g.limit > 0 && g.read >= g.limit) {
		if cerr := g.verify(); cerr != nil {
			return n, cerr
		}
	}
	return n, err
}

func (g *guard) verify() error {
	if g.checked || g.closed {
		return nil
	}
	g.checked = true
	st, err := statFd(g.fd)
	if err != nil {
		return err
	}
	if st.size != g.want.size || !st.mtime.Equal(g.want.mtime) || !st.ctime.Equal(g.want.ctime) {
		return ErrChanged
	}
	return nil
}

func (g *guard) Close() error {
	g.closed = true
	return g.f.Close()
}

// paced limits throughput to the byte budget.
type paced struct {
	r     io.Reader
	bps   int64
	start time.Time
	n     int64
	ctx   context.Context
}

func (p *paced) Read(b []byte) (int, error) {
	if len(b) > 64<<10 {
		b = b[:64<<10]
	}
	n, err := p.r.Read(b)
	p.n += int64(n)
	due := p.start.Add(time.Duration(float64(p.n) / float64(p.bps) * float64(time.Second)))
	if d := time.Until(due); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-p.ctx.Done():
			return n, p.ctx.Err()
		case <-t.C:
		}
	}
	return n, err
}
