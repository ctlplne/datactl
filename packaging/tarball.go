package packaging

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"path"
	"sort"
	"strings"
	"time"
)

// WriteTar writes entries in name order with fixed times and numeric owners
// of root unless an owner is named. Parent directories are not invented; the
// caller lists the ones it wants. Names get the prefix, for example "./" in a
// Debian package or the release directory in an archive.
func WriteTar(w io.Writer, entries []Entry, epoch time.Time, prefix string) error {
	sorted := append([]Entry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	tw := tar.NewWriter(w)
	for _, e := range sorted {
		name := prefix + strings.TrimPrefix(e.Path, "/")
		h := &tar.Header{Name: name, ModTime: epoch.UTC().Truncate(time.Second), Format: tar.FormatPAX,
			Uname: e.owner(), Gname: e.group(), Mode: int64(e.Mode.Perm())}
		if e.UID != 0 || e.GID != 0 {
			h.Uid, h.Gid, h.Uname, h.Gname = e.UID, e.GID, "", ""
		}
		switch {
		case e.Dir:
			h.Typeflag, h.Name = tar.TypeDir, strings.TrimSuffix(name, "/")+"/"
		case e.Link != "":
			h.Typeflag, h.Linkname, h.Mode = tar.TypeSymlink, e.Link, 0o777
		default:
			h.Typeflag, h.Size = tar.TypeReg, int64(len(e.Data))
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write(e.Data); err != nil {
				return err
			}
		}
	}
	return tw.Close()
}

// Gzip returns a writer that compresses without a name or time, so the same
// input always gives the same bytes.
func Gzip(w io.Writer) *gzip.Writer {
	zw, _ := gzip.NewWriterLevel(w, gzip.BestCompression)
	zw.Header = gzip.Header{OS: 255} // "unknown", so that the host does not leak in
	return zw
}

// TarGz writes a compressed tar of entries.
func TarGz(w io.Writer, entries []Entry, epoch time.Time, prefix string) error {
	zw := Gzip(w)
	if err := WriteTar(zw, entries, epoch, prefix); err != nil {
		return err
	}
	return zw.Close()
}

// parents lists every directory above the files of entries that is not in dirs.
func parents(entries []Entry, have map[string]bool, skip func(string) bool) []Entry {
	var out []Entry
	for _, e := range entries {
		for d := path.Dir(e.Path); d != "/" && d != "." && d != ""; d = path.Dir(d) {
			if have[d] || (skip != nil && skip(d)) {
				continue
			}
			have[d] = true
			out = append(out, Entry{Path: d, Dir: true, Mode: 0o755})
		}
	}
	return out
}
