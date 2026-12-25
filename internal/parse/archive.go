package parse

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"io"
	"path"
	"strings"

	"github.com/bodgit/sevenzip"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

// countingReader counts compressed bytes consumed so far.
type countingReader struct {
	rd io.Reader
	n  int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.rd.Read(p)
	c.n += int64(n)
	return n, err
}

// --- zip ---------------------------------------------------------------------

func (r *run) parseZip(br *bufio.Reader, name string) error {
	data := r.loadBytes(br, "archive")
	if r.status != "" {
		return nil
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		if len(data) > 0 && int64(len(data)) >= r.lim.MaxInputBytes {
			r.fail(StatusUnsupported, "max_input_bytes", "", "archive larger than the size limit")
			return nil
		}
		r.fail(StatusCorrupt, "corrupt_archive", "", "the zip directory could not be read")
		return nil
	}
	files := zr.File
	if int64(len(files)) > r.lim.MaxEntries {
		r.degrade("max_entries", "", "archive has more entries than the limit")
		files = files[:r.lim.MaxEntries]
	}
	byName := make(map[string]*zip.File, len(files))
	for _, f := range files {
		byName[f.Name] = f
	}
	switch {
	case byName["[Content_Types].xml"] != nil && (byName["word/document.xml"] != nil || byName["xl/workbook.xml"] != nil || byName["ppt/presentation.xml"] != nil):
		return r.parseOOXML(files, byName)
	case byName["mimetype"] != nil && byName["content.xml"] != nil:
		return r.parseODF(files, byName)
	}
	return r.zipEntries(files, name)
}

// openEntry opens a zip entry behind the cumulative guards. A nil reader
// means the entry was skipped and the reason recorded.
func (r *run) openEntry(f *zip.File, label string) (io.ReadCloser, io.Reader) {
	if f.Flags&0x1 != 0 {
		r.degrade("encrypted_entry", label, "the entry needs a password")
		return nil, nil
	}
	if f.UncompressedSize64 > ratioGrace && f.CompressedSize64 > 0 &&
		f.UncompressedSize64/f.CompressedSize64 > uint64(r.lim.MaxRatio) {
		r.degrade("max_ratio", label, "declared decompression ratio exceeds the limit")
		return nil, nil
	}
	rc, err := f.Open()
	if err != nil {
		if errors.Is(err, zip.ErrAlgorithm) {
			r.degrade("unsupported_compression", label, "compression method is not supported")
		} else {
			r.degrade("corrupt_entry", label, "the entry could not be opened")
		}
		return nil, nil
	}
	comp := int64(f.CompressedSize64)
	return rc, r.guard(rc, label, func() int64 { return comp })
}

func (r *run) zipEntries(files []*zip.File, _ string) error {
	for _, f := range files {
		if f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/") {
			continue
		}
		label := safeName(f.Name)
		if err := r.entry(label); err != nil {
			return err
		}
		rc, g := r.openEntry(f, label)
		if rc == nil {
			continue
		}
		err := r.nested(label, g)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// --- single-stream compression -------------------------------------------------

func (r *run) parseCompressed(br *bufio.Reader, name string, f format) error {
	cr := &countingReader{rd: br}
	var rd io.Reader
	var closer func()
	switch f {
	case fmtGzip:
		g, err := gzip.NewReader(cr)
		if err != nil {
			r.fail(StatusCorrupt, "corrupt_archive", "", "the gzip header could not be read")
			return nil
		}
		rd, closer = g, func() { _ = g.Close() }
	case fmtBzip2:
		rd = bzip2.NewReader(cr)
	case fmtXz:
		var x *xz.Reader
		var err error
		if cerr := catch(func() { x, err = xz.NewReader(cr) }); cerr != nil || err != nil {
			r.fail(StatusCorrupt, "corrupt_archive", "", "the xz header could not be read")
			return nil
		}
		rd = safeReader{x}
	case fmtZstd:
		z, err := zstd.NewReader(cr, zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxMemory(256<<20), zstd.WithDecoderMaxWindow(64<<20))
		if err != nil {
			r.fail(StatusCorrupt, "corrupt_archive", "", "the zstd header could not be read")
			return nil
		}
		rd, closer = safeReader{z}, z.Close
	}
	if closer != nil {
		defer closer()
	}
	inner := strings.TrimSuffix(path.Base(name), path.Ext(name))
	if inner == "" || inner == "." || inner == "unnamed" {
		inner = "content"
	}
	if err := r.entry(inner); err != nil {
		return err
	}
	g := r.guard(rd, inner, func() int64 { return cr.n })
	return r.nested(inner, g)
}

// --- tar -----------------------------------------------------------------------

func (r *run) parseTar(br *bufio.Reader) error {
	tr := tar.NewReader(br)
	seen := 0
	for {
		if err := r.ctxErr(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				switch {
				case errors.Is(err, errLimit), errors.Is(err, errHalt), r.ctx.Err() != nil:
				case seen == 0:
					r.fail(StatusCorrupt, "corrupt_archive", "", "the tar header could not be read")
				default:
					r.degrade("corrupt_archive", "", "the tar archive could not be read to the end")
				}
			}
			return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
		}
		seen++
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeGNUSparse {
			continue // directories and links hold no content and are never followed
		}
		label := safeName(hdr.Name)
		if err := r.entry(label); err != nil {
			return err
		}
		if hdr.Size == 0 {
			continue
		}
		g := r.guard(tr, label, nil)
		if err := r.nested(label, g); err != nil {
			return err
		}
	}
}

// --- 7z ------------------------------------------------------------------------

func (r *run) parse7z(br *bufio.Reader, _ string) error {
	data := r.loadBytes(br, "archive")
	if r.status != "" {
		return nil
	}
	var zr *sevenzip.Reader
	var err error
	if cerr := catch(func() { zr, err = sevenzip.NewReader(bytes.NewReader(data), int64(len(data))) }); cerr != nil && err == nil {
		err = cerr
	}
	if err != nil {
		var re sevenzip.ReadError
		if errors.As(err, &re) && re.Encrypted || strings.Contains(strings.ToLower(err.Error()), "password") {
			r.fail(StatusEncrypted, "encrypted_archive", "", "the archive needs a password")
			return nil
		}
		r.fail(StatusCorrupt, "corrupt_archive", "", "the 7z directory could not be read")
		return nil
	}
	files := zr.File
	if int64(len(files)) > r.lim.MaxEntries {
		r.degrade("max_entries", "", "archive has more entries than the limit")
		files = files[:r.lim.MaxEntries]
	}
	for _, f := range files {
		if strings.HasSuffix(f.Name, "/") || f.Attributes&0x10 != 0 {
			continue
		}
		label := safeName(f.Name)
		if err := r.entry(label); err != nil {
			return err
		}
		var rc io.ReadCloser
		var err error
		if cerr := catch(func() { rc, err = f.Open() }); cerr != nil && err == nil {
			err = cerr
		}
		if err != nil {
			var re sevenzip.ReadError
			if errors.As(err, &re) && re.Encrypted || strings.Contains(strings.ToLower(err.Error()), "password") {
				r.degrade("encrypted_entry", label, "the entry needs a password")
			} else {
				r.degrade("corrupt_entry", label, "the entry could not be opened")
			}
			continue
		}
		// Solid blocks make the compressed size unknowable per entry, so the
		// ratio is judged against the whole archive.
		total := int64(len(data))
		g := r.guard(safeReader{rc}, label, func() int64 { return total })
		err = r.nested(label, g)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
