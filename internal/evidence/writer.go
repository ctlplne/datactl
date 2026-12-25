package evidence

import (
	"archive/zip"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"sort"

	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/crypto"
)

// fileInfo is one line of the manifest's file list.
type fileInfo struct {
	Name    string `json:"name"`
	Digest  string `json:"digest"`
	Size    int64  `json:"size"`
	Records int64  `json:"records"`
	Schema  string `json:"schema"`
}

// zipWriter writes the entries of a bundle one after the other and remembers
// what the manifest must say about each.
type zipWriter struct {
	zw     *zip.Writer
	limits Limits
	total  int64
	files  []fileInfo
	open   *entryWriter
}

func newZipWriter(out io.Writer, l Limits) *zipWriter {
	return &zipWriter{zw: zip.NewWriter(out), limits: l}
}

type entryWriter struct {
	z       *zipWriter
	w       io.Writer
	info    fileInfo
	h       hash.Hash
	max     int64
	records int64
	done    bool
	whole   bool // small fixed files are not subject to the record limits
}

// create starts an entry. Only one is open at a time.
func (z *zipWriter) create(name, schema string) (*entryWriter, error) {
	if z.open != nil {
		return nil, errors.New("evidence: a file is still open")
	}
	if slices.ContainsFunc(z.files, func(f fileInfo) bool { return f.Name == name }) {
		return nil, fmt.Errorf("evidence: file %s exists", name)
	}
	w, err := z.zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
	if err != nil {
		return nil, err
	}
	e := &entryWriter{z: z, w: w, h: crypto.NewDigest(), max: z.limits.FileBytes, info: fileInfo{Name: name, Schema: schema}}
	z.open = e
	return e, nil
}

// Write stores bytes, refusing what would pass a limit.
func (e *entryWriter) Write(p []byte) (int, error) {
	if !e.whole && (e.info.Size+int64(len(p)) > e.max || e.z.total+int64(len(p)) > e.z.limits.BundleBytes) {
		return 0, ErrLimit
	}
	n, err := e.w.Write(p)
	e.h.Write(p[:n])
	e.info.Size += int64(n)
	e.z.total += int64(n)
	return n, err
}

// finish closes the entry and records it for the manifest.
func (e *entryWriter) finish() {
	if !e.done {
		e.done = true
		e.info.Digest = crypto.FormatDigest(e.h.Sum(nil))
		e.info.Records = e.records
		e.z.files = append(e.z.files, e.info)
		e.z.open = nil
	}
}

// Records writes the lines of a JSON Lines file. A section gets one from
// Contribution.File.
type Records struct {
	e     *entryWriter
	limit int
}

// Add writes one record in canonical form. It returns ErrLimit when the record
// does not fit; the section then stops and declares the cut as a gap.
func (r *Records) Add(v any) error {
	line, err := canon.Marshal(v)
	if err != nil {
		return fmt.Errorf("evidence: record cannot be written: %w", err)
	}
	return r.addLine(line)
}

func (r *Records) addLine(line []byte) error {
	if len(line) > maxLine {
		return errors.New("evidence: a record is too large")
	}
	if r.limit > 0 && r.e.records >= int64(r.limit) {
		return ErrLimit
	}
	if _, err := r.e.Write(append(line[:len(line):len(line)], '\n')); err != nil {
		return err
	}
	r.e.records++
	return nil
}

// Count is the number of records written so far.
func (r *Records) Count() int64 { return r.e.records }

// sortedFiles returns the manifest's file list in name order.
func (z *zipWriter) sortedFiles() []fileInfo {
	out := slices.Clone(z.files)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// whole writes a small entry in one piece.
func (z *zipWriter) whole(name, schema string, records int64, data []byte) error {
	e, err := z.create(name, schema)
	if err != nil {
		return err
	}
	e.whole = true
	if _, err := e.Write(data); err != nil {
		z.open = nil
		return err
	}
	e.records = records
	e.finish()
	return nil
}
