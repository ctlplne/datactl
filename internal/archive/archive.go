// Package archive writes signed ZIP files that somebody can check and read
// without datactl: entries whose digests, sizes and record counts stand in a
// canonical manifest, the public keys, and a signature over the manifest.
// Evidence bundles and complete exports are such files. Their formats are in
// docs/reference; the verifier shares no code with this package.
package archive

import (
	"archive/zip"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/keys"
)

const (
	schemaSignature = "datactl.signature/v1"
	schemaKeys      = "datactl.keys/v1"

	maxLine = 1 << 20 // one record; the verifier accepts 4 MiB
)

// ErrFull means that a record does not fit into the limits. What was written
// before stays.
var ErrFull = errors.New("archive: limit reached")

// Limits bound the uncompressed size. Zero means no limit.
type Limits struct {
	FileBytes  int64
	TotalBytes int64
}

// File is what the manifest says about one entry.
type File struct {
	Name    string `json:"name"`
	Digest  string `json:"digest"`
	Size    int64  `json:"size"`
	Records int64  `json:"records"`
	Schema  string `json:"schema"`
}

// Writer writes entries one after the other.
type Writer struct {
	zw     *zip.Writer
	out    *counter
	limits Limits
	total  int64
	files  []File
	open   *Entry
}

// New starts an archive on out.
func New(out io.Writer, l Limits) *Writer {
	c := &counter{w: out, h: crypto.NewDigest()}
	return &Writer{zw: zip.NewWriter(c), out: c, limits: l}
}

// counter counts and hashes what leaves for the destination.
type counter struct {
	w io.Writer
	n int64
	h hash.Hash
}

func (c *counter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	_, _ = c.h.Write(p[:n])
	return n, err
}

// Size is the number of bytes of the archive so far.
func (w *Writer) Size() int64 { return w.out.n }

// Digest is the digest of the archive so far.
func (w *Writer) Digest() string { return crypto.FormatDigest(w.out.h.Sum(nil)) }

// Files returns the finished entries in the order of their names.
func (w *Writer) Files() []File {
	out := slices.Clone(w.files)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Entry is one file of the archive while it is written.
type Entry struct {
	z     *Writer
	w     io.Writer
	info  File
	h     hash.Hash
	done  bool
	small bool // written in one piece, outside the limits for records
}

// Create starts an entry. Only one is open at a time.
func (w *Writer) Create(name, schema string) (*Entry, error) {
	if w.open != nil {
		return nil, fmt.Errorf("archive: %s is still open", w.open.info.Name)
	}
	if slices.ContainsFunc(w.files, func(f File) bool { return f.Name == name }) {
		return nil, fmt.Errorf("archive: %s exists", name)
	}
	zw, err := w.zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
	if err != nil {
		return nil, err
	}
	w.open = &Entry{z: w, w: zw, h: crypto.NewDigest(), info: File{Name: name, Schema: schema}}
	return w.open, nil
}

func over(size, more, limit int64) bool { return limit > 0 && size+more > limit }

// Write stores bytes and refuses what would pass a limit.
func (e *Entry) Write(p []byte) (int, error) {
	if !e.small && (over(e.info.Size, int64(len(p)), e.z.limits.FileBytes) || over(e.z.total, int64(len(p)), e.z.limits.TotalBytes)) {
		return 0, ErrFull
	}
	n, err := e.w.Write(p)
	e.h.Write(p[:n])
	e.info.Size += int64(n)
	e.z.total += int64(n)
	return n, err
}

// Line writes one record.
func (e *Entry) Line(line []byte) error {
	if len(line) > maxLine {
		return errors.New("archive: a record is too large")
	}
	if _, err := e.Write(append(line[:len(line):len(line)], '\n')); err != nil {
		return err
	}
	e.info.Records++
	return nil
}

// Add writes one record in canonical form.
func (e *Entry) Add(v any) error {
	line, err := canon.Marshal(v)
	if err != nil {
		return fmt.Errorf("archive: the record cannot be written: %w", err)
	}
	return e.Line(line)
}

// Name is the name of the entry.
func (e *Entry) Name() string { return e.info.Name }

// Records is the number of records written.
func (e *Entry) Records() int64 { return e.info.Records }

// Size is the number of bytes written.
func (e *Entry) Size() int64 { return e.info.Size }

// Close ends the entry and lists it for the manifest.
func (e *Entry) Close() {
	if e.done {
		return
	}
	e.done = true
	e.info.Digest = crypto.FormatDigest(e.h.Sum(nil))
	e.z.files = append(e.z.files, e.info)
	e.z.open = nil
}

// Whole writes a small entry in one piece.
func (w *Writer) Whole(name, schema string, records int64, data []byte) error {
	e, err := w.Create(name, schema)
	if err != nil {
		return err
	}
	e.small = true
	if _, err := e.Write(data); err != nil {
		w.open = nil
		return err
	}
	e.info.Records = records
	e.Close()
	return nil
}

// Keys writes keys.json, the history of the public keys that sign checkpoints
// and archives.
func (w *Writer) Keys(list []keys.PublicKey) error {
	type rec struct {
		CreatedAt string `json:"created_at"`
		ID        string `json:"id"`
		Public    string `json:"public_key"`
		Purpose   string `json:"purpose"`
		RetiredAt string `json:"retired_at,omitempty"`
		RevokedAt string `json:"revoked_at,omitempty"`
	}
	out := []rec{}
	for _, k := range list {
		if k.Purpose != string(crypto.PurposeAudit) && k.Purpose != string(crypto.PurposeEvidence) {
			continue
		}
		x := rec{CreatedAt: Time(k.CreatedAt), ID: k.ID, Public: k.Public, Purpose: k.Purpose}
		if k.RetiredAt != nil {
			x.RetiredAt = Time(*k.RetiredAt)
		}
		if k.RevokedAt != nil {
			x.RevokedAt = Time(*k.RevokedAt)
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b rec) int {
		if c := strings.Compare(a.CreatedAt, b.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	body, err := canon.Marshal(map[string]any{"schema": schemaKeys, "keys": out})
	if err != nil {
		return err
	}
	return w.Whole("keys.json", schemaKeys, int64(len(out)), body)
}

// Seal writes the manifest and its signature and ends the archive. An archive
// without them was cut off.
func (w *Writer) Seal(manifest any, signer crypto.SigningKey) error {
	if w.open != nil {
		return fmt.Errorf("archive: %s is still open", w.open.info.Name)
	}
	body, err := canon.Marshal(manifest)
	if err != nil {
		return fmt.Errorf("archive: manifest: %w", err)
	}
	id := signer.Public().ID()
	sig, err := canon.Marshal(map[string]any{"schema": schemaSignature, "algorithm": "ed25519", "purpose": string(crypto.PurposeEvidence),
		"key_id": id, "signature": base64.StdEncoding.EncodeToString(signer.Sign(body))})
	if err != nil {
		return err
	}
	if err := w.Whole("manifest.json", "", 0, body); err != nil {
		return err
	}
	if err := w.Whole("manifest.sig", "", 0, sig); err != nil {
		return err
	}
	return w.zw.Close()
}

// Time is the format of times in records: RFC 3339, UTC, six fractional digits.
func Time(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000Z") }
