package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/ctlplne/datactl/internal/crypto"
)

// ReadHeader reads what a backup says about itself without a key.
func ReadHeader(r io.Reader) (Header, error) {
	h, _, err := readHeader(r)
	return h, err
}

func readHeader(r io.Reader) (Header, []byte, error) {
	var h Header
	raw, prefix, err := crypto.ReadSealedHeader(r)
	if err != nil {
		return h, nil, err
	}
	if err := json.Unmarshal(raw, &h); err != nil || h.Schema != schemaHeader {
		return h, nil, errors.New("this is not a datactl backup, or it comes from a newer release")
	}
	return h, prefix, nil
}

// visitor receives the parts of a backup in order. Nothing in them is trusted
// before walk returns without an error.
type visitor struct {
	catalog func(catalog) error
	rows    func(table string, part []byte) error
	file    func(name string, b []byte) error
}

// walk reads a whole backup, checks it against its signed manifest and hands
// its parts to the visitor.
func walk(ctx context.Context, r io.Reader, key crypto.RecoveryKey, v visitor) (*Manifest, error) {
	head, prefix, err := readHeader(r)
	if err != nil {
		return nil, err
	}
	body, err := crypto.OpenSealed(r, prefix, head.Keys, key)
	if err != nil {
		return nil, err
	}
	plain, err := zstd.NewReader(body, zstd.WithDecoderConcurrency(2), zstd.WithDecoderMaxMemory(256<<20))
	if err != nil {
		return nil, err
	}
	defer plain.Close()
	w := &walker{v: v, sums: map[string]*tally{}, files: map[string]File{}}
	t := tar.NewReader(plain)
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err == nil {
			err = w.entry(h, t)
		}
		if err != nil {
			return nil, damaged(err)
		}
	}
	// The marked end of the sealed stream has to be reached as well.
	if n, err := io.Copy(io.Discard, plain); err != nil || n > 0 {
		return nil, damaged(err)
	}
	if n, err := io.Copy(io.Discard, body); err != nil || n > 0 {
		return nil, damaged(err)
	}
	m, err := w.finish()
	if err != nil {
		return nil, err
	}
	if m.ID != head.ID || m.Instance != head.Instance {
		return nil, fmt.Errorf("%w: the header belongs to another backup", ErrIncomplete)
	}
	return m, nil
}

func damaged(err error) error {
	switch {
	case err == nil:
		return ErrIncomplete
	case errors.Is(err, errVisitor), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	}
	return fmt.Errorf("%w: %w", ErrIncomplete, err)
}

// errVisitor marks an error of the visitor, for example of a database.
var errVisitor = errors.New("restore")

type tally struct {
	rows, bytes int64
	parts       int
	h           hash.Hash
}

type walker struct {
	v        visitor
	cat      *catalog
	sums     map[string]*tally
	files    map[string]File
	manifest []byte
	sig      []byte
}

func (w *walker) visit(err error) error {
	if err != nil {
		return fmt.Errorf("%w: %w", errVisitor, err)
	}
	return nil
}

func (w *walker) entry(h *tar.Header, r io.Reader) error {
	limit := int64(maxFile)
	switch {
	case h.Name == entryManifest, h.Name == entryCatalog:
		limit = maxManifest
	case strings.HasPrefix(h.Name, tablePrefix):
		limit = 1 << 30 // one part; a single very large row makes a large part
	}
	if h.Typeflag != tar.TypeReg || h.Size > limit || w.manifest != nil && h.Name != entrySignature {
		return fmt.Errorf("unexpected entry %q", h.Name)
	}
	b := make([]byte, h.Size)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	if w.cat == nil && h.Name != entryCatalog {
		return errors.New("the list of tables is not at the start")
	}
	switch {
	case h.Name == entryCatalog && w.cat == nil:
		var c catalog
		if err := json.Unmarshal(b, &c); err != nil || c.Schema != schemaManifest {
			return errors.New("the list of tables cannot be read")
		}
		w.cat = &c
		if w.v.catalog != nil {
			return w.visit(w.v.catalog(c))
		}
		return nil
	case strings.HasPrefix(h.Name, tablePrefix):
		return w.part(h.Name[len(tablePrefix):], b)
	case strings.HasPrefix(h.Name, filePrefix):
		name := h.Name[len(filePrefix):]
		if _, twice := w.files[name]; twice || name == "" || strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, ".") {
			return fmt.Errorf("unexpected entry %q", h.Name)
		}
		w.files[name] = File{Name: name, Size: h.Size, Digest: crypto.Digest(b)}
		if w.v.file != nil {
			return w.visit(w.v.file(name, b))
		}
		return nil
	case h.Name == entryManifest:
		w.manifest = b
		return nil
	case h.Name == entrySignature && w.manifest != nil && w.sig == nil:
		w.sig = b
		return nil
	}
	return fmt.Errorf("unexpected entry %q", h.Name)
}

func (w *walker) part(name string, b []byte) error {
	table, num, _ := strings.Cut(name, "/")
	if !slices.ContainsFunc(w.cat.Tables, func(t Table) bool { return t.Name == table }) {
		return fmt.Errorf("the table %q is not in the list", table)
	}
	s := w.sums[table]
	if s == nil {
		s = &tally{h: crypto.NewDigest()}
		w.sums[table] = s
	}
	if n, err := strconv.Atoi(num); err != nil || n != s.parts+1 {
		return fmt.Errorf("a part of the table %s is missing", table)
	}
	if len(b) == 0 || b[len(b)-1] != '\n' {
		return fmt.Errorf("a part of the table %s ends inside a row", table)
	}
	s.parts++
	s.rows += int64(bytes.Count(b, []byte{'\n'}))
	s.bytes += int64(len(b))
	s.h.Write(b)
	if w.v.rows != nil {
		return w.visit(w.v.rows(table, b))
	}
	return nil
}

func (w *walker) finish() (*Manifest, error) {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrIncomplete}, a...)...)
	}
	var m Manifest
	if w.manifest == nil || w.sig == nil {
		return nil, bad("the manifest is missing")
	}
	if err := json.Unmarshal(w.manifest, &m); err != nil || m.Schema != schemaManifest {
		return nil, bad("the manifest cannot be read")
	}
	signer, err := crypto.ParsePublicKey(m.Signer)
	if err != nil || signer.Purpose != crypto.PurposeBackup || !signer.Verify(w.manifest, w.sig) {
		return nil, bad("the signature of the manifest is wrong")
	}
	if len(m.Tables) != len(w.cat.Tables) {
		return nil, bad("%d tables instead of %d", len(w.cat.Tables), len(m.Tables))
	}
	for i, t := range m.Tables {
		if c := w.cat.Tables[i]; c.Name != t.Name || !slices.Equal(c.Columns, t.Columns) {
			return nil, bad("the list of tables does not match the manifest at %s", t.Name)
		}
		s := w.sums[t.Name]
		if s == nil {
			s = &tally{h: crypto.NewDigest()}
		}
		if s.rows != t.Rows || s.bytes != t.Bytes || s.parts != t.Parts || crypto.FormatDigest(s.h.Sum(nil)) != t.Digest {
			return nil, bad("the table %s has %d rows in %d parts instead of %d rows in %d parts, or other content", t.Name, s.rows, s.parts, t.Rows, t.Parts)
		}
	}
	if len(m.Files) != len(w.files) {
		return nil, bad("%d files instead of %d", len(w.files), len(m.Files))
	}
	for _, f := range m.Files {
		if w.files[f.Name] != f {
			return nil, bad("the file %s is not the one in the manifest", f.Name)
		}
	}
	if len(m.Steps) == 0 || !slices.Equal(m.Steps, w.cat.Steps) {
		return nil, bad("the schema steps do not match")
	}
	return &m, nil
}

// Checked is what a check of a backup found.
type Checked struct {
	Manifest    Manifest
	SignerKnown bool  // it is one of the signers that the operator named
	Events      int64 // audit records whose chain was followed
}

// Check opens a backup completely, compares it with its manifest and follows
// the audit chains in it. It needs no database.
func Check(ctx context.Context, r io.Reader, key crypto.RecoveryKey, signers []crypto.PublicKey) (*Checked, error) {
	out := &Checked{}
	var chain *chainCheck
	var wrapped *keyCheck
	var root crypto.Key
	m, err := walk(ctx, r, key, visitor{
		catalog: func(c catalog) error {
			var err error
			for _, t := range c.Tables {
				switch t.Name {
				case "audit_events":
					chain, err = newChainCheck(t.Columns)
				case "tenant_keys":
					wrapped, err = newKeyCheck(t.Columns)
				}
				if err != nil {
					return err
				}
			}
			return nil
		},
		rows: func(table string, part []byte) error {
			switch {
			case table == "audit_events" && chain != nil:
				return chain.part(part)
			case table == "tenant_keys" && wrapped != nil:
				return wrapped.part(part)
			}
			return nil
		},
		file: func(name string, b []byte) (err error) {
			if name == RootKeyFile {
				root, err = crypto.ParseKey(string(b))
			}
			return err
		},
	})
	if err != nil {
		return nil, err
	}
	out.Manifest = *m
	out.SignerKnown = slices.ContainsFunc(signers, func(k crypto.PublicKey) bool { return k.Text() == m.Signer })
	if chain == nil || wrapped == nil || !root.Valid() {
		return nil, fmt.Errorf("%w: it lacks the audit trail, the keys or the root key", ErrIncomplete)
	}
	if out.Events, err = chain.finish(m.Marks); err != nil {
		return nil, err
	}
	if err := wrapped.finish(root); err != nil {
		return nil, err
	}
	if s, err := SignerOf(root); err != nil || s.Public().Text() != m.Signer {
		return nil, fmt.Errorf("%w: the root key in it is not the one of the installation that signed it", ErrIncomplete)
	}
	return out, nil
}
