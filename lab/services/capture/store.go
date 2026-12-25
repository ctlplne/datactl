// Package capture stores network traffic exactly as received so that an
// evaluator can prove from the outside what a destination was given. It has no
// knowledge of the product: it records bytes and never interprets them, except
// to split multipart bodies into parts.
package capture

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// IndexName is the append-only index inside a capture directory.
const IndexName = "index.jsonl"

// Part is one multipart part, stored in its own file.
type Part struct {
	Index       int                 `json:"index"`
	Name        string              `json:"name,omitempty"`
	Filename    string              `json:"filename,omitempty"`
	ContentType string              `json:"content_type,omitempty"`
	Headers     map[string][]string `json:"headers,omitempty"`
	Bytes       int64               `json:"bytes"`
	SHA256      string              `json:"sha256"`
	File        string              `json:"file"`
	Complete    bool                `json:"complete"`
}

// Envelope is the SMTP envelope of a stored message.
type Envelope struct {
	From string   `json:"from"`
	To   []string `json:"to"`
	Helo string   `json:"helo,omitempty"`
	TLS  bool     `json:"tls"`
}

// Entry is one line of index.jsonl.
type Entry struct {
	Seq            int64               `json:"seq"`
	Time           time.Time           `json:"time"`
	Listener       string              `json:"listener"`
	Protocol       string              `json:"protocol"`
	Remote         string              `json:"remote,omitempty"`
	Method         string              `json:"method,omitempty"`
	Path           string              `json:"path,omitempty"`
	Host           string              `json:"host,omitempty"`
	Headers        map[string][]string `json:"headers,omitempty"`
	DeclaredLength int64               `json:"declared_length"`
	Bytes          int64               `json:"bytes"`
	SHA256         string              `json:"sha256"`
	Complete       bool                `json:"complete"`
	Note           string              `json:"note,omitempty"`
	HeadFile       string              `json:"head_file,omitempty"`
	BodyFile       string              `json:"body_file"`
	Parts          []Part              `json:"parts,omitempty"`
	Envelope       *Envelope           `json:"envelope,omitempty"`
	Meta           map[string]string   `json:"meta,omitempty"`
}

// Store is an append-only capture directory.
type Store struct {
	dir     string
	mu      sync.Mutex
	seq     int64
	idx     *os.File
	entries []Entry
}

// Open creates the directory when needed and loads the existing index so the
// sequence continues after a restart.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create capture directory: %w", err)
	}
	existing, err := Load(dir)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, IndexName), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open index: %w", err)
	}
	s := &Store{dir: dir, idx: f, entries: existing}
	for _, e := range existing {
		s.seq = max(s.seq, e.Seq)
	}
	// Sequence numbers are also taken by files of requests that never finished.
	if names, err := filepath.Glob(filepath.Join(dir, "*.body")); err == nil {
		for _, n := range names {
			var v int64
			if _, err := fmt.Sscanf(filepath.Base(n), "%d.body", &v); err == nil {
				s.seq = max(s.seq, v)
			}
		}
	}
	return s, nil
}

// Dir returns the directory.
func (s *Store) Dir() string { return s.dir }

// Close closes the index.
func (s *Store) Close() error { return s.idx.Close() }

// Load reads index.jsonl of a capture directory without opening it for writing.
func Load(dir string) ([]Entry, error) {
	f, err := os.Open(filepath.Join(dir, IndexName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open index: %w", err)
	}
	defer func() { _ = f.Close() }()
	var out []Entry
	br := bufio.NewReaderSize(f, 1<<20)
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var e Entry
			if jerr := json.Unmarshal(line, &e); jerr != nil {
				return nil, fmt.Errorf("index line: %w", jerr)
			}
			out = append(out, e)
		}
		if err != nil {
			break
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out, nil
}

// Entries returns a copy of all finished entries ordered by sequence.
func (s *Store) Entries() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slicesClone(s.entries)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out
}

func slicesClone(e []Entry) []Entry { return append([]Entry(nil), e...) }

// Get returns one entry.
func (s *Store) Get(seq int64) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries {
		if e.Seq == seq {
			return e, true
		}
	}
	return Entry{}, false
}

// TotalBytes is the sum of stored body bytes, used for quotas.
func (s *Store) TotalBytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for _, e := range s.entries {
		n += e.Bytes
	}
	return n
}

// Pending is a capture in progress.
type Pending struct {
	store *Store
	seq   int64
	file  *os.File
	h     hash.Hash
	n     int64
	once  sync.Once
	entry Entry
}

// Begin allocates a sequence number and opens the body file. head, when not
// empty, is stored byte for byte as the raw header block.
func (s *Store) Begin(head []byte) (*Pending, error) {
	s.mu.Lock()
	s.seq++
	seq := s.seq
	s.mu.Unlock()
	f, err := os.OpenFile(filepath.Join(s.dir, fmt.Sprintf("%08d.body", seq)), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create body file: %w", err)
	}
	p := &Pending{store: s, seq: seq, file: f, h: sha256.New()}
	p.entry.Seq = seq
	p.entry.Time = time.Now().UTC()
	p.entry.BodyFile = fmt.Sprintf("%08d.body", seq)
	if len(head) > 0 {
		name := fmt.Sprintf("%08d.head", seq)
		if err := os.WriteFile(filepath.Join(s.dir, name), head, 0o600); err != nil { //nolint:gosec // path is built from the store directory and a sequence number
			_ = f.Close()
			return nil, fmt.Errorf("write head file: %w", err)
		}
		p.entry.HeadFile = name
	}
	return p, nil
}

// Seq is the sequence number.
func (p *Pending) Seq() int64 { return p.seq }

// Bytes is the number of body bytes written so far.
func (p *Pending) Bytes() int64 { return p.n }

// Write appends body bytes.
func (p *Pending) Write(b []byte) (int, error) {
	n, err := p.file.Write(b)
	p.h.Write(b[:n])
	p.n += int64(n)
	return n, err
}

// FinishOptions describes the entry written at the end of a capture.
type FinishOptions struct {
	Entry          Entry // Listener, Protocol, Method, Path, Headers and so on
	Complete       bool
	Note           string
	PartsType      string // Content-Type of the multipart body, empty for none
	PartsOffset    int64  // where the multipart body starts inside the body file
	PartsMayBeCut  bool
	SkipPartsSplit bool
}

// Finish closes the body, splits multipart parts and appends the index line.
// Only the first call has an effect.
func (p *Pending) Finish(o FinishOptions) Entry {
	p.once.Do(func() {
		_ = p.file.Close()
		e := o.Entry
		e.Seq = p.seq
		e.Time = p.entry.Time
		e.BodyFile = p.entry.BodyFile
		e.HeadFile = p.entry.HeadFile
		e.Bytes = p.n
		e.SHA256 = hex.EncodeToString(p.h.Sum(nil))
		e.Complete = o.Complete
		e.Note = o.Note
		if !o.SkipPartsSplit && o.PartsType != "" {
			e.Parts = splitParts(p.store.dir, p.seq, e.BodyFile, o.PartsType, o.PartsOffset)
		}
		p.entry = e
		p.store.append(e)
	})
	return p.entry
}

func (s *Store) append(e Entry) {
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.idx.Write(append(line, '\n'))
	_ = s.idx.Sync()
	s.entries = append(s.entries, e)
}

// splitParts writes every multipart part of the stored body to its own file.
// A body that ends inside a part yields that part flagged incomplete.
func splitParts(dir string, seq int64, bodyFile, contentType string, offset int64) []Part {
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.HasPrefix(mt, "multipart/") || params["boundary"] == "" {
		return nil
	}
	f, err := os.Open(filepath.Join(dir, bodyFile))
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil
		}
	}
	mr := multipart.NewReader(bufio.NewReaderSize(f, 1<<16), params["boundary"])
	var parts []Part
	for i := 0; ; i++ {
		p, err := mr.NextRawPart()
		if err != nil {
			break
		}
		name := fmt.Sprintf("%08d.part%02d", seq, i)
		out, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			break
		}
		h := sha256.New()
		n, cerr := io.Copy(io.MultiWriter(out, h), p)
		_ = out.Close()
		ct := p.Header.Get("Content-Type")
		parts = append(parts, Part{
			Index: i, Name: p.FormName(), Filename: p.FileName(), ContentType: ct,
			Headers: headerMap(p.Header), Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil)),
			File: name, Complete: cerr == nil,
		})
		if cerr != nil {
			break
		}
	}
	return parts
}

func headerMap(h textproto.MIMEHeader) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	m := make(map[string][]string, len(h))
	for k, v := range h {
		m[k] = append([]string(nil), v...)
	}
	return m
}
