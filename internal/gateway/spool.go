package gateway

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/ids"
)

// spool keeps decision records on local disk until the control plane confirms
// them. Records form a hash chain per copy of a gateway, so a removed or
// changed record is detectable. A copy is a state directory: several processes
// can run as one gateway, each with its own, and each numbers its records from
// one. An intent is written before content leaves the gateway and
// the record afterwards; an intent without a record after a crash becomes a
// record with the release status "unknown".
type spool struct {
	mu      sync.Mutex
	copy    string // cpy_…, made once for the directory
	dir     string
	max     int64
	f       *os.File
	size    int64
	seq     int64 // last record written
	acked   int64
	prev    string
	open    map[string]line // intents without a record, by request ID
	pending []gatewayctl.Record
	wake    chan struct{}
	dead    int // records in the file that the control plane has
	// rewrites and rewritten count how often the file was written anew.
	rewrites  int
	rewritten int64
}

type line struct {
	Kind   string             `json:"kind"` // intent, record or ack
	Intent *intent            `json:"intent,omitempty"`
	Record *gatewayctl.Record `json:"record,omitempty"`
	Ack    int64              `json:"ack,omitempty"`
	// Seq and Digest carry the end of the chain when no record is left in the
	// file, so that the next record still follows the last one.
	Seq    int64  `json:"seq,omitempty"`
	Digest string `json:"digest,omitempty"`
}

type intent struct {
	RequestID string            `json:"request_id"`
	At        time.Time         `json:"at"`
	Request   decision.Request  `json:"request"`
	Decision  decision.Decision `json:"decision"`
	Digest    string            `json:"digest"`
	Bytes     int64             `json:"bytes"`
}

// errSpoolFull means records cannot be stored. Enforced requests stop, because
// an operation without evidence is worse than a refused one.
var errSpoolFull = errors.New("gateway: the record store is full or failing")

const (
	defaultSpool = 256 << 20
	maxPending   = 200_000
)

func openSpool(dir string, limit int64) (*spool, error) {
	if limit <= 0 {
		limit = defaultSpool
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &spool{dir: dir, max: limit, open: map[string]line{}, wake: make(chan struct{}, 1), prev: crypto.Digest(nil)}
	if err := s.identify(); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "records.jsonl")
	if err := s.replay(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	s.f = f
	if st, err := f.Stat(); err == nil {
		s.size = st.Size()
	}
	for id, l := range s.open {
		r := gatewayctl.Record{At: l.Intent.At, Request: l.Intent.Request, Decision: l.Intent.Decision,
			Release: gatewayctl.Release{Status: "unknown", Digest: l.Intent.Digest, Bytes: l.Intent.Bytes, Note: "the gateway stopped before the operation finished"}}
		if err := s.write(id, r); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// identify reads or makes the identity of this copy.
func (s *spool) identify() error {
	path := filepath.Join(s.dir, "copy-id")
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		s.copy = ids.Format("cpy", ids.New())
		return writeFile(path, []byte(s.copy+"\n"))
	}
	if err != nil {
		return err
	}
	s.copy = strings.TrimSpace(string(b))
	if _, err := ids.Parse("cpy", s.copy); err != nil {
		return fmt.Errorf("gateway: %s does not hold the identity of a copy; keep the directory as evidence and start with a new one", path)
	}
	return nil
}

// writeFile replaces a small file in one step.
func writeFile(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// renew gives this directory another identity, because a second process uses a
// copy of it and has sent records under the same numbers. The records that
// wait start a chain of their own.
func (s *spool) renew() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fresh := ids.Format("cpy", ids.New())
	s.seq, s.acked, s.prev = 0, 0, crypto.Digest(nil)
	for i := range s.pending {
		r := &s.pending[i]
		r.Seq, r.Prev, r.Digest = s.seq+1, s.prev, ""
		doc, err := canon.Marshal(*r)
		if err != nil {
			return err
		}
		r.Digest = crypto.Digest(doc)
		s.seq, s.prev = r.Seq, r.Digest
	}
	// The records go first. If the process dies in between, the old identity
	// has other records again and this runs once more.
	if err := s.compact(); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(s.dir, "copy-id"), []byte(fresh+"\n")); err != nil {
		return err
	}
	s.copy = fresh
	return nil
}

func (s *spool) identity() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.copy
}

// replay restores state from disk. A torn last line, which a crash can leave,
// is ignored and overwritten by the next append.
func (s *spool) replay(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	r := bufio.NewReaderSize(f, 1<<20)
	var good int64
	for {
		b, err := r.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			if len(b) > 0 {
				return os.Truncate(path, good)
			}
			return nil
		}
		if err != nil {
			return err
		}
		var l line
		if json.Unmarshal(b, &l) != nil {
			return fmt.Errorf("gateway: record file %s is damaged at byte %d; keep it as evidence and start with a new state directory", path, good)
		}
		good += int64(len(b))
		switch l.Kind {
		case "intent":
			s.open[l.Intent.RequestID] = l
		case "record":
			delete(s.open, l.Record.Request.ID)
			s.seq, s.prev = l.Record.Seq, l.Record.Digest
			s.pending = append(s.pending, *l.Record)
		case "ack":
			s.acked = max(s.acked, l.Ack)
			i := 0
			for i < len(s.pending) && s.pending[i].Seq <= s.acked {
				i++
			}
			s.pending = s.pending[i:]
			s.dead += i
			if l.Digest != "" && l.Seq >= s.seq {
				s.seq, s.prev = l.Seq, l.Digest
			}
		}
	}
}

func (s *spool) append(l line, sync bool) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if s.size+int64(len(b)) > s.max || len(s.pending) >= maxPending {
		return errSpoolFull
	}
	if _, err := s.f.Write(b); err != nil {
		return errors.Join(errSpoolFull, err)
	}
	if sync {
		if err := s.f.Sync(); err != nil {
			return errors.Join(errSpoolFull, err)
		}
	}
	s.size += int64(len(b))
	return nil
}

// intend stores an intent durably before content leaves.
func (s *spool) intend(i intent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := line{Kind: "intent", Intent: &i}
	if err := s.append(l, true); err != nil {
		return err
	}
	s.open[i.RequestID] = l
	return nil
}

// record stores the final record of a request.
func (s *spool) record(r gatewayctl.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.write(r.Request.ID, r)
}

func (s *spool) write(id string, r gatewayctl.Record) error {
	r.Seq, r.Prev, r.Digest = s.seq+1, s.prev, ""
	doc, err := canon.Marshal(r)
	if err != nil {
		return err
	}
	r.Digest = crypto.Digest(doc)
	if err := s.append(line{Kind: "record", Record: &r}, false); err != nil {
		return err
	}
	s.seq, s.prev = r.Seq, r.Digest
	delete(s.open, id)
	s.pending = append(s.pending, r)
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

// batch returns records that wait for upload.
func (s *spool) batch(n int) []gatewayctl.Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]gatewayctl.Record(nil), s.pending[:min(n, len(s.pending))]...)
}

func (s *spool) depth() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return int64(len(s.pending))
}

// ack drops uploaded records and compacts the file when most of it is old.
func (s *spool) ack(through int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := 0
	for i < len(s.pending) && s.pending[i].Seq <= through {
		i++
	}
	// Cleared, so that what was sent can be freed before the list is made anew.
	clear(s.pending[:i])
	s.pending = s.pending[i:]
	s.dead += i
	s.acked = max(s.acked, through)
	if len(s.pending) > 0 && !s.worthRewriting() {
		// The note does not fit into a full file; writing it anew makes room.
		if err := s.append(line{Kind: "ack", Ack: through}, false); !errors.Is(err, errSpoolFull) {
			return err
		}
	}
	return s.compact()
}

// worthRewriting tells whether enough of the file is old to write it anew.
// Each rewrite costs what still waits, so it has to free at least as much;
// otherwise a gateway with a backlog spends its time copying it, and new
// records wait. When the file fills half of what it may, an eighth is enough.
func (s *spool) worthRewriting() bool {
	if s.size < 4<<20 {
		return false
	}
	return s.dead >= len(s.pending) || s.size > s.max/2 && s.dead*8 >= len(s.pending)
}

func (s *spool) compact() error {
	path := filepath.Join(s.dir, "records.jsonl")
	tmp, err := os.CreateTemp(s.dir, "records-*.tmp")
	if err != nil {
		return err
	}
	w := bufio.NewWriter(tmp)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	head := line{Kind: "ack", Ack: s.acked}
	if len(s.pending) == 0 {
		head.Seq, head.Digest = s.seq, s.prev
	}
	werr := enc.Encode(head)
	for _, l := range s.open {
		werr = errors.Join(werr, enc.Encode(l))
	}
	for i := range s.pending {
		werr = errors.Join(werr, enc.Encode(line{Kind: "record", Record: &s.pending[i]}))
	}
	werr = errors.Join(werr, w.Flush(), tmp.Sync())
	st, serr := tmp.Stat()
	if err := errors.Join(werr, serr, tmp.Close()); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	_ = s.f.Close()
	if s.f, err = os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600); err != nil {
		return err
	}
	s.size, s.dead = st.Size(), 0
	s.rewrites++
	s.rewritten += s.size
	return nil
}

func (s *spool) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return errors.Join(s.f.Sync(), s.f.Close())
}
