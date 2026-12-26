package gateway

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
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
	lastAck time.Time
	durable int64  // last record confirmed by a flush
	active  *flush // covers appends through active.through
	// rewrites and rewritten count how often the file was written anew.
	rewrites  int
	rewritten int64

	// The queue has only one active group and one collecting group. The
	// number of requests in them is bounded by the store's admission limits.
	next     *flush
	final    *flush
	busy     bool
	broken   bool
	sync     func(*os.File) error
	limit    time.Duration
	reserved int64 // room for the records of admitted operations
}

type line struct {
	Kind   string             `json:"kind"` // intent, record or ack
	Intent *intent            `json:"intent,omitempty"`
	Record *gatewayctl.Record `json:"record,omitempty"`
	Ack    int64              `json:"ack,omitempty"`
	// Seq and Digest carry the end of the chain when no record is left in the
	// file, so that the next record still follows the last one.
	Seq     int64  `json:"seq,omitempty"`
	Digest  string `json:"digest,omitempty"`
	reserve int64  // in memory only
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
	defaultSpool      = 256 << 20
	maxPending        = 200_000
	maxSpoolLineBytes = 1 << 20
	flushLimit        = 10 * time.Second
)

func openSpool(dir string, limit int64) (*spool, error) {
	return openSpoolOn(dir, limit, datasync)
}

func openSpoolOn(dir string, limit int64, sync func(*os.File) error) (*spool, error) {
	if limit <= 0 {
		limit = defaultSpool
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &spool{dir: dir, max: limit, open: map[string]line{}, wake: make(chan struct{}, 1), prev: crypto.Digest(nil), next: newFlush(), sync: sync, limit: flushLimit}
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
	st, err := f.Stat()
	if err = errors.Join(err, syncDirectory(dir)); err != nil {
		_ = f.Close()
		return nil, err
	}
	s.size = st.Size()
	if len(s.open) != 0 {
		// Replace interrupted intents with unknown records in one atomic
		// rewrite. Even an older, full file can recover and drain. A crash
		// before the rename leaves the original intents available.
		interrupted := make([]*intent, 0, len(s.open))
		for _, l := range s.open {
			interrupted = append(interrupted, l.Intent)
		}
		slices.SortFunc(interrupted, func(a, b *intent) int {
			if d := a.At.Compare(b.At); d != 0 {
				return d
			}
			return strings.Compare(a.RequestID, b.RequestID)
		})
		for _, i := range interrupted {
			r := gatewayctl.Record{At: i.At, Request: i.Request, Decision: i.Decision,
				Release: gatewayctl.Release{Status: "unknown", Digest: i.Digest, Bytes: i.Bytes, Note: "the gateway stopped before the operation finished"}}
			if err := s.write(r, true); err != nil {
				_ = f.Close()
				return nil, err
			}
		}
		if err := s.compact(); err != nil {
			_ = s.f.Close()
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
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

// renew gives this directory another identity, because a second process uses a
// copy of it and has sent records under the same numbers. The records that
// wait start a chain of their own.
func (s *spool) renew() error {
	s.mu.Lock()
	if s.final != nil {
		s.mu.Unlock()
		return errSpoolFull
	}
	s.next.renew = true
	return s.commitLocked()
}

func (s *spool) renewLocked() error {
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
	r := bufio.NewReaderSize(f, maxSpoolLineBytes)
	var good int64
	for {
		b, err := r.ReadSlice('\n')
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
		if json.Unmarshal(b, &l) != nil || !s.validLine(l) {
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
			clear(s.pending[:i])
			s.pending = s.pending[i:]
			s.dead += i
			if l.Digest != "" && l.Seq >= s.seq {
				s.seq, s.prev = l.Seq, l.Digest
			}
		}
	}
}

// Check the shape before following pointers from disk. The first pending
// record in a compacted file follows the acknowledged prefix.
func (s *spool) validLine(l line) bool {
	switch l.Kind {
	case "intent":
		return l.Intent != nil && l.Record == nil && l.Intent.RequestID != "" &&
			l.Intent.RequestID == l.Intent.Request.ID && len(s.open) < maxPending
	case "record":
		r := l.Record
		if r == nil || l.Intent != nil || len(s.pending) >= maxPending || r.Seq < 1 ||
			r.Seq != max(s.acked, s.seq)+1 || (s.seq != 0 || s.acked == 0) && r.Prev != s.prev {
			return false
		}
		body := *r
		body.Digest = ""
		raw, err := canon.Marshal(body)
		return err == nil && crypto.Digest(raw) == r.Digest
	case "ack":
		return l.Intent == nil && l.Record == nil && l.Ack >= 0 &&
			(s.seq == 0 || l.Ack <= s.seq) && (l.Seq == 0 || l.Seq == l.Ack && l.Digest != "")
	}
	return false
}

// append reserves both a slot and space for a future record when it admits an
// intent. That reservation follows the intent across compaction.
func (s *spool) append(l *line) error {
	if s.final != nil {
		return errSpoolFull
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	// gatewayctl accepts records of up to 256 KiB. Keep room for an
	// interrupted intent to turn into such a record after a restart.
	if len(b) > 256<<10 {
		return errSpoolFull
	}
	reserved := s.reserved
	count := len(s.pending) + len(s.open)
	switch l.Kind {
	case "intent":
		// The release, chain digests and sequence in an unknown record fit
		// in this allowance in addition to the request and decision.
		l.reserve = int64(len(b)) + 512
		if l.reserve > 256<<10 {
			return errSpoolFull
		}
		reserved += l.reserve
		count++
	case "record":
		if old, ok := s.open[l.Record.Request.ID]; ok {
			reserved -= old.reserve
		} else {
			count++
		}
	}
	if s.size+int64(len(b))+reserved > s.max || count > maxPending {
		return errSpoolFull
	}
	if s.broken {
		// A short write can leave a torn line. Never append behind it or
		// rely on a second fsync to repair a failed writeback.
		if s.busy {
			return errSpoolFull
		}
		if err := s.compact(); err != nil {
			return errors.Join(errSpoolFull, err)
		}
	}
	if _, err := s.f.Write(b); err != nil {
		s.broken = true
		return errors.Join(errSpoolFull, err)
	}
	s.size += int64(len(b))
	s.reserved = reserved
	return nil
}

// intend stores an intent durably before content leaves.
func (s *spool) intend(i intent) error {
	s.mu.Lock()
	if _, exists := s.open[i.RequestID]; exists || i.RequestID == "" || i.RequestID != i.Request.ID {
		s.mu.Unlock()
		return errSpoolFull
	}
	l := line{Kind: "intent", Intent: &i}
	if err := s.append(&l); err != nil {
		s.mu.Unlock()
		return err
	}
	s.open[i.RequestID] = l
	return s.commitLocked()
}

// record stores a final observation. Its intent, if any, was flushed before
// the release. The uploader flushes the observation before sending it.
func (s *spool) record(r gatewayctl.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.write(r, false)
}

// recordBeforeRelease serves decisions that are themselves the permission to
// act. No separate intent precedes those decisions.
func (s *spool) recordBeforeRelease(r gatewayctl.Record) error {
	s.mu.Lock()
	if err := s.write(r, false); err != nil {
		s.mu.Unlock()
		return err
	}
	return s.commitLocked()
}

func (s *spool) write(r gatewayctl.Record, recovering bool) error {
	r.Seq, r.Prev, r.Digest = s.seq+1, s.prev, ""
	doc, err := canon.Marshal(r)
	if err != nil {
		return err
	}
	r.Digest = crypto.Digest(doc)
	if !recovering {
		if err := s.append(&line{Kind: "record", Record: &r}); err != nil {
			return err
		}
	}
	s.seq, s.prev = r.Seq, r.Digest
	delete(s.open, r.Request.ID)
	s.pending = append(s.pending, r)
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

// forUpload ensures a crash cannot recycle a sequence already sent to the
// control plane. A failed flush is visible to the uploader.
func (s *spool) forUpload(n int) ([]gatewayctl.Record, error) {
	s.mu.Lock()
	if s.final != nil || n <= 0 {
		s.mu.Unlock()
		return nil, errSpoolFull
	}
	if len(s.pending) == 0 {
		// Periodic uploads also reclaim a quiet store. A constant stream
		// of small acknowledgements is instead bounded by the size check.
		if s.broken || s.dead > 0 && time.Since(s.lastAck) >= 2*time.Second {
			s.next.rewrite = true
			return nil, s.commitLocked()
		}
		s.mu.Unlock()
		return nil, nil
	}
	out := slices.Clone(s.pending[:min(n, len(s.pending))])
	through := out[len(out)-1].Seq
	var err error
	switch {
	case !s.broken && through <= s.durable:
		s.mu.Unlock()
	case !s.broken && s.active != nil && through <= s.active.through:
		f := s.active
		s.mu.Unlock()
		err = s.wait(f)
	default:
		err = s.commitLocked()
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *spool) depth() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return int64(len(s.pending))
}

// ack drops uploaded records and compacts the file when most of it is old.
func (s *spool) ack(through int64) error {
	s.mu.Lock()
	if s.final != nil || through < s.acked || through > s.seq {
		s.mu.Unlock()
		return errSpoolFull
	}
	i := 0
	for i < len(s.pending) && s.pending[i].Seq <= through {
		i++
	}
	// Cleared, so that what was sent can be freed before the list is made anew.
	clear(s.pending[:i])
	s.pending = s.pending[i:]
	s.dead += i
	s.acked = max(s.acked, through)
	s.lastAck = time.Now()
	// An empty queue between requests used to rewrite the entire store
	// and flush a new file on every acknowledgement. Keep a bounded tail
	// instead, and reclaim it promptly after a large drain.
	if !s.worthRewriting() && (len(s.pending) != 0 || s.size < min(s.max/2, 256<<10)) {
		if err := s.append(&line{Kind: "ack", Ack: through}); !errors.Is(err, errSpoolFull) {
			s.mu.Unlock()
			return err
		}
	}
	s.next.rewrite = true
	return s.commitLocked()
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
	defer func() { _ = os.Remove(tmp.Name()) }()
	w := bufio.NewWriter(tmp)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	head := line{Kind: "ack", Ack: s.acked}
	if len(s.pending) == 0 {
		head.Seq, head.Digest = s.seq, s.prev
	} else if s.acked > 0 {
		// Retain the link across the removed prefix. Older files only
		// stored the sequence of that prefix when records remained.
		head.Seq, head.Digest = s.acked, s.pending[0].Prev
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
	if err := errors.Join(werr, serr); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = tmp.Close()
		return err
	}
	// The temporary descriptor is positioned at the end. Keep it to avoid
	// failing a second open after the replacement is already visible.
	_ = s.f.Close()
	s.f = tmp
	if err := syncDirectory(s.dir); err != nil {
		s.broken = true
		return err
	}
	s.broken = false
	s.durable = s.seq
	s.size, s.dead = st.Size(), 0
	s.rewrites++
	s.rewritten += s.size
	return nil
}
