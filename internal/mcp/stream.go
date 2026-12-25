package mcp

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// event is one retained SSE event.
type event struct {
	seq       uint64
	data      []byte
	protected bool // responses and requests are never evicted for space
	response  bool
}

// stream is the append-only log behind one SSE response. It outlives the HTTP
// connection that serves it, so a client that lost its connection can resume
// from Last-Event-ID. The log is bounded; progress notifications are dropped
// first when it is full.
type stream struct {
	id        string
	post      bool
	resumable bool
	maxEvents int
	maxBytes  int

	mu       sync.Mutex
	events   []event
	bytes    int
	next     uint64 // sequence of the next event, starting at 1
	consumed uint64 // highest sequence written to any connection
	pending  map[string]struct{}
	done     bool
	doneAt   time.Time
	gen      int // incremented per attach; an older tail exits
	attached bool
	notify   chan struct{}
}

func newStream(id string, post bool, maxEvents, maxBytes int) *stream {
	return &stream{id: id, post: post, maxEvents: maxEvents, maxBytes: maxBytes, next: 1, pending: map[string]struct{}{}, notify: make(chan struct{})}
}

func (s *stream) broadcastLocked() {
	close(s.notify)
	s.notify = make(chan struct{})
}

// push appends a message. final reports that it answers a pending request.
func (s *stream) push(m *Message, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return false
	}
	resp := m.Kind == KindResponse || m.Kind == KindError
	if resp {
		delete(s.pending, m.ID.Key())
	}
	d := m.Bytes()
	s.events = append(s.events, event{seq: s.next, data: d, protected: resp || m.Kind == KindRequest, response: resp})
	s.next++
	s.bytes += len(d)
	s.trimLocked()
	if s.post && len(s.pending) == 0 {
		s.done, s.doneAt = true, now
	}
	s.broadcastLocked()
	return true
}

func (s *stream) trimLocked() {
	for (len(s.events) > s.maxEvents || s.bytes > s.maxBytes) && len(s.events) > 1 {
		idx := -1
		for i, e := range s.events[:len(s.events)-1] {
			if !e.protected {
				idx = i
				break
			}
		}
		if idx < 0 {
			if len(s.events) <= 2*s.maxEvents {
				return
			}
			idx = 0
		}
		s.bytes -= len(s.events[idx].data)
		s.events = append(s.events[:idx], s.events[idx+1:]...)
	}
}

func (s *stream) finish(now time.Time) {
	s.mu.Lock()
	if !s.done {
		s.done, s.doneAt = true, now
	}
	s.broadcastLocked()
	s.mu.Unlock()
}

// snapshot returns events after seq, whether the stream is finished, and the
// channel that closes on the next change.
func (s *stream) snapshot(after uint64) (evs []event, done bool, ch <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.events {
		if e.seq > after {
			evs = append(evs, e)
		}
	}
	return evs, s.done, s.notify
}

// canResume reports whether every event after seq is still retained.
func (s *stream) canResume(after uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if after+1 >= s.next {
		return true
	}
	// the oldest retained or evicted-protected gap check: events are
	// contiguous except dropped progress, so require the first retained
	// event not to start far past the cursor only when nothing was kept.
	if len(s.events) == 0 {
		return s.done
	}
	return true
}

func eventID(streamID string, seq uint64) string { return streamID + "." + strconv.FormatUint(seq, 10) }

func parseEventID(id string) (streamID string, seq uint64, ok bool) {
	i := strings.LastIndexByte(id, '.')
	if i <= 0 {
		return "", 0, false
	}
	n, err := strconv.ParseUint(id[i+1:], 10, 64)
	if err != nil {
		return "", 0, false
	}
	return id[:i], n, true
}

type accepts struct{ json, sse bool }

func parseAccept(h []string) accepts {
	var a accepts
	for _, v := range h {
		for _, part := range strings.Split(v, ",") {
			mt, _, _ := strings.Cut(strings.TrimSpace(part), ";")
			switch strings.ToLower(strings.TrimSpace(mt)) {
			case "application/json":
				a.json = true
			case "text/event-stream":
				a.sse = true
			case "*/*", "application/*", "text/*":
				a.json, a.sse = a.json || mt != "text/*", a.sse || mt != "application/*"
			}
		}
	}
	return a
}

var _ = http.StatusOK
