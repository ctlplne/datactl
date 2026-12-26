package gateway

import (
	"errors"
	"fmt"
	"time"
)

// A flush covers exactly the callers that joined it before the disk operation
// started. Appends during that operation join a single subsequent flush. An
// append and its registration must hold the same lock, including on errors.
type flush struct {
	done    chan struct{}
	waiting int
	through int64
	err     error
	rewrite bool
	renew   bool
}

func newFlush() *flush { return &flush{done: make(chan struct{})} }

// commitLocked releases mu and waits only for the group this caller joined.
// A timeout refuses the request. The flush can still finish and close the
// file, including when the gateway is shutting down.
func (s *spool) commitLocked() error {
	f := s.next
	f.waiting++
	if !s.busy {
		s.busy = true
		go s.flushAll()
	}
	s.mu.Unlock()
	return s.wait(f)
}

func (s *spool) wait(f *flush) error {
	t := time.NewTimer(s.limit)
	defer t.Stop()
	select {
	case <-f.done:
		return f.err
	case <-t.C:
		return fmt.Errorf("%w: disk did not confirm within %s", errSpoolFull, s.limit)
	}
}

// One flusher owns the descriptor across rotations and shutdown. A regular
// data flush does not hold mu, so other requests can append while it runs.
func (s *spool) flushAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() { s.busy = false }()
	for s.next.waiting > 0 {
		f := s.next
		s.next = newFlush()
		var err error
		switch {
		case f.renew:
			err = s.renewLocked()
		case f.rewrite || s.broken:
			err = s.compact()
		default:
			file, sync := s.f, s.sync
			s.active, f.through = f, s.seq
			s.mu.Unlock()
			err = sync(file)
			s.mu.Lock()
			s.active = nil
			if err == nil {
				s.durable = f.through
			}
		}
		if err != nil {
			// A failed writeback can discard dirty pages, including appends
			// made while it was running. A later successful fsync alone proves
			// nothing about those pages. Refuse both groups and require a
			// durable rewrite from the in-memory state before admitting more.
			s.broken = true
			f.err = errors.Join(errSpoolFull, err)
			if s.next.waiting > 0 {
				s.next.err = f.err
				if s.final == s.next {
					s.next.err = errors.Join(s.next.err, s.f.Close())
				}
				close(s.next.done)
				s.next = newFlush()
			}
		}
		if s.final == f {
			f.err = errors.Join(f.err, s.f.Close())
		}
		close(f.done)
	}
}

// close seals admission before joining the last flush. Repeated close calls
// observe its result and never start a new writer.
func (s *spool) close() error {
	s.mu.Lock()
	if f := s.final; f != nil {
		s.mu.Unlock()
		return s.wait(f)
	}
	s.final = s.next
	if len(s.pending) == 0 && s.dead > 0 {
		s.final.rewrite = true
	}
	return s.commitLocked()
}
