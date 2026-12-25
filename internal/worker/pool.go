package worker

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/reader"
	"github.com/ctlplne/datactl/internal/remote"
)

// opened is a session with the configuration that it was opened with.
type opened struct {
	connector.Session
	key    string
	cancel context.CancelFunc
	since  time.Time
}

func (o *opened) end() {
	_ = o.Close()
	o.cancel()
}

// pool keeps sessions between steps, because signing in can take longer than a
// step. One step at a time uses a session.
type pool struct {
	idle time.Duration
	mu   sync.Mutex
	free []*opened
	done bool
}

func (p *pool) get(key string) *opened {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, o := range p.free {
		if o.key == key {
			p.free = append(p.free[:i], p.free[i+1:]...)
			return o
		}
	}
	return nil
}

// put takes a session back. One that just failed is closed: the next step finds
// out better with a new one.
func (p *pool) put(o *opened, healthy bool) {
	p.mu.Lock()
	keep := healthy && !p.done && p.idle > 0 && len(p.free) < 32
	if keep {
		o.since = time.Now()
		p.free = append(p.free, o)
	}
	p.mu.Unlock()
	if !keep {
		o.end()
	}
}

func (p *pool) tidy(ctx context.Context) {
	if p.idle <= 0 {
		return
	}
	t := time.NewTicker(p.idle / 3)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var old []*opened
		p.mu.Lock()
		kept := p.free[:0]
		for _, o := range p.free {
			if time.Since(o.since) > p.idle {
				old = append(old, o)
			} else {
				kept = append(kept, o)
			}
		}
		p.free = kept
		p.mu.Unlock()
		for _, o := range old {
			o.end()
		}
	}
}

func (p *pool) closeAll() {
	p.mu.Lock()
	all := p.free
	p.free, p.done = nil, true
	p.mu.Unlock()
	for _, o := range all {
		o.end()
	}
}

// session returns an open session for exactly this configuration.
func (w *Worker) session(ctx context.Context, s remote.Source) (*opened, error) {
	b, err := json.Marshal(s) // maps are written in the order of their keys
	if err != nil {
		return nil, err
	}
	key := string(crypto.HashBytes(b))
	if o := w.open.get(key); o != nil {
		return o, nil
	}
	c, err := reader.Known(s.Kind)
	if err != nil {
		return nil, err
	}
	cfg, _, err := w.configured(s, c, "source")
	if err != nil {
		return nil, err
	}
	// The session may outlive this step.
	own, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, cancel)
	sess, err := c.Open(own, cfg)
	if err == nil && !stop() {
		_ = sess.Close()
		err = context.Cause(ctx)
	}
	if err != nil {
		cancel()
		return nil, reader.Explain(err)
	}
	return &opened{Session: sess, key: key, cancel: cancel}, nil
}
