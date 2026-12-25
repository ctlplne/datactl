package gatewayctl

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// Bus wakes requests that wait for a new bundle. It uses PostgreSQL
// notifications, so a change made through one server reaches gateways that
// wait on another. Waiters also poll slowly, because notifications can be lost
// while a connection is re-established.
type Bus struct {
	mu      sync.Mutex
	waiters map[string]map[chan struct{}]struct{}
}

// NewBus returns an empty bus.
func NewBus() *Bus { return &Bus{waiters: map[string]map[chan struct{}]struct{}{}} }

// Subscribe returns a channel that closes when a bundle of the key changes.
func (b *Bus) Subscribe(key string) (<-chan struct{}, func()) {
	ch := make(chan struct{})
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.waiters[key] == nil {
		b.waiters[key] = map[chan struct{}]struct{}{}
	}
	b.waiters[key][ch] = struct{}{}
	return ch, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if m := b.waiters[key]; m != nil {
			delete(m, ch)
			if len(m) == 0 {
				delete(b.waiters, key)
			}
		}
	}
}

func (b *Bus) wake(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.waiters[key] {
		close(ch)
	}
	delete(b.waiters, key)
}

func (b *Bus) wakeAll() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, m := range b.waiters {
		for ch := range m {
			close(ch)
		}
		delete(b.waiters, k)
	}
}

// Listen receives notifications until ctx ends and reconnects after failures.
func (b *Bus) Listen(ctx context.Context, dsn string, log *slog.Logger) {
	for ctx.Err() == nil {
		if err := b.listen(ctx, dsn); err != nil && ctx.Err() == nil {
			log.WarnContext(ctx, "bundle notifications interrupted; gateways fall back to polling", "error", err)
			b.wakeAll()
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
		}
	}
}

func (b *Bus) listen(ctx context.Context, dsn string) error {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	// Bundles, and the steps of workers at other sites. Keys of one kind never
	// look like keys of the other.
	for _, channel := range []string{"datactl_bundle", "datactl_worker"} {
		if _, err := conn.Exec(ctx, "LISTEN "+channel); err != nil {
			return err
		}
	}
	b.wakeAll() // something may have changed while we were away
	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		b.wake(n.Payload)
	}
}
