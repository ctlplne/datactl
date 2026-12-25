package capture

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// TB is the part of testing.TB the helpers need, so this package does not
// import testing into binaries.
type TB interface {
	Helper()
	Fatalf(format string, args ...any)
	Cleanup(func())
	TempDir() string
}

// StartHTTP serves h on a loopback port for the duration of a test and returns
// host:port.
func StartHTTP(tb TB, h http.Handler) string {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = Serve(ctx, ln, h, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	tb.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String()
}

// WaitEntry polls the store until n entries are finished or the deadline passes.
func WaitEntry(tb TB, s *Store, n int) []Entry {
	tb.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if e := s.Entries(); len(e) >= n {
			return e
		}
		if time.Now().After(deadline) {
			tb.Fatalf("timed out waiting for %d capture entries, have %d", n, len(s.Entries()))
		}
		time.Sleep(5 * time.Millisecond)
	}
}
