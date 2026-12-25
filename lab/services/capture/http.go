package capture

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

// ErrBodyLimit is returned to a handler when a request body exceeds the limit.
var ErrBodyLimit = errors.New("request body exceeds the capture limit")

const maxHead = 1 << 20

var headEnd = []byte("\r\n\r\n")

// headConn records the bytes of the first request header block read from a
// connection. The server closes each connection after one response, so the
// first block is the only one.
type headConn struct {
	net.Conn
	mu     sync.Mutex
	head   []byte
	sealed bool
	seen   int64
}

func (c *headConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.seen += int64(n)
		if !c.sealed {
			c.head = append(c.head, p[:n]...)
			if i := indexOf(c.head, headEnd); i >= 0 {
				c.head = c.head[:i+len(headEnd)]
				c.sealed = true
			} else if len(c.head) > maxHead {
				c.sealed = true
			}
		}
		c.mu.Unlock()
	}
	return n, err
}

// SetLinger lets handlers force a reset instead of an orderly close.
func (c *headConn) SetLinger(sec int) error {
	if t, ok := c.Conn.(*net.TCPConn); ok {
		return t.SetLinger(sec)
	}
	return nil
}

func (c *headConn) snapshot() ([]byte, bool, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.head...), c.sealed, c.seen
}

func indexOf(b, sep []byte) int {
	for i := 0; i+len(sep) <= len(b); i++ {
		if string(b[i:i+len(sep)]) == string(sep) {
			return i
		}
	}
	return -1
}

type connKey struct{}
type recKey struct{}

type headListener struct{ net.Listener }

func (l headListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &headConn{Conn: c}, nil
}

// ResetConn aborts the connection of a request with a TCP reset when possible.
func ResetConn(r *http.Request) {
	if c, ok := r.Context().Value(connKey{}).(*headConn); ok {
		_ = c.SetLinger(0)
	}
}

// Serve serves h on ln until ctx ends, then shuts down gracefully. Each
// connection serves one request: the capture needs the raw header block of
// each request and a gateway under test does not need keep-alive from a double.
func Serve(ctx context.Context, ln net.Listener, h http.Handler, log *slog.Logger) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       30 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		},
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(headListener{Listener: ln}) }()
	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			_ = srv.Close()
		}
		return nil
	}
}

// Recording is the capture of one request. Handlers call Done before they
// reply so the entry is in the index when the client sees the response.
type Recording struct {
	p    *Pending
	r    *http.Request
	opts Options
	body *teeBody
	head []byte
}

// Options configures the middleware.
type Options struct {
	Listener string
	MaxBody  int64 // bytes, 0 for the default of 512 MiB
	// Meta is added to the entry of every request.
	Meta map[string]string
}

type teeBody struct {
	src   io.ReadCloser
	p     *Pending
	max   int64
	eof   bool
	err   error
	limit bool
}

func (t *teeBody) Read(b []byte) (int, error) {
	if t.err != nil && !errors.Is(t.err, io.EOF) {
		return 0, t.err
	}
	if t.max > 0 && t.p.Bytes() >= t.max {
		t.limit = true
		t.err = ErrBodyLimit
		return 0, ErrBodyLimit
	}
	if t.max > 0 {
		if rem := t.max - t.p.Bytes(); int64(len(b)) > rem {
			b = b[:rem]
		}
	}
	n, err := t.src.Read(b)
	if n > 0 {
		_, _ = t.p.Write(b[:n])
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			t.eof = true
		}
		t.err = err
	}
	return n, err
}

func (t *teeBody) Close() error { return t.src.Close() }

// Middleware records every request that reaches next.
func Middleware(store *Store, opts Options, next http.Handler) http.Handler {
	if opts.MaxBody == 0 {
		opts.MaxBody = 512 << 20
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var head []byte
		if c, ok := r.Context().Value(connKey{}).(*headConn); ok {
			head, _, _ = c.snapshot()
		}
		p, err := store.Begin(head)
		if err != nil {
			http.Error(w, "capture unavailable", http.StatusInternalServerError)
			return
		}
		tb := &teeBody{src: r.Body, p: p, max: opts.MaxBody}
		rec := &Recording{p: p, r: r, opts: opts, body: tb, head: head}
		r.Body = tb
		w.Header().Set("Connection", "close")
		defer rec.Done()
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), recKey{}, rec)))
	})
}

// From returns the recording of a request served through Middleware.
func From(r *http.Request) *Recording {
	rec, _ := r.Context().Value(recKey{}).(*Recording)
	return rec
}

// Seq is the sequence number of the capture.
func (rec *Recording) Seq() int64 { return rec.p.seq }

// Done drains what the client is still sending (bounded), then writes the
// index entry. It is safe to call more than once.
func (rec *Recording) Done() Entry { return rec.finish(true, "") }

// Stop writes the entry without reading more of the body, flagged incomplete
// with the given reason, for a server that refuses or aborts a transfer.
func (rec *Recording) Stop(reason string) Entry { return rec.finish(false, reason) }

func (rec *Recording) finish(drain bool, reason string) Entry {
	tb := rec.body
	if drain && !tb.eof && tb.err == nil && rec.r.ContentLength != 0 {
		_, _ = io.Copy(io.Discard, io.LimitReader(tb, rec.opts.MaxBody))
	}
	r := rec.r
	declared := r.ContentLength
	complete := tb.eof && (declared < 0 || rec.p.Bytes() == declared)
	if rec.r.ContentLength == 0 && tb.err == nil {
		complete = true
	}
	if reason != "" {
		complete = false // refused or aborted by the server: not a full store
	}
	note := ""
	switch {
	case complete:
	case reason != "":
		note = reason
	case tb.limit:
		note = "body_limit"
	case tb.err != nil:
		note = "client_disconnect: " + classify(tb.err)
	default:
		note = "body_not_read"
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	meta := rec.opts.Meta
	e := Entry{
		Listener: rec.opts.Listener, Protocol: "http", Remote: host,
		Method: r.Method, Path: r.RequestURI, Host: r.Host,
		Headers: headerMap2(r.Header), DeclaredLength: declared, Meta: meta,
	}
	if te := r.TransferEncoding; len(te) > 0 && e.Headers != nil {
		e.Headers["Transfer-Encoding"] = te
	}
	return rec.p.Finish(FinishOptions{Entry: e, Complete: complete, Note: note, PartsType: r.Header.Get("Content-Type")})
}

func classify(err error) string {
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "body shorter than declared"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "read error"
	}
}

func headerMap2(h http.Header) map[string][]string {
	m := make(map[string][]string, len(h))
	for k, v := range h {
		m[k] = append([]string(nil), v...)
	}
	return m
}
