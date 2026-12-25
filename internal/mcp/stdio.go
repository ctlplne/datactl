package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ErrBadFrame marks a line that could not be decoded as a message. The
// connection stays usable; the caller decides how to answer.
var ErrBadFrame = errors.New("mcp: bad frame")

// StdioConn carries newline-delimited JSON-RPC messages over a reader and a
// writer: stdin and stdout of a server process, or the pipes of a launched
// child. Messages never contain raw newlines; a line longer than the limit
// is discarded and reported as ErrBadFrame wrapping ErrTooLarge.
type StdioConn struct {
	lim  Limits
	in   io.Reader
	wmu  sync.Mutex
	out  io.Writer
	cl   func() error
	once sync.Once
	ch   chan frame
	done chan struct{}
	cls  sync.Once
	info Info
}

type frame struct {
	m   *Message
	err error
}

// NewStdioConn wraps in and out. closer is called by Close and may be nil.
func NewStdioConn(in io.Reader, out io.Writer, lim Limits, closer func() error) *StdioConn {
	return &StdioConn{lim: lim.norm(), in: in, out: out, cl: closer, ch: make(chan frame, 16), done: make(chan struct{}), info: Info{Transport: "stdio"}}
}

func (c *StdioConn) readLoop() {
	defer close(c.ch)
	br := bufio.NewReaderSize(c.in, 64<<10)
	emit := func(f frame) bool {
		select {
		case c.ch <- f:
			return true
		case <-c.done:
			return false
		}
	}
	var line []byte
	over := false
	for {
		chunk, err := br.ReadSlice('\n')
		if !over {
			line = append(line, chunk...)
			if len(line) > c.lim.MaxMessageBytes+1 {
				over = true
				line = nil
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil && len(chunk) == 0 && len(line) == 0 && !over {
			if !errors.Is(err, io.EOF) {
				emit(frame{err: err})
			}
			return
		}
		switch {
		case over:
			if !emit(frame{err: fmt.Errorf("%w: %w", ErrBadFrame, ErrTooLarge)}) {
				return
			}
		default:
			t := bytes.TrimSpace(line)
			if len(t) > 0 {
				m, perr := Parse(t, c.lim)
				f := frame{m: m}
				if perr != nil {
					f = frame{err: fmt.Errorf("%w: %w", ErrBadFrame, perr)}
				}
				if !emit(f) {
					return
				}
			}
		}
		line, over = nil, false
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			if !errors.Is(err, io.EOF) {
				emit(frame{err: err})
			}
			return
		}
	}
}

// Recv implements Conn.
func (c *StdioConn) Recv(ctx context.Context) (*Message, error) {
	c.once.Do(func() { go c.readLoop() })
	select {
	case f, ok := <-c.ch:
		if !ok {
			return nil, io.EOF
		}
		return f.m, f.err
	case <-c.done:
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Send implements Conn.
func (c *StdioConn) Send(ctx context.Context, m *Message) error {
	select {
	case <-c.done:
		return ErrClosed
	default:
	}
	b := m.Bytes()
	if bytes.ContainsAny(b, "\r\n") {
		var buf bytes.Buffer
		if err := json.Compact(&buf, b); err != nil {
			return err
		}
		b = buf.Bytes()
	}
	line := make([]byte, 0, len(b)+1)
	line = append(append(line, b...), '\n')
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.out.Write(line)
	return err
}

// Close implements Conn.
func (c *StdioConn) Close() error {
	var err error
	c.cls.Do(func() {
		close(c.done)
		if c.cl != nil {
			err = c.cl()
		}
	})
	return err
}

// Info implements Conn.
func (c *StdioConn) Info() Info { return c.info }

// ServeStdio serves h over the process's own standard streams (or any pair of
// streams) until the input ends.
func ServeStdio(ctx context.Context, h Handler, in io.Reader, out io.Writer, lim Limits, hook Hook) {
	c := NewStdioConn(in, out, lim, nil)
	defer func() { _ = c.Close() }()
	h.Serve(ctx, Intercept(c, RoleServer, hook))
}

// LaunchConfig starts a stdio server as a child process. There is no shell:
// Path is executed directly with Args, and the child sees only the
// environment listed here, never the parent's.
type LaunchConfig struct {
	// Path is the absolute path of the executable.
	Path string
	// Args are the arguments after argv[0].
	Args []string
	// Dir is the working directory; absolute when set, default is the
	// executable's directory.
	Dir string
	// Env are KEY=VALUE entries the child receives.
	Env []string
	// InheritEnv names variables copied from the parent (for example PATH or
	// HOME). Everything else in the parent environment is withheld.
	InheritEnv []string
	// Stderr receives the child's standard error (bounded to StderrLimit
	// bytes in total). Nil discards it. Stderr output may contain anything;
	// it is never logged by this package.
	Stderr      io.Writer
	StderrLimit int64
	Limits      Limits
	// GracePeriod is how long Close waits after closing stdin before sending
	// SIGTERM, and again before SIGKILL. Default 3s.
	GracePeriod time.Duration
	Hook        Hook
}

// ErrLaunch wraps launch validation failures; none include argument values.
var ErrLaunch = errors.New("mcp: launch refused")

func (c *LaunchConfig) validate() error {
	if c.Path == "" || !filepath.IsAbs(c.Path) || filepath.Clean(c.Path) != c.Path {
		return fmt.Errorf("%w: path must be absolute and clean", ErrLaunch)
	}
	st, err := os.Stat(c.Path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%w: path is not an executable file", ErrLaunch)
	}
	for _, a := range c.Args {
		if strings.ContainsRune(a, 0) {
			return fmt.Errorf("%w: argument contains NUL", ErrLaunch)
		}
	}
	if c.Dir != "" && !filepath.IsAbs(c.Dir) {
		return fmt.Errorf("%w: dir must be absolute", ErrLaunch)
	}
	check := func(k string) error {
		u := strings.ToUpper(k)
		if k == "" || strings.ContainsAny(k, "=\x00") {
			return fmt.Errorf("%w: invalid environment name", ErrLaunch)
		}
		if strings.HasPrefix(u, "LD_") || strings.HasPrefix(u, "DYLD_") {
			return fmt.Errorf("%w: loader environment variables are refused", ErrLaunch)
		}
		return nil
	}
	for _, e := range c.Env {
		k, _, ok := strings.Cut(e, "=")
		if !ok || strings.ContainsRune(e, 0) {
			return fmt.Errorf("%w: malformed environment entry", ErrLaunch)
		}
		if err := check(k); err != nil {
			return err
		}
	}
	for _, k := range c.InheritEnv {
		if err := check(k); err != nil {
			return err
		}
	}
	return nil
}

func (c *LaunchConfig) environ() []string {
	env := []string{} // non-nil: an empty slice means an empty environment
	seen := map[string]bool{}
	for _, e := range c.Env {
		k, _, _ := strings.Cut(e, "=")
		seen[k] = true
		env = append(env, e)
	}
	for _, k := range c.InheritEnv {
		if seen[k] {
			continue
		}
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

type limitedWriter struct {
	w io.Writer
	n int64
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n <= 0 {
		return len(p), nil
	}
	q := p
	if int64(len(q)) > l.n {
		q = q[:l.n]
	}
	l.n -= int64(len(q))
	_, _ = l.w.Write(q)
	return len(p), nil
}

// Connect launches the process and returns a Conn on its pipes. The process
// lives until Close; ctx only bounds the launch itself.
func (c LaunchConfig) Connect(ctx context.Context) (Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	cmd := exec.Command(c.Path, c.Args...) //nolint:gosec // path validated above; no shell
	cmd.Env = c.environ()
	cmd.Dir = c.Dir
	if cmd.Dir == "" {
		cmd.Dir = filepath.Dir(c.Path)
	}
	if c.Stderr != nil {
		lim := c.StderrLimit
		if lim <= 0 {
			lim = 1 << 20
		}
		cmd.Stderr = &limitedWriter{w: c.Stderr, n: lim}
	}
	setProcAttr(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%w: start failed", ErrLaunch)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	grace := c.GracePeriod
	if grace <= 0 {
		grace = 3 * time.Second
	}
	closer := func() error {
		_ = stdin.Close()
		select {
		case <-exited:
			return nil
		case <-time.After(grace):
		}
		terminate(cmd, false)
		select {
		case <-exited:
			return nil
		case <-time.After(grace):
		}
		terminate(cmd, true)
		<-exited
		return nil
	}
	conn := NewStdioConn(stdout, stdin, c.Limits, closer)
	conn.info = Info{Transport: "stdio"}
	return Intercept(conn, RoleClient, c.Hook), nil
}
