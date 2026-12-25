//go:build unix

package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ctlplne/datactl/internal/parse"
)

// Starting a process costs far more than reading a small text. A Pool keeps
// children that read one small document of text after another. It is meant for
// one reading of one source: whoever makes it closes it when that ends, and
// documents of two sources or two organisations never meet in a process.
//
// The shared child is only a shortcut. Its answer is used when it read the
// document to the end without a single remark. In every other case the child is
// killed and the document is read again by a process of its own, whose answer is
// the one that counts.

const (
	sharedEnv = "DATACTL_PARSE_SHARED"

	// sharedDocument is the longest document that a shared child is given.
	sharedDocument = 1 << 20
	// A child ends after this many documents or bytes, whatever they were.
	sharedDocuments = 100
	sharedBytes     = 32 << 20
	// The most that the answer for one document may hold, which the parent keeps
	// until it knows that the child finished.
	sharedSegments = 200_000
	sharedText     = 4 << 20

	chunk = 64 << 10
)

// Pool is safe for use by several goroutines, each of which gets a child of its
// own for the time of one document.
type Pool struct {
	cfg     Config
	mu      sync.Mutex
	idle    []*sharedChild
	closed  bool
	started atomic.Int64 // processes started, shared and single
}

// NewPool makes a pool whose children are tuned by cfg.
func NewPool(cfg Config) *Pool { return &Pool{cfg: cfg} }

// Close ends every child.
func (p *Pool) Close() {
	p.mu.Lock()
	idle := p.idle
	p.idle, p.closed = nil, true
	p.mu.Unlock()
	for _, c := range idle {
		c.end()
	}
}

// Parse is like Config.Parse.
func (p *Pool) Parse(ctx context.Context, name string, r io.Reader, lim parse.Limits, sink parse.Sink) (parse.Result, error) {
	if err := lim.Validate(); err != nil {
		return parse.Result{}, err
	}
	head, rerr := io.ReadAll(io.LimitReader(r, sharedDocument+1))
	whole := rerr == nil && len(head) <= sharedDocument && int64(len(head)) <= lim.MaxInputBytes
	// The format is asked here only to save a round trip; the child decides.
	if whole && parse.SharedProcessSafe(head, name) {
		if res, segments, ok := p.shared(ctx, name, head, lim); ok {
			return deliver(res, segments, sink)
		}
	}
	p.started.Add(1)
	rest := r
	if rerr != nil {
		rest = failed{rerr}
	}
	return p.cfg.Parse(ctx, name, io.MultiReader(bytes.NewReader(head), rest), lim, sink)
}

type failed struct{ err error }

func (f failed) Read([]byte) (int, error) { return 0, f.err }

// deliver hands the answer of a child that finished to the sink.
func deliver(res parse.Result, segments []parse.Segment, sink parse.Sink) (parse.Result, error) {
	var sent, size int64
	for _, s := range segments {
		sent++
		size += int64(len(s.Text))
		if err := sink(s); err != nil {
			res.Segments, res.ExtractedBytes = sent, size
			res.Status = parse.StatusPartial
			if errors.Is(err, parse.ErrStop) {
				res.AddReason("sink_stopped", "", "the caller stopped reading")
				return res, nil
			}
			res.AddReason("sink_failed", "", "the caller's sink returned an error")
			return res, err
		}
	}
	return res, nil
}

// shared asks a shared child. It reports false when the answer may not be used.
func (p *Pool) shared(ctx context.Context, name string, doc []byte, lim parse.Limits) (parse.Result, []parse.Segment, bool) {
	c := p.take()
	if c == nil {
		return parse.Result{}, nil, false
	}
	timeout := p.cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	late := time.AfterFunc(timeout, c.kill)
	stop := context.AfterFunc(ctx, c.kill)
	res, segments, outcome := c.read(name, doc, lim)
	// A timer that fired has killed the child, whatever it answered.
	alive := late.Stop()
	alive = stop() && alive
	c.documents++
	c.bytes += int64(len(doc))
	switch {
	case outcome == unusable || !alive:
		c.end()
		return res, nil, false
	case c.documents >= sharedDocuments || c.bytes >= sharedBytes:
		c.end()
	default:
		p.put(c)
	}
	return res, segments, outcome == answered
}

func (p *Pool) take() *sharedChild {
	p.mu.Lock()
	if n := len(p.idle); n > 0 {
		c := p.idle[n-1]
		p.idle = p.idle[:n-1]
		p.mu.Unlock()
		return c
	}
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return nil
	}
	c, err := startShared(p.cfg)
	if err != nil {
		return nil // the single process reports what is wrong
	}
	p.started.Add(1)
	return c
}

func (p *Pool) put(c *sharedChild) {
	p.mu.Lock()
	if !p.closed {
		p.idle = append(p.idle, c)
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()
	c.end()
}

type sharedChild struct {
	pid       int
	stdin     io.WriteCloser
	out       *bufio.Writer
	in        *bufio.Reader
	wait      func() error
	isolation string
	documents int
	bytes     int64

	mu     sync.Mutex
	reaped bool
}

func startShared(cfg Config) (*sharedChild, error) {
	exe := cfg.Executable
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return nil, err
		}
	}
	mem := cfg.MemoryLimit
	if mem <= 0 {
		mem = defaultMemory
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	cmd := childCommand(exe, mem, timeout, sharedEnv+"=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &sharedChild{pid: cmd.Process.Pid, stdin: stdin, out: bufio.NewWriterSize(stdin, chunk), in: bufio.NewReaderSize(stdout, chunk), wait: cmd.Wait}
	lastChildPID.Store(int64(c.pid))
	late := time.AfterFunc(timeout, c.kill)
	defer late.Stop()
	typ, payload, err := readFrame(c.in, 1<<16)
	if err != nil || typ != frameIsolation {
		c.end()
		return nil, errors.New("sandbox: the shared child did not start")
	}
	c.isolation = string(payload)
	return c, nil
}

func (c *sharedChild) kill() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.reaped {
		_ = syscall.Kill(-c.pid, syscall.SIGKILL)
	}
}

// end kills the child and everything it started. A shared child has nothing to
// finish, so it is not asked to leave.
func (c *sharedChild) end() {
	c.kill()
	_ = c.stdin.Close()
	c.mu.Lock()
	c.reaped = true
	c.mu.Unlock()
	_ = c.wait()
}

type outcome int

const (
	answered outcome = iota // the answer may be used
	declined                // the child is fine and wants a single process for this one
	unusable                // the child is to be killed
)

func (c *sharedChild) read(name string, doc []byte, lim parse.Limits) (parse.Result, []parse.Segment, outcome) {
	cfg, err := json.Marshal(childConfig{Name: name, Limits: lim})
	if err != nil || writeFrame(c.out, frameConfig, cfg) != nil {
		return parse.Result{}, nil, unusable
	}
	for rest := doc; len(rest) > 0; {
		n := min(len(rest), chunk)
		if writeFrame(c.out, frameData, rest[:n]) != nil {
			return parse.Result{}, nil, unusable
		}
		rest = rest[n:]
	}
	if writeFrame(c.out, frameEnd, nil) != nil || c.out.Flush() != nil {
		return parse.Result{}, nil, unusable
	}
	var segments []parse.Segment
	var size int64
	for {
		typ, payload, err := readFrame(c.in, maxFrame(lim))
		if err != nil {
			return parse.Result{}, nil, unusable
		}
		switch typ {
		case frameDeclined:
			return parse.Result{}, nil, declined
		case frameSegment:
			var ws wireSegment
			if json.Unmarshal(payload, &ws) != nil {
				return parse.Result{}, nil, unusable
			}
			size += int64(len(ws.Text))
			if len(segments) >= sharedSegments || int64(len(segments)) >= lim.MaxSegments || size > min(sharedText, lim.MaxExtractedBytes) || len(ws.Text) > lim.MaxSegmentBytes {
				return parse.Result{}, nil, unusable
			}
			segments = append(segments, ws.segment())
		case frameResult:
			var res parse.Result
			if json.Unmarshal(payload, &res) != nil {
				return parse.Result{}, nil, unusable
			}
			// Nothing may follow an answer; what does would be read as the
			// next document's.
			if res.Status != parse.StatusComplete && res.Status != parse.StatusEmpty || len(res.Reasons) > 0 || c.in.Buffered() > 0 {
				return parse.Result{}, nil, unusable
			}
			if res.Properties == nil {
				res.Properties = map[string]string{}
			}
			res.Properties["isolation"] = c.isolation
			res.InputBytes = max(res.InputBytes, int64(len(doc)))
			return res, segments, answered
		default:
			return parse.Result{}, nil, unusable
		}
	}
}

// serve is the loop of a shared child.
func serve(in *bufio.Reader, write func(byte, []byte) error, flush func(), isolation string) int {
	for {
		typ, payload, err := readFrame(in, 1<<20)
		if errors.Is(err, io.EOF) {
			return 0
		}
		if err != nil || typ != frameConfig {
			return 4
		}
		var cfg childConfig
		if json.Unmarshal(payload, &cfg) != nil || cfg.Limits.Validate() != nil {
			return 4
		}
		var doc bytes.Buffer
		for {
			typ, payload, err := readFrame(in, chunk)
			if err != nil {
				return 4
			}
			if typ == frameEnd {
				break
			}
			if typ != frameData || doc.Len()+len(payload) > sharedDocument {
				return 4
			}
			doc.Write(payload)
		}
		res, handled := runHook(cfg, write, flush)
		if !handled {
			if !parse.SharedProcessSafe(doc.Bytes(), cfg.Name) {
				if write(frameDeclined, nil) != nil {
					return 3
				}
				flush()
				continue
			}
			res, err = parse.ParseWith(context.Background(), cfg.Name, &doc, cfg.Limits, parse.Options{}, func(s parse.Segment) error {
				b, err := json.Marshal(toWire(s))
				if err != nil {
					return err
				}
				return write(frameSegment, b)
			})
			if err != nil {
				return 5
			}
		}
		if res.Properties == nil {
			res.Properties = map[string]string{}
		}
		res.Properties["isolation"] = isolation
		b, err := json.Marshal(res)
		if err != nil || write(frameResult, b) != nil {
			return 3
		}
		flush()
	}
}
