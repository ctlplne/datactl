//go:build unix

package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ctlplne/datactl/internal/parse"
)

// Config tunes the child. The zero value uses safe defaults.
type Config struct {
	// Timeout bounds the whole parse. Zero means five minutes. A shorter
	// deadline on the context wins.
	Timeout time.Duration
	// MemoryLimit is the soft memory limit of the child in bytes. Zero means
	// 1 GiB. On Linux a data-segment limit slightly above it is enforced too.
	MemoryLimit int64
	// Executable is the program to run as the child. Empty means this
	// process's own executable.
	Executable string
}

const (
	defaultTimeout = 5 * time.Minute
	defaultMemory  = 1 << 30
)

// childCommand prepares a parser child with its limits in a clean environment.
func childCommand(exe string, mem int64, timeout time.Duration, env ...string) *exec.Cmd {
	path, args, wrapper := wrapCommand(exe)
	cmd := exec.Command(path, args...) //nolint:gosec // running our own executable is the purpose
	cmd.Env = append([]string{
		"DATACTL_PARSE_MEM=" + strconv.FormatInt(mem, 10),
		"DATACTL_PARSE_CPU=" + strconv.Itoa(int(timeout/time.Second)+5),
		"DATACTL_PARSE_WRAPPER=" + wrapper,
		"GOGC=50", "LC_ALL=C",
	}, env...)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd
}

// lastChildPID lets tests prove that a killed child is gone.
var lastChildPID atomic.Int64

// Parse runs the parsers for name in a sandboxed child process with the
// default configuration.
func Parse(ctx context.Context, name string, r io.Reader, lim parse.Limits, sink parse.Sink) (parse.Result, error) {
	return Config{}.Parse(ctx, name, r, lim, sink)
}

// Parse is like the package function with this configuration.
func (c Config) Parse(ctx context.Context, name string, r io.Reader, lim parse.Limits, sink parse.Sink) (parse.Result, error) {
	if err := lim.Validate(); err != nil {
		return parse.Result{}, err
	}
	exe := c.Executable
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return parse.Result{}, fmt.Errorf("sandbox: locating the executable: %w", err)
		}
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	mem := c.MemoryLimit
	if mem <= 0 {
		mem = defaultMemory
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := childCommand(exe, mem, timeout)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return parse.Result{}, fmt.Errorf("sandbox: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return parse.Result{}, fmt.Errorf("sandbox: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return parse.Result{}, fmt.Errorf("sandbox: starting the child: %w", err)
	}
	pid := cmd.Process.Pid
	lastChildPID.Store(int64(pid))

	var (
		mu       sync.Mutex
		reaped   bool
		killedBy string
	)
	kill := func(reason string) {
		mu.Lock()
		defer mu.Unlock()
		if reaped {
			return
		}
		if killedBy == "" {
			killedBy = reason
		}
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
	watchDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				kill("parser_timeout")
			} else {
				kill("canceled")
			}
		case <-watchDone:
		}
	}()

	var inBytes atomic.Int64
	go func() {
		defer stdin.Close()
		bw := bufio.NewWriterSize(stdin, 64<<10)
		cfg, _ := json.Marshal(childConfig{Name: name, Limits: lim})
		if writeFrame(bw, frameConfig, cfg) != nil {
			return
		}
		n, _ := io.Copy(bw, io.LimitReader(r, lim.MaxInputBytes+1))
		inBytes.Store(n)
		_ = bw.Flush()
	}()

	res := parse.Result{MediaType: "application/octet-stream"}
	var (
		gotResult bool
		isolation string
		sinkErr   error
		stopped   bool
		violation string
		segs      int64
		bytesOut  int64
	)
	br := bufio.NewReaderSize(stdout, 64<<10)
	limit := maxFrame(lim)
loop:
	for {
		typ, payload, err := readFrame(br, limit)
		if err != nil {
			if errors.Is(err, errFrameTooLarge) {
				violation = "a frame exceeded the size limit"
				kill("parser_crashed")
			}
			break
		}
		switch typ {
		case frameIsolation:
			isolation = string(payload)
		case frameSegment:
			var ws wireSegment
			if json.Unmarshal(payload, &ws) != nil {
				violation = "a segment frame was malformed"
				kill("parser_crashed")
				break loop
			}
			segs++
			bytesOut += int64(len(ws.Text))
			if segs > lim.MaxSegments || bytesOut > lim.MaxExtractedBytes || len(ws.Text) > lim.MaxSegmentBytes {
				violation = "the child exceeded the output limits"
				kill("parser_crashed")
				break loop
			}
			if err := sink(ws.segment()); err != nil {
				if errors.Is(err, parse.ErrStop) {
					stopped = true
				} else {
					sinkErr = err
				}
				kill("sink")
				break loop
			}
		case frameResult:
			if json.Unmarshal(payload, &res) != nil {
				violation = "the result frame was malformed"
				kill("parser_crashed")
				break loop
			}
			gotResult = true
		default:
			violation = "an unknown frame type was received"
			kill("parser_crashed")
			break loop
		}
	}
	// Drain so the child never blocks on a full pipe while exiting.
	_, _ = io.Copy(io.Discard, br)
	mu.Lock()
	reaped = true
	mu.Unlock()
	close(watchDone)
	waitErr := cmd.Wait()
	mu.Lock()
	reason := killedBy
	mu.Unlock()

	if res.Properties == nil {
		res.Properties = map[string]string{}
	}
	if isolation != "" {
		res.Properties["isolation"] = isolation
	} else if res.Properties["isolation"] == "" {
		res.Properties["isolation"] = "unknown"
	}
	res.InputBytes = max(res.InputBytes, min(inBytes.Load(), lim.MaxInputBytes))
	switch {
	case sinkErr != nil:
		res.Segments, res.ExtractedBytes = segs, bytesOut
		res.Status = parse.StatusPartial
		res.AddReason("sink_failed", "", "the caller's sink returned an error")
		return res, sinkErr
	case stopped:
		res.Segments, res.ExtractedBytes = segs, bytesOut
		res.Status = parse.StatusPartial
		res.AddReason("sink_stopped", "", "the caller stopped reading")
		return res, nil
	case gotResult && violation == "" && reason == "" && waitErr == nil:
		return res, nil
	}
	// The child did not finish properly: report what arrived and why not.
	res.Segments, res.ExtractedBytes = segs, bytesOut
	code := "parser_crashed"
	detail := "the parser process ended without a result"
	switch {
	case reason == "parser_timeout":
		code, detail = "parser_timeout", "the parser exceeded its time limit and was killed"
	case reason == "canceled":
		code, detail = "canceled", "the context ended and the parser was killed"
	case violation != "":
		detail = violation
	}
	res.Reasons = nil
	res.AddReason(code, "", detail)
	if segs > 0 {
		res.Status = parse.StatusPartial
	} else {
		res.Status = parse.StatusCorrupt
	}
	if reason == "canceled" {
		return res, ctx.Err()
	}
	return res, nil
}
