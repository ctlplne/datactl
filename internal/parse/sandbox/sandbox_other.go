//go:build !unix

package sandbox

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/ctlplne/datactl/internal/parse"
)

// Config is accepted for source compatibility; the sandbox needs Unix.
type Config struct {
	Timeout     time.Duration
	MemoryLimit int64
	Executable  string
}

var errUnsupported = errors.New("sandbox: process isolation is not available on this operating system")

// Parse always fails here: parsing untrusted files without isolation is a
// decision for the caller, never a silent fallback.
func Parse(context.Context, string, io.Reader, parse.Limits, parse.Sink) (parse.Result, error) {
	return parse.Result{}, errUnsupported
}

// ChildMain does nothing on this operating system.
func ChildMain() {}

// Pool has no children on this operating system.
type Pool struct{}

// NewPool returns a pool that fails as Parse does.
func NewPool(Config) *Pool { return &Pool{} }

// Parse always fails here.
func (*Pool) Parse(ctx context.Context, name string, r io.Reader, lim parse.Limits, sink parse.Sink) (parse.Result, error) {
	return Parse(ctx, name, r, lim, sink)
}

// Close does nothing.
func (*Pool) Close() {}
