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
