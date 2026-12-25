// Package recognize holds adapters that turn images into text by running a
// local program. The program is untrusted software processing untrusted
// input, so each call has a timeout, an output bound, a cleaned environment
// and no access to the caller's environment variables.
package recognize

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// ErrUnsupportedMedia is returned for media types the program cannot read.
var ErrUnsupportedMedia = errors.New("recognize: unsupported media type")

// ErrOutputTooLarge is returned when the program writes more than MaxOutput.
var ErrOutputTooLarge = errors.New("recognize: output exceeds the limit")

// Tesseract runs the tesseract program with the image on standard input and
// the text on standard output. Nothing is written to disk.
type Tesseract struct {
	// Path of the program. Empty means "tesseract" found on the system path.
	Path string
	// Languages is the -l argument, for example "eng+deu". Empty means "eng".
	Languages string
	// Timeout bounds one call. Zero means 60 seconds.
	Timeout time.Duration
	// MaxOutput bounds the text read from the program. Zero means 4 MiB.
	MaxOutput int64
	// MaxInput bounds the image size. Zero means 64 MiB.
	MaxInput int64
	// DataDir is passed as TESSDATA_PREFIX when set.
	DataDir string
}

var imageTypes = map[string]bool{"image/png": true, "image/jpeg": true, "image/gif": true, "image/tiff": true, "image/bmp": true, "image/webp": true}

// Recognize implements parse.Recognizer. Errors never contain program output.
func (t Tesseract) Recognize(ctx context.Context, mediaType string, data []byte) (string, error) {
	if !imageTypes[mediaType] {
		return "", ErrUnsupportedMedia
	}
	maxIn := t.MaxInput
	if maxIn <= 0 {
		maxIn = 64 << 20
	}
	if int64(len(data)) > maxIn {
		return "", fmt.Errorf("recognize: image of %d bytes exceeds the %d byte limit", len(data), maxIn)
	}
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	maxOut := t.MaxOutput
	if maxOut <= 0 {
		maxOut = 4 << 20
	}
	langs := t.Languages
	if langs == "" {
		langs = "eng"
	}
	if strings.ContainsAny(langs, " \t\n/\\") || strings.HasPrefix(langs, "-") {
		return "", errors.New("recognize: invalid language list")
	}
	path := t.Path
	if path == "" {
		path = "tesseract"
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "stdin", "stdout", "-l", langs) //nolint:gosec // the operator configures the program; arguments are fixed and validated
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", "LC_ALL=C", "OMP_THREAD_LIMIT=1"}
	if t.DataDir != "" {
		cmd.Env = append(cmd.Env, "TESSDATA_PREFIX="+t.DataDir)
	}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(data)
	out := &boundedBuffer{max: maxOut, cancel: cancel}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	setProcessGroup(cmd)
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if out.exceeded {
		return "", ErrOutputTooLarge
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", fmt.Errorf("recognize: %w", ctxErr)
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return "", fmt.Errorf("recognize: the program exited with status %d", ee.ExitCode())
		}
		return "", errors.New("recognize: the program could not run")
	}
	return strings.ToValidUTF8(out.buf.String(), "�"), nil
}

// boundedBuffer keeps at most max bytes and cancels the process when more
// arrive.
type boundedBuffer struct {
	buf      bytes.Buffer
	max      int64
	exceeded bool
	cancel   context.CancelFunc
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if int64(b.buf.Len()+len(p)) > b.max {
		b.exceeded = true
		b.cancel()
		return 0, ErrOutputTooLarge
	}
	return b.buf.Write(p)
}
