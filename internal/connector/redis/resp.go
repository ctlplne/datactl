package redis

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// A small RESP2 client over the standard library. The vendor clients are large
// and bring connection pools, cluster routing and blocking commands that this
// connector must never use; the protocol itself is a page long, and owning the
// reader lets every limit below be enforced where bytes arrive.

const (
	maxBulk   = 16 << 20 // a reply larger than this is refused
	maxArray  = 1 << 20
	maxDepth  = 8
	respSlack = 5 * time.Second
)

type reply struct {
	kind byte // '+', '-', ':', '$', '*'
	str  string
	n    int64
	arr  []reply
	null bool
}

// serverError is an error reply. Only the code (the first word) is kept: the
// rest of the text can name a key.
type serverError struct{ code string }

func (e *serverError) Error() string { return "redis: the server replied " + e.code }

type wire struct {
	c   net.Conn
	r   *bufio.Reader
	w   *bufio.Writer
	rcv int64
}

func newWire(c net.Conn) *wire {
	return &wire{c: c, r: bufio.NewReaderSize(c, 64<<10), w: bufio.NewWriterSize(c, 64<<10)}
}

func (w *wire) close() error { return w.c.Close() }

// send buffers one command; a write error shows at Flush.
func (w *wire) send(args []string) {
	fmt.Fprintf(w.w, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(w.w, "$%d\r\n", len(a))
		_, _ = w.w.WriteString(a)
		_, _ = w.w.WriteString("\r\n")
	}
}

// do sends the commands, in one write, and reads one reply for each. An error
// reply is returned in place, not as the error of the call.
func (w *wire) do(ctx context.Context, cmds ...[]string) ([]reply, error) {
	deadline := time.Now().Add(respSlack)
	if d, ok := ctx.Deadline(); ok {
		deadline = d
	}
	_ = w.c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = w.c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	for _, c := range cmds {
		w.send(c)
	}
	if err := w.w.Flush(); err != nil {
		return nil, ctxOr(ctx, err)
	}
	out := make([]reply, 0, len(cmds))
	for range cmds {
		r, err := w.read(0)
		if err != nil {
			return out, ctxOr(ctx, err)
		}
		out = append(out, r)
	}
	return out, nil
}

func ctxOr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (w *wire) line() (string, error) {
	l, err := w.r.ReadString('\n')
	if err != nil {
		return "", err
	}
	w.rcv += int64(len(l))
	return strings.TrimSuffix(strings.TrimSuffix(l, "\n"), "\r"), nil
}

func (w *wire) read(depth int) (reply, error) {
	if depth > maxDepth {
		return reply{}, errors.New("redis: a reply is nested too deeply")
	}
	l, err := w.line()
	if err != nil {
		return reply{}, err
	}
	if l == "" {
		return reply{}, errors.New("redis: an empty line where a reply was expected")
	}
	body := l[1:]
	switch l[0] {
	case '+':
		return reply{kind: '+', str: body}, nil
	case '-':
		code, _, _ := strings.Cut(body, " ")
		return reply{kind: '-', str: code}, nil
	case ':':
		n, err := strconv.ParseInt(body, 10, 64)
		return reply{kind: ':', n: n}, err
	case '$':
		n, err := strconv.Atoi(body)
		if err != nil || n < -1 || n > maxBulk {
			return reply{}, errors.New("redis: a bulk reply has an invalid or too large size")
		}
		if n == -1 {
			return reply{kind: '$', null: true}, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(w.r, buf); err != nil {
			return reply{}, err
		}
		w.rcv += int64(n + 2)
		return reply{kind: '$', str: string(buf[:n])}, nil
	case '*':
		n, err := strconv.Atoi(body)
		if err != nil || n < -1 || n > maxArray {
			return reply{}, errors.New("redis: an array reply has an invalid or too large size")
		}
		if n == -1 {
			return reply{kind: '*', null: true}, nil
		}
		arr := make([]reply, n)
		for i := range arr {
			if arr[i], err = w.read(depth + 1); err != nil {
				return reply{}, err
			}
		}
		return reply{kind: '*', arr: arr}, nil
	}
	return reply{}, errors.New("redis: the server answered in a protocol this connector does not speak")
}

func (r reply) err() error {
	if r.kind == '-' {
		return &serverError{code: r.str}
	}
	return nil
}

func (r reply) int() int64 {
	if r.kind == ':' {
		return r.n
	}
	n, _ := strconv.ParseInt(r.str, 10, 64)
	return n
}
