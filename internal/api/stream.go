package api

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
)

// writeWithin is how long one portion of an answer may take to leave.
const writeWithin = 2 * time.Minute

// Stream answers with a file that is written while the request runs. The time
// limit of the server counts anew with every portion, so a long download goes
// on as long as the reader keeps up. When fn fails before it wrote anything,
// the caller gets an ordinary error. After that the connection is broken off:
// nobody must take a file that ends early for a complete one.
func (a *API) Stream(operation string, header map[string]string, fn func(ctx context.Context, w io.Writer) error) *huma.StreamResponse {
	return &huma.StreamResponse{Body: func(hc huma.Context) {
		s := &steady{out: hc.BodyWriter(), begin: func() {
			for k, v := range header {
				hc.SetHeader(k, v)
			}
			hc.SetStatus(http.StatusOK)
		}}
		if rw, ok := s.out.(http.ResponseWriter); ok {
			s.limit = http.NewResponseController(rw)
		}
		w := bufio.NewWriterSize(s, 64<<10)
		err := fn(hc.Context(), w)
		if err == nil {
			err = w.Flush()
		}
		if err == nil {
			return
		}
		problem := a.problem(hc.Context(), Op{ID: operation}, err)
		var p *Problem
		if !s.begun && errors.As(problem, &p) {
			a.write(hc, p)
			return
		}
		panic(http.ErrAbortHandler)
	}}
}

type steady struct {
	out   io.Writer
	limit *http.ResponseController
	begin func()
	begun bool
	last  time.Time
}

func (s *steady) Write(p []byte) (int, error) {
	if !s.begun {
		s.begun = true
		s.begin()
	}
	if now := time.Now(); s.limit != nil && now.Sub(s.last) > time.Second {
		s.last = now
		// A test recorder has no connection; then there is no limit either.
		_ = s.limit.SetWriteDeadline(now.Add(writeWithin))
	}
	return s.out.Write(p)
}
