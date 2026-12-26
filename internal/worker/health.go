package worker

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// quiet is how long the server may say nothing before a worker calls itself cut
// off. A request for work waits up to 25 seconds, and one that failed is
// repeated after 45 seconds at the latest.
const quiet = 2 * time.Minute

// heard notes what became of a request to the server. A refusal of a part of a
// step is an answer like any other. A refusal to give work, or a token that is
// not accepted, is not.
func (w *Worker) heard(err error, take bool) {
	now := time.Now()
	var no *refusal
	switch {
	case err == nil:
	case errors.As(err, &no) && !take && no.status != http.StatusUnauthorized && no.status != http.StatusForbidden && no.status < 500:
	default:
		w.state.Lock()
		w.trouble = err.Error()
		if no != nil && no.status < 500 {
			w.answered = time.Time{} // it answers and gives this worker nothing
		}
		w.state.Unlock()
		return
	}
	w.state.Lock()
	w.answered, w.trouble = now, ""
	w.state.Unlock()
}

// Connected reports whether the server gives this worker work, and if not, why.
func (w *Worker) Connected() (bool, string) {
	w.state.Lock()
	defer w.state.Unlock()
	why := w.trouble
	if why == "" {
		why = "no request was answered yet"
	}
	if w.answered.IsZero() {
		return false, "the server gives this worker no work: " + why
	}
	if gone := time.Since(w.answered); gone > quiet {
		return false, fmt.Sprintf("the server has not answered for %s: %s", gone.Round(time.Second), why)
	}
	return true, ""
}

// Health answers a probe on the same host: /healthz while the process works,
// /readyz while the server answers it. It tells nothing about sources.
func (w *Worker) Health() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", func(rw http.ResponseWriter, _ *http.Request) {
		ok, why := w.Connected()
		if ok {
			rw.WriteHeader(http.StatusNoContent)
			return
		}
		rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
		rw.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(rw, why+"\n")
	})
	return mux
}
