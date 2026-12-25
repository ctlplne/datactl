// Package receiver is the evaluation lab's destination that stores whatever it
// is sent, byte for byte.
package receiver

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"

	"github.com/ctlplne/datactl/lab/cli"
	"github.com/ctlplne/datactl/lab/services/capture"
	"github.com/ctlplne/datactl/lab/services/svc"
)

// Options tune the behaviour of the stored-upload handler.
type Options struct {
	// FailAfter resets the connection once this many body bytes were read (0: never).
	FailAfter int64
	// Quota is the total of stored body bytes the store may hold (0: unlimited).
	Quota int64
	// Status is the HTTP status of a successful store (default 200).
	Status int
}

// Handler stores the request through the capture middleware and replies with
// the sequence number and digest. Use it behind capture.Middleware.
func Handler(store *capture.Store, o Options) http.Handler {
	if o.Status == 0 {
		o.Status = http.StatusOK
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := capture.From(r)
		budget := int64(-1)
		if o.Quota > 0 {
			budget = o.Quota - store.TotalBytes()
		}
		var read int64
		buf := make([]byte, 32<<10)
		for {
			n, err := r.Body.Read(buf)
			read += int64(n)
			if o.FailAfter > 0 && read >= o.FailAfter {
				rec.Stop("server_fail_after")
				capture.ResetConn(r)
				panic(http.ErrAbortHandler)
			}
			if budget >= 0 && read > budget {
				rec.Stop("quota_exceeded")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInsufficientStorage)
				_, _ = io.WriteString(w, `{"error":"quota exceeded"}`+"\n")
				return
			}
			if err != nil {
				break
			}
		}
		e := rec.Done()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(o.Status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"stored": true, "seq": e.Seq, "bytes": e.Bytes, "sha256": e.SHA256, "complete": e.Complete,
		})
	})
}

// Commands returns `service receiver`.
func Commands() []cli.Command {
	var (
		listens *svc.Listens
		control string
		dir     string
		maxBody int64
		status  int
	)
	return []cli.Command{{
		Name:    "service receiver",
		Summary: "HTTP receiver that stores every request byte for byte (multipart split, partial bodies flagged)",
		Flags: func(fs *flag.FlagSet) {
			fs.Usage = func() {
				fmt.Fprint(fs.Output(), `Usage: datactl-lab service receiver --capture DIR [--listen NAME=ADDR]... [--control ADDR]

Accepts any method and path on each listener and stores the request exactly as
received in the append-only capture directory: NNNNNNNN.head (raw header block),
NNNNNNNN.body (body bytes, decoded from chunked framing), NNNNNNNN.partKK
(multipart parts) and index.jsonl (sequence, time, listener, method, path,
headers, byte count, sha256, complete). A client that disconnects mid-upload
leaves a partial body flagged complete=false. Every connection serves one
request. The control port is read-only: GET /v1/captures, /v1/captures/SEQ[/body|/head|/parts/N].

Example: datactl-lab service receiver --capture ./cap --listen approved=127.0.0.1:7101 --listen unapproved=127.0.0.1:7102 --control 127.0.0.1:7100

Flags:
`)
				fs.PrintDefaults()
			}
			listens = svc.ListenFlag(fs, "main=127.0.0.1:7101")
			fs.StringVar(&control, "control", "127.0.0.1:7100", "read-only query endpoint")
			fs.StringVar(&dir, "capture", "", "capture directory (required)")
			fs.Int64Var(&maxBody, "max-body", 0, "largest body to store in bytes (default 512 MiB)")
			fs.IntVar(&status, "status", 200, "HTTP status returned for stored requests")
		},
		Run: func(ctx context.Context, _ []string) error {
			if dir == "" {
				return fmt.Errorf("--capture is required")
			}
			log := svc.Logger("receiver")
			store, err := capture.Open(dir)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			var fns []func(context.Context) error
			for _, l := range *listens {
				h := capture.Middleware(store, capture.Options{Listener: l.Name, MaxBody: maxBody},
					Handler(store, Options{Status: status}))
				fns = append(fns, func(ctx context.Context) error {
					return svc.ServeHTTP(ctx, log, l.Name, l.Addr, logRequests(log, l.Name, h))
				})
			}
			fns = append(fns, func(ctx context.Context) error {
				return svc.ServeHTTP(ctx, log, "control", control, capture.ControlHandler(store))
			})
			return svc.Group(ctx, fns...)
		},
	}}
}

// logRequests logs method, path and size, never headers or bodies.
func logRequests(log interface {
	Info(msg string, args ...any)
}, listener string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		log.Info("request", "listener", listener, "method", r.Method)
	})
}
