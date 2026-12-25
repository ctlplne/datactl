// Package svc holds what the lab services share: repeatable listen flags,
// JSON logging without payloads and clean shutdown.
package svc

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"github.com/ctlplne/datactl/lab/services/capture"
	"net/http"
)

// Listen is one named listener from a --listen flag.
type Listen struct {
	Name string
	Addr string
}

// Listens is a repeatable flag: --listen name=host:port or just host:port.
type Listens []Listen

func (l *Listens) String() string {
	parts := make([]string, 0, len(*l))
	for _, x := range *l {
		parts = append(parts, x.Name+"="+x.Addr)
	}
	return strings.Join(parts, ",")
}

// Set parses one value.
func (l *Listens) Set(v string) error {
	name, addr, ok := strings.Cut(v, "=")
	if !ok {
		name, addr = fmt.Sprintf("l%d", len(*l)+1), v
	}
	if name == "" || addr == "" {
		return fmt.Errorf("listener %q must be NAME=HOST:PORT", v)
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("listener %q: %w", v, err)
	}
	*l = append(*l, Listen{Name: name, Addr: addr})
	return nil
}

// ListenFlag registers --listen on fs with a default.
func ListenFlag(fs *flag.FlagSet, def string) *Listens {
	l := mustParse(def)
	fs.Var(&listenFlag{&l, false}, "listen", "NAME=HOST:PORT; repeatable. Default "+def+". Binds loopback unless you say otherwise")
	return &l
}

func mustParse(def string) Listens {
	var l Listens
	for _, d := range strings.Split(def, ",") {
		if err := l.Set(d); err != nil {
			panic(err)
		}
	}
	return l
}

// listenFlag replaces the default on the first explicit use.
type listenFlag struct {
	l      *Listens
	edited bool
}

func (f *listenFlag) String() string {
	if f == nil || f.l == nil {
		return ""
	}
	return f.l.String()
}

func (f *listenFlag) Set(v string) error {
	if !f.edited {
		*f.l = (*f.l)[:0]
		f.edited = true
	}
	return f.l.Set(v)
}

// Logger writes JSON lines to stderr. Callers log metadata only.
func Logger(service string) *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("service", service)
}

// ServeHTTP serves a handler on addr until ctx ends and logs the address.
func ServeHTTP(ctx context.Context, log *slog.Logger, name, addr string, h http.Handler) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	log.Info("listening", "listener", name, "addr", ln.Addr().String())
	return capture.Serve(ctx, ln, h, log)
}

// Wait sleeps for d or until ctx ends.
func Wait(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Group runs functions together; the first function to return cancels the others and is
// returned after all have stopped.
func Group(ctx context.Context, fns ...func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, len(fns))
	for _, fn := range fns {
		go func() {
			err := fn(ctx)
			cancel() // a server that returns, even cleanly, ends the process
			errc <- err
		}()
	}
	var first error
	for range fns {
		if err := <-errc; err != nil && first == nil {
			first = err
		}
	}
	return first
}
