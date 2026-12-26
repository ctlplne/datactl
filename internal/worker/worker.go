// Package worker reads the sources of a site where they are. It asks the server
// for the next step at a source, carries it out and sends back what it found.
// Nothing has to be open towards it. Content is read, parsed and classified in
// this process and its children, and never sent.
//
// The host belongs to whoever runs the worker, not to the server: which places
// of the host sources may use, where the worker may connect to, whether it makes
// changes and whether names leave the site are settings of the worker that no
// answer of the server can widen.
package worker

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/reader"
	"github.com/ctlplne/datactl/internal/remote"
	"github.com/ctlplne/datactl/internal/secretref"
	"github.com/ctlplne/datactl/internal/version"
)

// Config is what the operator of the worker decides.
type Config struct {
	ServerURL string
	Token     string // of a service identity of the kind worker that belongs to a site
	ServerCA  []byte // further authorities for the certificate of the server

	Slots   int             // steps at the same time; 4 when zero
	Changes bool            // make reviewed changes
	Place   secretref.Place // what of this host sources may use
	Allow   []netx.Rule     // where sources may lead; everything they name when nil

	Detectors []classify.Detector
	Bundle    classify.BundleFunc
	Parse     reader.Parser
	// NewParser, when set, makes a parser for one call to inspect objects and
	// says how to end it. It takes the place of Parse, which may then share
	// parser processes among the small texts of that call.
	NewParser func() (reader.Parser, func())
	Limits    parse.Limits
	Log       *slog.Logger

	// Names, when set, seals everything that can name something at the site
	// before it leaves, and opens it again when the server asks about it.
	Names *remote.Veil
	// Sent, when set, gets a copy of every message with something in it that
	// goes to the server, one on each line, for whoever wants to see what leaves.
	Sent io.Writer

	Client *http.Client // for tests
	// Beat is the time between signs of life, 10 seconds when zero. After four of
	// them without an answer the worker gives up its step, which is before the
	// server gives the step to another one.
	Beat time.Duration
	// Idle is how long an open session waits for the next step at the same
	// source, 45 seconds when zero. Negative closes it at once.
	Idle time.Duration
}

// Worker asks for steps and carries them out.
type Worker struct {
	cfg   Config
	log   *slog.Logger
	id    string
	host  string
	http  *http.Client
	busy  atomic.Int64
	open  pool
	mu    sync.Mutex
	rules map[string]*classify.Engine

	sent sync.Mutex // one message after the other is written down

	state    sync.Mutex
	answered time.Time // when the server last answered; zero when it refuses this worker
	trouble  string    // why the last request failed
}

// New checks the settings.
func New(cfg Config) (*Worker, error) {
	u, err := url.Parse(cfg.ServerURL)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("worker: the address of the server is missing or not valid")
	}
	if cfg.Token == "" {
		return nil, errors.New("worker: the token is missing")
	}
	if cfg.Slots <= 0 {
		cfg.Slots = 4
	}
	if cfg.Beat <= 0 {
		cfg.Beat = 10 * time.Second
	}
	if cfg.Idle == 0 {
		cfg.Idle = 45 * time.Second
	}
	if cfg.Limits.MaxInputBytes == 0 {
		cfg.Limits = parse.DefaultLimits()
	}
	w := &Worker{cfg: cfg, log: cfg.Log, id: ids.Format("wrk", ids.New()), http: cfg.Client, rules: map[string]*classify.Engine{}, open: pool{idle: cfg.Idle}}
	w.host, _ = os.Hostname()
	if w.http == nil {
		port, _ := strconv.Atoi(u.Port())
		if port == 0 {
			port = map[string]int{"https": 443, "http": 80}[u.Scheme]
		}
		tr := netx.NewPolicy(netx.Rule{Host: u.Hostname(), Port: port, Purpose: "server"}).Transport()
		if len(cfg.ServerCA) > 0 {
			roots, err := netx.RootsWith(cfg.ServerCA)
			if err != nil {
				return nil, fmt.Errorf("worker: the authority of the server: %w", err)
			}
			tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		}
		w.http = &http.Client{Transport: tr, Timeout: 90 * time.Second}
	}
	return w, nil
}

// ID names this process.
func (w *Worker) ID() string { return w.id }

func (w *Worker) hello(stopping bool) remote.Hello {
	h := remote.Hello{Protocol: remote.Protocol, Worker: w.id, Host: w.host, Version: version.Get().Version, Changes: w.cfg.Changes, Slots: w.cfg.Slots, Busy: int(w.busy.Load()), Stopping: stopping}
	if v := w.cfg.Names; v != nil {
		h.Opaque, h.NamesKey, h.Host = true, v.KeyID(), v.Host(w.host)
	}
	for _, d := range connector.Descriptors() {
		if w.cfg.Names == nil || reader.Sealable[d.Kind] {
			h.Kinds = append(h.Kinds, d.Kind)
		}
	}
	return h
}

// Run works until ctx ends. Steps that are under way get a moment to finish.
func (w *Worker) Run(ctx context.Context) {
	// A step outlives the order to stop for a while.
	work, abort := context.WithCancelCause(context.WithoutCancel(ctx))
	defer abort(nil)
	var wg sync.WaitGroup
	for range w.cfg.Slots {
		wg.Add(1)
		go func() { defer wg.Done(); w.loop(ctx, work) }()
	}
	wg.Add(1)
	go func() { defer wg.Done(); w.open.tidy(ctx) }()
	<-ctx.Done()
	stop := time.AfterFunc(10*time.Second, func() { abort(errStopped) })
	defer stop.Stop()
	wg.Wait()
	w.open.closeAll()
	last, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := w.call(last, http.MethodPost, takePath, w.hello(true), nil); err != nil {
		w.log.Debug("the server was not told that this worker stops", "error", err)
	}
}

const takePath = "/api/v1/worker/calls/take"

// loop is one slot: it asks, works and asks again.
func (w *Worker) loop(ctx, work context.Context) {
	wait := time.Duration(0)
	for ctx.Err() == nil {
		if wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait/2 + rand.N(wait)): //nolint:gosec // spreads load, protects nothing
			}
		}
		var c remote.Call
		status, err := w.call(ctx, http.MethodPost, takePath+"?wait=25", w.hello(false), &c)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if wait == 0 {
				w.log.Warn("the server gives no work; asking again", "error", err)
			}
			wait = min(max(2*wait, time.Second), 30*time.Second)
			continue
		}
		if wait > 0 {
			w.log.Info("the server answers again")
		}
		wait = 0
		if status == http.StatusOK && c.ID != "" {
			w.busy.Add(1)
			w.do(work, &c)
			w.busy.Add(-1)
		}
	}
}

// refusal is an answer of the server that is no success.
type refusal struct {
	status int
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

func (r *refusal) Error() string {
	return fmt.Sprintf("the server answered %d %s: %s", r.status, r.Code, r.Detail)
}

func (w *Worker) call(ctx context.Context, method, path string, in, out any) (int, error) {
	status, err := w.send(ctx, method, path, in, out)
	if ctx.Err() == nil {
		w.heard(err, strings.HasPrefix(path, takePath))
	}
	return status, err
}

func (w *Worker) send(ctx context.Context, method, path string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, ok := in.([]byte)
		if !ok {
			var err error
			if b, err = json.Marshal(in); err != nil {
				return 0, err
			}
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, w.cfg.ServerURL+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+w.cfg.Token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := w.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 400 {
		no := &refusal{status: resp.StatusCode}
		_ = json.Unmarshal(raw, no)
		return resp.StatusCode, no
	}
	if out != nil && len(raw) > 0 {
		return resp.StatusCode, json.Unmarshal(raw, out)
	}
	return resp.StatusCode, nil
}

// engine returns the rules of the organisation. The revision that a step names
// is at least as old as what the server has now, and results say which rules
// they come from.
func (w *Worker) engine(ctx context.Context, revision string) (*classify.Engine, error) {
	w.mu.Lock()
	e := w.rules[revision]
	w.mu.Unlock()
	if e != nil {
		return e, nil
	}
	var rs classifiers.RuleSet
	if _, err := w.call(ctx, http.MethodGet, "/api/v1/worker/rules", nil, &rs); err != nil {
		return nil, fmt.Errorf("the rules could not be fetched: %w", err)
	}
	e, err := classifiers.BuildEngine(&rs, w.cfg.Detectors, w.cfg.Bundle)
	if err != nil {
		return nil, fmt.Errorf("this worker does not know a rule of the organisation; it may be older than the server: %w", err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.rules) > 4 {
		clear(w.rules)
	}
	w.rules[revision], w.rules[rs.Revision] = e, e
	return e, nil
}
