package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/reader"
	"github.com/ctlplne/datactl/internal/remote"
)

var (
	errStopped  = &jobs.Coded{Code: "worker_lost", Text: "the worker was stopped"}
	errUnwanted = errors.New("worker: nobody waits for this any more")
	errCut      = errors.New("worker: the server cannot be reached; somebody else goes on with this step")
)

// do carries out one step and answers it.
func (w *Worker) do(ctx context.Context, c *remote.Call) {
	started := time.Now()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	out := &answer{w: w, call: c, cancel: cancel}
	out.heard.Store(time.Now().UnixNano())
	beats, quiet := context.WithCancel(ctx)
	go out.beat(beats)
	end, err := w.carryOut(ctx, c, out)
	quiet()
	if cause := context.Cause(ctx); err != nil && cause != nil {
		err = cause
	}
	if errors.Is(err, errUnwanted) || errors.Is(err, errCut) {
		w.log.Warn("a step was given up", "step", c.Method, "source", c.Source.ID, "why", err)
		return
	}
	if end == nil {
		end = &remote.End{}
	}
	end.Failure = remote.Failed(err)
	// The answer goes out even when the step was aborted.
	last, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer stop()
	if serr := out.send(last, &remote.Frame{End: end}); serr != nil && !errors.Is(serr, errUnwanted) {
		w.log.Warn("the answer to a step was not delivered", "step", c.Method, "source", c.Source.ID, "error", serr)
	}
	level := w.log.Debug
	if err != nil {
		level = w.log.Warn
	}
	level("a step at a source ended", "step", c.Method, "source", c.Source.ID, "duration", time.Since(started).Round(time.Millisecond), "error", err)
}

// configured makes a configuration from what the server says and from what the
// operator of this host allows.
func (w *Worker) configured(s remote.Source, c connector.Connector, purpose string) (connector.Config, error) {
	id, err := ids.Parse("src", s.ID)
	if err != nil {
		return connector.Config{}, err
	}
	src := reader.Source{ID: id, Kind: s.Kind, Name: s.Name, Settings: s.Settings, Scope: s.Scope, Budget: s.Budget, ReadMode: s.ReadMode}
	host := reader.Host{Place: w.cfg.Place, Allow: w.cfg.Allow, Observe: func(a netx.Attempt) {
		if !a.Allowed {
			w.log.Warn("outbound connection refused", "address", a.Address, "purpose", a.Purpose)
		}
	}}
	return host.Config(src, c, purpose, func(_ context.Context, key string) (string, error) {
		have, ok := s.Credentials[key]
		switch {
		case !ok:
			return "", nil
		case have.Reference != "":
			return w.cfg.Place.Resolve(have.Reference)
		}
		return have.Value, nil
	})
}

// carryOut does what a step asks for. Everything that the server can ask of a
// source is in this function.
func (w *Worker) carryOut(ctx context.Context, c *remote.Call, out *answer) (*remote.End, error) {
	switch v := w.cfg.Names; {
	case v != nil:
		if err := v.Open(c); err != nil {
			return nil, err
		}
	case c.Source.Opaque:
		return nil, jobs.Permanent(&jobs.Coded{Code: "names_stay", Text: "this worker would send the names of a site that keeps them"})
	}
	switch c.Method {
	case remote.MethodChangeInspect, remote.MethodChangeApply, remote.MethodChangeRevert, remote.MethodChangeWho:
		return w.change(ctx, c)
	case remote.MethodOpen, remote.MethodCheck, remote.MethodEstimate, remote.MethodDiscover, remote.MethodAccess, remote.MethodObjectAccess, remote.MethodDelta,
		remote.MethodActivity, remote.MethodLabels, remote.MethodInspect:
	default:
		return nil, remote.ErrMethod
	}
	s, err := w.session(ctx, c.Source)
	if err != nil {
		return nil, err
	}
	end, err := w.read(ctx, c, s.Session, out)
	if n, ok := s.Session.(connector.Noter); ok {
		if end == nil {
			end = &remote.End{}
		}
		end.Notes = n.Notes()
	}
	w.open.put(s, err == nil)
	return end, err
}

func (w *Worker) read(ctx context.Context, c *remote.Call, s connector.Session, out *answer) (*remote.End, error) {
	switch c.Method {
	case remote.MethodOpen:
		eng, err := w.engine(ctx, c.Args.Rules)
		if err != nil {
			return nil, err
		}
		return &remote.End{Can: remote.CanDo(s), Engine: eng.Version()}, nil
	case remote.MethodCheck:
		rep, err := s.Check(ctx)
		return &remote.End{Check: &rep}, err
	case remote.MethodEstimate:
		est, err := s.Estimate(ctx, c.Source.Scope)
		return &remote.End{Estimate: &est}, err
	case remote.MethodDiscover:
		err := s.Discover(ctx, c.Source.Scope, c.Args.Cursor, func(o connector.Object) error {
			return out.add(ctx, func(f *remote.Frame) int { f.Objects = append(f.Objects, o); return len(f.Objects) })
		}, func(cursor string) error { return out.checkpoint(ctx, cursor) })
		return nil, err
	case remote.MethodAccess:
		r, ok := s.(connector.AccessReader)
		if !ok {
			return nil, remote.ErrMethod
		}
		return nil, r.ReadAccess(ctx, c.Source.Scope, out.fact(ctx))
	case remote.MethodObjectAccess:
		r, ok := s.(connector.ObjectAccessReader)
		if !ok {
			return nil, remote.ErrMethod
		}
		return nil, r.ReadObjectAccess(ctx, c.Args.Objects, out.fact(ctx))
	case remote.MethodDelta:
		r, ok := s.(connector.DeltaReader)
		if !ok {
			return nil, remote.ErrMethod
		}
		next, err := r.ReadDelta(ctx, c.Source.Scope, c.Args.Cursor, func(x connector.Change) error {
			return out.add(ctx, func(f *remote.Frame) int { f.Changes = append(f.Changes, remote.Change(x)); return len(f.Changes) })
		})
		return &remote.End{Next: next}, err
	case remote.MethodActivity:
		r, ok := s.(connector.ActivityReader)
		if !ok {
			return nil, remote.ErrMethod
		}
		through, err := r.ReadActivity(ctx, c.Args.Since, func(x connector.Activity) error {
			return out.add(ctx, func(f *remote.Frame) int { f.Uses = append(f.Uses, x); return len(f.Uses) })
		})
		return &remote.End{Through: through}, err
	case remote.MethodLabels:
		r, ok := s.(connector.LabelReader)
		if !ok {
			return nil, remote.ErrMethod
		}
		return nil, r.ReadLabels(ctx, c.Source.Scope, func(x connector.ObjectLabel) error {
			return out.add(ctx, func(f *remote.Frame) int { f.Labels = append(f.Labels, x); return len(f.Labels) })
		})
	case remote.MethodInspect:
		eng, err := w.engine(ctx, c.Args.Rules)
		if err != nil {
			return nil, err
		}
		look := reader.Inspector{Engine: eng, Parse: w.cfg.Parse, Limits: w.cfg.Limits}
		if w.cfg.NewParser != nil {
			// The parsers of one call end with it: one source, one organisation.
			parser, done := w.cfg.NewParser()
			defer done()
			look.Parse = parser
		}
		return nil, look.InspectAll(ctx, s, c.Source.ReadMode, c.Args.Items, func(found reader.Result) error {
			return out.add(ctx, func(f *remote.Frame) int { f.Found = append(f.Found, found); return len(f.Found) })
		})
	}
	return nil, remote.ErrMethod
}

// change uses the account for changes, which only this function opens.
func (w *Worker) change(ctx context.Context, c *remote.Call) (*remote.End, error) {
	if !w.cfg.Changes {
		return nil, jobs.Permanent(&jobs.Coded{Code: "worker_cannot", Text: "the operator of this worker does not let it make changes"})
	}
	conn, opener, err := reader.Changes(reader.Source{Kind: c.Source.Kind, Settings: c.Source.Settings})
	if err != nil {
		return nil, err
	}
	cfg, err := w.configured(c.Source, conn, "change of source")
	if err != nil {
		return nil, err
	}
	ch, err := opener.OpenChanger(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ch.Close() }()
	var target connector.Target
	if c.Args.Target != nil {
		target = *c.Args.Target
	}
	switch c.Method {
	case remote.MethodChangeInspect:
		t, err := ch.Inspect(ctx, c.Args.Ref)
		return &remote.End{Target: &t}, err
	case remote.MethodChangeWho:
		who, err := ch.Identity(ctx)
		return &remote.End{Identity: who}, err
	}
	if c.Args.Target == nil {
		return nil, errors.New("the step does not say in which state the permission has to be")
	}
	// Once this has begun it goes on to its end, whatever happens to the
	// connection to the server. Nobody could say otherwise what became of it.
	c2, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	if c.Method == remote.MethodChangeRevert {
		return nil, ch.Revert(c2, c.Args.Ref, target)
	}
	return nil, ch.Apply(c2, c.Args.Ref, target)
}

// answer collects what a step finds and sends it in parts.
type answer struct {
	w      *Worker
	call   *remote.Call
	cancel context.CancelCauseFunc
	seq    int64
	part   remote.Frame
	n      int
	since  time.Time
	heard  atomic.Int64 // when the server last answered
}

// How much goes into one part, and how long something waits for more.
const (
	partItems = 500
	partAge   = time.Second
)

func (a *answer) add(ctx context.Context, put func(f *remote.Frame) int) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if a.n == 0 {
		a.since = time.Now()
	}
	a.n = put(&a.part)
	if a.n >= partItems || time.Since(a.since) >= partAge {
		return a.flush(ctx)
	}
	return nil
}

func (a *answer) fact(ctx context.Context) func(connector.AccessFact) error {
	return func(x connector.AccessFact) error {
		return a.add(ctx, func(f *remote.Frame) int { f.Facts = append(f.Facts, x); return len(f.Facts) })
	}
}

func (a *answer) checkpoint(ctx context.Context, cursor string) error {
	a.part.Cursor = cursor
	return a.flush(ctx)
}

func (a *answer) flush(ctx context.Context) error {
	f := a.part
	a.part, a.n = remote.Frame{}, 0
	return a.send(ctx, &f)
}

// send delivers one part. The server drops what arrives twice, so a part whose
// answer was lost is simply sent again.
func (a *answer) send(ctx context.Context, f *remote.Frame) error {
	if f.End != nil && a.n > 0 {
		whole := a.part
		whole.End, f = f.End, &whole
		a.part, a.n = remote.Frame{}, 0
	}
	if v := a.w.cfg.Names; v != nil {
		if err := v.Frame(f, a.call.Source, a.call.Args.Items); err != nil {
			return err
		}
	}
	return a.post(ctx, f)
}

func (a *answer) post(ctx context.Context, f *remote.Frame) error {
	a.seq++
	f.Seq, f.Worker = a.seq, a.w.id
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if len(b) > remote.MaxFrame {
		return a.split(ctx, f, len(b))
	}
	a.w.copySent(b)
	for wait := 200 * time.Millisecond; ; wait = min(2*wait, 5*time.Second) {
		var ok remote.Answer
		_, err := a.w.call(ctx, http.MethodPost, "/api/v1/worker/calls/"+a.call.ID+"/frames", b, &ok)
		var no *refusal
		switch {
		case err == nil && ok.Go:
			a.heard.Store(time.Now().UnixNano())
			return nil
		case err == nil:
			a.cancel(errUnwanted)
			return errUnwanted
		case errors.As(err, &no) && no.status < 500 && no.status != http.StatusTooManyRequests:
			a.cancel(errUnwanted)
			return err
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(wait):
		}
	}
}

// split sends a part that is too large as two.
func (a *answer) split(ctx context.Context, f *remote.Frame, size int) error {
	a.seq--
	first := *f
	first.End, first.Cursor = nil, ""
	switch {
	case len(f.Objects) > 1:
		n := len(f.Objects) / 2
		first.Objects, f.Objects = f.Objects[:n], f.Objects[n:]
	case len(f.Facts) > 1:
		n := len(f.Facts) / 2
		first.Facts, f.Facts = f.Facts[:n], f.Facts[n:]
	case len(f.Changes) > 1:
		n := len(f.Changes) / 2
		first.Changes, f.Changes = f.Changes[:n], f.Changes[n:]
	case len(f.Found) > 1:
		n := len(f.Found) / 2
		first.Found, f.Found = f.Found[:n], f.Found[n:]
	default:
		return fmt.Errorf("one item has %d bytes, which is more than the server takes", size)
	}
	if err := a.post(ctx, &first); err != nil {
		return err
	}
	return a.post(ctx, f)
}

// copySent writes a message to where the operator of this host wants to see what
// leaves it.
func (w *Worker) copySent(b []byte) {
	if w.cfg.Sent == nil {
		return
	}
	w.sent.Lock()
	defer w.sent.Unlock()
	if _, err := w.cfg.Sent.Write(append(b[:len(b):len(b)], '\n')); err != nil {
		w.log.Warn("a message to the server was not written down", "error", err)
	}
}

// beat tells the server that the step is still under way, also while the source
// does not answer.
func (a *answer) beat(ctx context.Context) {
	t := time.NewTicker(a.w.cfg.Beat)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var ok remote.Answer
		// A sign that takes too long is as good as none, and must not keep the
		// next one waiting.
		one, cancel := context.WithTimeout(ctx, 2*a.w.cfg.Beat)
		_, err := a.w.call(one, http.MethodPost, "/api/v1/worker/calls/"+a.call.ID+"/frames", remote.Frame{Worker: a.w.id}, &ok)
		cancel()
		switch {
		case err == nil && !ok.Go:
			a.cancel(errUnwanted)
			return
		case err == nil:
			a.heard.Store(time.Now().UnixNano())
		case time.Since(time.Unix(0, a.heard.Load())) > 4*a.w.cfg.Beat:
			a.cancel(errCut)
			return
		}
	}
}
