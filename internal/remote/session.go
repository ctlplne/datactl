package remote

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/reader"
)

// session stands for a session that a worker opens at its site. It has no method
// that reads content.
type session struct {
	h      *Hub
	tenant ids.UUID
	src    reader.Source
	can    Can
	rules  string
	engine string
	notes  []string
}

// Open asks a worker of the site to sign in at the source.
func (h *Hub) Open(ctx context.Context, tenant ids.UUID, src reader.Source) (connector.Session, error) {
	s := &session{h: h, tenant: tenant, src: src}
	if err := h.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) (err error) {
		s.rules, err = classifiers.Revision(ctx, tx)
		return err
	}); err != nil {
		return nil, err
	}
	end, err := h.ask(ctx, tenant, src, MethodOpen, Args{Rules: s.rules})
	if err != nil {
		return nil, err
	}
	if end.Can != nil {
		s.can = *end.Can
	}
	if s.engine = reader.Clip(end.Engine, 300); s.engine == "" {
		return nil, problem("worker_failed", "The worker does not say which rules it looks with.")
	}
	return s, nil
}

// Can tells what the other end can do.
func (s *session) Can(what any) bool {
	switch what.(type) {
	case *connector.AccessReader:
		return s.can.Access
	case *connector.ObjectAccessReader:
		return s.can.ObjectAccess
	case *connector.DeltaReader:
		return s.can.Delta
	case *connector.ActivityReader:
		return s.can.Activity
	case *connector.LabelReader:
		return s.can.Labels
	}
	return false
}

func (s *session) stream(ctx context.Context, method string, args Args, each func(f *Frame) error) (*End, error) {
	c, err := s.h.begin(ctx, s.tenant, s.src, method, args)
	if err != nil {
		return nil, err
	}
	end, err := c.run(ctx, each)
	if end != nil {
		for _, n := range end.Notes {
			if len(s.notes) < 20 && !slices.Contains(s.notes, n) {
				s.notes = append(s.notes, n)
			}
		}
	}
	return end, err
}

// Notes are what the connector said at the other end.
func (s *session) Notes() []string { return s.notes }

func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	end, err := s.stream(ctx, MethodCheck, Args{}, nil)
	if err != nil {
		return connector.CheckReport{}, err
	}
	if end.Check == nil {
		return connector.CheckReport{}, problem("worker_failed", "The worker gave no result of the check.")
	}
	return *end.Check, nil
}

func (s *session) Estimate(ctx context.Context, _ connector.Scope) (connector.Estimate, error) {
	end, err := s.stream(ctx, MethodEstimate, Args{}, nil)
	if err != nil {
		return connector.Estimate{}, err
	}
	if end.Estimate == nil {
		return connector.Estimate{}, problem("worker_failed", "The worker gave no estimate.")
	}
	return *end.Estimate, nil
}

func (s *session) Discover(ctx context.Context, _ connector.Scope, cursor string, emit func(connector.Object) error, checkpoint func(string) error) error {
	_, err := s.stream(ctx, MethodDiscover, Args{Cursor: cursor}, func(f *Frame) error {
		for _, o := range f.Objects {
			if err := emit(o); err != nil {
				return err
			}
		}
		if f.Cursor != "" {
			return checkpoint(f.Cursor)
		}
		return nil
	})
	return err
}

func (s *session) facts(ctx context.Context, method string, args Args, emit func(connector.AccessFact) error) error {
	_, err := s.stream(ctx, method, args, func(f *Frame) error {
		for _, x := range f.Facts {
			if err := emit(x); err != nil {
				return err
			}
		}
		return nil
	})
	return err
}

func (s *session) ReadAccess(ctx context.Context, _ connector.Scope, emit func(connector.AccessFact) error) error {
	return s.facts(ctx, MethodAccess, Args{}, emit)
}

func (s *session) ReadObjectAccess(ctx context.Context, objects []connector.Ref, emit func(connector.AccessFact) error) error {
	return s.facts(ctx, MethodObjectAccess, Args{Objects: objects}, emit)
}

func (s *session) ReadDelta(ctx context.Context, _ connector.Scope, cursor string, emit func(connector.Change) error) (string, error) {
	end, err := s.stream(ctx, MethodDelta, Args{Cursor: cursor}, func(f *Frame) error {
		for _, c := range f.Changes {
			if err := emit(connector.Change(c)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return end.Next, nil
}

func (s *session) ReadActivity(ctx context.Context, since time.Time, emit func(connector.Activity) error) (time.Time, error) {
	end, err := s.stream(ctx, MethodActivity, Args{Since: since}, func(f *Frame) error {
		for _, u := range f.Uses {
			if err := emit(u); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return time.Time{}, err
	}
	return end.Through, nil
}

func (s *session) ReadLabels(ctx context.Context, _ connector.Scope, emit func(connector.ObjectLabel) error) error {
	_, err := s.stream(ctx, MethodLabels, Args{}, func(f *Frame) error {
		for _, l := range f.Labels {
			if err := emit(l); err != nil {
				return err
			}
		}
		return nil
	})
	return err
}

// Engine is the version that results of this session carry.
func (s *session) Engine() string { return s.engine }

// Inspect has the content of objects looked at where it is. Each result arrives
// as soon as it is there.
func (s *session) Inspect(ctx context.Context, items []reader.Item, emit func(reader.Result) error) error {
	n := 0
	_, err := s.stream(ctx, MethodInspect, Args{Items: items, Rules: s.rules}, func(f *Frame) error {
		for _, r := range f.Found {
			n++
			if err := emit(r); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && n < len(items) {
		return problem("worker_failed", "The worker says nothing about %d of %d objects.", len(items)-n, len(items))
	}
	return err
}

// Close does nothing here: a worker closes what it opened by itself.
func (s *session) Close() error { return nil }

// changer stands for the account that makes reviewed changes at another site.
type changer struct {
	h      *Hub
	tenant ids.UUID
	src    reader.Source
}

// OpenChanger returns the changer of a source at another site. Whether a worker
// there may change anything is up to its operator.
func (h *Hub) OpenChanger(_ context.Context, tenant ids.UUID, src reader.Source) (connector.Changer, error) {
	if _, _, err := reader.Changes(src); err != nil {
		return nil, err
	}
	return &changer{h: h, tenant: tenant, src: src}, nil
}

func (c *changer) ask(ctx context.Context, method string, args Args) (*End, error) {
	return c.h.ask(ctx, c.tenant, c.src, method, args)
}

func (c *changer) Inspect(ctx context.Context, ref string) (connector.Target, error) {
	end, err := c.ask(ctx, MethodChangeInspect, Args{Ref: ref})
	if err != nil {
		return connector.Target{}, err
	}
	if end.Target == nil {
		return connector.Target{}, problem("worker_failed", "The worker does not say how the permission looks.")
	}
	return *end.Target, nil
}

func (c *changer) Apply(ctx context.Context, ref string, expect connector.Target) error {
	return c.change(ctx, MethodChangeApply, ref, expect)
}

func (c *changer) Revert(ctx context.Context, ref string, was connector.Target) error {
	return c.change(ctx, MethodChangeRevert, ref, was)
}

// change is not sent again by anybody here. When the answer is lost, nobody knows
// whether it happened, and the caller looks before it does anything else.
func (c *changer) change(ctx context.Context, method, ref string, target connector.Target) error {
	k, err := c.h.begin(ctx, c.tenant, c.src, method, Args{Ref: ref, Target: &target})
	if err != nil {
		return err // nothing was sent
	}
	_, err = k.run(ctx, nil)
	var coded *jobs.Coded
	if errors.As(err, &coded) && (coded.Code == "worker_lost" || coded.Code == "worker_failed") {
		return &known{text: coded.Text, kind: connector.ErrUncertain, coded: coded}
	}
	return err
}

func (c *changer) Identity(ctx context.Context) (string, error) {
	end, err := c.ask(ctx, MethodChangeWho, Args{})
	if err != nil {
		return "", err
	}
	return reader.Clip(end.Identity, 500), nil
}

func (c *changer) Close() error { return nil }
