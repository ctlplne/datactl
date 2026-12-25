package activity_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/activity"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// history stands for a warehouse whose session reports the events of a history
// that the provider keeps.
type history struct {
	events []connector.Activity
	late   time.Duration
	window time.Duration
	clock  func() time.Time
	asked  []time.Time
	fail   error
}

func (h *history) Descriptor() connector.Descriptor {
	return connector.Descriptor{Kind: "snowflake", Title: "history", Family: "analytics"}
}
func (h *history) Endpoints(connector.Config) ([]netx.Rule, error) { return nil, nil }
func (h *history) Open(context.Context, connector.Config) (connector.Session, error) {
	return &historySession{bucketSession{}, h}, nil
}

type historySession struct {
	bucketSession
	h *history
}

func (s *historySession) ReadActivity(_ context.Context, since time.Time, emit func(connector.Activity) error) (time.Time, error) {
	h := s.h
	h.asked = append(h.asked, since)
	if h.fail != nil {
		return since, h.fail
	}
	from, to, more := connector.ActivitySpan(since, h.clock(), h.late, h.window)
	for _, e := range h.events {
		if e.At.After(from) && !e.At.After(to) {
			if err := emit(e); err != nil {
				return since, err
			}
		}
	}
	if more {
		return to, connector.ErrIncomplete
	}
	return to, nil
}

var warehouse = &history{}

func init() { connector.Register(warehouse) }

func event(id string, at time.Time, who, object string) connector.Activity {
	return connector.Activity{At: at, Principal: who, Resource: object, Action: "read", Outcome: "success", Native: "ACCESS_HISTORY", Attributes: map[string]string{"event_id": id}}
}

func TestAHistoryIsReadForwardOnceAndItsDelayShows(t *testing.T) {
	w := newWorld(t)
	*warehouse = history{late: 3 * time.Hour, window: 48 * time.Hour, clock: func() time.Time { return w.clock }}
	src := w.source(w.tenant, "snowflake", "wh")
	ana := w.account(w.tenant, src, "user", "sf:user/ANA", "ANA")
	w.object(w.tenant, src, "sf:table/1", "SALES", "PUBLIC/ORDERS", "restricted")
	first := w.clock.Add(-5 * 24 * time.Hour)
	warehouse.events = []connector.Activity{
		event("q1/1", first, "sf:user/ANA", "sf:table/1"),
		event("q2/1", w.clock.Add(-4*time.Hour), "sf:user/ANA", "sf:table/1"),
		event("", w.clock.Add(-4*time.Hour), "sf:user/ANA", "sf:table/1"), // without an identity
	}
	f, err := w.svc.CreateFeed(context.Background(), w.who(w.tenant, "tenant_admin"), src, activity.FeedInput{Kind: activity.FeedSnowflake, Name: "history"})
	if err != nil {
		t.Fatal(err)
	}
	id := feedID(t, f)
	// Each reading covers one span; the rest is asked for again at once.
	for range 6 {
		if !w.collect(id).More {
			break
		}
	}
	if n := w.int1("SELECT count(*) FROM activity"); n != 2 {
		t.Fatalf("%d events, want 2", n)
	}
	if n := w.int1("SELECT count(*) FROM activity_gaps WHERE reason = 'unreadable'"); n == 0 {
		t.Error("an event without an identity left no gap")
	}
	a := w.timeline(activity.Query{Principal: ana, To: w.clock})
	if len(a.Items) != 2 || len(a.Coverage) != 1 {
		t.Fatalf("%s", jsonText(a))
	}
	through := a.Coverage[0].Feeds[0].KnownThrough
	if through == nil || !through.Equal(w.clock.Add(-3*time.Hour)) {
		t.Errorf("known through %v, the delay of the provider is not shown", through)
	}
	// A late row is found by the overlap, and what is there is not stored twice.
	warehouse.events = append(warehouse.events, event("q3/1", w.clock.Add(-5*time.Hour), "sf:user/ANA", "sf:table/1"))
	w.clock = w.clock.Add(10 * time.Minute)
	w.collect(id)
	w.collect(id)
	if n := w.int1("SELECT count(*) FROM activity"); n != 3 {
		t.Errorf("%d events after the late row, want 3", n)
	}
	// A provider that refuses leaves the feed blind, not empty.
	warehouse.fail = errors.New("no")
	if r := w.collect(id); r.State != "blind" {
		t.Errorf("%+v", r)
	}
}
