package changes_test

import (
	"context"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/db"
)

// late is the estate of a provider whose permissions show only hours later.
type late struct{ *connectortest.Estate }

const lateBy = 3 * time.Hour

func (l late) Descriptor() connector.Descriptor {
	d := l.Estate.Descriptor()
	d.Kind = "late-estate"
	return d
}

func (late) ObservationDelay() time.Duration { return lateBy }

func init() { connector.Register(late{estate}) }

func TestAProviderThatShowsChangesLateIsObservedLate(t *testing.T) {
	w := newWorldOf(t, "late-estate", company...)
	id := w.approved(w.proposal(0, "support in finance"))
	w.start(id)
	// Run the execution and stop before the look at its effect.
	if o := w.step(); o == nil || o.kind != changes.JobExecute {
		t.Fatalf("%+v", o)
	}
	var wait float64
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT EXTRACT(EPOCH FROM run_at - now())::float8 FROM jobs WHERE kind = $1 AND state = 'queued'", changes.JobObserve).Scan(&wait)
	})
	if wait < (lateBy-time.Minute).Seconds() || wait > (lateBy+time.Minute).Seconds() {
		t.Fatalf("the effect is looked at in %.0f seconds", wait)
	}
}
