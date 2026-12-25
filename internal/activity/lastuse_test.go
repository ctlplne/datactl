package activity_test

import (
	"context"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/activity"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// "Not used" may be said only for the time that the evidence covers without a
// break.
func TestLastUseSaysSinceWhenItIsKnownWithoutABreak(t *testing.T) {
	w := newWorld(t)
	s := w.shop(w.tenant)
	now := w.clock
	day := func(n int) time.Time { return now.AddDate(0, 0, -n) }
	ask := func() (time.Time, map[ids.UUID]map[ids.UUID]time.Time) {
		var since time.Time
		var used map[ids.UUID]map[ids.UUID]time.Time
		w.in(w.tenant, func(ctx context.Context, tx db.Tx) (err error) {
			since, used, err = w.svc.LastUsed(ctx, tx, s.source, []ids.UUID{s.customers, s.orders})
			return err
		})
		return since, used
	}
	if since, _ := ask(); !since.IsZero() {
		t.Fatalf("without a feed: %s", since)
	}
	feed := ids.New()
	w.exec1(`INSERT INTO activity_feeds (tenant_id, id, source_id, kind, name, known_from, known_through, created_at, updated_at) VALUES ($1,$2,$3,$4,'log',$5,$6,now(),now())`,
		w.tenant.String(), feed.String(), s.source.String(), activity.FeedStatements, day(200), now)
	if since, _ := ask(); !since.IsZero() {
		t.Fatalf("counters say nothing about when: %s", since)
	}
	w.exec1("UPDATE activity_feeds SET kind = 'postgres_log', known_from = $1", day(10))
	if since, _ := ask(); !since.Equal(day(10)) {
		t.Fatalf("a young feed: %s", since)
	}
	w.exec1("UPDATE activity_feeds SET known_from = $1, known_through = $2", day(200), day(5))
	if since, _ := ask(); !since.IsZero() {
		t.Fatalf("a feed that stopped: %s", since)
	}
	w.exec1("UPDATE activity_feeds SET known_through = $1", now)
	w.exec1(`INSERT INTO activity_gaps (tenant_id, id, feed_id, reason, lost, from_at, to_at, found_at) VALUES ($1,$2,$3,'rotated',true,$4,$5,now())`,
		w.tenant.String(), ids.New().String(), feed.String(), day(31), day(30))
	if since, _ := ask(); !since.Equal(day(30)) {
		t.Fatalf("after records were lost: %s", since)
	}
	use := func(object, principal any, outcome string, at time.Time) {
		w.exec1(`INSERT INTO activity (tenant_id, id, source_id, at, principal_id, object_id, action, outcome) VALUES ($1,$2,$3,$4,$5,$6,'read',$7)`,
			w.tenant.String(), ids.New().String(), s.source.String(), at, principal, object, outcome)
	}
	use(s.customers.String(), s.alice.String(), "success", day(3))
	use(s.customers.String(), s.bob.String(), "denied", day(2))
	use(s.orders.String(), nil, "success", day(4))
	use(nil, s.etl.String(), "success", day(1))
	_, used := ask()
	if !used[s.customers][s.alice].Equal(day(3)) || !used[s.customers][s.bob].IsZero() || !used[s.orders][ids.Nil].Equal(day(4)) || !used[ids.Nil][s.etl].Equal(day(1)) {
		t.Fatalf("last use %v", used)
	}
}
