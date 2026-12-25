package scan_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/scan"
)

type freshness struct {
	cursor             string
	discovered, change *time.Time
	alert              string
}

func (f *fixture) freshness(t *testing.T) (x freshness) {
	t.Helper()
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT delta_cursor, discovered_at, changes_at, alert FROM sources WHERE id = $1", f.source.String()).Scan(&x.cursor, &x.discovered, &x.change, &x.alert)
	})
	return x
}

// readers tells who can read a file as far as the inventory knows.
func (f *fixture) readers(t *testing.T, path string) (out []string) {
	t.Helper()
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, `SELECT COALESCE(array_agg(p.name ORDER BY p.name), '{}') FROM grants g JOIN principals p ON p.id = g.principal_id JOIN objects o ON o.id = g.object_id
			WHERE o.path = $1 AND o.source_id = $2 AND g.ended_at IS NULL`, path, f.source.String()).Scan(&out)
	})
	return out
}

func (f *fixture) paths(t *testing.T) (out []string) {
	t.Helper()
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT COALESCE(array_agg(path ORDER BY path), '{}') FROM objects WHERE source_id = $1 AND kind = 'file' AND removed_at IS NULL", f.source.String()).Scan(&out)
	})
	return out
}

// withFeed fills a store that keeps a feed and scans it completely.
func withFeed(t *testing.T, files int) *fixture {
	t.Helper()
	store.Set(func(m *connectortest.Memory) {
		m.Clear()
		m.Feed = true
		for i := range files {
			name := fmt.Sprintf("f%02d.txt", i)
			m.Files[name], m.Grants[name] = fmt.Sprintf("Letter %d with CARD-%03d", i, i), []string{"ana"}
		}
	})
	f := newFixture(t, "full")
	if status, c := f.run(t, "full"); status != "succeeded" || c.Listed != int64(files)+1 || c.FeedProblem != "" {
		t.Fatalf("the first scan: %s %+v", status, c)
	}
	return f
}

func TestAScanOfChangesTouchesOnlyWhatChanged(t *testing.T) {
	f := withFeed(t, 6)
	before := f.freshness(t)
	if before.cursor == "" || before.change == nil || !before.change.Equal(*before.discovered) {
		t.Fatalf("after a complete listing: %+v", before)
	}
	store.Set(func(m *connectortest.Memory) {
		m.Put("new.txt", "CARD-777")
		m.Grants["new.txt"] = []string{"ben"}
		m.Put("f01.txt", "Redacted")
		m.Drop("f02.txt")
		m.Grants["f03.txt"] = []string{"ben"} // ana lost it
		m.Touch("f03.txt")
		m.Put("f04.txt", "CARD-1")
		m.Drop("f04.txt")
		m.Put("f04.txt", "CARD-444 is back")
		m.Looked = nil
	})
	status, c := f.run(t, "changes")
	if status != "succeeded" || c.Relisted != "" || c.New != 1 || c.Removed != 1 || c.Listed != 4 || c.Inspected["complete"] != 3 {
		t.Fatalf("%s %+v", status, c)
	}
	if got := f.paths(t); !slices.Equal(got, []string{"f00.txt", "f01.txt", "f03.txt", "f04.txt", "f05.txt", "new.txt"}) {
		t.Errorf("the inventory holds %v", got)
	}
	if _, _, tier, _, open := f.object(t, "new.txt"); tier != "restricted" || open != 1 {
		t.Errorf("the new file was not inspected: %q %d", tier, open)
	}
	if _, _, tier, _, open := f.object(t, "f01.txt"); tier != "" || open != 0 {
		t.Errorf("the changed file keeps its old finding: %q %d", tier, open)
	}
	for path, want := range map[string]string{"f00.txt": "ana", "f03.txt": "ben", "new.txt": "ben", "f04.txt": "ana"} {
		if got := strings.Join(f.readers(t, path), " "); got != want {
			t.Errorf("%s can be read by %q, want %q", path, got, want)
		}
	}
	store.Set(func(m *connectortest.Memory) {
		if slices.Sort(m.Looked); !slices.Equal(m.Looked, []string{"f01.txt", "f03.txt", "f04.txt", "new.txt"}) {
			t.Errorf("permissions were read one by one for %v", m.Looked)
		}
	})
	after := f.freshness(t)
	if after.cursor == before.cursor || !after.discovered.Equal(*before.discovered) || !after.change.After(*before.change) {
		t.Errorf("freshness went from %+v to %+v", before, after)
	}
	// Nothing changed, nothing is read.
	if status, c = f.run(t, "changes"); status != "succeeded" || c.Listed != 0 || len(c.Inspected) != 0 {
		t.Errorf("a quiet feed: %s %+v", status, c)
	}
}

func TestWhatChangesDuringAListingIsReadAfterwards(t *testing.T) {
	f := withFeed(t, 4)
	store.Set(func(m *connectortest.Memory) {
		n := 0
		m.Step = func() {
			if n++; n == 4 { // the listing is past the letter a
				m.Put("a-late.txt", "CARD-888")
			}
		}
	})
	f.run(t, "full")
	store.Set(func(m *connectortest.Memory) { m.Step = nil })
	if slices.Contains(f.paths(t), "a-late.txt") {
		t.Fatal("the listing saw the late file: this test proves nothing")
	}
	if status, c := f.run(t, "changes"); status != "succeeded" || c.Relisted != "" || !slices.Contains(f.paths(t), "a-late.txt") {
		t.Errorf("a file that came during the listing was missed: %s %+v %v", status, c, f.paths(t))
	}
}

func TestAnInterruptedScanOfChangesLosesAndRepeatsNothing(t *testing.T) {
	f := withFeed(t, 3)
	store.Set(func(m *connectortest.Memory) {
		for i := range 450 { // more than two batches
			m.Put(fmt.Sprintf("n%03d.txt", i), fmt.Sprintf("Note %d", i))
		}
		m.Drop("f00.txt")
	})
	from := f.freshness(t).cursor
	id := f.addScan(t, "changes")
	payload, _ := json.Marshal(scan.Payload{Scan: ids.Format("scn", id)})
	for _, at := range []int{250, 430, 600} { // in the feed, in the feed, in the content
		ctx, cancel := context.WithCancel(context.Background())
		store.Set(func(m *connectortest.Memory) {
			n := 0
			m.Step = func() {
				if n++; n == at {
					cancel()
				}
			}
		})
		_, err := f.x.Handle(ctx, &jobs.Job{Tenant: f.tenant, ID: ids.New(), Payload: payload, Attempt: 1, Max: 5})
		if err == nil {
			t.Fatalf("the interruption at %d did not interrupt anything", at)
		}
		if at < 451 && f.freshness(t).cursor != from {
			t.Fatalf("the place in the feed moved before the feed was read to its end")
		}
		cancel()
	}
	store.Set(func(m *connectortest.Memory) { m.Step = nil })
	if _, err := f.x.Handle(context.Background(), &jobs.Job{Tenant: f.tenant, ID: ids.New(), Payload: payload, Attempt: 2, Max: 5}); err != nil {
		t.Fatal(err)
	}
	status, c := f.result(t, id)
	if got := f.paths(t); status != "succeeded" || len(got) != 452 || slices.Contains(got, "f00.txt") {
		t.Errorf("%s %+v, %d files", status, c, len(got))
	}
	var twice int
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM (SELECT provider_id FROM objects GROUP BY 1 HAVING count(*) > 1) x").Scan(&twice)
	})
	if twice != 0 {
		t.Errorf("%d objects are there twice", twice)
	}
}

func TestALostPlaceInTheFeedListsEverything(t *testing.T) {
	f := withFeed(t, 5)
	store.Set(func(m *connectortest.Memory) {
		m.Put("new.txt", "CARD-777")
		m.Drop("f02.txt")
		m.Forget()
	})
	status, c := f.run(t, "changes")
	if status != "succeeded" || c.Relisted != "position_expired" || c.New != 1 || c.Missing != 1 {
		t.Fatalf("%s %+v", status, c)
	}
	// The new listing took a new place, so the next scan goes by the feed.
	store.Set(func(m *connectortest.Memory) { m.Put("newer.txt", "x y z") })
	if status, c = f.run(t, "changes"); status != "succeeded" || c.Relisted != "" || c.New != 1 {
		t.Errorf("%s %+v", status, c)
	}
}

// TestAFeedThatDeletesMostOfASourceIsNotBelieved: a right that was taken away
// looks the same as a clean-up.
func TestAFeedThatDeletesMostOfASourceIsNotBelieved(t *testing.T) {
	f := withFeed(t, 40)
	store.Set(func(m *connectortest.Memory) {
		for i := range 30 {
			m.Claim(fmt.Sprintf("f%02d.txt", i)) // the files are still there
		}
	})
	status, c := f.run(t, "changes")
	if status != "succeeded" || c.Relisted != "mass_deletion_reported" || c.Removed != 0 || len(f.paths(t)) != 40 {
		t.Fatalf("%s %+v, %d files left", status, c, len(f.paths(t)))
	}
	store.Set(func(m *connectortest.Memory) {
		for i := range 30 {
			m.Drop(fmt.Sprintf("f%02d.txt", i)) // now they are gone
		}
	})
	status, c = f.run(t, "changes")
	if status != "partial" || c.Held != 30 || len(f.paths(t)) != 40 || f.freshness(t).alert != "mass_disappearance" {
		t.Fatalf("%s %+v, %d files left, alert %q", status, c, len(f.paths(t)), f.freshness(t).alert)
	}
}

func TestASourceWithoutAFeedIsListed(t *testing.T) {
	reset()
	f := newFixture(t, "full")
	f.run(t, "full")
	if x := f.freshness(t); x.cursor != "" || x.change != nil {
		t.Errorf("a store without a feed has a place in it: %+v", x)
	}
	store.Set(func(m *connectortest.Memory) { m.Files["late.txt"] = "CARD-888" })
	if _, c := f.run(t, "changes"); c.Relisted != "no_position" || c.New != 1 {
		t.Errorf("%+v", c)
	}
}
