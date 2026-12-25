package inventory_test

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
)

// TestEveryObjectIsAskedForOnceAndReadingThemCostsAsMuchAsThereAre pins the
// work of the loop that a scan runs: what needs reading comes once each, what
// was never read first, then what changed, then what an older engine read, and
// the rows that the database touches grow with the number of objects, not with
// its square.
func TestEveryObjectIsAskedForOnceAndReadingThemCostsAsMuchAsThereAre(t *testing.T) {
	d := newDesk(t)
	const total, batch = 2000, 20
	var objects []connector.Object
	for i := range total {
		id := fmt.Sprintf("o%05d", i)
		// Two objects share each path, so that a page may end between them.
		objects = append(objects, connector.Object{Ref: connector.Ref{ID: id, Path: fmt.Sprintf("p%05d", i/2), Revision: "1"}, Kind: "file", Name: id})
	}
	d.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := inventory.UpsertObjects(ctx, tx, d.tenant, d.source, ids.New(), d.at(0), objects)
		return err
	})
	// Some were read before: half of them changed since, the other half were
	// read by an older engine.
	d.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE objects SET content_state = 'complete', content_at = $1, engine_version = CASE WHEN provider_id < 'o01800' THEN 'new' ELSE 'old' END,
			content_revision = CASE WHEN provider_id < 'o01800' AND provider_id >= 'o01600' THEN '0' ELSE revision END WHERE provider_id >= 'o01600'`, d.at(-60))
		return err
	})
	// The database plans by statistics that a scan makes wrong while it runs:
	// here they say that everything has been read.
	d.stale(t)
	started := d.at(1)
	var order []string
	var touched int64
	var after inventory.ContentCursor
	for range total {
		var items []inventory.Pending
		d.tx(func(ctx context.Context, tx db.Tx) (err error) {
			// The view counts what this session has not yet reported, so only
			// the difference is this statement's.
			read := func() (n int64) {
				if err := tx.QueryRow(ctx, "SELECT COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0) FROM pg_stat_xact_all_tables WHERE relid = 'datactl.objects'::regclass").Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			before := read()
			if items, after, err = inventory.NextContent(ctx, tx, d.source, "new", started, after, batch); err != nil {
				return err
			}
			touched += read() - before
			for _, it := range items {
				order = append(order, it.Ref.ID)
				if _, err := inventory.RecordInspection(ctx, tx, d.tenant, d.source, ids.Nil, started, inventory.Inspection{Object: it.ID, Revision: it.Revision, State: "complete", EngineVersion: "new"}); err != nil {
					return err
				}
			}
			return nil
		})
		if len(items) == 0 {
			break
		}
	}
	if len(order) != total {
		t.Fatalf("%d objects were asked for, %d exist", len(order), total)
	}
	seen := slices.Clone(order)
	slices.Sort(seen)
	if len(slices.Compact(seen)) != total {
		t.Error("an object was asked for twice")
	}
	group := func(id string) int {
		switch {
		case id < "o01600":
			return 0 // never read
		case id < "o01800":
			return 1 // changed
		}
		return 2 // older engine
	}
	if !slices.IsSortedFunc(order, func(a, b string) int { return group(a) - group(b) }) {
		t.Error("never read, changed and outdated objects did not come in that order")
	}
	// Three walks over the source at most, and the rows that are returned.
	if touched > 5*total {
		t.Errorf("the database touched %d rows for %d objects", touched, total)
	}
}

// stale gathers statistics for a state in which every object had been read and
// then puts the objects back.
func (d *desk) stale(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	owner, err := pgx.Connect(ctx, d.e.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(ctx) }()
	for _, q := range []string{
		"ALTER TABLE datactl.objects SET (autovacuum_enabled = false)",
		"CREATE TEMPORARY TABLE before AS SELECT id, content_state, content_at, content_revision, engine_version FROM datactl.objects",
		"UPDATE datactl.objects SET content_state = 'complete', content_at = '2000-01-01', content_revision = revision, engine_version = 'new'",
		"ANALYZE datactl.objects",
		"UPDATE datactl.objects o SET content_state = b.content_state, content_at = b.content_at, content_revision = b.content_revision, engine_version = b.engine_version FROM before b WHERE b.id = o.id",
	} {
		if _, err := owner.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
}
