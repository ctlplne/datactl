package inventory_test

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
)

func (d *desk) listed(minutes int, parents map[string]string) {
	d.t.Helper()
	var objects []connector.Object
	for _, id := range slices.Sorted(keysOf(parents)) {
		kind := "file"
		if parents[id] == "" {
			kind = "folder"
		}
		objects = append(objects, connector.Object{Ref: connector.Ref{ID: id, Path: id}, Parent: parents[id], Kind: kind, Name: id})
	}
	d.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := inventory.UpsertObjects(ctx, tx, d.tenant, d.source, ids.New(), d.at(minutes), objects)
		return err
	})
}

func keysOf(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// states tells for every object whether it is there, missing or removed.
func (d *desk) states() map[string]string {
	d.t.Helper()
	out := map[string]string{}
	d.tx(func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT provider_id, CASE WHEN removed_at IS NOT NULL THEN 'removed: ' || removed_reason WHEN missing_since IS NOT NULL THEN 'missing' ELSE 'there' END FROM objects WHERE source_id = $1", d.source.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, state string
			if err := rows.Scan(&id, &state); err != nil {
				return err
			}
			out[id] = state
		}
		return rows.Err()
	})
	return out
}

// TestADeletedFolderTakesItsContentOutOfSight: a feed may name the folder
// alone. What was in it is not reported as there, and not as deleted either,
// because something may have been moved out of it.
func TestADeletedFolderTakesItsContentOutOfSight(t *testing.T) {
	d := newDesk(t)
	d.listed(0, map[string]string{"a": "", "a1": "a", "b": "", "b1": "b", "b1x": "b1", "b2": "b", "b3": "b"})
	d.listed(5, map[string]string{"b3": "b"}) // reported by the same feed as the deletion
	var out inventory.Disappeared
	d.tx(func(ctx context.Context, tx db.Tx) (err error) {
		out, err = inventory.Deleted(ctx, tx, d.source, []string{"b", "b2", "never-seen"}, d.at(5))
		return err
	})
	if out.Removed != 2 || out.Missing != 2 || out.Held != 0 {
		t.Errorf("%+v", out)
	}
	want := map[string]string{"a": "there", "a1": "there", "b": "removed: provider_deleted", "b1": "missing", "b1x": "missing", "b2": "removed: provider_deleted", "b3": "there"}
	for id, state := range d.states() {
		if state != want[id] {
			t.Errorf("%s is %q, want %q", id, state, want[id])
		}
	}
	// It comes back: an object that is reported again is there again.
	d.listed(6, map[string]string{"b": "", "b1": "b"})
	if got := d.states(); got["b"] != "there" || got["b1"] != "there" {
		t.Errorf("after it came back: %v", got)
	}
}

func TestAFeedCannotEmptyASource(t *testing.T) {
	d := newDesk(t)
	all := map[string]string{"root": ""}
	var most []string
	for i := range 45 {
		id := fmt.Sprintf("f%02d", i)
		if all[id] = "root"; i < 24 {
			most = append(most, id)
		}
	}
	d.listed(0, all)
	var out inventory.Disappeared
	d.tx(func(ctx context.Context, tx db.Tx) (err error) {
		out, err = inventory.Deleted(ctx, tx, d.source, most, d.at(5))
		return err
	})
	if out.Held != 24 || out.Removed != 0 {
		t.Errorf("24 of 46 objects: %+v", out)
	}
	for id, state := range d.states() {
		if state != "there" {
			t.Errorf("%s is %s", id, state)
		}
	}
	// Fewer than half is what a clean-up looks like.
	d.tx(func(ctx context.Context, tx db.Tx) (err error) {
		out, err = inventory.Deleted(ctx, tx, d.source, most[:23], d.at(6))
		return err
	})
	if out.Held != 0 || out.Removed != 23 {
		t.Errorf("23 of 46 objects: %+v", out)
	}
}
