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
		out, err = inventory.Deleted(ctx, tx, d.source, []string{"b", "b2", "never-seen"}, nil, d.at(5))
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
		out, err = inventory.Deleted(ctx, tx, d.source, most[:12], most[12:], d.at(5))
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
		out, err = inventory.Deleted(ctx, tx, d.source, most[:23], nil, d.at(6))
		return err
	})
	if out.Held != 0 || out.Removed != 23 {
		t.Errorf("23 of 46 objects: %+v", out)
	}
}

// TestWhatLiesInAClosedFolderIsNotMissing: a folder that lost its permission
// for datactl lists nothing. That says nothing about what is in it.
func TestWhatLiesInAClosedFolderIsNotMissing(t *testing.T) {
	d := newDesk(t)
	// Parents come first in the alphabet, as they do in a listing.
	all := map[string]string{"a-open": "", "b-o1": "a-open", "b-o2": "a-open", "a-shut": "", "b-deep": "a-shut"}
	for i := range 40 {
		all[fmt.Sprintf("c%02d", i)] = "b-deep"
	}
	d.listed(0, all)
	finish := func(minutes int) (out inventory.Disappeared) {
		d.tx(func(ctx context.Context, tx db.Tx) (err error) {
			out, err = inventory.FinishListing(ctx, tx, d.source, d.at(minutes))
			return err
		})
		return out
	}
	finish(0)
	closed := func(minutes int, state connector.ObjectState) inventory.Disappeared {
		d.listed(minutes, map[string]string{"a-open": "", "b-o1": "a-open"})
		d.tx(func(ctx context.Context, tx db.Tx) error {
			_, err := inventory.UpsertObjects(ctx, tx, d.tenant, d.source, ids.New(), d.at(minutes), []connector.Object{{Ref: connector.Ref{ID: "a-shut", Path: "a-shut"}, Kind: "folder", Name: "a-shut", State: state}})
			return err
		})
		return finish(minutes)
	}
	// Twice in a row: what was missed twice would be removed.
	if out := closed(1, connector.StateDenied); out.Missing != 1 || out.Held != 0 || out.Removed != 0 {
		t.Fatalf("the first listing with a closed folder: %+v", out)
	}
	if out := closed(2, connector.StateThrottled); out.Missing != 0 || out.Held != 0 || out.Removed != 1 {
		t.Fatalf("the second one: %+v", out)
	}
	for id, state := range d.states() {
		want := "there"
		if id == "b-o2" {
			want = "removed: missing_from_two_listings"
		}
		if state != want {
			t.Errorf("%s is %q, want %q", id, state, want)
		}
	}
	// The folder opens again and is nearly empty: now it counts, and most of a
	// source at once waits for a person.
	if out := closed(3, connector.StatePresent); out.Held != 41 || out.Missing != 0 {
		t.Errorf("after it opened: %+v", out)
	}
}

// TestTheOrderOfAFeedDoesNotMatter: a feed may name a file before the folder
// that it is in, and a file that moved before the folder that it moved to.
func TestTheOrderOfAFeedDoesNotMatter(t *testing.T) {
	d := newDesk(t)
	parents := func() map[string]string {
		out := map[string]string{}
		d.tx(func(ctx context.Context, tx db.Tx) error {
			rows, err := tx.Query(ctx, "SELECT c.provider_id, COALESCE(p.provider_id, '') FROM objects c LEFT JOIN objects p ON p.id = c.parent_id WHERE c.source_id = $1", d.source.String())
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var c, p string
				if err := rows.Scan(&c, &p); err != nil {
					return err
				}
				out[c] = p
			}
			return rows.Err()
		})
		return out
	}
	// In one batch, the file sorts before its folder.
	d.listed(0, map[string]string{"a-file": "z-folder", "z-folder": ""})
	if got := parents(); got["a-file"] != "z-folder" {
		t.Errorf("a file before its folder in one batch: %v", got)
	}
	// In two batches, the folder is unknown when the file is stored.
	d.listed(1, map[string]string{"b-file": "y-folder"})
	d.listed(1, map[string]string{"y-folder": ""})
	d.tx(func(ctx context.Context, tx db.Tx) error {
		return inventory.Relink(ctx, tx, d.source, []string{"b-file", "a-file", "y-folder"}, []string{"y-folder", "y-folder", "nowhere"})
	})
	if got := parents(); got["b-file"] != "y-folder" || got["a-file"] != "y-folder" || got["y-folder"] != "" {
		t.Errorf("after the feed: %v", got)
	}
}

// TestWhatAFeedStopsShowingIsMissing: the provider does not say whether it was
// deleted, so one complete listing has to miss it too.
func TestWhatAFeedStopsShowingIsMissing(t *testing.T) {
	d := newDesk(t)
	all := map[string]string{"a": "", "a1": "a", "b": "", "b1": "b"}
	d.listed(0, all)
	d.tx(func(ctx context.Context, tx db.Tx) error {
		out, err := inventory.Deleted(ctx, tx, d.source, nil, []string{"b", "a1"}, d.at(5))
		if out.Missing != 3 || out.Removed != 0 {
			t.Errorf("%+v", out)
		}
		return err
	})
	if got := d.states(); got["a"] != "there" || got["a1"] != "missing" || got["b"] != "missing" || got["b1"] != "missing" {
		t.Fatalf("after the feed: %v", got)
	}
	d.listed(6, map[string]string{"a": "", "b": "", "b1": "b"}) // only a1 is really gone
	d.tx(func(ctx context.Context, tx db.Tx) error {
		out, err := inventory.FinishListing(ctx, tx, d.source, d.at(6))
		if out.Removed != 1 || out.Missing != 0 {
			t.Errorf("%+v", out)
		}
		return err
	})
	if got := d.states(); got["a1"] != "removed: missing_from_two_listings" || got["b"] != "there" || got["b1"] != "there" {
		t.Errorf("after a listing: %v", got)
	}
}
