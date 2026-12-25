package scan

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/inventory"
	"github.com/ctlplne/datactl/internal/reader"
)

// Some providers keep a feed of changes. A complete listing first remembers a
// place in the feed and then begins, so that what changes while it runs is read
// again. Scans of the kind "changes" go on from the last place. The place moves
// in the transaction that stores the end of a feed: after an interruption the
// same changes are read again, which changes nothing.
//
// A feed that no longer reaches back to the last place, or that says that most
// of a source is gone, is no basis for conclusions. A complete listing is.

// position remembers the place in the feed before a listing begins. An
// interrupted listing keeps the first place that it took.
func (r *run) position(ctx context.Context, s connector.Session) error {
	d, ok := connector.As[connector.DeltaReader](s)
	if !ok {
		return nil
	}
	var have string
	if err := r.x.DB.ReadTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT feed_position FROM scans WHERE id = $1", r.scan.String()).Scan(&have)
	}); err != nil || have != "" {
		return err
	}
	at, err := d.ReadDelta(ctx, r.src.Scope, "", func(connector.Change) error {
		return errors.New("scan: a feed without a place to start from reported changes")
	})
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		// The listing is worth the same without it. The next scan lists again.
		r.counts.FeedProblem = reader.Clip(err.Error(), 300)
		return nil
	}
	return r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE scans SET feed_position = $1 WHERE id = $2", at, r.scan.String())
		return err
	})
}

// changes stores what the provider reports since the last look. It returns
// false when only a complete listing can tell what is there.
func (r *run) changes(ctx context.Context, s connector.Session) (bool, error) {
	d, ok := connector.As[connector.DeltaReader](s)
	var from string
	if err := r.x.DB.ReadTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT CASE WHEN discovered_at IS NULL THEN '' ELSE delta_cursor END FROM sources WHERE id = $1", r.src.ID.String()).Scan(&from)
	}); err != nil {
		return false, err
	}
	if !ok || from == "" {
		r.counts.Relisted = "no_position"
		return false, nil
	}
	var batch []connector.Object
	var changed []connector.Ref
	within := map[string]string{} // object to the container that the feed names last
	gone, unseen := map[string]bool{}, map[string]bool{}
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
			ch, err := inventory.UpsertObjects(ctx, tx, r.tenant, r.src.ID, r.scan, r.start, batch)
			if err != nil {
				return err
			}
			r.counts.New += ch.New
			r.counts.Changed += ch.Changed
			return r.heartbeat(ctx, tx, "")
		})
		batch = batch[:0]
		return err
	}
	next, err := d.ReadDelta(ctx, r.src.Scope, from, func(c connector.Change) error {
		delete(gone, c.Object.Ref.ID) // the last word counts
		delete(unseen, c.Object.Ref.ID)
		switch c.Kind {
		case "delete":
			gone[c.Object.Ref.ID] = true
			return nil
		case "missing":
			unseen[c.Object.Ref.ID] = true
			return nil
		}
		if c.Object.Parent != "" {
			within[c.Object.Ref.ID] = c.Object.Parent
		}
		batch, changed = append(batch, c.Object), append(changed, c.Object.Ref)
		if len(batch) >= batchSize {
			return flush()
		}
		return nil
	})
	if errors.Is(err, connector.ErrCursorExpired) {
		r.counts.Relisted = "position_expired"
		return false, r.forgetPosition(ctx)
	}
	if err == nil && next == "" {
		err = errors.New("scan: the feed ended without a place to go on from")
	}
	if err == nil {
		err = flush()
	}
	if err != nil {
		return false, reader.Explain(err)
	}
	var children, parents []string
	for child, parent := range within {
		children, parents = append(children, child), append(parents, parent)
	}
	if err := r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		return inventory.Relink(ctx, tx, r.src.ID, children, parents)
	}); err != nil {
		return false, err
	}
	if err := r.changedAccess(ctx, s, changed); err != nil {
		return false, err
	}
	held := false
	err = r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		out, err := inventory.Deleted(ctx, tx, r.src.ID, slices.Sorted(maps.Keys(gone)), slices.Sorted(maps.Keys(unseen)), r.start)
		if err != nil {
			return err
		}
		r.counts.Missing, r.counts.Removed, r.counts.Held = out.Missing, out.Removed, out.Held
		if held = out.Held > 0; held {
			return nil
		}
		_, err = tx.Exec(ctx, "UPDATE sources SET delta_cursor = $1, changes_at = $2 WHERE id = $3", next, r.start, r.src.ID.String())
		return err
	})
	if err != nil || !held {
		return true, err
	}
	// Half of a source at once: a lost right looks the same. Ask the source
	// itself, with the guard that a listing has.
	r.counts.Relisted = "mass_deletion_reported"
	return false, r.forgetPosition(ctx)
}

func (r *run) forgetPosition(ctx context.Context) error {
	return r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE sources SET delta_cursor = '' WHERE id = $1", r.src.ID.String())
		return err
	})
}

// changedAccess reads the permissions of the objects that changed. Everything
// else about access waits for the next complete collection, and access_at keeps
// saying when that was.
func (r *run) changedAccess(ctx context.Context, s connector.Session, refs []connector.Ref) error {
	ar, ok := connector.As[connector.ObjectAccessReader](s)
	if !ok || len(refs) == 0 {
		return nil
	}
	r.counts.AccessSupported = true
	seen := map[string]bool{}
	refs = slices.DeleteFunc(refs, func(x connector.Ref) bool {
		twice := seen[x.ID]
		seen[x.ID] = true
		return twice
	})
	for part := range slices.Chunk(refs, 100) {
		var facts []connector.AccessFact
		err := ar.ReadObjectAccess(ctx, part, func(f connector.AccessFact) error {
			if f.Gap != nil {
				r.counts.AccessGaps++
			}
			if facts = append(facts, f); len(facts) > 200_000 {
				return fmt.Errorf("scan: more than %d permissions on %d objects", len(facts), len(part))
			}
			return nil
		})
		incomplete := errors.Is(err, connector.ErrIncomplete)
		if err != nil && !incomplete {
			return reader.Explain(err)
		}
		if incomplete {
			r.counts.AccessIncomplete = reader.Clip(err.Error(), 300)
		}
		if err := r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
			at, err := r.x.Clock(ctx, tx)
			if err != nil {
				return err
			}
			n, err := inventory.UpsertAccess(ctx, tx, r.tenant, r.src.ID, at, facts)
			if err != nil {
				return err
			}
			r.counts.Dangling += n
			if !incomplete {
				if err := inventory.FinishObjectAccess(ctx, tx, r.src.ID, part, at); err != nil {
					return err
				}
			}
			return r.heartbeat(ctx, tx, "")
		}); err != nil {
			return err
		}
	}
	return nil
}
