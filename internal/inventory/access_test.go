package inventory_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
)

type desk struct {
	t      *testing.T
	e      dbtest.Env
	tenant ids.UUID
	source ids.UUID
	start  time.Time
}

func newDesk(t *testing.T) *desk {
	d := &desk{t: t, e: dbtest.New(t), source: ids.New(), start: time.Now().UTC().Truncate(time.Hour)}
	d.tenant = d.e.NewTenant(t, "facts")
	d.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO sources (tenant_id, id, kind, name, status, read_mode) VALUES ($1,$2,'postgres','x','active','metadata')", d.tenant.String(), d.source.String())
		return err
	})
	return d
}

func (d *desk) tx(fn func(ctx context.Context, tx db.Tx) error) {
	d.t.Helper()
	if err := d.e.DB.InTenant(context.Background(), d.tenant, fn); err != nil {
		d.t.Fatal(err)
	}
}

func person(id, kind string) connector.AccessFact {
	return connector.AccessFact{Principal: &connector.Principal{Ref: connector.Ref{ID: id}, Kind: kind, Name: id}}
}

func member(who, group string, inherits bool) connector.AccessFact {
	return connector.AccessFact{Membership: &connector.Membership{Member: who, Group: group, Inherits: inherits, ChangeRef: who + "/" + group}}
}

func (d *desk) at(minutes int) time.Time { return d.start.Add(time.Duration(minutes) * time.Minute) }

func (d *desk) put(at time.Time, facts ...connector.AccessFact) error {
	return d.e.DB.InTenant(context.Background(), d.tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := inventory.UpsertAccess(ctx, tx, d.tenant, d.source, at, facts)
		return err
	})
}

func (d *desk) finish(at time.Time) error {
	return d.e.DB.InTenant(context.Background(), d.tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := inventory.FinishAccess(ctx, tx, d.source, at)
		return err
	})
}

// groups returns what ann belongs to at a time, and whether she inherits it.
func (d *desk) groups(at time.Time) map[string]bool {
	d.t.Helper()
	out := map[string]bool{}
	d.tx(func(ctx context.Context, tx db.Tx) error {
		g, err := access.LoadGraph(ctx, tx, d.source, at)
		if err != nil {
			return err
		}
		var id string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM principals WHERE provider_id = 'ann'").Scan(&id); err != nil {
			return err
		}
		ann, err := ids.ParseUUID(id)
		if err != nil {
			return err
		}
		for _, e := range g.Groups(ann) {
			out[g.Principal(e.Group).Name] = e.Inherits
		}
		return nil
	})
	return out
}

// TestChangedOptionsKeepTheirHistory asks what held last week after an option
// of a membership has changed.
func TestChangedOptionsKeepTheirHistory(t *testing.T) {
	d := newDesk(t)
	people := []connector.AccessFact{person("ann", "user"), person("staff", "group"), person("finance", "group")}
	for _, x := range []struct {
		minute int
		facts  []connector.AccessFact
	}{
		{10, []connector.AccessFact{member("ann", "staff", true), member("ann", "finance", false)}},
		{20, []connector.AccessFact{member("ann", "staff", true), member("ann", "finance", true)}},
		{30, []connector.AccessFact{member("ann", "finance", true)}},
	} {
		if err := errors.Join(d.put(d.at(x.minute), append(people, x.facts...)...), d.finish(d.at(x.minute))); err != nil {
			t.Fatal(err)
		}
	}
	for _, x := range []struct {
		at   time.Time
		want map[string]bool
	}{
		{d.at(5), map[string]bool{}},
		{d.at(15), map[string]bool{"staff": true, "finance": false}},
		{d.at(25), map[string]bool{"staff": true, "finance": true}},
		{d.at(35), map[string]bool{"finance": true}},
		{time.Time{}, map[string]bool{"finance": true}},
	} {
		if got := d.groups(x.at); len(got) != len(x.want) || got["finance"] != x.want["finance"] || got["staff"] != x.want["staff"] {
			t.Errorf("at %v: %v, want %v", x.at, got, x.want)
		}
	}
}

// TestOverlappingCollections has a slow scan and the check after a change read
// the same source. What the slow one saw before the change must not come back.
func TestOverlappingCollections(t *testing.T) {
	d := newDesk(t)
	people := []connector.AccessFact{person("ann", "user"), person("staff", "group"), person("finance", "group")}
	slow, quick := d.at(10), d.at(11)
	if err := errors.Join(
		d.put(slow, people...),
		d.put(slow, member("ann", "staff", true)),
		// Finance is taken away here. The slow scan has it in its hands already.
		d.put(quick, append(people, member("ann", "staff", true))...),
		d.put(slow, member("ann", "staff", true)), // sees staff again, with its older time
		d.finish(quick),
	); err != nil {
		t.Fatal(err)
	}
	if got := d.groups(time.Time{}); len(got) != 1 || !got["staff"] {
		t.Fatalf("after the quick one: %v", got)
	}
	if err := d.put(slow, member("ann", "finance", true)); !errors.Is(err, inventory.ErrSuperseded) {
		t.Errorf("late facts of the slow one: %v", err)
	}
	if err := d.finish(slow); !errors.Is(err, inventory.ErrSuperseded) {
		t.Errorf("the slow one finishes: %v", err)
	}
	if got := d.groups(time.Time{}); len(got) != 1 || !got["staff"] {
		t.Errorf("in the end: %v", got)
	}
}
