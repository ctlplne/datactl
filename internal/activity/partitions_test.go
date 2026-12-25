package activity_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/activity"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

func TestMonthlyPartitionsKeepEveryRowAndItsOwner(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	other := w.NewTenant(t, "beta")
	a, b := w.shop(w.tenant), w.shop(other)
	months := []time.Time{ // long ago, last month, now, the next months and far ahead
		start.AddDate(-2, 0, 0), start.AddDate(0, -1, 0), start, start.AddDate(0, 2, 0), start.AddDate(3, 0, 0),
	}
	put := func(tenant, source ids.UUID, at time.Time) {
		w.in(tenant, func(ctx context.Context, tx db.Tx) error {
			if _, err := tx.Exec(ctx, "INSERT INTO activity (tenant_id, id, source_id, at, action, outcome, event_key) VALUES ($1,$2,$3,$4,'read','success',$5) ON CONFLICT DO NOTHING", tenant.String(), ids.New().String(), source.String(), at, []byte(at.String())); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO decisions (tenant_id, id, at, gateway_id, copy_id, record_seq, channel, action, outcome, mode, subject_id, record) VALUES ($1,$2,$3,$4,$5,$6,'mcp','read','allow','enforce','x','{}') ON CONFLICT DO NOTHING`,
				tenant.String(), ids.New().String(), at, source.String(), source.String(), at.Unix())
			return err
		})
	}
	for _, m := range months {
		put(w.tenant, a.source, m)
		put(other, b.source, m.Add(time.Hour))
	}
	count := func(tenant ids.UUID, table string) (n int) {
		w.in(tenant, func(ctx context.Context, tx db.Tx) error {
			return tx.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n)
		})
		return n
	}
	tenants := []ids.UUID{w.tenant, other}
	made, err := w.svc.Partitions(ctx, tenants, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Months now-1..now+3 for both tables, and the old month with rows.
	if made != 2*(5+1) {
		t.Errorf("%d partitions made", made)
	}
	for _, table := range []string{"activity", "decisions"} {
		if count(w.tenant, table) != 5 || count(other, table) != 5 {
			t.Errorf("%s: rows were lost: %d, %d", table, count(w.tenant, table), count(other, table))
		}
		// Only what is further ahead than a partition may be stays in the default.
		if n := count(w.tenant, table+"_default"); n != 1 {
			t.Errorf("%s: %d rows in the default partition, want the one three years ahead", table, n)
		}
		if n := count(w.tenant, table+"_"+start.AddDate(-2, 0, 0).Format("2006_01")); n != 1 {
			t.Errorf("%s: the old row is not in its month: %d", table, n)
		}
	}
	// Every partition shows a tenant only its own rows.
	conn, err := pgx.Connect(ctx, w.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	rows, err := conn.Query(ctx, `SELECT c.relname::text FROM pg_class c JOIN pg_inherits i ON i.inhrelid = c.oid JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'datactl' AND c.relkind = 'r' AND NOT (c.relrowsecurity AND c.relforcerowsecurity)`)
	if err != nil {
		t.Fatal(err)
	}
	open, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(open) != 0 {
		t.Errorf("partitions without forced row security: %v %v", open, err)
	}
	month := "activity_" + start.Format("2006_01")
	var n int
	w.in(other, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM datactl."+month+" WHERE source_id = $1", a.source.String()).Scan(&n)
	})
	if n != 0 {
		t.Errorf("another tenant read %d rows through the partition", n)
	}
	// Records of a gateway are still stored once, and events too.
	put(w.tenant, a.source, start)
	if count(w.tenant, "decisions") != 5 {
		t.Errorf("a gateway record was stored twice: %d", count(w.tenant, "decisions"))
	}
	// A second run makes nothing.
	if made, err := w.svc.Partitions(ctx, tenants, nil); err != nil || made != 0 {
		t.Errorf("second run: %d %v", made, err)
	}

	// Retention is per tenant: acme keeps 90 days, beta the default of 400.
	w.exec1("DELETE FROM activity WHERE event_key IS NULL")
	if _, err := w.svc.SetSettings(ctx, w.who(w.tenant, "tenant_admin"), activity.Settings{RetentionDays: 90, DormantDays: 60, DecisionRetentionDays: 365}); err != nil {
		t.Fatal(err)
	}
	removed, err := w.svc.Expire(ctx, w.tenant)
	if err != nil {
		t.Fatal(err)
	}
	// Six activity rows of acme (the second put added none), one is two years old.
	if removed.Activity != 1 || removed.Decisions != 1 || count(w.tenant, "activity") != 4 || count(other, "activity") != 5 {
		t.Errorf("removed %+v, acme %d, beta %d", removed, count(w.tenant, "activity"), count(other, "activity"))
	}
	if _, err := w.svc.Expire(ctx, other); err != nil {
		t.Fatal(err)
	}
	if count(other, "activity") != 4 {
		t.Errorf("beta: %d", count(other, "activity"))
	}
	// An empty old month is dropped; months with rows stay.
	if _, err := w.svc.Partitions(ctx, tenants, nil); err != nil {
		t.Fatal(err)
	}
	var there bool
	if err := conn.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", "datactl.activity_"+start.AddDate(-2, 0, 0).Format("2006_01")).Scan(&there); err != nil || there {
		t.Errorf("the empty month remains: %t %v", there, err)
	}
	// The runtime role can only call the two functions with these names.
	err = w.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "SELECT datactl.partition_ensure('users', current_date)")
		return err
	})
	if err == nil {
		t.Error("a partition of another table was made")
	}
}
