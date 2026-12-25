package backup

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/testpg"
)

// Rows that moved into monthly partitions are part of a backup like all others,
// and come back.
func TestABackupHoldsTheMonthlyPartitions(t *testing.T) {
	h := newHome(t, 25)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, h.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "SET datactl.maintenance = 'on'"); err != nil {
		t.Fatal(err)
	}
	month := time.Now().UTC().Format("2006-01-02")
	count := func(c *pgx.Conn, table string) (n int) {
		if err := c.QueryRow(ctx, "SELECT count(*) FROM datactl."+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// One row of each table now, so that the month has something to hold.
	for _, table := range []string{"activity", "decisions"} {
		if _, err := conn.Exec(ctx, "UPDATE datactl."+table+" SET at = now() WHERE ctid = (SELECT ctid FROM datactl."+table+"_default LIMIT 1) AND tableoid = 'datactl."+table+"_default'::regclass"); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(ctx, "SELECT datactl.partition_ensure($1, $2::date)", table, month); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(ctx, "SET datactl.maintenance = 'on'"); err != nil {
			t.Fatal(err)
		}
		if n := count(conn, table+"_"+time.Now().UTC().Format("2006_01")); n == 0 {
			t.Fatalf("no row of %s is in the month", table)
		}
	}
	want := map[string]int{"activity": count(conn, "activity"), "decisions": count(conn, "decisions")}
	_, file := h.create(t)
	target := testpg.NewDatabase(t)
	if _, err := Restore(ctx, RestoreOptions{Database: target, Open: from(file), Key: h.recovery, Signers: []crypto.PublicKey{h.signer(t)}}); err != nil {
		t.Fatal(err)
	}
	restored, err := pgx.Connect(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close(ctx)
	for table, n := range want {
		if got := count(restored, table); got != n {
			t.Errorf("%s: %d rows restored, want %d", table, got, n)
		}
	}
}
