package export_test

import (
	"context"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/export"
	"github.com/ctlplne/datactl/internal/ids"
)

func (w *world) exec(sql string, args ...any) {
	w.t.Helper()
	if err := w.DB.InTenant(context.Background(), w.tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, sql, args...)
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
}

// Monthly partitions take over the rows that waited in the default one. A row
// that moves is not a new decision, and its event must not be sent twice.
func TestRowsThatPartitionMaintenanceMovesAreNotExportedAgain(t *testing.T) {
	w := newWorld(t)
	s := newSIEM(t)
	w.stream(w.tenant, export.Input{Format: "https", Address: s.URL, CAPEM: s.ca(), Classes: []string{"decision"}})
	old := time.Now().UTC().AddDate(0, -3, 0)
	decide := func() {
		w.exec(`INSERT INTO decisions (tenant_id, id, at, channel, action, outcome, mode, subject_id, record)
			VALUES ($1,$2,$3,'model','model.request','allow','enforce','svc','{}')`, w.tenant.String(), ids.New().String(), old)
	}
	decide()
	if n := w.kept(); n != 1 {
		t.Fatalf("%d events for one decision", n)
	}
	w.exec("SELECT datactl.partition_ensure('decisions', $1::date)", old.Format("2006-01-02"))
	var moved int
	if err := w.DB.ReadTenant(context.Background(), w.tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM datactl.decisions_"+old.Format("2006_01")).Scan(&moved)
	}); err != nil || moved != 1 {
		t.Fatalf("the row did not move: %d, %v", moved, err)
	}
	if n := w.kept(); n != 1 {
		t.Fatalf("moving a row made %d events of one decision", n)
	}
	// What is written into the new partition is exported like any other.
	decide()
	if n := w.kept(); n != 2 {
		t.Fatalf("%d events for two decisions", n)
	}
}

// After a restore the transaction numbers of the old database mean nothing.
func TestARestoredInstallationSendsTheKeptEventsAgain(t *testing.T) {
	w := newWorld(t)
	s := newSIEM(t)
	id := w.stream(w.tenant, export.Input{Format: "https", Address: s.URL, CAPEM: s.ca()})
	w.happen(w.tenant, 1, 2)
	w.drain(w.svc, id)
	before := s.events(t)
	// As if the rows and the position came from a server that had counted far
	// further.
	w.exec("UPDATE outbox SET xid = '9000000000'")
	w.exec("UPDATE export_streams SET pos_xid = '9000000001'")
	w.happen(w.tenant, 3)
	if err := w.DB.InTenant(context.Background(), w.tenant, func(ctx context.Context, tx db.Tx) error { return w.svc.Restored(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	w.drain(w.svc, id)
	after := s.events(t)[len(before):]
	if got := targets(after); got != "n1 n2 n3" {
		t.Fatalf("after the restore the receiver got %q", got)
	}
	seen := make(map[string]bool)
	for i, e := range after {
		if e.ID == "" || seen[e.ID] {
			t.Fatal("a restored delivery lost its identity or reused another event's identity")
		}
		seen[e.ID] = true
		if i < len(before) && before[i].ID != e.ID {
			t.Fatal("a kept event changed its receiver deduplication key")
		}
	}
	if len(after) != len(before)+1 {
		t.Fatalf("got %d events after restore, want %d kept and one new", len(after), len(before))
	}
}
