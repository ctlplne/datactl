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

// A recovery may start with no retained queue. Another writer might also have
// committed after the snapshot. Its receipt is still present at the receiver.
func TestAnEventAfterRestoreDoesNotReuseADrainedReceipt(t *testing.T) {
	w := newWorld(t)
	s := newSIEM(t)
	id := w.stream(w.tenant, export.Input{Format: "https", Address: s.URL, CAPEM: s.ca()})
	// The same database sequence position can occur in two timelines.
	insert := func(n string) {
		w.exec(`INSERT INTO outbox (tenant_id, seq, class, payload) OVERRIDING SYSTEM VALUE
			VALUES ($1, 700, 'audit', jsonb_build_object('action','test.happened','target_id',$2::text))`, w.tenant.String(), n)
		w.drain(w.svc, id)
	}
	insert("n1")
	w.exec("DELETE FROM outbox")
	if err := w.DB.InTenant(t.Context(), w.tenant, func(ctx context.Context, tx db.Tx) error { return w.svc.Restored(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	insert("n2")
	deliveries := s.events(t)
	if targets(deliveries) != "n1 n2" {
		t.Fatal("the receiver did not get both observations")
	}
	seen := make(map[string]bool)
	for _, event := range deliveries {
		if seen[event.ID] || event.ID == "" {
			t.Fatal("a new event reused a receipt held by the receiver before recovery")
		}
		seen[event.ID] = true
	}
}

func TestRetainedLegacyEventKeepsItsReceiverID(t *testing.T) {
	w := newWorld(t)
	s := newSIEM(t)
	id := w.stream(w.tenant, export.Input{Format: "https", Address: s.URL, CAPEM: s.ca()})
	w.exec(`INSERT INTO outbox (tenant_id,seq,class,payload,event_id) OVERRIDING SYSTEM VALUE
  VALUES ($1,701,'audit','{"action":"test.happened","target_id":"n1"}',NULL)`, w.tenant.String())
	w.happen(w.tenant, 2)
	w.drain(w.svc, id)
	events := s.events(t)
	if targets(events) != "n1 n2" {
		t.Fatal("missing observations from the upgraded queue")
	}
	for _, event := range events {
		switch event.Data["target_id"] {
		case "n1":
			if event.ID != "evt_"+w.svc.Instance+"_701" {
				t.Fatal("a receiver cannot reconcile its pre-upgrade receipt")
			}
		case "n2":
			if _, err := ids.Parse("evt", event.ID); err != nil {
				t.Fatal("new event has no persistent independent identity")
			}
		}
	}
}
