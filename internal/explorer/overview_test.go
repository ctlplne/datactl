package explorer_test

import (
	"context"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/explorer"
)

// TestTheFirstScreenReadsTheFindingsOnce also holds what it counts: objects per
// class and open findings, without what was removed or closed.
func TestTheFirstScreenReadsTheFindingsOnce(t *testing.T) {
	s := newShelf(t, dbtest.New(t), "home")
	who := &authn.Principal{Tenant: s.tenant, Access: authz.Resolve([]authz.Binding{{Role: "auditor", Scope: authz.Scope{Type: "tenant"}}}, false, time.Now())}
	count := func(want []explorer.ClassCount, open int64, most int64) {
		t.Helper()
		s.tx(func(ctx context.Context, tx db.Tx) error {
			read := func() (n int64) {
				if err := tx.QueryRow(ctx, "SELECT COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0) FROM pg_stat_xact_all_tables WHERE relid = 'datactl.findings'::regclass").Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			before := read()
			classes, got, err := explorer.FindingCounts(ctx, tx, who)
			if err != nil {
				return err
			}
			if n := read() - before; n > most {
				t.Errorf("%d findings read, want at most %d", n, most)
			}
			if got != open || len(classes) != len(want) {
				t.Errorf("classes %+v, %d open; want %+v, %d", classes, got, want, open)
				return nil
			}
			for i := range want {
				if classes[i] != want[i] {
					t.Errorf("class %d is %+v, want %+v", i, classes[i], want[i])
				}
			}
			return nil
		})
	}
	count([]explorer.ClassCount{}, 0, 0)
	s.add("people/%s.csv", 1, 1000)
	s.tx(func(ctx context.Context, tx db.Tx) error {
		for _, q := range []string{
			// Every object holds addresses, every tenth a card number too.
			"INSERT INTO findings (tenant_id, id, source_id, object_id, class_id, tier, confidence, occurrences) SELECT tenant_id, datactl.new_id(), source_id, id, 'personal.email', 'internal', 1, 1 FROM objects",
			"INSERT INTO findings (tenant_id, id, source_id, object_id, class_id, tier, confidence, occurrences) SELECT tenant_id, datactl.new_id(), source_id, id, 'payment.pan', 'restricted', 1, 1 FROM objects WHERE right(path, 5) = '0.csv'",
			// One address is confirmed, one dismissed, and one object is gone.
			"UPDATE findings SET status = 'confirmed' WHERE class_id = 'personal.email' AND object_id = (SELECT id FROM objects WHERE path = 'people/1.csv')",
			"UPDATE findings SET status = 'dismissed' WHERE class_id = 'personal.email' AND object_id = (SELECT id FROM objects WHERE path = 'people/2.csv')",
			"UPDATE objects SET removed_at = now() WHERE path = 'people/3.csv'",
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
	count([]explorer.ClassCount{{Class: "personal.email", Tier: "internal", Objects: 998}, {Class: "payment.pan", Tier: "restricted", Objects: 100}}, 1097, 1100)
}
