package cases

import (
	"context"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
)

// An access that nobody can see any more under a gap is not shown to be gone: a
// case that waits for its end stays open.
func TestAnAccessThatCannotBeLookedAtIsNotGone(t *testing.T) {
	e := dbtest.New(t)
	tenant, source := e.NewTenant(t, "gaps"), ids.New()
	at := time.Now().UTC().Truncate(time.Second)
	var goal Goal
	open := func() (there bool) {
		t.Helper()
		if err := e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) (err error) {
			there, err = (&Service{}).goalOpen(ctx, tx, goal)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return there
	}
	put := func(facts ...connector.AccessFact) {
		t.Helper()
		if err := e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
			_, err := inventory.UpsertAccess(ctx, tx, tenant, source, at, facts)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO sources (tenant_id, id, kind, name, status, read_mode) VALUES ($1,$2,'files','x','active','metadata')", tenant.String(), source.String()); err != nil {
			return err
		}
		if _, err := inventory.UpsertObjects(ctx, tx, tenant, source, ids.Nil, at, []connector.Object{{Ref: connector.Ref{ID: "f", Path: "f"}, Kind: "file", Name: "f"}}); err != nil {
			return err
		}
		var object, who string
		if _, err := inventory.UpsertAccess(ctx, tx, tenant, source, at, []connector.AccessFact{{Principal: &connector.Principal{Ref: connector.Ref{ID: "ann"}, Kind: "user", Name: "ann"}}}); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT o.id::text, p.id::text FROM objects o, principals p WHERE o.source_id = $1 AND p.source_id = $1", source.String()).Scan(&object, &who); err != nil {
			return err
		}
		o, err := ids.ParseUUID(object)
		if err != nil {
			return err
		}
		p, err := ids.ParseUUID(who)
		goal = Goal{Object: ids.Format("obj", o), Principal: ids.Format("prn", p), Action: "read"}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if open() {
		t.Fatal("nobody gave ann anything")
	}
	put(connector.AccessFact{Gap: &connector.Gap{Object: "f", Reason: "refused"}})
	if !open() {
		t.Fatal("an access under a gap was taken for gone")
	}
}
