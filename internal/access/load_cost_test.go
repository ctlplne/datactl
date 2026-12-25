package access_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
)

// TestLoadingObjectsCostsAsMuchAsTheyAre pins that reading a hundred
// objects with the containers around them does not read the whole inventory.
// The evaluations of many objects load them in batches, so a batch that read
// everything would cost the square of the source.
func TestLoadingObjectsCostsAsMuchAsTheyAre(t *testing.T) {
	e := dbtest.New(t)
	tenant, source, bucket := e.NewTenant(t, "cost"), ids.New(), ids.New()
	ctx := context.Background()
	const total, asked = 20000, 100
	if err := e.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{"INSERT INTO sources (tenant_id, id, kind, name, status, read_mode) VALUES ($1,$2,'s3','x','active','metadata')", []any{tenant.String(), source.String()}},
			{"INSERT INTO objects (tenant_id, id, source_id, provider_id, kind, name, path) VALUES ($1,$2,$3,'b','bucket','b','b')", []any{tenant.String(), bucket.String(), source.String()}},
			{"INSERT INTO objects (tenant_id, id, source_id, provider_id, parent_id, kind, name, path) SELECT $1, datactl.new_id(), $2, 'p' || n, $3, 'file', 'f' || n, 'b/' || n FROM generate_series(1, $4::int) n",
				[]any{tenant.String(), source.String(), bucket.String(), total}},
		} {
			if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(ctx, e.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(ctx) }()
	if _, err := owner.Exec(ctx, "ANALYZE datactl.objects"); err != nil {
		t.Fatal(err)
	}
	if err := e.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		g, err := access.LoadGraph(ctx, tx, source, time.Time{})
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT id::text FROM objects WHERE kind = 'file' ORDER BY id LIMIT $1", asked)
		if err != nil {
			return err
		}
		var list []ids.UUID
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			id, err := ids.ParseUUID(s)
			if err != nil {
				return err
			}
			list = append(list, id)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		// The view counts what this session has not yet reported, so only the
		// difference is this work.
		read := func() (n int64) {
			if err := tx.QueryRow(ctx, "SELECT COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0) FROM pg_stat_xact_all_tables WHERE relid = 'datactl.objects'::regclass").Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := read()
		evs, err := access.Evaluators(ctx, tx, g, list, "read", time.Time{})
		if err != nil {
			return err
		}
		if len(evs) != asked || evs[list[0]].Object().Within == nil {
			t.Errorf("%d evaluators, or an object without its bucket", len(evs))
		}
		if n := read() - before; n > 3*asked {
			t.Errorf("loading %d of %d objects read %d rows", asked, total, n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
