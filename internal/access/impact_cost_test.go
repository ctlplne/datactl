package access_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
)

// TestTheWaysOfOneAnswerShareWhatTheyLoad: an explanation compares what each
// way to end an access would change. The ways mostly reach the same objects,
// which are read once, and a bound on the whole comparison is said aloud.
func TestTheWaysOfOneAnswerShareWhatTheyLoad(t *testing.T) {
	e := dbtest.New(t)
	tenant, source := e.NewTenant(t, "ways"), ids.New()
	bucket, user, group, member, grant := ids.New(), ids.New(), ids.New(), ids.New(), ids.New()
	ctx := context.Background()
	const files = 1200
	if err := e.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		ten, src := tenant.String(), source.String()
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{"INSERT INTO sources (tenant_id, id, kind, name, status, read_mode, access_at) VALUES ($1,$2,'s3','x','active','metadata', now())", []any{ten, src}},
			{"INSERT INTO objects (tenant_id, id, source_id, provider_id, kind, name, path) VALUES ($1,$2,$3,'b','bucket','b','b')", []any{ten, bucket.String(), src}},
			{"INSERT INTO objects (tenant_id, id, source_id, provider_id, parent_id, kind, name, path) SELECT $1, datactl.new_id(), $2, 'p' || n, $3, 'file', 'f' || n, 'b/' || lpad(n::text, 6, '0') FROM generate_series(1, $4::int) n",
				[]any{ten, src, bucket.String(), files}},
			{"INSERT INTO principals (tenant_id, id, source_id, provider_id, kind, name) VALUES ($1,$2,$3,'u','user','u'), ($1,$4,$3,'g','group','g')", []any{ten, user.String(), src, group.String()}},
			{"INSERT INTO memberships (tenant_id, id, source_id, member_id, group_id, change_ref) VALUES ($1,$2,$3,$4,$5,'m')", []any{ten, member.String(), src, user.String(), group.String()}},
			{`INSERT INTO grants (tenant_id, id, source_id, object_id, principal_id, actions, native, effect, fingerprint) VALUES ($1,$2,$3,$4,$5,'{read}','s3:GetObject','allow','\x01')`,
				[]any{ten, grant.String(), src, bucket.String(), group.String()}},
		} {
			if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	removals := []access.Removal{{Memberships: []ids.UUID{member}}, {Grants: []ids.UUID{grant}}}
	if err := e.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		g, err := access.LoadGraph(ctx, tx, source, time.Time{})
		if err != nil {
			return err
		}
		read := func() (n int64) {
			if err := tx.QueryRow(ctx, "SELECT COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0) FROM pg_stat_xact_all_tables WHERE relid = 'datactl.objects'::regclass").Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		start := read()
		var alone []*access.Impact
		for _, rm := range removals {
			im, err := access.ImpactOf(ctx, tx, g, "read", rm)
			if err != nil {
				return err
			}
			alone = append(alone, im)
		}
		apart := read() - start
		start = read()
		together, err := access.ImpactsOf(ctx, tx, g, "read", removals, 0)
		if err != nil {
			return err
		}
		shared := read() - start
		if !reflect.DeepEqual(alone, together) {
			t.Errorf("together %+v, apart %+v", together[0], alone[0])
		}
		if together[0].Total != files || together[1].Total != files || !together[0].Complete {
			t.Errorf("%d and %d losses", together[0].Total, together[1].Total)
		}
		if shared*3 > apart*2 {
			t.Errorf("two removals read %d rows together and %d apart", shared, apart)
		}
		bounded, err := access.ImpactsOf(ctx, tx, g, "read", removals, 600)
		if err != nil {
			return err
		}
		for _, im := range bounded {
			if im.Complete || im.Examined != 300 || im.Total != 300 {
				t.Errorf("under a bound of 600 pairs: examined %d, total %d, complete %v", im.Examined, im.Total, im.Complete)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
