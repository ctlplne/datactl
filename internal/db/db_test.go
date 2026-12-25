package db_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/testpg"
)

func insertSite(ctx context.Context, tx db.Tx, tenant ids.UUID, name string) error {
	_, err := tx.Exec(ctx, "INSERT INTO sites (tenant_id, id, name) VALUES ($1,$2,$3)", tenant.String(), ids.New().String(), name)
	return err
}

func TestTenantsCannotSeeOrWriteEachOther(t *testing.T) {
	e := dbtest.New(t)
	ctx := context.Background()
	a, b := e.NewTenant(t, "tenant-a"), e.NewTenant(t, "tenant-b")
	for _, tenant := range []ids.UUID{a, b} {
		if err := e.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error { return insertSite(ctx, tx, tenant, "HQ") }); err != nil {
			t.Fatal(err)
		}
	}
	err := e.DB.InTenant(ctx, a, func(ctx context.Context, tx db.Tx) error {
		var n int
		// Deliberately without a tenant filter: the database must add it.
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM sites").Scan(&n); err != nil {
			return err
		}
		if n != 1 {
			t.Errorf("tenant A sees %d sites, want 1", n)
		}
		tag, err := tx.Exec(ctx, "UPDATE sites SET name = 'changed' WHERE tenant_id = $1", b.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 0 {
			t.Error("tenant A changed a row of tenant B")
		}
		tag, err = tx.Exec(ctx, "DELETE FROM sites WHERE tenant_id = $1", b.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 0 {
			t.Error("tenant A deleted a row of tenant B")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	err = e.DB.InTenant(ctx, a, func(ctx context.Context, tx db.Tx) error { return insertSite(ctx, tx, b, "smuggled") })
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "42501" {
		t.Fatalf("writing a row for another tenant must be refused by row security, got %v", err)
	}
	if err := e.DB.InTenant(ctx, ids.Nil, func(context.Context, db.Tx) error { return nil }); !errors.Is(err, db.ErrNoTenant) {
		t.Fatalf("a missing tenant must be refused, got %v", err)
	}
	err = e.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM sites").Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Errorf("without a tenant %d rows are visible", n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestEveryTenantTableForcesRowSecurity reads the catalog, so a new table that
// forgets CALL protect() fails here.
func TestEveryTenantTableForcesRowSecurity(t *testing.T) {
	e := dbtest.New(t)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, e.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	rows, err := conn.Query(ctx, `
		SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
		       EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped),
		       has_table_privilege('datactl_app', c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'),
		       has_table_privilege('datactl_app', c.oid, 'TRUNCATE, REFERENCES, TRIGGER')
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'datactl' AND c.relkind IN ('r','p') ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	// Tables without a tenant column. Each is unreachable for the runtime role
	// or is guarded by its own policy.
	global := map[string]string{
		"schema_migrations": "owner only",
		"installation":      "reached through installation_* functions",
		"auth_throttle":     "reached through throttle_* functions",
		"backup_runs":       "reached through backup_* functions",
		"tenants":           "row security on id",
	}
	count := 0
	for rows.Next() {
		var name string
		var rls, force, tenantCol, anyPriv, broadPriv bool
		if err := rows.Scan(&name, &rls, &force, &tenantCol, &anyPriv, &broadPriv); err != nil {
			t.Fatal(err)
		}
		count++
		if broadPriv {
			t.Errorf("%s: the runtime role has truncate, references or trigger privilege", name)
		}
		if !tenantCol {
			if _, ok := global[name]; !ok {
				t.Errorf("%s has no tenant_id; add it or document the exception here", name)
			}
			if anyPriv && (!rls || !force) {
				t.Errorf("%s is reachable by the runtime role without row security", name)
			}
			continue
		}
		if !rls || !force {
			t.Errorf("%s does not force row security", name)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count < 20 {
		t.Fatalf("only %d tables found", count)
	}
}

// TestBackupRole reads the catalog too: a table that the backup role cannot see
// would be missing from every backup, and a right to write would make the host
// that stores backups a way into the product.
func TestBackupRole(t *testing.T) {
	e := dbtest.New(t)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, e.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	rows, err := conn.Query(ctx, `
		SELECT c.relname, has_table_privilege('datactl_backup', c.oid, 'SELECT'), has_table_privilege('datactl_backup', c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'),
		       NOT c.relrowsecurity OR EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND p.polpermissive AND p.polcmd = 'r' AND pg_get_expr(p.polqual, c.oid) = 'true'
		         AND (SELECT oid FROM pg_roles WHERE rolname = 'datactl_backup') = ANY (p.polroles))
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'datactl' AND c.relkind IN ('r','p')`)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for rows.Next() {
		var name string
		var read, change, sees bool
		if err := rows.Scan(&name, &read, &change, &sees); err != nil {
			t.Fatal(err)
		}
		n++
		if (!read || !sees) && name != "auth_throttle" { // counters of wrong passwords, worthless in a backup
			t.Errorf("the backup role does not see %s: privilege %t, policy %t", name, read, sees)
		}
		if change {
			t.Errorf("the backup role can change %s", name)
		}
	}
	if err := rows.Err(); err != nil || n < 40 {
		t.Fatalf("%d tables: %v", n, err)
	}
	var login, member bool
	if err := conn.QueryRow(ctx, `SELECT rolcanlogin, pg_has_role('datactl_app', 'datactl_backup', 'MEMBER') FROM pg_roles WHERE rolname = 'datactl_backup'`).Scan(&login, &member); err != nil {
		t.Fatal(err)
	}
	if login || member {
		t.Errorf("the backup role can sign in before anybody allowed it (%t), or the server has its rights (%t)", login, member)
	}
	var fns []string
	if err := conn.QueryRow(ctx, `SELECT array_agg(p.proname::text ORDER BY 1) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'datactl' AND p.prosecdef AND has_function_privilege('datactl_backup', p.oid, 'EXECUTE')`).Scan(&fns); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fns, []string{"backup_note"}) {
		t.Errorf("the backup role can call %v", fns)
	}
}

// TestLookupFunctionsAreDocumented keeps docs/architecture/tenancy.md complete.
func TestLookupFunctionsAreDocumented(t *testing.T) {
	e := dbtest.New(t)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, e.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	rows, err := conn.Query(ctx, `
		SELECT p.proname, r.rolname, COALESCE(array_to_string(p.proconfig, ','), '')
		FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_roles r ON r.oid = p.proowner
		WHERE n.nspname = 'datactl' AND p.prosecdef ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	fns, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) ([3]string, error) {
		var v [3]string
		err := r.Scan(&v[0], &v[1], &v[2])
		return v, err
	})
	if err != nil {
		t.Fatal(err)
	}
	documented := documentedFunctions(t)
	var names []string
	for _, f := range fns {
		names = append(names, f[0])
		// Partition maintenance has to own tables, so it runs as their owner.
		if owns := f[0] == "partition_ensure" || f[0] == "partition_drop_empty"; owns && f[1] == "datactl_lookup" {
			t.Errorf("%s must run as the owner of the tables", f[0])
		} else if !owns && f[1] != "datactl_lookup" {
			t.Errorf("%s is owned by %s, want datactl_lookup", f[0], f[1])
		}
		if !strings.Contains(f[2], "search_path=pg_catalog, datactl") {
			t.Errorf("%s does not fix its search path: %q", f[0], f[2])
		}
		if !slices.Contains(documented, f[0]) {
			t.Errorf("%s is missing from docs/architecture/tenancy.md", f[0])
		}
	}
	for _, d := range documented {
		if !slices.Contains(names, d) {
			t.Errorf("docs/architecture/tenancy.md lists %s, which does not exist", d)
		}
	}
}

func TestAuditRowsAreAppendOnly(t *testing.T) {
	e := dbtest.New(t)
	ctx := context.Background()
	tenant := e.NewTenant(t, "audit")
	insert := func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO audit_events (tenant_id, seq, id, at, actor_type, actor_id, action, outcome, canonical, prev_hash, hash)
			VALUES ($1, 1, $2, now(), 'system', 'test', 'test.event', 'success', '{}', '\x00', '\x01')`, tenant.String(), ids.New().String())
		return err
	}
	if err := e.DB.InTenant(ctx, tenant, insert); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"UPDATE audit_events SET reason = 'x'", "DELETE FROM audit_events", "TRUNCATE audit_events"} {
		err := e.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			_, err := tx.Exec(ctx, stmt)
			return err
		})
		if err == nil {
			t.Errorf("the runtime role could run %q", stmt)
		}
	}
	// Even the owner is stopped by the trigger.
	conn, err := pgx.Connect(ctx, e.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "SET datactl.maintenance = 'on'"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "UPDATE datactl.audit_events SET reason = 'x'"); err == nil {
		t.Error("the owner could rewrite an audit event")
	}
}

func TestOpenRefusesPowerfulRoles(t *testing.T) {
	e := dbtest.New(t)
	if d, err := db.Open(context.Background(), e.OwnerDSN, db.Options{}); err == nil {
		d.Close()
		t.Fatal("the server must refuse to run as a superuser")
	} else if !strings.Contains(err.Error(), "bypass tenant isolation") {
		t.Fatalf("unhelpful error: %v", err)
	}
}

func TestMigrationsRunOnceAndConcurrently(t *testing.T) {
	ctx := context.Background()
	owner := testpg.NewDatabase(t)
	var wg sync.WaitGroup
	applied := make([]int, 4)
	errs := make([]error, 4)
	for i := range applied {
		wg.Add(1)
		go func() {
			defer wg.Done()
			applied[i], errs[i] = db.Migrate(ctx, owner, nil)
		}()
	}
	wg.Wait()
	total := 0
	for i := range applied {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		total += applied[i]
	}
	all, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if total != len(all) {
		t.Fatalf("%d steps applied by four callers, want %d", total, len(all))
	}
	_, pending, err := db.Status(ctx, owner)
	if err != nil || len(pending) != 0 {
		t.Fatalf("status: %v pending %d", err, len(pending))
	}
}

func TestChangedMigrationIsRefused(t *testing.T) {
	ctx := context.Background()
	owner := testpg.NewDatabase(t)
	if _, err := db.Migrate(ctx, owner, nil); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "UPDATE datactl.schema_migrations SET checksum = 'sha256:other' WHERE version = 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(ctx, owner, nil); err == nil || !strings.Contains(err.Error(), "changed after it was applied") {
		t.Fatalf("a changed step must stop the migration, got %v", err)
	}
	if _, err := conn.Exec(ctx, "INSERT INTO datactl.schema_migrations VALUES (9999, 'future', 'x', now(), 'new')"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(ctx, owner, nil); !errors.Is(err, db.ErrSchemaAhead) {
		t.Fatalf("a newer schema must be refused, got %v", err)
	}
}

func TestRuntimePasswordWorksOverSCRAM(t *testing.T) {
	v, err := crypto.SCRAMVerifier("a long runtime password")
	if err != nil || !strings.HasPrefix(v, "SCRAM-SHA-256$4096:") {
		t.Fatalf("%q %v", v, err)
	}
	owner := testpg.NewDatabase(t)
	ctx := context.Background()
	if _, err := db.Migrate(ctx, owner, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppPassword(ctx, owner, "a long runtime password"); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var stored string
	if err := conn.QueryRow(ctx, "SELECT rolpassword FROM pg_authid WHERE rolname = $1", db.AppRole).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, "SCRAM-SHA-256$4096:") || strings.Contains(stored, "long runtime") {
		t.Fatal("the server must store the verifier as sent")
	}
}

func TestJobClaimIsFairAndFenced(t *testing.T) {
	e := dbtest.New(t)
	ctx := context.Background()
	big, small := e.NewTenant(t, "big"), e.NewTenant(t, "small")
	add := func(tenant ids.UUID, n int) {
		err := e.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			for range n {
				if _, err := tx.Exec(ctx, "INSERT INTO jobs (tenant_id, id, kind, max_attempts) VALUES ($1,$2,'scan',2)", tenant.String(), ids.New().String()); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	add(big, 50)
	add(small, 2)
	claim := func(limit int, lease string) map[string]int {
		got := map[string]int{}
		err := e.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
			rows, err := tx.Query(ctx, "SELECT tenant_id::text, job_id::text, fence FROM datactl.jobs_claim('w1', ARRAY['default'], NULL, $1, $2::interval)", limit, lease)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var tenant, job string
				var fence int64
				if err := rows.Scan(&tenant, &job, &fence); err != nil {
					return err
				}
				if fence != 1 {
					t.Errorf("first fence is %d", fence)
				}
				got[tenant]++
			}
			return rows.Err()
		})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	got := claim(4, "1 second")
	if got[small.String()] != 2 || got[big.String()] != 2 {
		t.Fatalf("claims are not shared fairly: %v", got)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		var expired int
		if err := e.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
			return tx.QueryRow(ctx, "SELECT datactl.jobs_expire()").Scan(&expired)
		}); err != nil {
			t.Fatal(err)
		}
		if expired == 4 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expired leases were not returned: %d", expired)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestIdentifierDecodingMatchesGo keeps the SQL decoder in step with internal/ids.
func TestIdentifierDecodingMatchesGo(t *testing.T) {
	e := dbtest.New(t)
	ctx := context.Background()
	err := e.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		for range 500 {
			u := ids.New()
			var got string
			if err := tx.QueryRow(ctx, "SELECT datactl.id_from_text($1)::text", ids.Format("svc", u)).Scan(&got); err != nil {
				return err
			}
			if got != u.String() {
				t.Fatalf("%s decoded to %s", u, got)
			}
		}
		for _, bad := range []string{"", "svc_", "svc_short", "no-prefix", "svc_01kd9v5s3ye4z8x0qf3m2c7h1u"} {
			var got *string
			if err := tx.QueryRow(ctx, "SELECT datactl.id_from_text($1)::text", bad).Scan(&got); err != nil {
				return err
			}
			if got != nil {
				t.Errorf("%q decoded to %s", bad, *got)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
