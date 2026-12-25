package db_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/testpg"
)

// TestAnOrdinaryOwnerCanInstall uses the rights that managed PostgreSQL gives
// its customers: a role that may create roles and owns one database, and is not
// a superuser. The roles of datactl belong to the whole server, so the test has
// one of its own.
func TestAnOrdinaryOwnerCanInstall(t *testing.T) {
	ctx := context.Background()
	srv := testpg.StartOwn(t)
	admin, err := pgx.Connect(ctx, srv.DSN("postgres", "", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	for _, q := range []string{"CREATE ROLE first LOGIN CREATEROLE NOSUPERUSER", "CREATE DATABASE one OWNER first", "CREATE ROLE second LOGIN CREATEROLE NOSUPERUSER", "CREATE DATABASE two OWNER second"} {
		if _, err := admin.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	works := func(database, owner string) {
		t.Helper()
		d, err := db.Open(ctx, srv.DSN(database, db.AppRole, ""), db.Options{MaxConns: 2})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		if err := d.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
			var claimed bool
			return tx.QueryRow(ctx, "SELECT claimed FROM datactl.installation_state()").Scan(&claimed)
		}); err != nil {
			t.Errorf("the runtime role cannot work: %v", err)
		}
		// Later steps change rows as the owner.
		c, err := pgx.Connect(ctx, srv.DSN(database, owner, ""))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(ctx)
		var n int
		if err := c.QueryRow(ctx, "SELECT count(*) FROM datactl.installation").Scan(&n); err != nil || n != 1 {
			t.Errorf("the owner does not see the installation: %d %v", n, err)
		}
	}
	if _, err := db.Migrate(ctx, srv.DSN("one", "first", ""), nil); err != nil {
		t.Fatalf("an ordinary owner cannot install: %v", err)
	}
	works("one", "first")

	// Somebody else on the same server learns what is missing, and it is enough.
	_, err = db.Migrate(ctx, srv.DSN("two", "second", ""), nil)
	if err == nil || !strings.Contains(err.Error(), "datactl_lookup exists in this PostgreSQL cluster and second may not administer it") {
		t.Fatalf("a second owner: %v", err)
	}
	if _, err := admin.Exec(ctx, "GRANT datactl_lookup TO second WITH ADMIN OPTION"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(ctx, srv.DSN("two", "second", ""), nil); err != nil {
		t.Fatalf("after the advice was followed: %v", err)
	}
	works("two", "second")
}
