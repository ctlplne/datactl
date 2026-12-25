// Package dbtest gives tests a migrated database and a runtime connection.
package dbtest

import (
	"context"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/testpg"
)

// Env is one migrated database.
type Env struct {
	DB       *db.DB
	OwnerDSN string
	AppDSN   string
}

// New creates a fresh migrated database and connects as the runtime role.
func New(t testing.TB) Env {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	owner := testpg.NewDatabase(t)
	if _, err := db.Migrate(ctx, owner, nil); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	app := testpg.AsUser(t, owner, db.AppRole)
	d, err := db.Open(ctx, app, db.Options{MaxConns: 10})
	if err != nil {
		t.Fatalf("open as runtime role: %v", err)
	}
	t.Cleanup(d.Close)
	return Env{DB: d, OwnerDSN: owner, AppDSN: app}
}

// NewTenant creates an active tenant.
func (e Env) NewTenant(t testing.TB, slug string) ids.UUID {
	t.Helper()
	id := ids.New()
	err := e.DB.Lookup(context.Background(), func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "SELECT datactl.tenant_create($1, $2, $3)", id.String(), slug, "Tenant "+slug)
		return err
	})
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	return id
}
