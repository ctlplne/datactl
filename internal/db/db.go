// Package db opens PostgreSQL connections and runs tenant-bound transactions.
package db

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/datactl/internal/ids"
)

// AppRole is the runtime role. It owns nothing and cannot bypass row security.
const AppRole = "datactl_app"

// Tx is the transaction type every tenant function receives.
type Tx = pgx.Tx

// DB is a connection pool for the runtime role.
type DB struct{ pool *pgxpool.Pool }

// Options tune the pool.
type Options struct {
	MaxConns int32
}

// Open connects as the runtime role and refuses to work with a role that could
// bypass tenant isolation.
func Open(ctx context.Context, dsn string, opt Options) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("database address: %w", err)
	}
	if opt.MaxConns > 0 {
		cfg.MaxConns = opt.MaxConns
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = "datactl"
	cfg.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, datactl"
	cfg.ConnConfig.RuntimeParams["timezone"] = "UTC"
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "60000"
	cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "120000"
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	d := &DB{pool: pool}
	if err := d.verifyRole(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return d, nil
}

func (d *DB) verifyRole(ctx context.Context) error {
	var role string
	var super, bypass bool
	var owned int
	err := d.pool.QueryRow(ctx, `
		SELECT r.rolname, r.rolsuper, r.rolbypassrls,
		       (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		        WHERE n.nspname = 'datactl' AND pg_has_role(r.oid, c.relowner, 'USAGE'))
		FROM pg_roles r WHERE r.rolname = current_user`).Scan(&role, &super, &bypass, &owned)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	if super || bypass || owned > 0 {
		return fmt.Errorf("database role %q can bypass tenant isolation (superuser %t, bypass row security %t, owns or controls %d objects); connect as %s", role, super, bypass, owned, AppRole)
	}
	return nil
}

// Close releases every connection.
func (d *DB) Close() { d.pool.Close() }

// Ping checks that the database answers.
func (d *DB) Ping(ctx context.Context) error { return d.pool.Ping(ctx) }

// Stat reports pool usage for metrics.
func (d *DB) Stat() *pgxpool.Stat { return d.pool.Stat() }

// ErrNoTenant is returned when a tenant transaction is requested without one.
var ErrNoTenant = errors.New("db: no tenant")

// InTenant runs fn in a read-write transaction bound to one tenant. It retries
// serialization failures and deadlocks, so fn must have no side effects outside
// the transaction.
func (d *DB) InTenant(ctx context.Context, tenant ids.UUID, fn func(ctx context.Context, tx Tx) error) error {
	return d.run(ctx, tenant, pgx.TxOptions{}, fn)
}

// ReadTenant runs fn in a read-only transaction with a stable snapshot.
func (d *DB) ReadTenant(ctx context.Context, tenant ids.UUID, fn func(ctx context.Context, tx Tx) error) error {
	return d.run(ctx, tenant, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, fn)
}

func (d *DB) run(ctx context.Context, tenant ids.UUID, opt pgx.TxOptions, fn func(ctx context.Context, tx Tx) error) error {
	if tenant.IsNil() {
		return ErrNoTenant
	}
	const attempts = 4
	var err error
	for i := range attempts {
		err = pgx.BeginTxFunc(ctx, d.pool, opt, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT set_config('datactl.tenant_id', $1, true)", tenant.String()); err != nil {
				return err
			}
			return fn(ctx, tx)
		})
		if !retryable(err) || i == attempts-1 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(10<<i)*time.Millisecond + time.Duration(rand.IntN(20))*time.Millisecond):
		}
	}
	return err
}

// Lookup runs fn without a tenant. Row security hides every tenant row, so fn
// can only use the SECURITY DEFINER functions listed in tenancy.md.
func (d *DB) Lookup(ctx context.Context, fn func(ctx context.Context, tx Tx) error) error {
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('datactl.tenant_id', '', true)"); err != nil {
			return err
		}
		return fn(ctx, tx)
	})
}

func retryable(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (pg.Code == "40001" || pg.Code == "40P01")
}

// IsUnique reports whether err is a unique violation and names the constraint.
func IsUnique(err error) (string, bool) {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return pg.ConstraintName, true
	}
	return "", false
}

// IsNoRows reports whether a query found nothing.
func IsNoRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }
