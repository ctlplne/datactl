package db

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/version"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Migration is one schema step.
type Migration struct {
	Version  int
	Name     string
	SQL      string
	Checksum string
}

// AppliedMigration records a step in the database.
type AppliedMigration struct {
	Version  int
	Name     string
	Checksum string
	At       time.Time
	By       string
}

// Migrations returns the embedded steps in order.
func Migrations() ([]Migration, error) { return loadMigrations(migrationFiles) }

func loadMigrations(fsys fs.FS) ([]Migration, error) {
	names, err := fs.Glob(fsys, "migrations/*.sql")
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	var out []Migration
	for i, n := range names {
		base := strings.TrimSuffix(path.Base(n), ".sql")
		num, name, ok := strings.Cut(base, "_")
		v, err := strconv.Atoi(num)
		if !ok || err != nil || v != i+1 {
			return nil, fmt.Errorf("migration %s must be numbered %04d", n, i+1)
		}
		body, err := fs.ReadFile(fsys, n)
		if err != nil {
			return nil, err
		}
		out = append(out, Migration{Version: v, Name: name, SQL: string(body), Checksum: crypto.Digest(body)})
	}
	return out, nil
}

// ErrSchemaAhead means the database was migrated by a newer release.
var ErrSchemaAhead = errors.New("db: the database schema is newer than this release")

// Status compares the database with the embedded migrations.
func Status(ctx context.Context, ownerDSN string) (applied []AppliedMigration, pending []Migration, err error) {
	conn, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		return nil, nil, fmt.Errorf("connect as owner: %w", err)
	}
	defer conn.Close(ctx)
	applied, err = appliedMigrations(ctx, conn)
	if err != nil {
		return nil, nil, err
	}
	all, err := Migrations()
	if err != nil {
		return nil, nil, err
	}
	pending, err = plan(all, applied)
	return applied, pending, err
}

// plan checks history and returns the remaining steps.
func plan(all []Migration, applied []AppliedMigration) ([]Migration, error) {
	if len(applied) > len(all) {
		return nil, fmt.Errorf("%w: database is at step %d, this release knows %d", ErrSchemaAhead, applied[len(applied)-1].Version, len(all))
	}
	for i, a := range applied {
		m := all[i]
		if a.Version != m.Version || a.Checksum != m.Checksum {
			return nil, fmt.Errorf("db: migration %04d_%s was changed after it was applied; restore the original release or contact support with this message", a.Version, a.Name)
		}
	}
	return all[len(applied):], nil
}

// Migrate applies every pending step. Each step commits on its own, so a
// failure leaves the database at the last complete step. Concurrent callers
// wait for each other.
func Migrate(ctx context.Context, ownerDSN string, progress func(Migration)) (int, error) {
	return MigrateTo(ctx, ownerDSN, 0, progress)
}

// MigrateTo stops after a step, which is how a backup of an older release is
// restored: its data goes into the schema that it came from. Zero means the
// last step.
func MigrateTo(ctx context.Context, ownerDSN string, last int, progress func(Migration)) (int, error) {
	conn, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		return 0, fmt.Errorf("connect as owner: %w", err)
	}
	defer conn.Close(ctx)
	const lockKey = 0x64617461 // "data"
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", lockKey); err != nil {
		return 0, err
	}
	defer func() { _, _ = conn.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", lockKey) }()
	if _, err := conn.Exec(ctx, `
		CREATE SCHEMA IF NOT EXISTS datactl;
		CREATE TABLE IF NOT EXISTS datactl.schema_migrations (
			version integer PRIMARY KEY, name text NOT NULL, checksum text NOT NULL,
			applied_at timestamptz NOT NULL DEFAULT now(), applied_by text NOT NULL)`); err != nil {
		return 0, fmt.Errorf("prepare schema: %w", err)
	}
	applied, err := appliedMigrations(ctx, conn)
	if err != nil {
		return 0, err
	}
	all, err := Migrations()
	if err != nil {
		return 0, err
	}
	pending, err := plan(all, applied)
	if err != nil {
		return 0, err
	}
	for i, m := range pending {
		if last > 0 && m.Version > last {
			return i, nil
		}
		if progress != nil {
			progress(m)
		}
		err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			// Fail quickly instead of queueing behind a long read and
			// blocking every other session.
			if _, err := tx.Exec(ctx, "SET LOCAL lock_timeout = '10s'; SET LOCAL statement_timeout = 0; SET LOCAL datactl.maintenance = 'on'"); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, m.SQL); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "INSERT INTO datactl.schema_migrations (version, name, checksum, applied_by) VALUES ($1,$2,$3,$4)",
				m.Version, m.Name, m.Checksum, version.Get().Version)
			return err
		})
		if err != nil {
			return i, fmt.Errorf("migration %04d_%s: %w", m.Version, m.Name, err)
		}
	}
	return len(pending), nil
}

func appliedMigrations(ctx context.Context, conn *pgx.Conn) ([]AppliedMigration, error) {
	var exists bool
	if err := conn.QueryRow(ctx, "SELECT to_regclass('datactl.schema_migrations') IS NOT NULL").Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, nil
	}
	rows, err := conn.Query(ctx, "SELECT version, name, checksum, applied_at, applied_by FROM datactl.schema_migrations ORDER BY version")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (AppliedMigration, error) {
		var a AppliedMigration
		err := r.Scan(&a.Version, &a.Name, &a.Checksum, &a.At, &a.By)
		return a, err
	})
}

// SetAppPassword gives the runtime role a password. Installations that use
// certificate or peer authentication skip it. The server receives a verifier,
// never the password, so the password cannot appear in its logs.
func SetAppPassword(ctx context.Context, ownerDSN, password string) error {
	verifier, err := crypto.SCRAMVerifier(password)
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		return fmt.Errorf("connect as owner: %w", err)
	}
	defer conn.Close(ctx)
	// ALTER ROLE does not accept parameters. The verifier alphabet is base64
	// plus "$" and ":", and quote_literal protects it anyway.
	var stmt string
	if err := conn.QueryRow(ctx, "SELECT format('ALTER ROLE %I PASSWORD %L', $1::text, $2::text)", AppRole, verifier).Scan(&stmt); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, stmt); err != nil {
		return fmt.Errorf("set runtime role password: %w", err)
	}
	return nil
}
