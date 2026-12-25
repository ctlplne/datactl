package activity

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

const (
	collectEvery = 5 * time.Minute
	deleteBatch  = 20000
	monthsAhead  = 3
)

// Schedule asks for the feeds that are due to be read. A feed that nobody has
// read for long also has its cases looked at, because a silent collector must
// not look like a healthy one.
func (s *Service) Schedule(ctx context.Context, tenant ids.UUID) (int, error) {
	n := 0
	now := s.now()
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		n = 0
		rows, err := tx.Query(ctx, `SELECT f.id::text, f.source_id::text, f.checked_at IS NULL OR f.checked_at < $2 FROM activity_feeds f JOIN sources s ON s.id = f.source_id
			WHERE f.enabled AND s.status = 'active' AND (f.checked_at IS NULL OR f.checked_at < $1) ORDER BY f.checked_at NULLS FIRST LIMIT 500`, now.Add(-collectEvery), now.Add(-time.Hour))
		if err != nil {
			return err
		}
		type due struct {
			feed, source string
			stale        bool
		}
		var list []due
		for rows.Next() {
			var d due
			if err := rows.Scan(&d.feed, &d.source, &d.stale); err != nil {
				rows.Close()
				return err
			}
			list = append(list, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, d := range list {
			feed, err := ids.ParseUUID(d.feed)
			if err != nil {
				return err
			}
			if err := EnqueueCollect(ctx, tx, tenant, feed); err != nil {
				return err
			}
			n++
			if d.stale {
				source, err := ids.ParseUUID(d.source)
				if err != nil {
					return err
				}
				if err := cases.Enqueue(ctx, tx, tenant, source, false); err != nil {
					return err
				}
			}
		}
		// Events that arrived while a pass was ending still wait for one.
		waiting, err := tx.Query(ctx, "SELECT DISTINCT source_id::text FROM activity_pending LIMIT 500")
		if err != nil {
			return err
		}
		sources, err := pgx.CollectRows(waiting, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, v := range sources {
			source, err := ids.ParseUUID(v)
			if err != nil {
				return err
			}
			if err := enqueueDetect(ctx, tx, tenant, source); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

// Expired says what retention removed.
type Expired struct {
	Activity, Decisions int64
}

// Expire removes what is older than the retention of an organisation.
func (s *Service) Expire(ctx context.Context, tenant ids.UUID) (Expired, error) {
	var out Expired
	for {
		var n Expired
		err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			set, err := loadSettings(ctx, tx)
			if err != nil {
				return err
			}
			now := s.now()
			cut, decisions := now.AddDate(0, 0, -set.RetentionDays), now.AddDate(0, 0, -set.DecisionRetentionDays)
			tag, err := tx.Exec(ctx, "DELETE FROM activity WHERE at < $1 AND (at, id) IN (SELECT at, id FROM activity WHERE at < $1 LIMIT $2)", cut, deleteBatch)
			if err != nil {
				return err
			}
			n.Activity = tag.RowsAffected()
			if tag, err = tx.Exec(ctx, "DELETE FROM decisions WHERE at < $1 AND (at, id) IN (SELECT at, id FROM decisions WHERE at < $1 LIMIT $2)", decisions, deleteBatch); err != nil {
				return err
			}
			n.Decisions = tag.RowsAffected()
			for _, q := range []struct {
				sql    string
				before time.Time
			}{
				{"DELETE FROM activity_pending WHERE at < $1", cut},
				{"DELETE FROM activity_baselines WHERE day < $1", now.AddDate(0, 0, -set.BaselineDays-1)},
				{"DELETE FROM activity_seen WHERE last_at < $1", cut},
				{"DELETE FROM activity_alerts WHERE at < $1", cut},
				{"DELETE FROM activity_gaps WHERE to_at < $1", cut},
				{"DELETE FROM activity_positions WHERE done AND seen_at < $1", cut},
			} {
				if _, err := tx.Exec(ctx, q.sql, q.before); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return out, err
		}
		out.Activity += n.Activity
		out.Decisions += n.Decisions
		if n.Activity < deleteBatch && n.Decisions < deleteBatch {
			return out, nil
		}
	}
}

// Partitions makes the monthly partitions that rows need: those around now and
// those of rows that wait in the default partition, such as imported history.
// It removes partitions that are empty and old. Rows never move out of the
// tables; the worst that happens without this is that they stay in the default
// partition.
func (s *Service) Partitions(ctx context.Context, tenants []ids.UUID, log *slog.Logger) (made int, err error) {
	now := s.now()
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	for _, table := range []string{"activity", "decisions"} {
		months := map[time.Time]bool{}
		for i := -1; i <= monthsAhead; i++ {
			months[first.AddDate(0, i, 0)] = true
		}
		for _, tenant := range tenants {
			if err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
				rows, err := tx.Query(ctx, "SELECT DISTINCT date_trunc('month', at AT TIME ZONE 'UTC') FROM "+table+"_default WHERE at >= $1 AND at < $2 ORDER BY 1 DESC LIMIT 60",
					time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), first.AddDate(1, 0, 0))
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					var m time.Time
					if err := rows.Scan(&m); err != nil {
						return err
					}
					months[time.Date(m.Year(), m.Month(), 1, 0, 0, 0, 0, time.UTC)] = true
				}
				return rows.Err()
			}); err != nil {
				return made, err
			}
		}
		for m := range months {
			err := s.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
				var did bool
				if err := tx.QueryRow(ctx, "SELECT datactl.partition_ensure($1, $2::date)", table, m.Format(time.DateOnly)).Scan(&did); err != nil {
					return err
				}
				if did {
					made++
				}
				return nil
			})
			if err != nil && log != nil && ctx.Err() == nil {
				log.WarnContext(ctx, "a monthly partition could not be made; rows stay in the default partition until then", "table", table, "month", m.Format("2006-01"), "error", err)
			}
		}
		if err := s.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
			var n int
			return tx.QueryRow(ctx, "SELECT datactl.partition_drop_empty($1, $2::date)", table, first.AddDate(0, -3, 0).Format(time.DateOnly)).Scan(&n)
		}); err != nil {
			return made, err
		}
	}
	return made, nil
}
