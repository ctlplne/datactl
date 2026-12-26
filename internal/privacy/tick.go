package privacy

// What happens without a person: retries, expiry, deletion of what was kept
// long enough, and the look for data that came back.

import (
	"context"
	"encoding/json"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
)

const batch = 200

// Tick moves on everything of an organisation that is due.
func (s *Service) Tick(ctx context.Context, tenant ids.UUID) error {
	return s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		now := s.now()
		// Sources that did not answer are asked again, and records whose copy
		// in a backup or log has run out are looked at.
		rows, err := tx.Query(ctx, `UPDATE privacy_searches SET next_try_at = $2 WHERE (request_id, source_id) IN
			(SELECT request_id, source_id FROM privacy_searches WHERE next_try_at <= $1 ORDER BY next_try_at LIMIT $3) RETURNING request_id::text || ' ' || source_id::text`,
			now, now.Add(retryAfter), batch)
		if err != nil {
			return err
		}
		due, err := collect(rows)
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, "SELECT DISTINCT request_id::text || ' ' || source_id::text FROM privacy_records WHERE disposition = 'pending_expiry' AND expiry_at <= $1 LIMIT $2", now, batch)
		if err != nil {
			return err
		}
		expired, err := collect(rows)
		if err != nil {
			return err
		}
		// A report that came in while its source was being read got no look of
		// its own.
		rows, err = tx.Query(ctx, `SELECT DISTINCT r.request_id::text || ' ' || r.source_id::text FROM privacy_records r JOIN privacy_requests q ON q.id = r.request_id
			WHERE q.state = 'verifying' AND r.approved AND r.disposition = 'deleted' AND r.verified_at IS NULL LIMIT $1`, batch)
		if err != nil {
			return err
		}
		unseen, err := collect(rows)
		if err != nil {
			return err
		}
		if err := enqueuePairs(ctx, tx, tenant, append(append(due, expired...), unseen...)); err != nil {
			return err
		}
		if err := s.reapplyHolds(ctx, tx, tenant); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_packages SET state = 'expired', content = NULL WHERE state = 'ready' AND expires_at <= $1", now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_checks SET state = 'expired', code_hash = NULL, code_expires_at = NULL, decided_at = $1 WHERE state = 'pending' AND code_expires_at <= $1", now); err != nil {
			return err
		}
		return s.purge(ctx, tx)
	})
}

// purge deletes what a requester told us once it has been kept long enough, and
// the keyed hashes once datactl no longer looks for the data to come back.
func (s *Service) purge(ctx context.Context, tx db.Tx) error {
	now := s.now()
	rows, err := tx.Query(ctx, "SELECT id::text FROM privacy_requests WHERE ended_at IS NOT NULL AND purged_at IS NULL AND purge_after <= $1 ORDER BY purge_after LIMIT $2 FOR UPDATE SKIP LOCKED", now, batch)
	if err != nil {
		return err
	}
	due, err := collect(rows)
	if err != nil {
		return err
	}
	if len(due) > 0 {
		for _, sql := range []string{
			"UPDATE privacy_identifiers SET sealed = NULL WHERE request_id = ANY($1::uuid[])",
			"UPDATE privacy_events SET note = NULL WHERE request_id = ANY($1::uuid[])",
			"UPDATE privacy_tasks SET proof = NULL WHERE request_id = ANY($1::uuid[])",
			"UPDATE privacy_packages SET content = NULL, state = CASE WHEN state = 'ready' THEN 'expired' ELSE state END WHERE request_id = ANY($1::uuid[])",
			"DELETE FROM privacy_redactions WHERE record_id IN (SELECT id FROM privacy_records WHERE request_id = ANY($1::uuid[]))",
		} {
			if _, err := tx.Exec(ctx, sql, due); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_requests SET sealed = NULL, purged_at = $2 WHERE id = ANY($1::uuid[])", due, now); err != nil {
			return err
		}
		for _, id := range due {
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			if err := s.record(ctx, tx, nil, "privacy.request.purge", "privacy_request", ids.Format("prq", u), nil); err != nil {
				return err
			}
		}
	}
	// Nothing is watched for: the hashes have done their work.
	rows, err = tx.Query(ctx, `SELECT id::text FROM privacy_requests q WHERE ended_at IS NOT NULL AND purged_at IS NOT NULL AND (watch_until IS NULL OR watch_until <= $1)
		AND EXISTS (SELECT 1 FROM privacy_identifiers i WHERE i.request_id = q.id) LIMIT $2`, now, batch)
	if err != nil {
		return err
	}
	over, err := collect(rows)
	if err != nil || len(over) == 0 {
		return err
	}
	for _, sql := range []string{
		"DELETE FROM privacy_identifiers WHERE request_id = ANY($1::uuid[])",
		"UPDATE privacy_records SET fingerprint = uuid_send(id) WHERE request_id = ANY($1::uuid[])",
		"UPDATE privacy_requests SET watch_until = NULL WHERE id = ANY($1::uuid[])",
	} {
		if _, err := tx.Exec(ctx, sql, over); err != nil {
			return err
		}
	}
	return nil
}

func enqueuePairs(ctx context.Context, tx db.Tx, tenant ids.UUID, pairs []string) error {
	for _, x := range pairs {
		request, err := ids.ParseUUID(x[:36])
		if err != nil {
			return err
		}
		source, err := ids.ParseUUID(x[37:])
		if err != nil {
			return err
		}
		if err := enqueueSearch(ctx, tx, tenant, request, source); err != nil {
			return err
		}
	}
	return nil
}

// Scanned runs when a source was read again. Requests that wait for a look at
// it search it again, and one job looks for all deletions that are watched. A
// restored system shows itself this way.
func (s *Service) Scanned(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
	rows, err := tx.Query(ctx, "SELECT id::text || ' ' || $1::text FROM privacy_requests WHERE state = 'verifying' ORDER BY id LIMIT $2", source.String(), batch)
	if err != nil {
		return err
	}
	pairs, err := collect(rows)
	if err != nil {
		return err
	}
	if err := enqueuePairs(ctx, tx, tenant, pairs); err != nil {
		return err
	}
	var watched bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM privacy_requests WHERE state = 'completed' AND watch_until > $1)", s.now()).Scan(&watched); err != nil {
		return err
	}
	if !watched {
		return nil
	}
	_, _, err = jobs.Enqueue(ctx, tx, tenant, jobs.Spec{Kind: JobWatch, DedupeKey: source.String(), Payload: searchJob{Source: source.String()}})
	return err
}

// handleWatch reads a source once and compares it with every deletion that is
// watched.
func (s *Service) handleWatch(ctx context.Context, j *jobs.Job) (any, error) {
	var in searchJob
	if err := json.Unmarshal(j.Payload, &in); err != nil {
		return nil, jobs.Permanent(err)
	}
	source, err := ids.ParseUUID(in.Source)
	if err != nil {
		return nil, jobs.Permanent(err)
	}
	after, seen := ids.Nil, 0
	for {
		var requests []ids.UUID
		var profiles []profile
		if err := s.DB.InTenant(ctx, j.Tenant, func(ctx context.Context, tx db.Tx) error {
			requests, profiles = nil, nil
			k, err := s.keysOf(ctx, tx, j.Tenant)
			if err != nil {
				return err
			}
			rows, err := tx.Query(ctx, "SELECT id::text FROM privacy_requests WHERE state = 'completed' AND watch_until > $1 AND ($2::uuid IS NULL OR id > $2) ORDER BY id LIMIT $3",
				s.now(), nilText(after), batch)
			if err != nil {
				return err
			}
			found, err := collect(rows)
			if err != nil {
				return err
			}
			for _, text := range found {
				id, err := ids.ParseUUID(text)
				if err != nil {
					return err
				}
				p, err := s.profileOf(ctx, tx, k, id)
				if err != nil {
					return err
				}
				requests, profiles = append(requests, id), append(profiles, p)
			}
			return nil
		}); err != nil {
			return nil, err
		}
		if len(requests) == 0 {
			return map[string]any{"requests": seen}, nil
		}
		results, err := s.look(ctx, j.Tenant, source, profiles...)
		if err != nil {
			return nil, err
		}
		for i, request := range requests {
			if err := s.DB.InTenant(ctx, j.Tenant, func(ctx context.Context, tx db.Tx) error {
				r, err := loadRow(ctx, tx, request, true)
				if err != nil || r.state != "completed" {
					return err
				}
				return s.apply(ctx, tx, profiles[i], r, source, results[i])
			}); err != nil {
				return nil, err
			}
		}
		after, seen = requests[len(requests)-1], seen+len(requests)
	}
}
