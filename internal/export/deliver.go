package export

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
)

// Event is one thing that happened, as it is sent.
type Event struct {
	ID    string         `json:"id"` // the same on every delivery: receivers drop repeats by it
	At    time.Time      `json:"at"`
	Class string         `json:"class"`
	Data  map[string]any `json:"data"`
}

const (
	leaseFor = 2 * time.Minute
	rounds   = 20 // batches of one stream in one pass
)

// Run sends events until ctx ends. It is separate from the housekeeping of the
// server, so that a slow receiver delays nothing else.
func (s *Service) Run(ctx context.Context, every time.Duration, tenants func(context.Context) []ids.UUID) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		slots := make(chan struct{}, 4)
		var wg sync.WaitGroup
		for _, tenant := range tenants(ctx) {
			slots <- struct{}{}
			wg.Add(1)
			go func() {
				defer func() { <-slots; wg.Done() }()
				if err := s.Deliver(ctx, tenant); err != nil && ctx.Err() == nil {
					s.Log.Warn("events could not be exported", "error", err)
				}
				if _, err := s.Prune(ctx, tenant); err != nil && ctx.Err() == nil {
					s.Log.Warn("exported events could not be removed", "error", err)
				}
			}()
		}
		wg.Wait()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

type job struct {
	id            ids.UUID
	format        string
	address       string
	settings      Settings
	classes       []string
	ocsf          bool
	names, people bool
	caPEM         string
	token         string
	guest         bool
	xid           string
	seq           int64
	attempts      int
}

// Deliver sends what waits for every stream of a tenant that is due.
func (s *Service) Deliver(ctx context.Context, tenant ids.UUID) error {
	var due []ids.UUID
	now := s.now()
	err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text FROM export_streams WHERE state = 'active' AND (next_attempt_at IS NULL OR next_attempt_at <= $1) AND (lease_until IS NULL OR lease_until <= $1) ORDER BY id`, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x string
			if err := rows.Scan(&x); err != nil {
				return err
			}
			u, err := ids.ParseUUID(x)
			if err != nil {
				return err
			}
			due = append(due, u)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, id := range due {
		if err := s.stream(ctx, tenant, id); err != nil {
			return err
		}
	}
	return nil
}

// stream sends batches of one stream while there are any. One server at a time
// does so: it holds a lease, and writes its place only while it still has it.
func (s *Service) stream(ctx context.Context, tenant, id ids.UUID) error {
	owner := ids.New()
	for range rounds {
		j, events, err := s.claim(ctx, tenant, id, owner)
		if err != nil || j == nil {
			return err
		}
		if len(events) == 0 {
			return s.release(ctx, tenant, id, owner)
		}
		sendCtx, cancel := context.WithTimeout(ctx, or(s.Timeout, defaultTimeout))
		sendErr := s.send(sendCtx, j, events)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err() // stopped in the middle: the place did not move
		}
		if err := s.settle(ctx, tenant, j, owner, events, sendErr); err != nil {
			return err
		}
		if sendErr != nil || len(events) < or(s.Batch, defaultBatch) {
			return s.release(ctx, tenant, id, owner)
		}
	}
	return s.release(ctx, tenant, id, owner)
}

func (s *Service) release(ctx context.Context, tenant, id, owner ids.UUID) error {
	return s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE export_streams SET lease_owner = NULL, lease_until = NULL WHERE id = $1 AND lease_owner = $2", id.String(), owner.String())
		return err
	})
}

type positioned struct {
	Event
	xid string
	seq int64
}

func (s *Service) claim(ctx context.Context, tenant, id, owner ids.UUID) (*job, []positioned, error) {
	j := &job{id: id}
	var events []positioned
	now := s.now()
	claimed := false
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var settings, sealed []byte
		var ref string
		err := tx.QueryRow(ctx, `UPDATE export_streams SET lease_owner = $2, lease_until = $3 WHERE id = $1 AND state = 'active' AND (lease_until IS NULL OR lease_until <= $4 OR lease_owner = $2)
			RETURNING format, address, settings, classes, ocsf, include_names, include_people, ca_pem, secret, secret_ref, pos_xid::text, pos_seq, attempts`,
			id.String(), owner.String(), now.Add(leaseFor), now).
			Scan(&j.format, &j.address, &settings, &j.classes, &j.ocsf, &j.names, &j.people, &j.caPEM, &sealed, &ref, &j.xid, &j.seq, &j.attempts)
		if db.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		claimed = true
		if err := json.Unmarshal(settings, &j.settings); err != nil {
			return err
		}
		place, err := s.Secrets.ForTenant(ctx, tx)
		if err != nil {
			return err
		}
		j.guest = place.Guest != ""
		switch {
		case sealed != nil:
			k, err := s.Keys.Data(ctx, tx, tenant, keys.Secrets)
			if err != nil {
				return err
			}
			plain, err := k.Open(sealed, secretAAD(tenant, id))
			if err != nil {
				return errors.New("export: the token of a stream cannot be opened")
			}
			j.token = string(plain)
		case ref != "":
			if j.token, err = place.Resolve(ref); err != nil {
				return s.fail(ctx, tx, j, owner, "token_unreadable")
			}
		}
		rows, err := tx.Query(ctx, `SELECT xid::text, seq, at, class, payload, event_id::text FROM outbox WHERE class = ANY($1) AND (xid, seq) > ($2::xid8, $3) AND xid < pg_snapshot_xmin(pg_current_snapshot())
			ORDER BY xid, seq LIMIT $4`, j.classes, j.xid, j.seq, or(s.Batch, defaultBatch))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e positioned
			var payload []byte
			var eventID *string
			if err := rows.Scan(&e.xid, &e.seq, &e.At, &e.Class, &payload, &eventID); err != nil {
				return err
			}
			if err := json.Unmarshal(payload, &e.Data); err != nil {
				return err
			}
			e.At = e.At.UTC()
			if eventID == nil {
				// Before step 19 a receiver might already have seen this key.
				e.ID = "evt_" + s.Instance + "_" + strconv.FormatInt(e.seq, 10)
			} else {
				id, err := ids.ParseUUID(*eventID)
				if err != nil {
					return err
				}
				e.ID = ids.Format("evt", id)
			}
			events = append(events, e)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		return s.enrich(ctx, tx, j, events)
	})
	if err != nil || !claimed {
		return nil, nil, err
	}
	return j, events, nil
}

// either reads an identifier in its public or its stored form.
func either(prefix, value string) (ids.UUID, bool) {
	if u, err := ids.Parse(prefix, value); err == nil {
		return u, true
	}
	u, err := ids.ParseUUID(value)
	return u, err == nil
}

// enrich puts names into events, for a stream that an administrator allowed to
// receive them.
func (s *Service) enrich(ctx context.Context, tx db.Tx, j *job, events []positioned) error {
	if !j.names && !j.people {
		return nil
	}
	look := func(cache map[string]string, sql, prefix, value string) (string, error) {
		if n, ok := cache[value]; ok {
			return n, nil
		}
		u, ok := either(prefix, value)
		if !ok {
			return "", nil // a system actor and the like have no name to look up
		}
		var name string
		if err := tx.QueryRow(ctx, sql, u.String()).Scan(&name); err != nil && !db.IsNoRows(err) {
			return "", err
		}
		cache[value] = name
		return name, nil
	}
	cache := map[string]string{}
	for _, e := range events {
		type want struct {
			on              bool
			key, to, prefix string
			sql             string
		}
		for _, w := range []want{
			{j.names, "object_id", "object_path", "obj", "SELECT path FROM objects WHERE id = $1"},
			{j.names, "source_id", "source_name", "src", "SELECT name FROM sources WHERE id = $1"},
			{j.people, "actor_id", "actor_name", "usr", "SELECT display_name FROM users WHERE id = $1"},
			{j.people, "assignee_id", "assignee_name", "usr", "SELECT display_name FROM users WHERE id = $1"},
		} {
			v, ok := e.Data[w.key].(string)
			if !w.on || !ok || v == "" {
				continue
			}
			name, err := look(cache, w.sql, w.prefix, v)
			if err != nil {
				return err
			}
			if name != "" {
				e.Data[w.to] = name
			}
		}
	}
	return nil
}

func (s *Service) fail(ctx context.Context, tx db.Tx, j *job, owner ids.UUID, code string) error {
	wait := longestBackoff
	if j.attempts < 9 {
		wait = time.Second << j.attempts
	}
	_, err := tx.Exec(ctx, "UPDATE export_streams SET attempts = attempts + 1, next_attempt_at = $1, last_error = $2 WHERE id = $3 AND lease_owner = $4",
		s.now().Add(wait), code, j.id.String(), owner.String())
	return err
}

// settle moves the place of a stream after the receiver took a batch, and only
// then.
func (s *Service) settle(ctx context.Context, tenant ids.UUID, j *job, owner ids.UUID, events []positioned, sendErr error) error {
	return s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		if sendErr != nil {
			return s.fail(ctx, tx, j, owner, code(sendErr))
		}
		last := events[len(events)-1]
		tag, err := tx.Exec(ctx, `UPDATE export_streams SET pos_xid = $1::xid8, pos_seq = $2, delivered = delivered + $3, last_success_at = $4, attempts = 0, next_attempt_at = NULL, last_error = ''
			WHERE id = $5 AND lease_owner = $6`, last.xid, last.seq, len(events), s.now(), j.id.String(), owner.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil // somebody else holds the stream now, or it was replayed
		}
		return nil
	})
}

// Prune removes what every stream has passed and is older than the time kept
// for a replay, and, when a stream stays behind for too long, what lies beyond
// the bounds. What a stream loses that way is counted on it.
func (s *Service) Prune(ctx context.Context, tenant ids.UUID) (int64, error) {
	var removed int64
	now := s.now()
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		removed = 0
		tag, err := tx.Exec(ctx, `DELETE FROM outbox o WHERE o.ctid IN (SELECT o2.ctid FROM outbox o2 WHERE o2.at < $1 AND NOT EXISTS
			(SELECT 1 FROM export_streams x WHERE o2.class = ANY(x.classes) AND (o2.xid, o2.seq) > (x.pos_xid, x.pos_seq)) LIMIT 10000)`, now.Add(-or(s.Retention, defaultRetention)))
		if err != nil {
			return err
		}
		removed = tag.RowsAffected()
		var count int64
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM outbox").Scan(&count); err != nil {
			return err
		}
		over := max(0, count-int64(or(s.MaxEvents, defaultMaxEvents)))
		// The oldest beyond the number, and everything beyond the age.
		rows, err := tx.Query(ctx, `WITH gone AS (
				DELETE FROM outbox o WHERE o.ctid IN (
					(SELECT ctid FROM outbox ORDER BY xid, seq LIMIT $1)
					UNION (SELECT ctid FROM outbox WHERE at < $2 LIMIT 10000))
				RETURNING o.class, o.xid, o.seq)
			SELECT x.id::text, count(g.seq), (SELECT count(*) FROM gone) FROM export_streams x LEFT JOIN gone g ON g.class = ANY(x.classes) AND (g.xid, g.seq) > (x.pos_xid, x.pos_seq)
			GROUP BY x.id`, min(over, 10000), now.Add(-or(s.MaxAge, defaultMaxAge)))
		if err != nil {
			return err
		}
		defer rows.Close()
		lost := map[string]int64{}
		var gone int64
		for rows.Next() {
			var id string
			var n int64
			if err := rows.Scan(&id, &n, &gone); err != nil {
				return err
			}
			if n > 0 {
				lost[id] = n
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		removed += gone
		for id, n := range lost {
			if _, err := tx.Exec(ctx, "UPDATE export_streams SET dropped = dropped + $1, dropped_at = $2 WHERE id = $3", n, now, id); err != nil {
				return fmt.Errorf("count what a stream lost: %w", err)
			}
		}
		return nil
	})
	return removed, err
}
