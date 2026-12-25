package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
)

// work is one attempt, prepared inside a transaction so that nothing needs the
// database while the message is on its way.
type work struct {
	d        Delivery
	body     string
	created  time.Time
	ch       Channel
	secrets  map[string]string
	previous string
	to       []string
	code     string
	contact  ids.UUID
	pending  []string
	guest    bool // the organisation does not run the server
}

func (s *Service) attemptTime() time.Duration {
	if s.AttemptTime > 0 {
		return s.AttemptTime
	}
	return 30 * time.Second
}

// handleDeliver is the job that makes one attempt. It is safe to run again at
// any point: if it dies after the message left and before the result was
// stored, the next run sends the same message ID again.
func (s *Service) handleDeliver(ctx context.Context, j *jobs.Job) (any, error) {
	var p struct {
		Delivery string `json:"delivery"`
	}
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return nil, jobs.Permanent(err)
	}
	id, err := ids.ParseUUID(p.Delivery)
	if err != nil {
		return nil, jobs.Permanent(err)
	}
	w, err := s.prepare(ctx, j, id)
	if err != nil || w == nil {
		return nil, err
	}
	actx, cancel := context.WithTimeout(ctx, s.attemptTime())
	defer cancel()
	o := s.send(actx, j.Tenant, w)
	return nil, s.record(ctx, j, w, o)
}

// prepare loads what an attempt needs. It returns nil when there is nothing to
// send: the delivery is not waiting any more, or it was ended here.
func (s *Service) prepare(ctx context.Context, j *jobs.Job, id ids.UUID) (*work, error) {
	var out *work
	err := s.DB.InTenant(ctx, j.Tenant, func(ctx context.Context, tx db.Tx) error {
		out = nil
		w := &work{}
		var err error
		if w.d, err = s.loadDelivery(ctx, tx, id); err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			return err
		}
		if w.d.State != Queued {
			return nil
		}
		var contact *string
		if err := tx.QueryRow(ctx, "SELECT body, created_at, pending, contact_id::text FROM notify_deliveries WHERE id = $1 FOR UPDATE", id.String()).Scan(&w.body, &w.created, &w.pending, &contact); err != nil {
			return err
		}
		if contact != nil {
			if w.contact, err = ids.ParseUUID(*contact); err != nil {
				return err
			}
		}
		end := func(state, code, text string) error { return s.finish(ctx, tx, j.Tenant, id, w, state, code, text) }
		if w.d.ExpiresAt != nil && !w.d.ExpiresAt.After(s.now()) {
			return end(Expired, "expired", "the message expired before it could be sent")
		}
		chID, err := ids.Parse("ntc", w.d.Channel)
		if err != nil {
			return end(Failed, "channel_missing", "the message has no channel")
		}
		if w.ch, err = s.loadChannel(ctx, tx, chID); err != nil {
			if errors.Is(err, ErrNotFound) {
				return end(Failed, "channel_deleted", "the channel was deleted")
			}
			return err
		}
		if !w.ch.Enabled {
			return end(Failed, "channel_disabled", "the channel is disabled")
		}
		place, err := s.Secrets.ForTenant(ctx, tx)
		if err != nil {
			return err
		}
		w.guest = place.Guest != ""
		w.secrets = map[string]string{}
		for _, k := range allowedSecrets(w.ch.Kind) {
			v, ok, err := s.secret(ctx, tx, j.Tenant, chID, k)
			if err != nil {
				// A secret that cannot be read is a problem of the channel, not of the message.
				return end(Failed, "secret_unreadable", "the channel's secret could not be read; check the key and the secret reference")
			}
			if ok {
				w.secrets[k] = v
			}
		}
		if w.ch.Kind == KindWebhook && w.ch.PreviousSecretUntil != nil && w.ch.PreviousSecretUntil.After(s.now()) {
			if w.previous, _, err = s.secret(ctx, tx, j.Tenant, chID, "signing_previous"); err != nil {
				return end(Failed, "secret_unreadable", "the channel's secret could not be read; check the key and the secret reference")
			}
		}
		if w.ch.Kind == KindSMTP || w.ch.Scope == "personal" {
			switch {
			case w.d.Purpose == "verification":
				var sealed []byte
				var addr string
				if err := tx.QueryRow(ctx, "SELECT address, code_sealed FROM notify_contacts WHERE id = $1", w.contact.String()).Scan(&addr, &sealed); err != nil {
					if db.IsNoRows(err) {
						return end(Failed, "contact_removed", "the address was removed")
					}
					return err
				}
				if sealed == nil {
					return end(Expired, "code_expired", "the code expired before it could be sent")
				}
				if w.code, err = s.openCode(ctx, tx, j.Tenant, w.contact, sealed); err != nil {
					return err
				}
				w.to = []string{addr}
			case w.ch.Scope == "shared":
				w.to = w.ch.Settings.To
			default:
				rec, err := ids.Parse("usr", w.d.Recipient)
				if err != nil {
					return end(Failed, "no_recipient", "the message has no recipient")
				}
				rows, err := tx.Query(ctx, "SELECT address FROM notify_contacts WHERE user_id = $1 AND channel_id = $2 AND verified_at IS NOT NULL ORDER BY created_at, id LIMIT 10", rec.String(), chID.String())
				if err != nil {
					return err
				}
				for rows.Next() {
					var a string
					if err := rows.Scan(&a); err != nil {
						rows.Close()
						return err
					}
					w.to = append(w.to, a)
				}
				rows.Close()
				if err := rows.Err(); err != nil {
					return err
				}
				if len(w.to) == 0 {
					return end(Failed, "no_verified_contact", "the person has no verified address on this channel")
				}
			}
			if w.pending != nil {
				w.to = intersect(w.to, w.pending)
				if len(w.to) == 0 {
					return end(Failed, "no_verified_contact", "the remaining addresses are gone")
				}
			}
		}
		out = w
		return nil
	})
	return out, err
}

func intersect(a, b []string) []string {
	var out []string
	for _, x := range a {
		for _, y := range b {
			if strings.EqualFold(x, y) {
				out = append(out, x)
				break
			}
		}
	}
	return out
}

func (s *Service) send(ctx context.Context, tenant ids.UUID, w *work) outcome {
	d := destination{allowPrivate: w.ch.Settings.AllowPrivate, guest: w.guest, purpose: "notification channel " + w.d.Channel, caPEM: w.ch.Settings.CAPEM}
	if h, p, ok := splitTarget(w.ch.Target); ok {
		d.host, d.port = h, p
	} else {
		return outcome{code: "bad_target", text: "the channel has no valid destination"}
	}
	text := strings.ReplaceAll(w.body, "{{code}}", w.code)
	link := ""
	if w.d.Link != "" && s.PublicURL != "" {
		link = strings.TrimRight(s.PublicURL, "/") + w.d.Link
	}
	switch w.ch.Kind {
	case KindSMTP:
		return s.sendMail(ctx, d, mailJob{set: w.ch.Settings, password: w.secrets["password"], to: w.to, id: w.d.ID, created: w.created, subject: w.d.Subject, text: text,
			link: link, severity: w.d.Severity, event: w.d.Event})
	default:
		id, _ := ids.Parse("ntf", w.d.ID)
		j := httpJob{kind: w.ch.Kind, set: w.ch.Settings, secrets: w.secrets, previous: w.previous, rawURL: w.ch.Settings.URL, delivery: w.d, text: text, created: w.created,
			publicURL: s.PublicURL, receipt: s.receiptURL(tenant, id), to: w.to}
		return s.sendHTTP(ctx, d, j)
	}
}

func splitTarget(t string) (string, int, bool) {
	i := strings.LastIndexByte(t, ':')
	if i < 0 {
		return "", 0, false
	}
	port, err := strconv.Atoi(t[i+1:])
	return strings.Trim(t[:i], "[]"), port, err == nil && port > 0
}

// record stores the result of an attempt and schedules the next one.
func (s *Service) record(ctx context.Context, j *jobs.Job, w *work, o outcome) error {
	id, _ := ids.Parse("ntf", w.d.ID)
	chID, _ := ids.Parse("ntc", w.d.Channel)
	return s.DB.InTenant(ctx, j.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := j.Hold(ctx, tx); err != nil {
			return err
		}
		var state string
		var attempts, taken, refused int
		if err := tx.QueryRow(ctx, "SELECT state, attempts, taken_by, refused_by FROM notify_deliveries WHERE id = $1 FOR UPDATE", id.String()).Scan(&state, &attempts, &taken, &refused); err != nil {
			return err
		}
		if state != Queued {
			return nil // a receipt, a deletion or an expiry got there first
		}
		now := s.now()
		attempt := attempts + 1
		taken += o.taken
		refused += o.refused
		pending := w.pending
		if o.pending != nil {
			pending = o.pending
		}
		if o.taken > 0 || o.accepted {
			if err := s.noteSuccess(ctx, tx, chID); err != nil {
				return err
			}
		} else if o.code == "smtp_recipient_refused" {
			if err := s.noteRefused(ctx, tx, chID, o.code, o.text); err != nil {
				return err
			}
		} else if err := s.noteFailure(ctx, tx, chID, o.code, o.text); err != nil {
			return err
		}
		note := o.text
		if o.accepted && refused > 0 {
			note, o.code = fmt.Sprintf("%d of the recipients refused the message for good", refused), "smtp_some_refused"
		}
		set := func(newState string, confirmed string) error {
			_, err := tx.Exec(ctx, `UPDATE notify_deliveries SET state = $2, attempts = $3, last_attempt_at = $4, next_attempt_at = NULL, pending = NULL, taken_by = $5, refused_by = $6,
				accepted_at = CASE WHEN $2 IN ('accepted','delivered') THEN $4 ELSE accepted_at END, delivered_at = CASE WHEN $2 = 'delivered' THEN $4 END, confirmed_by = $7,
				failed_at = CASE WHEN $2 = 'failed' THEN $4 END, expired_at = CASE WHEN $2 = 'expired' THEN $4 END, error_code = $8, error_text = $9 WHERE id = $1`,
				id.String(), newState, attempt, now, taken, refused, confirmed, o.code, clip(note, 300))
			if err != nil {
				return err
			}
			if err := s.wipeCode(ctx, tx, w); err != nil {
				return err
			}
			return s.result(ctx, tx, j.Tenant, id)
		}
		switch {
		case o.accepted && o.confirmed != "":
			return set(Delivered, o.confirmed)
		case o.accepted:
			return set(Accepted, "")
		case o.retry && attempt < s.maxAttempts():
			next := now.Add(max(s.backoff(attempt), o.after))
			if w.d.ExpiresAt != nil && next.After(*w.d.ExpiresAt) {
				o.text += "; it would expire before the next attempt"
				note = o.text
				return set(Expired, "")
			}
			if _, err := tx.Exec(ctx, `UPDATE notify_deliveries SET attempts = $2, last_attempt_at = $3, next_attempt_at = $4, pending = $5, taken_by = $6, refused_by = $7, error_code = $8, error_text = $9 WHERE id = $1`,
				id.String(), attempt, now, next, pending, taken, refused, o.code, clip(note, 300)); err != nil {
				return err
			}
			return schedule(ctx, tx, j.Tenant, id, attempt, next, w.d.Severity)
		case o.retry:
			note = fmt.Sprintf("%s; gave up after %d attempts", o.text, attempt)
		}
		// Final without full success. Somebody may have taken it.
		if taken > 0 {
			o.code = "smtp_some_unreached"
			note = fmt.Sprintf("%d recipient(s) took the message; the others did not: %s", taken, note)
			return set(Accepted, "")
		}
		return set(Failed, "")
	})
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// finish ends a delivery without an attempt.
func (s *Service) finish(ctx context.Context, tx db.Tx, tenant, id ids.UUID, w *work, state, code, text string) error {
	if _, err := tx.Exec(ctx, `UPDATE notify_deliveries SET state = $2, next_attempt_at = NULL, pending = NULL, failed_at = CASE WHEN $2 = 'failed' THEN $5 END,
		expired_at = CASE WHEN $2 = 'expired' THEN $5 END, error_code = $3, error_text = $4 WHERE id = $1`, id.String(), state, code, text, s.now()); err != nil {
		return err
	}
	if err := s.wipeCode(ctx, tx, w); err != nil {
		return err
	}
	return s.result(ctx, tx, tenant, id)
}

// Tidy ends what has run out of time and restarts what lost its job. It is
// safe to run often and from several servers.
func (s *Service) Tidy(ctx context.Context, tenant ids.UUID) (int, error) {
	n := 0
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		now := s.now()
		rows, err := tx.Query(ctx, `UPDATE notify_deliveries SET state = 'expired', expired_at = $1, next_attempt_at = NULL, pending = NULL,
			error_code = CASE WHEN state = 'queued' THEN 'expired' ELSE error_code END, error_text = CASE WHEN state = 'queued' THEN 'the message expired before it was sent' ELSE error_text END
			WHERE expires_at IS NOT NULL AND expires_at <= $1 AND (state = 'queued' OR state = 'delivered' AND channel_id IS NULL) RETURNING id::text, contact_id::text`, now)
		if err != nil {
			return err
		}
		var ended []ids.UUID
		var contacts []string
		for rows.Next() {
			var t string
			var c *string
			if err := rows.Scan(&t, &c); err != nil {
				rows.Close()
				return err
			}
			u, err := ids.ParseUUID(t)
			if err != nil {
				rows.Close()
				return err
			}
			ended = append(ended, u)
			if c != nil {
				contacts = append(contacts, *c)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, c := range contacts {
			if _, err := tx.Exec(ctx, "UPDATE notify_contacts SET code_sealed = NULL WHERE id = $1", c); err != nil {
				return err
			}
		}
		for _, u := range ended {
			if err := s.result(ctx, tx, tenant, u); err != nil {
				return err
			}
		}
		n += len(ended)
		if _, err := tx.Exec(ctx, "UPDATE notify_contacts SET code_sealed = NULL WHERE code_sealed IS NOT NULL AND code_expires_at < $1", now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM notify_channel_secrets x USING notify_channels c WHERE x.channel_id = c.id AND x.tenant_id = c.tenant_id AND x.key = 'signing_previous'
			AND (c.previous_until IS NULL OR c.previous_until <= $1)`, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE notify_channels SET previous_until = NULL WHERE previous_until <= $1", now); err != nil {
			return err
		}
		// A job that died for good must not strand a message.
		orphans, err := tx.Query(ctx, `SELECT d.id::text, d.attempts, d.severity FROM notify_deliveries d WHERE d.state = 'queued' AND d.next_attempt_at < $1
			AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.kind = $2 AND j.dedupe_key = d.id::text || ':' || d.attempts AND j.state IN ('queued','leased')) LIMIT 100`, now.Add(-2*time.Minute), JobDeliver)
		if err != nil {
			return err
		}
		type orphan struct {
			id       ids.UUID
			attempts int
			severity string
		}
		var list []orphan
		for orphans.Next() {
			var t, sev string
			var o orphan
			if err := orphans.Scan(&t, &o.attempts, &sev); err != nil {
				orphans.Close()
				return err
			}
			o.severity = sev
			if o.id, err = ids.ParseUUID(t); err != nil {
				orphans.Close()
				return err
			}
			list = append(list, o)
		}
		orphans.Close()
		if err := orphans.Err(); err != nil {
			return err
		}
		for _, o := range list {
			if err := schedule(ctx, tx, tenant, o.id, o.attempts, now, o.severity); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}
