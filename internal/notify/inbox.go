package notify

import (
	"context"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// InboxItem is a message in a person's in-app inbox.
type InboxItem struct {
	ID        string     `json:"id"`
	Event     string     `json:"event" enum:"notify,acknowledge,resolve"`
	Subject   string     `json:"subject"`
	Text      string     `json:"text"`
	Link      string     `json:"link,omitempty"`
	Ref       Ref        `json:"ref"`
	Severity  string     `json:"severity"`
	State     string     `json:"state" enum:"delivered,read,expired" doc:"delivered means stored and not opened yet"`
	Created   time.Time  `json:"created_at"`
	ReadAt    *time.Time `json:"read_at,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// InboxFilter pages through an inbox, newest first.
type InboxFilter struct {
	Unread bool
	After  ids.UUID
	Limit  int
}

const inboxColumns = `id::text, event, subject, body, link, ref_type, ref_id, severity, state, created_at, read_at, expires_at`

func scanInbox(r interface{ Scan(...any) error }) (InboxItem, error) {
	var it InboxItem
	var id string
	if err := r.Scan(&id, &it.Event, &it.Subject, &it.Text, &it.Link, &it.Ref.Type, &it.Ref.ID, &it.Severity, &it.State, &it.Created, &it.ReadAt, &it.ExpiresAt); err != nil {
		return it, err
	}
	u, err := ids.ParseUUID(id)
	if err != nil {
		return it, err
	}
	it.ID = ids.Format("ntf", u)
	return it, nil
}

// Inbox lists the messages of the signed-in person and nobody else's.
func (s *Service) Inbox(ctx context.Context, p *authn.Principal, f InboxFilter) (items []InboxItem, unread int, err error) {
	items = []InboxItem{}
	err = s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var after *string
		if !f.After.IsNil() {
			t := f.After.String()
			after = &t
		}
		rows, err := tx.Query(ctx, "SELECT "+inboxColumns+` FROM notify_deliveries WHERE channel_id IS NULL AND recipient_id = $1 AND ($2 = false OR state = 'delivered')
			AND ($3::uuid IS NULL OR id < $3) ORDER BY id DESC LIMIT $4`, p.ID.String(), f.Unread, after, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			it, err := scanInbox(rows)
			if err != nil {
				return err
			}
			items = append(items, it)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT count(*) FROM notify_deliveries WHERE channel_id IS NULL AND recipient_id = $1 AND state = 'delivered'", p.ID.String()).Scan(&unread)
	})
	return items, unread, err
}

// UnreadCount counts messages that were stored and not opened.
func (s *Service) UnreadCount(ctx context.Context, p *authn.Principal) (int, error) {
	var n int
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM notify_deliveries WHERE channel_id IS NULL AND recipient_id = $1 AND state = 'delivered'", p.ID.String()).Scan(&n)
	})
	return n, err
}

// MarkRead marks one message as opened. It is safe to repeat.
func (s *Service) MarkRead(ctx context.Context, p *authn.Principal, id ids.UUID) (*InboxItem, error) {
	var out InboxItem
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var state string
		err := tx.QueryRow(ctx, "SELECT state FROM notify_deliveries WHERE id = $1 AND channel_id IS NULL AND recipient_id = $2 FOR UPDATE", id.String(), p.ID.String()).Scan(&state)
		if db.IsNoRows(err) {
			return ErrNotFound // somebody else's message looks like none
		}
		if err != nil {
			return err
		}
		if state == Delivered || state == Expired {
			if _, err := tx.Exec(ctx, "UPDATE notify_deliveries SET state = 'read', read_at = $2, next_attempt_at = NULL WHERE id = $1", id.String(), s.now()); err != nil {
				return err
			}
			if err := s.result(ctx, tx, p.Tenant, id); err != nil {
				return err
			}
		}
		out, err = scanInbox(tx.QueryRow(ctx, "SELECT "+inboxColumns+" FROM notify_deliveries WHERE id = $1", id.String()))
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// MarkAllRead marks every unread message of the signed-in person.
func (s *Service) MarkAllRead(ctx context.Context, p *authn.Principal) (int, error) {
	var n int
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "UPDATE notify_deliveries SET state = 'read', read_at = $2 WHERE channel_id IS NULL AND recipient_id = $1 AND state = 'delivered' RETURNING id::text", p.ID.String(), s.now())
		if err != nil {
			return err
		}
		var done []ids.UUID
		for rows.Next() {
			var t string
			if err := rows.Scan(&t); err != nil {
				rows.Close()
				return err
			}
			u, err := ids.ParseUUID(t)
			if err != nil {
				rows.Close()
				return err
			}
			done = append(done, u)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, u := range done {
			if err := s.result(ctx, tx, p.Tenant, u); err != nil {
				return err
			}
		}
		n = len(done)
		return nil
	})
	return n, err
}
