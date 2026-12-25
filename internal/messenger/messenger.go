// Package messenger carries messages from the parts that have something to say,
// cases and ownership, to the part that delivers them. Neither side knows the
// other.
package messenger

import (
	"context"

	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/notify"
	"github.com/ctlplne/datactl/internal/reviews"
	"github.com/ctlplne/datactl/internal/stewards"
)

// Messenger implements what cases and ownership need on top of notify.
type Messenger struct{ n *notify.Service }

// New returns a messenger that delivers through n.
func New(n *notify.Service) *Messenger { return &Messenger{n} }

// Ways implements cases.Messenger.
func (p *Messenger) Ways(ctx context.Context, tx db.Tx, _, user ids.UUID) ([]cases.Way, error) {
	list, err := p.n.Reach(ctx, tx, user)
	if err != nil {
		return nil, err
	}
	out := make([]cases.Way, len(list))
	for i, c := range list {
		out[i] = cases.Way{Channel: c.ID, Name: c.Name}
	}
	return out, nil
}

// Send implements cases.Messenger.
func (p *Messenger) Send(ctx context.Context, tx db.Tx, tenant, user, channel ids.UUID, n cases.Note) error {
	m := notify.Message{Recipient: user, Channel: channel, Key: n.Key, Subject: n.Subject, Text: n.Text, Link: n.Link, Severity: n.Severity, ExpiresAt: n.ExpiresAt, Event: n.Event}
	if !n.Case.IsNil() {
		m.Ref = notify.Ref{Type: "case", ID: ids.Format("cas", n.Case)}
	}
	_, err := p.n.Enqueue(ctx, tx, tenant, m)
	return err
}

// Room implements cases.Messenger.
func (p *Messenger) Room(ctx context.Context, tx db.Tx, channel ids.UUID) (string, error) {
	return p.n.Room(ctx, tx, channel)
}

// Told implements cases.Messenger.
func (p *Messenger) Told(ctx context.Context, tx db.Tx, c ids.UUID) ([]cases.Told, error) {
	list, err := p.n.Deliveries(ctx, tx, notify.Ref{Type: "case", ID: ids.Format("cas", c)})
	if err != nil {
		return nil, err
	}
	out := make([]cases.Told, len(list))
	for i, d := range list {
		out[i] = cases.Told{Channel: d.ChannelName, Subject: d.Subject, State: d.State, At: d.Created, Problem: d.Error}
		if d.Channel == "" {
			out[i].Channel = "inbox"
		}
		if d.Recipient == "" {
			continue
		}
		u, err := ids.Parse("usr", d.Recipient)
		if err != nil {
			return nil, err
		}
		if err := tx.QueryRow(ctx, "SELECT display_name FROM users WHERE id = $1", u.String()).Scan(&out[i].Name); err != nil && !db.IsNoRows(err) {
			return nil, err
		}
	}
	return out, nil
}

// Owner passes on what ownership has to tell a person, on every way that
// reaches them. It fits stewards.Service.Notify.
func (p *Messenger) Owner(ctx context.Context, tx db.Tx, tenant ids.UUID, n stewards.Note) error {
	m := notify.Message{Recipient: n.User, Key: n.Key, Subject: n.Subject, Text: n.Text, Link: n.Link, Severity: n.Severity, Ref: notify.Ref{Type: n.RefType, ID: ids.Format("stw", n.RefID)}}
	if _, err := p.n.Enqueue(ctx, tx, tenant, m); err != nil {
		return err
	}
	ways, err := p.n.Reach(ctx, tx, n.User)
	if err != nil {
		return err
	}
	for _, w := range ways {
		m.Channel = w.ID
		if _, err := p.n.Enqueue(ctx, tx, tenant, m); err != nil {
			return err
		}
	}
	return nil
}

// Result tells the cases when a message to a person will never arrive. It fits
// notify.Service.OnResult.
func (p *Messenger) Result(c *cases.Service) func(context.Context, db.Tx, ids.UUID, notify.Delivery) error {
	return func(ctx context.Context, tx db.Tx, tenant ids.UUID, d notify.Delivery) error {
		if d.Ref.Type != "case" || d.State != notify.Failed && d.State != notify.Expired || d.Channel == "" || d.Recipient == "" {
			return nil
		}
		id, err := ids.Parse("cas", d.Ref.ID)
		if err != nil {
			return err
		}
		user, err := ids.Parse("usr", d.Recipient)
		if err != nil {
			return err
		}
		return c.Undelivered(ctx, tx, tenant, id, user, d.ChannelName, d.Error)
	}
}

// AskAboutMail implements gatewayctl.MailMessenger: the inbox and the ways
// that reach the person.
func (p *Messenger) AskAboutMail(ctx context.Context, tx db.Tx, tenant, user ids.UUID, a gatewayctl.MailAsk) error {
	m := notify.Message{Recipient: user, Key: a.Key, Subject: a.Subject, Text: a.Text, Link: a.Link, Severity: "high", ExpiresAt: a.ExpiresAt,
		Ref: notify.Ref{Type: "mail_hold", ID: ids.Format("mhd", a.Hold)}}
	if _, err := p.n.Enqueue(ctx, tx, tenant, m); err != nil {
		return err
	}
	ways, err := p.n.Reach(ctx, tx, user)
	if err != nil {
		return err
	}
	for _, w := range ways {
		m.Channel = w.ID
		if _, err := p.n.Enqueue(ctx, tx, tenant, m); err != nil {
			return err
		}
	}
	return nil
}

// Review tells a reviewer that decisions wait: in the inbox and on every way
// that reaches the person. It fits reviews.Service.Notify.
func (p *Messenger) Review(ctx context.Context, tx db.Tx, tenant, user ids.UUID, n reviews.Note) error {
	m := notify.Message{Recipient: user, Key: n.Key, Subject: n.Subject, Text: n.Text, Link: n.Link, Severity: "info"}
	if _, err := p.n.Enqueue(ctx, tx, tenant, m); err != nil {
		return err
	}
	ways, err := p.n.Reach(ctx, tx, user)
	if err != nil {
		return err
	}
	for _, w := range ways {
		m.Channel = w.ID
		if _, err := p.n.Enqueue(ctx, tx, tenant, m); err != nil {
			return err
		}
	}
	return nil
}
