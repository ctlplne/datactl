package gatewayctl

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Mail that a gateway holds waits on the gateway, encrypted. The control plane
// keeps only what a reviewer needs to decide: who sent it to whom, which
// classes it holds, and why it waits. It never holds the content.

// DefaultMailRetention is how long the metadata of held mail stays after it
// was decided.
const DefaultMailRetention = 90 * 24 * time.Hour

// MailAsk is what a reviewer is told about held mail. It names no person and
// holds no content.
type MailAsk struct {
	Hold      ids.UUID
	Key       string // the same key tells a person once
	Subject   string
	Text      string
	Link      string
	ExpiresAt time.Time
}

// MailMessenger tells one person on the ways that reach them.
type MailMessenger interface {
	AskAboutMail(ctx context.Context, tx db.Tx, tenant, user ids.UUID, ask MailAsk) error
}

// MailHoldReport is what a gateway tells the control plane about held mail.
type MailHoldReport struct {
	Round      int             `json:"round" minimum:"1" doc:"Counts the holds of one message; a later round asks again"`
	MessageID  string          `json:"message_id" maxLength:"80"`
	Route      string          `json:"route" maxLength:"63"`
	Sender     string          `json:"sender" maxLength:"320"`
	Recipients []MailRecipient `json:"recipients" maxItems:"1000"`
	Classes    []string        `json:"classes" maxItems:"200"`
	MaxTier    string          `json:"max_tier" maxLength:"40"`
	Code       string          `json:"code" maxLength:"80"`
	RuleID     string          `json:"rule_id" maxLength:"200"`
	DecisionID string          `json:"decision_id" maxLength:"80"`
	Bytes      int64           `json:"bytes"`
	NeedsOther bool            `json:"needs_other" doc:"The policy asks for somebody other than the sender"`
	HeldAt     time.Time       `json:"held_at"`
	ExpiresAt  time.Time       `json:"expires_at"`
}

// MailRecipient is one held or refused recipient.
type MailRecipient struct {
	Address string `json:"address" maxLength:"320"`
	State   string `json:"state" maxLength:"20"`
	Code    string `json:"code" maxLength:"80"`
}

// MailApplied tells the control plane what became of a decision.
type MailApplied struct {
	Round     int    `json:"round" minimum:"1"`
	MessageID string `json:"message_id" maxLength:"80"`
	Outcome   string `json:"outcome" enum:"released,delivered,refused,expired,failed,unknown,settled"`
}

// MailSync is one exchange of a gateway: holds in, outcomes in, decisions out.
type MailSync struct {
	Copy    string           `json:"copy" maxLength:"40" doc:"The copy of the gateway that holds the mail"`
	Holds   []MailHoldReport `json:"holds" maxItems:"500"`
	Applied []MailApplied    `json:"applied" maxItems:"500"`
}

// MailCommand is a decision of a reviewer that the gateway carries out.
type MailCommand struct {
	Round     int       `json:"round"`
	MessageID string    `json:"message_id"`
	Action    string    `json:"action" enum:"release,refuse,drop" doc:"drop: another copy of the gateway carries the decision out"`
	By        string    `json:"by" doc:"The reviewer, usr_…"`
	At        time.Time `json:"at"`
	Note      string    `json:"note,omitempty"`
}

// MailCommands answers a sync.
type MailCommands struct {
	Commands []MailCommand `json:"commands"`
}

// MailHold is held mail as an operator sees it.
type MailHold struct {
	ID         string          `json:"id"`
	Gateway    string          `json:"gateway"`
	Copy       string          `json:"copy" doc:"The running copy of the gateway that has the message"`
	Round      int             `json:"round" doc:"More than 1 when the reviewer is asked again"`
	CopyGone   bool            `json:"copy_gone" doc:"The copy of the gateway that has the message has not reported for an hour: nobody is there to carry out a decision"`
	Route      string          `json:"route"`
	MessageID  string          `json:"message_id"`
	Sender     string          `json:"sender"`
	Recipients []MailRecipient `json:"recipients"`
	Classes    []string        `json:"classes"`
	MaxTier    string          `json:"max_tier"`
	Code       string          `json:"code"`
	RuleID     string          `json:"rule_id"`
	DecisionID string          `json:"decision_id"`
	Bytes      int64           `json:"bytes"`
	NeedsOther bool            `json:"needs_other"`
	State      string          `json:"state" enum:"held,released,refused,expired"`
	HeldAt     time.Time       `json:"held_at"`
	ExpiresAt  time.Time       `json:"expires_at"`
	DecidedBy  string          `json:"decided_by,omitempty"`
	DecidedAt  *time.Time      `json:"decided_at,omitempty"`
	Note       string          `json:"note,omitempty"`
	SettledBy  string          `json:"settled_by,omitempty" doc:"The hold whose decision also settled this one: that copy of the gateway carries it out, this one drops the message"`
	Outcome    string          `json:"outcome,omitempty" doc:"What the gateway reported after it acted: released, delivered, refused, expired, failed or unknown"`
}

// MailDecision is the body of a release or a refusal.
type MailDecision struct {
	Note string `json:"note" maxLength:"500" doc:"Why; shown to other reviewers, never sent to the sender"`
}

// copySilent holds when the copy of the gateway that has a message has not
// reported for an hour.
const copySilent = `COALESCE((SELECT c.heartbeat_at < now() - interval '1 hour' FROM gateway_copies c WHERE c.gateway_id = m.gateway_id AND c.id = m.copy_id), m.held_at < now() - interval '1 hour')`

const mailCols = `m.id::text, m.gateway_id::text, m.copy_id::text, m.round, m.route, m.message_id, m.sender, m.recipients, m.classes, m.max_tier, m.code, m.rule_id, m.decision_id, m.bytes, m.needs_other, m.state, m.held_at, m.expires_at, COALESCE(m.decided_by::text,''), m.decided_at, m.note, m.outcome,
	(m.state = 'held' OR m.state IN ('released','refused') AND m.applied_at IS NULL) AND ` + copySilent + `, COALESCE(m.settled_by::text,'')`

func scanHold(row interface{ Scan(...any) error }) (*MailHold, error) {
	var h MailHold
	var id, gw, cp, by, settled string
	var rcpts []byte
	if err := row.Scan(&id, &gw, &cp, &h.Round, &h.Route, &h.MessageID, &h.Sender, &rcpts, &h.Classes, &h.MaxTier, &h.Code, &h.RuleID, &h.DecisionID, &h.Bytes, &h.NeedsOther, &h.State, &h.HeldAt, &h.ExpiresAt, &by, &h.DecidedAt, &h.Note, &h.Outcome, &h.CopyGone, &settled); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(rcpts, &h.Recipients); err != nil {
		return nil, err
	}
	for _, x := range []struct {
		prefix, raw string
		out         *string
	}{{"mhd", id, &h.ID}, {"svc", gw, &h.Gateway}, {"cpy", cp, &h.Copy}, {"usr", by, &h.DecidedBy}, {"mhd", settled, &h.SettledBy}} {
		if x.raw == "" {
			continue
		}
		u, err := ids.ParseUUID(x.raw)
		if err != nil {
			return nil, err
		}
		*x.out = ids.Format(x.prefix, u)
	}
	return &h, nil
}

// askAboutMail tells everybody who may decide, once for each hold and round.
// The key names the gateway and the message, not the copy or the row, so that
// a restarted or second copy that reports the same message asks nobody again.
func (s *Service) askAboutMail(ctx context.Context, tx db.Tx, p *authn.Principal, hold string, h MailHoldReport) error {
	if s.Messenger == nil {
		return nil
	}
	id, err := ids.ParseUUID(hold)
	if err != nil {
		return err
	}
	// Somebody other than the sender, when the rule wants that: the sender is
	// not even asked.
	notSender := ""
	if h.NeedsOther {
		notSender = strings.TrimSpace(h.Sender)
	}
	people, err := holders(ctx, tx, authz.MailRelease, notSender)
	if err != nil {
		return err
	}
	if len(people) == 0 {
		return s.sayNobody(ctx, tx, p, id, h)
	}
	// No name, address, subject or content: a notification leaves datactl.
	ask := MailAsk{Hold: id, Key: "mail/" + p.ID.String() + "/" + h.MessageID + "/" + strconv.Itoa(max(h.Round, 1)),
		Subject: "Mail is held until somebody decides", ExpiresAt: h.ExpiresAt, Link: "/mail/" + ids.Format("mhd", id),
		Text: fmt.Sprintf("A message on the mail route %s is held (%s). Release or refuse it before %s UTC, or it is not delivered.", h.Route, h.Code, h.ExpiresAt.UTC().Format("2006-01-02 15:04"))}
	if h.Code == "delivery_unknown" {
		ask.Subject = "It is not known whether a message was delivered"
		ask.Text = fmt.Sprintf("The mail route %s did not see the next server's answer for a message. Decide before %s UTC whether to send it again.", h.Route, h.ExpiresAt.UTC().Format("2006-01-02 15:04"))
	}
	for _, u := range people {
		if err := s.Messenger.AskAboutMail(ctx, tx, p.Tenant, u, ask); err != nil {
			return err
		}
	}
	return nil
}

// SyncMail notes what a copy of a gateway did with earlier decisions, stores
// the holds it reports and returns the decisions it has not carried out yet.
// Holds and decisions belong to the copy that has the message.
func (s *Service) SyncMail(ctx context.Context, p *authn.Principal, in MailSync) (*MailCommands, error) {
	copyID, err := ids.Parse("cpy", in.Copy)
	if err != nil {
		return nil, err
	}
	out := &MailCommands{Commands: []MailCommand{}}
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		out.Commands = out.Commands[:0]
		// Outcomes first: they are about rounds that a report in the same
		// exchange may follow with a new one.
		for _, a := range in.Applied {
			// The gateway ended the hold by itself, for example by expiry; a
			// person's decision stays what it is. A repeated report changes
			// nothing and is not written down again.
			var held string
			err := tx.QueryRow(ctx, `UPDATE mail_holds SET outcome = $1, applied_at = COALESCE(applied_at, now()),
					state = CASE WHEN state = 'held' AND $1 IN ('expired','unknown') THEN 'expired' ELSE state END
				WHERE gateway_id = $2 AND copy_id = $3 AND message_id = $4 AND round = $5 AND outcome <> $1 RETURNING id::text`,
				a.Outcome, p.ID.String(), copyID.String(), a.MessageID, a.Round).Scan(&held)
			if db.IsNoRows(err) {
				continue
			}
			if err != nil {
				return err
			}
			u, err := ids.ParseUUID(held)
			if err != nil {
				return err
			}
			// What became of held mail is for the audit trail, not for anybody's
			// inbox.
			if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "mail.outcome", Outcome: audit.Success, Target: audit.Target{Type: "mail_hold", ID: ids.Format("mhd", u)},
				Detail: map[string]any{"outcome": a.Outcome, "round": a.Round}}); err != nil {
				return err
			}
		}
		for _, h := range in.Holds {
			if h.MessageID == "" {
				return fmt.Errorf("%w: a hold needs a message ID", ErrInvalid)
			}
			rc, err := json.Marshal(h.Recipients)
			if err != nil {
				return err
			}
			classes := h.Classes
			if classes == nil {
				classes = []string{}
			}
			// A repeated report changes nothing that was decided. A later
			// round, after an outcome that nobody knows, asks again.
			var held string
			err = tx.QueryRow(ctx, `INSERT INTO mail_holds AS m (tenant_id, id, gateway_id, copy_id, round, route, message_id, sender, recipients, classes, max_tier, code, rule_id, decision_id, bytes, needs_other, held_at, expires_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
				ON CONFLICT (tenant_id, gateway_id, copy_id, message_id) DO UPDATE SET round = EXCLUDED.round, recipients = EXCLUDED.recipients, expires_at = EXCLUDED.expires_at,
					held_at = EXCLUDED.held_at, code = EXCLUDED.code, needs_other = EXCLUDED.needs_other, state = 'held', decided_by = NULL, decided_at = NULL, note = '', applied_at = NULL, outcome = '', settled_by = NULL
				WHERE EXCLUDED.round > m.round OR EXCLUDED.round = m.round AND m.state = 'held'
				RETURNING id::text`,
				p.Tenant.String(), ids.New().String(), p.ID.String(), copyID.String(), max(h.Round, 1), h.Route, h.MessageID, h.Sender, rc, classes, h.MaxTier, h.Code, h.RuleID, h.DecisionID, h.Bytes, h.NeedsOther, h.HeldAt.UTC(), h.ExpiresAt.UTC()).Scan(&held)
			if db.IsNoRows(err) {
				continue // decided already: nobody is asked again
			}
			if err != nil {
				return err
			}
			// A copy that reports after the message was decided elsewhere is
			// told to drop it, and nobody is asked again.
			if h.Round <= 1 {
				tag, err := tx.Exec(ctx, `UPDATE mail_holds m SET state = d.state, decided_by = d.decided_by, decided_at = d.decided_at, note = d.note, settled_by = d.id
					FROM (SELECT id, state, decided_by, decided_at, note FROM mail_holds WHERE message_id = $1 AND id <> $2 AND state IN ('released','refused') AND settled_by IS NULL AND expires_at > now() ORDER BY decided_at DESC LIMIT 1) d
					WHERE m.id = $2 AND m.state = 'held'`, h.MessageID, held)
				if err != nil {
					return err
				}
				if tag.RowsAffected() > 0 {
					continue
				}
			}
			if err := s.askAboutMail(ctx, tx, p, held, h); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT message_id, round, state, COALESCE(decided_by::text,''), decided_at, note, settled_by IS NOT NULL FROM mail_holds
			WHERE gateway_id = $1 AND copy_id = $2 AND state IN ('released','refused') AND applied_at IS NULL ORDER BY decided_at LIMIT 200`, p.ID.String(), copyID.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c MailCommand
			var state, by string
			var at *time.Time
			var settled bool
			if err := rows.Scan(&c.MessageID, &c.Round, &state, &by, &at, &c.Note, &settled); err != nil {
				return err
			}
			c.Action = map[string]string{"released": "release", "refused": "refuse"}[state]
			if settled {
				c.Action = "drop"
			}
			if u, err := ids.ParseUUID(by); err == nil {
				c.By = ids.Format("usr", u)
			}
			if at != nil {
				c.At = *at
			}
			out.Commands = append(out.Commands, c)
		}
		return rows.Err()
	})
	return out, err
}

// DecideMail records the decision of a reviewer. The gateway acts on it at its
// next exchange; until it confirms, the hold stays visible as decided.
func (s *Service) DecideMail(ctx context.Context, p *authn.Principal, id ids.UUID, release bool, note string) (*MailHold, error) {
	var out *MailHold
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		// Every hold of the same message is locked, in one order, so that two
		// reviewers cannot decide two copies of it at once.
		if _, err := tx.Exec(ctx, "SELECT 1 FROM mail_holds WHERE message_id = (SELECT message_id FROM mail_holds WHERE id = $1) ORDER BY id FOR UPDATE", id.String()); err != nil {
			return err
		}
		h, err := scanHold(tx.QueryRow(ctx, "SELECT "+mailCols+" FROM mail_holds m WHERE m.id = $1", id.String()))
		if err != nil {
			if db.IsNoRows(err) {
				return ErrNotFound
			}
			return err
		}
		if h.State != "held" {
			return fmt.Errorf("%w: this mail is already %s", ErrConflict, h.State)
		}
		if !time.Now().Before(h.ExpiresAt) {
			return fmt.Errorf("%w: the hold has ended", ErrConflict)
		}
		// Somebody other than the sender, when the policy asks for approval. The
		// comparison is by mail address, which is how the relay knows the sender.
		if h.NeedsOther && p.Email != "" && strings.EqualFold(strings.TrimSpace(p.Email), strings.TrimSpace(h.Sender)) {
			return api.Fail(http.StatusForbidden, "separation_of_duties", "The policy asks for approval by somebody other than the sender.")
		}
		state, action := "refused", "mail.refuse"
		if release {
			state, action = "released", "mail.release"
		}
		// The copy that carries the decision out is the one asked about, unless
		// it is gone and another that holds the message is there.
		primary := id.String()
		if h.CopyGone {
			var living string
			err := tx.QueryRow(ctx, "SELECT m.id::text FROM mail_holds m WHERE m.message_id = $1 AND m.state = 'held' AND m.expires_at > now() AND NOT "+copySilent+" ORDER BY m.held_at DESC, m.id LIMIT 1", h.MessageID).Scan(&living)
			switch {
			case err == nil:
				primary = living
			case !db.IsNoRows(err):
				return err
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE mail_holds SET state = $1, decided_by = $2, decided_at = now(), note = $3, settled_by = NULL WHERE id = $4", state, p.ID.String(), note, primary); err != nil {
			return err
		}
		// Every other copy of the same message is settled with it: the message
		// goes out once at most, and only one copy speaks to the sender.
		others, err := tx.Exec(ctx, "UPDATE mail_holds SET state = $1, decided_by = $2, decided_at = now(), note = $3, settled_by = $4 WHERE message_id = $5 AND state = 'held' AND id <> $4",
			state, p.ID.String(), note, primary, h.MessageID)
		if err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: action, Outcome: audit.Success, Target: audit.Target{Type: "mail_hold", ID: ids.Format("mhd", id)},
			Detail: map[string]any{"code": h.Code, "classes": h.Classes, "recipients": len(h.Recipients), "other_copies": others.RowsAffected()}}); err != nil {
			return err
		}
		out, err = scanHold(tx.QueryRow(ctx, "SELECT "+mailCols+" FROM mail_holds m WHERE m.id = $1", id.String()))
		return err
	})
	return out, err
}

func (s *Service) registerMail(a *api.API) {
	const tag = "Mail holds"
	type listIn struct {
		State string `query:"state" enum:",held,released,refused,expired" doc:"Only holds in this state"`
		Limit int    `query:"limit" minimum:"0" maximum:"500"`
	}
	api.Register(a, api.Op{ID: "list-mail-holds", Method: http.MethodGet, Path: "/api/v1/mail-holds", Tag: tag, Permission: authz.MailRead,
		Summary: "List mail that gateways hold", Description: "Metadata only: sender, recipients, classes and reason. The message stays on the gateway."},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*body[api.Page[MailHold]], error) {
			limit := in.Limit
			if limit <= 0 || limit > 500 {
				limit = 200
			}
			var out []MailHold
			err := s.read(ctx, p, func(ctx context.Context, tx db.Tx) error {
				rows, err := tx.Query(ctx, "SELECT "+mailCols+" FROM mail_holds m WHERE ($1 = '' OR m.state = $1) ORDER BY m.held_at DESC, m.id DESC LIMIT $2", in.State, limit)
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					h, err := scanHold(rows)
					if err != nil {
						return err
					}
					out = append(out, *h)
				}
				return rows.Err()
			})
			return page(out), err
		})
	api.Register(a, api.Op{ID: "get-mail-hold", Method: http.MethodGet, Path: "/api/v1/mail-holds/{id}", Tag: tag, Permission: authz.MailRead, Summary: "Show one held message's metadata"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[MailHold], error) {
			id, err := ids.Parse("mhd", in.ID)
			if err != nil {
				return nil, err
			}
			var h *MailHold
			err = s.read(ctx, p, func(ctx context.Context, tx db.Tx) error {
				h, err = scanHold(tx.QueryRow(ctx, "SELECT "+mailCols+" FROM mail_holds m WHERE m.id = $1", id.String()))
				if db.IsNoRows(err) {
					return ErrNotFound
				}
				return err
			})
			if err != nil {
				return nil, err
			}
			return &body[MailHold]{*h}, nil
		})
	type decideIn struct {
		api.PathID
		Body MailDecision
	}
	for _, op := range []struct {
		id, path, summary string
		release           bool
	}{
		{"release-mail-hold", "release", "Release held mail so that the gateway delivers it", true},
		{"refuse-mail-hold", "refuse", "Refuse held mail; the gateway does not deliver it and tells the sender", false},
	} {
		api.Register(a, api.Op{ID: op.id, Method: http.MethodPost, Path: "/api/v1/mail-holds/{id}/" + op.path, Tag: tag, Permission: authz.MailRelease, StepUp: true, Summary: op.summary},
			func(ctx context.Context, p *authn.Principal, in *decideIn) (*body[MailHold], error) {
				id, err := ids.Parse("mhd", in.ID)
				if err != nil {
					return nil, err
				}
				h, err := s.DecideMail(ctx, p, id, op.release, in.Body.Note)
				if err != nil {
					return nil, err
				}
				return &body[MailHold]{*h}, nil
			})
	}
	api.Register(a, api.Op{ID: "gateway-mail-sync", Method: http.MethodPost, Path: "/api/v1/gateway/mail-holds/sync", Tag: "Gateway", Services: []string{"gateway"},
		Summary: "Report held mail and receive reviewers' decisions"},
		func(ctx context.Context, p *authn.Principal, in *struct{ Body MailSync }) (*body[MailCommands], error) {
			out, err := s.SyncMail(ctx, p, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[MailCommands]{*out}, nil
		})
}

// holders lists the people who hold a permission for the whole organisation,
// without the one whose address is given.
func holders(ctx context.Context, tx db.Tx, perm authz.Permission, without string) ([]ids.UUID, error) {
	var roles []string
	for _, r := range authz.Roles() {
		if slices.Contains(r.Permissions, perm) {
			roles = append(roles, r.ID)
		}
	}
	rows, err := tx.Query(ctx, `SELECT u.id::text FROM users u WHERE u.status = 'active' AND ($2 = '' OR u.email_norm <> lower($2))
		AND EXISTS (SELECT 1 FROM role_bindings b WHERE b.role = ANY($1) AND b.scope_type = 'tenant' AND (b.expires_at IS NULL OR b.expires_at > now())
			AND (b.principal_type = 'user' AND b.principal_id = u.id
				OR b.principal_type = 'group' AND b.principal_id IN (SELECT m.group_id FROM group_members m WHERE m.user_id = u.id)))
		ORDER BY u.id LIMIT 500`, roles, without)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ids.UUID
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// sayNobody tells the people who manage roles that a held message has nobody
// who may release it, once for each message: it would otherwise end
// undelivered without a word.
func (s *Service) sayNobody(ctx context.Context, tx db.Tx, p *authn.Principal, id ids.UUID, h MailHoldReport) error {
	people, err := holders(ctx, tx, authz.RolesManage, "")
	if err != nil {
		return err
	}
	ask := MailAsk{Hold: id, Key: "mail-nobody/" + p.ID.String() + "/" + h.MessageID, ExpiresAt: h.ExpiresAt, Link: "/mail/" + ids.Format("mhd", id),
		Subject: "Held mail has nobody who may release it",
		Text: fmt.Sprintf("A message on the mail route %s is held and nobody but its sender holds %s. Give that permission to another person before %s UTC, or the message is not delivered.",
			h.Route, authz.MailRelease, h.ExpiresAt.UTC().Format("2006-01-02 15:04"))}
	for _, u := range people {
		if err := s.Messenger.AskAboutMail(ctx, tx, p.Tenant, u, ask); err != nil {
			return err
		}
	}
	return nil
}
