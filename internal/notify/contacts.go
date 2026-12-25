package notify

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
)

// Limits of address verification.
const (
	codeLife       = 15 * time.Minute
	codeGap        = 30 * time.Second
	codesPerHour   = 5
	codeTries      = 5
	maxContacts    = 10
	codeDigits     = 6
	contactDomain  = "notify-code"
	verifySubject  = "Your datactl verification code"
	verifyTemplate = "Your verification code is {{code}}. It works for 15 minutes. If you did not ask for it, ignore this message."
)

// Contact is an address of a person on a personal channel.
type Contact struct {
	ID           string     `json:"id"`
	Channel      string     `json:"channel_id"`
	ChannelName  string     `json:"channel_name"`
	Address      string     `json:"address"`
	Verified     bool       `json:"verified" doc:"Only a verified address receives messages. An unverified one receives its code and nothing else"`
	VerifiedAt   *time.Time `json:"verified_at,omitempty"`
	CodeExpires  *time.Time `json:"code_expires_at,omitempty" doc:"A code was sent and works until then"`
	CodeSentAt   *time.Time `json:"code_sent_at,omitempty"`
	TriesLeft    int        `json:"tries_left,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	NextCodeFrom *time.Time `json:"next_code_from,omitempty" doc:"The earliest time a new code can be asked for"`
}

const contactColumns = `k.id::text, k.channel_id::text, c.name, k.address, k.verified_at, CASE WHEN k.verified_at IS NULL THEN k.code_expires_at END, k.last_code_at, k.code_attempts, k.created_at`

// PersonGone stops messages to somebody who may not sign in any more. What waits
// to be sent to their own addresses is not sent, because it tells about cases
// and data. The addresses go when the person left.
func (s *Service) PersonGone(ctx context.Context, tx db.Tx, _, user ids.UUID, departed bool) (map[string]any, error) {
	detail := map[string]any{}
	tag, err := tx.Exec(ctx, `UPDATE notify_deliveries d SET state = 'expired', expired_at = $2, next_attempt_at = NULL, pending = NULL, error_code = 'recipient_inactive', error_text = 'the person may not sign in any more'
		FROM notify_channels c WHERE c.id = d.channel_id AND c.scope = 'personal' AND d.recipient_id = $1 AND d.state = 'queued'`, user.String(), s.now())
	if err != nil {
		return nil, err
	}
	if n := tag.RowsAffected(); n > 0 {
		detail["messages_stopped"] = n
	}
	if !departed {
		return detail, nil
	}
	if tag, err = tx.Exec(ctx, "DELETE FROM notify_contacts WHERE user_id = $1", user.String()); err != nil {
		return nil, err
	}
	if n := tag.RowsAffected(); n > 0 {
		detail["addresses_deleted"] = n
	}
	return detail, nil
}

func (s *Service) scanContact(r interface{ Scan(...any) error }) (Contact, error) {
	var c Contact
	var id, ch string
	var tries int
	if err := r.Scan(&id, &ch, &c.ChannelName, &c.Address, &c.VerifiedAt, &c.CodeExpires, &c.CodeSentAt, &tries, &c.CreatedAt); err != nil {
		return c, err
	}
	u, err := ids.ParseUUID(id)
	if err != nil {
		return c, err
	}
	cu, err := ids.ParseUUID(ch)
	if err != nil {
		return c, err
	}
	c.ID, c.Channel, c.Verified = ids.Format("nct", u), ids.Format("ntc", cu), c.VerifiedAt != nil
	if c.CodeExpires != nil && c.CodeExpires.After(s.now()) {
		c.TriesLeft = max(codeTries-tries, 0)
	} else {
		c.CodeExpires = nil
	}
	if c.CodeSentAt != nil {
		t := c.CodeSentAt.Add(codeGap)
		c.NextCodeFrom = &t
	}
	return c, nil
}

// PersonalChannel is what a person can add an address to.
type PersonalChannel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// PersonalChannels lists the enabled channels that take addresses of people.
func (s *Service) PersonalChannels(ctx context.Context, p *authn.Principal) ([]PersonalChannel, error) {
	out := []PersonalChannel{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id::text, name, kind FROM notify_channels WHERE scope = 'personal' AND enabled AND deleted_at IS NULL ORDER BY lower(name) LIMIT 100")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c PersonalChannel
			var id string
			if err := rows.Scan(&id, &c.Name, &c.Kind); err != nil {
				return err
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			c.ID = ids.Format("ntc", u)
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// Contacts lists the addresses of the signed-in person.
func (s *Service) Contacts(ctx context.Context, p *authn.Principal) ([]Contact, error) {
	out := []Contact{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+contactColumns+" FROM notify_contacts k JOIN notify_channels c ON c.tenant_id = k.tenant_id AND c.id = k.channel_id WHERE k.user_id = $1 ORDER BY k.created_at, k.id LIMIT 50", p.ID.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := s.scanContact(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// Reachable is a personal channel on which a person can be told something.
type Reachable struct {
	ID   ids.UUID
	Name string
	Kind string
}

// Reach lists the channels on which a person has a confirmed address.
func (s *Service) Reach(ctx context.Context, tx db.Tx, user ids.UUID) ([]Reachable, error) {
	rows, err := tx.Query(ctx, `SELECT c.id::text, c.name, c.kind FROM notify_channels c WHERE c.scope = 'personal' AND c.enabled AND c.deleted_at IS NULL
		AND EXISTS (SELECT 1 FROM notify_contacts k WHERE k.channel_id = c.id AND k.user_id = $1 AND k.verified_at IS NOT NULL) ORDER BY lower(c.name), c.id LIMIT 20`, user.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Reachable
	for rows.Next() {
		var r Reachable
		var id string
		if err := rows.Scan(&id, &r.Name, &r.Kind); err != nil {
			return nil, err
		}
		if r.ID, err = ids.ParseUUID(id); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Room returns the name of an enabled shared channel.
func (s *Service) Room(ctx context.Context, tx db.Tx, channel ids.UUID) (string, error) {
	c, err := s.loadChannel(ctx, tx, channel)
	if err != nil {
		return "", err
	}
	if c.Scope != "shared" || !c.Enabled {
		return "", fmt.Errorf("%w: choose an enabled shared channel", ErrInvalid)
	}
	return c.Name, nil
}

// newCode makes a random numeric code.
func newCode() string {
	var out strings.Builder
	var b [1]byte
	for out.Len() < codeDigits {
		if _, err := rand.Read(b[:]); err != nil {
			panic("notify: system random source failed: " + err.Error())
		}
		if b[0] < 250 { // no modulo bias
			out.WriteByte('0' + b[0]%10)
		}
	}
	return out.String()
}

func codeAAD(tenant, contact ids.UUID) string {
	return "notify-code/" + tenant.String() + "/" + contact.String()
}

func (s *Service) openCode(ctx context.Context, tx db.Tx, tenant, contact ids.UUID, sealed []byte) (string, error) {
	k, err := s.Keys.Data(ctx, tx, tenant, keys.Secrets)
	if err != nil {
		return "", err
	}
	b, err := k.Open(sealed, codeAAD(tenant, contact))
	if err != nil {
		return "", fmt.Errorf("the verification code cannot be opened")
	}
	return string(b), nil
}

// wipeCode removes the sealed code once the message that carries it is done.
func (s *Service) wipeCode(ctx context.Context, tx db.Tx, w *work) error {
	if w == nil || w.contact.IsNil() {
		return nil
	}
	_, err := tx.Exec(ctx, "UPDATE notify_contacts SET code_sealed = NULL WHERE id = $1", w.contact.String())
	return err
}

// issueCode makes a new code for a contact, stores its hash and a sealed copy
// for the one message that carries it, and queues that message.
func (s *Service) issueCode(ctx context.Context, tx db.Tx, tenant, user, channel, contact ids.UUID) error {
	now := s.now()
	var last, hour *time.Time
	var inHour int
	if err := tx.QueryRow(ctx, "SELECT last_code_at, hour_started_at, codes_in_hour FROM notify_contacts WHERE id = $1 FOR UPDATE", contact.String()).Scan(&last, &hour, &inHour); err != nil {
		return err
	}
	if last != nil && now.Sub(*last) < codeGap {
		return fmt.Errorf("%w: wait %d seconds before asking for another code", ErrRate, int(codeGap.Seconds()))
	}
	if hour == nil || now.Sub(*hour) >= time.Hour {
		hour, inHour = &now, 0
	}
	if inHour >= codesPerHour {
		return fmt.Errorf("%w: at most %d codes an hour; try again later", ErrRate, codesPerHour)
	}
	k, err := s.Keys.Data(ctx, tx, tenant, keys.Lookup)
	if err != nil {
		return err
	}
	sk, err := s.Keys.Data(ctx, tx, tenant, keys.Secrets)
	if err != nil {
		return err
	}
	code := newCode()
	sealed, err := sk.Seal([]byte(code), codeAAD(tenant, contact))
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE notify_contacts SET code_hash = $2, code_sealed = $3, code_expires_at = $4, code_attempts = 0, last_code_at = $5, codes_in_hour = $6, hour_started_at = $7 WHERE id = $1`,
		contact.String(), k.Lookup(contactDomain, contact.String()+":"+code), sealed, now.Add(codeLife), now, inHour+1, *hour); err != nil {
		return err
	}
	m := Message{Key: "verify:" + contact.String() + ":" + ids.New().String(), Subject: verifySubject, Text: verifyTemplate, Severity: "info", Event: "notify", ExpiresAt: now.Add(codeLife)}
	id, _, err := s.insert(ctx, tx, tenant, newDelivery{channel: channel, recipient: user, contact: contact, purpose: "verification", m: m})
	if err != nil {
		return err
	}
	return schedule(ctx, tx, tenant, id, 0, now, "info")
}

// AddContact adds an address to a personal channel and sends a code to it.
func (s *Service) AddContact(ctx context.Context, p *authn.Principal, channel ids.UUID, address string) (*Contact, error) {
	var out Contact
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		ch, err := s.loadChannel(ctx, tx, channel)
		if err != nil || ch.Scope != "personal" || !ch.Enabled {
			return fmt.Errorf("%w: choose an enabled personal channel", ErrInvalid)
		}
		check := validAddress
		if ch.Kind != KindSMTP {
			check = validHandle
		}
		addr, err := check(address)
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM notify_contacts WHERE user_id = $1", p.ID.String()).Scan(&n); err != nil {
			return err
		}
		if n >= maxContacts {
			return fmt.Errorf("%w: at most %d addresses; remove one first", ErrConflict, maxContacts)
		}
		id := ids.New()
		if _, err := tx.Exec(ctx, "INSERT INTO notify_contacts (tenant_id, id, user_id, channel_id, address) VALUES ($1,$2,$3,$4,$5)", p.Tenant.String(), id.String(), p.ID.String(), channel.String(), addr); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: you already added this address; ask for a new code instead", ErrConflict)
			}
			return err
		}
		if err := s.issueCode(ctx, tx, p.Tenant, p.ID, channel, id); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "notify.contact.add", Outcome: audit.Success, Target: audit.Target{Type: "notify_contact", ID: ids.Format("nct", id)},
			Detail: map[string]any{"channel": ids.Format("ntc", channel)}}); err != nil {
			return err
		}
		out, err = s.scanContact(tx.QueryRow(ctx, "SELECT "+contactColumns+" FROM notify_contacts k JOIN notify_channels c ON c.tenant_id = k.tenant_id AND c.id = k.channel_id WHERE k.id = $1", id.String()))
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Service) ownContact(ctx context.Context, tx db.Tx, p *authn.Principal, id ids.UUID) (channel ids.UUID, verified bool, err error) {
	var ch string
	err = tx.QueryRow(ctx, "SELECT channel_id::text, verified_at IS NOT NULL FROM notify_contacts WHERE id = $1 AND user_id = $2 FOR UPDATE", id.String(), p.ID.String()).Scan(&ch, &verified)
	if db.IsNoRows(err) {
		return ids.Nil, false, ErrNotFound
	}
	if err != nil {
		return ids.Nil, false, err
	}
	channel, err = ids.ParseUUID(ch)
	return channel, verified, err
}

// ResendCode sends a new code to an address that is not verified yet.
func (s *Service) ResendCode(ctx context.Context, p *authn.Principal, id ids.UUID) (*Contact, error) {
	var out Contact
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		ch, verified, err := s.ownContact(ctx, tx, p, id)
		if err != nil {
			return err
		}
		if verified {
			return fmt.Errorf("%w: this address is verified already", ErrConflict)
		}
		if err := s.issueCode(ctx, tx, p.Tenant, p.ID, ch, id); err != nil {
			return err
		}
		out, err = s.scanContact(tx.QueryRow(ctx, "SELECT "+contactColumns+" FROM notify_contacts k JOIN notify_channels c ON c.tenant_id = k.tenant_id AND c.id = k.channel_id WHERE k.id = $1", id.String()))
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyContact checks the code that arrived at the address. Five wrong tries
// end the code.
func (s *Service) VerifyContact(ctx context.Context, p *authn.Principal, id ids.UUID, code string) (*Contact, error) {
	var out Contact
	wrong := false
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, _, err := s.ownContact(ctx, tx, p, id); err != nil {
			return err
		}
		var hash []byte
		var expires, verified *time.Time
		var tries int
		if err := tx.QueryRow(ctx, "SELECT code_hash, code_expires_at, verified_at, code_attempts FROM notify_contacts WHERE id = $1", id.String()).Scan(&hash, &expires, &verified, &tries); err != nil {
			return err
		}
		if verified == nil {
			if hash == nil || expires == nil || !expires.After(s.now()) || tries >= codeTries {
				wrong = true
				return nil
			}
			k, err := s.Keys.Data(ctx, tx, p.Tenant, keys.Lookup)
			if err != nil {
				return err
			}
			if !crypto.EqualHash(hash, k.Lookup(contactDomain, id.String()+":"+strings.TrimSpace(code))) {
				wrong = true
				_, err := tx.Exec(ctx, "UPDATE notify_contacts SET code_attempts = code_attempts + 1 WHERE id = $1", id.String())
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE notify_contacts SET verified_at = $2, code_hash = NULL, code_sealed = NULL, code_expires_at = NULL, code_attempts = 0 WHERE id = $1", id.String(), s.now()); err != nil {
				return err
			}
			if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "notify.contact.verify", Outcome: audit.Success, Target: audit.Target{Type: "notify_contact", ID: ids.Format("nct", id)}}); err != nil {
				return err
			}
		}
		var err error
		out, err = s.scanContact(tx.QueryRow(ctx, "SELECT "+contactColumns+" FROM notify_contacts k JOIN notify_channels c ON c.tenant_id = k.tenant_id AND c.id = k.channel_id WHERE k.id = $1", id.String()))
		return err
	})
	if err != nil {
		return nil, err
	}
	if wrong {
		return nil, ErrCode
	}
	return &out, nil
}

// DeleteContact removes an address of the signed-in person.
func (s *Service) DeleteContact(ctx context.Context, p *authn.Principal, id ids.UUID) error {
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, _, err := s.ownContact(ctx, tx, p, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM notify_contacts WHERE id = $1", id.String()); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "notify.contact.remove", Outcome: audit.Success, Target: audit.Target{Type: "notify_contact", ID: ids.Format("nct", id)}})
	})
}

// Uncovered is a person whom only the inbox can reach.
type Uncovered struct {
	User       string `json:"user_id"`
	Name       string `json:"name"`
	Email      string `json:"email"`
	Unverified int    `json:"unverified_addresses" doc:"Addresses that were added but never confirmed"`
}

// Uncovered lists active people without a verified address on any personal
// channel. Messages to them reach the inbox only.
func (s *Service) Uncovered(ctx context.Context, tx db.Tx) ([]Uncovered, error) {
	rows, err := tx.Query(ctx, `SELECT u.id::text, u.display_name, u.email, (SELECT count(*) FROM notify_contacts k WHERE k.user_id = u.id)
		FROM users u WHERE u.status = 'active' AND NOT EXISTS (SELECT 1 FROM notify_contacts k JOIN notify_channels c ON c.tenant_id = k.tenant_id AND c.id = k.channel_id
			WHERE k.user_id = u.id AND k.verified_at IS NOT NULL AND c.deleted_at IS NULL AND c.enabled) ORDER BY lower(u.display_name), u.id LIMIT 1000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Uncovered{}
	for rows.Next() {
		var u Uncovered
		var id string
		if err := rows.Scan(&id, &u.Name, &u.Email, &u.Unverified); err != nil {
			return nil, err
		}
		x, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		u.User = ids.Format("usr", x)
		out = append(out, u)
	}
	return out, rows.Err()
}
