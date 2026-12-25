// Package notify tells people and rooms about things that need attention and
// records, truthfully, how far each message got. The states are kept apart on
// purpose: accepted means that a transport took the message, delivered means
// that the receiver confirmed it in a way datactl can check, and read means
// that the person opened it in the console. A message that went nowhere is
// failed or expired, never silently gone.
//
// A delivery is stored with the caller's transaction and sent by a job. A crash
// between sending and recording sends the message again with the same message
// ID, so a message can repeat but cannot be lost.
package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/secretref"
)

// Errors mapped to API answers.
var (
	ErrInvalid  = errors.New("notify: invalid request")
	ErrNotFound = errors.New("notify: not found")
	ErrConflict = errors.New("notify: conflict")
	ErrRate     = errors.New("notify: too many requests")
	ErrCode     = errors.New("notify: the code is wrong or has expired")
	ErrReceipt  = errors.New("notify: the receipt is not valid")
	// ErrCredential protects stored credentials: whoever may change a channel
	// could otherwise send its password to a server of their own.
	ErrCredential = errors.New("notify: the credentials are needed again")
)

func init() {
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrConflict, http.StatusConflict, "conflict")
	api.MapError(ErrCredential, http.StatusConflict, "credential_required")
	api.MapError(ErrRate, http.StatusTooManyRequests, "rate_limited")
	api.MapError(ErrCode, http.StatusBadRequest, "code_invalid")
	api.MapError(ErrReceipt, http.StatusUnauthorized, "receipt_invalid")
}

// JobDeliver is the job kind that sends one delivery.
const JobDeliver = "notify.deliver"

// States of a delivery.
const (
	Queued    = "queued"
	Accepted  = "accepted"
	Delivered = "delivered"
	Read      = "read"
	Failed    = "failed"
	Expired   = "expired"
)

// Limits that keep every value bounded.
const (
	maxSubject = 200
	maxText    = 8000
	maxLink    = 500
	maxKey     = 200
)

// Ref names what a message is about, for example {Type: "case", ID: "cas_…"}.
type Ref struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Message is what a caller wants somebody to know.
type Message struct {
	Recipient ids.UUID // a user; zero for a shared destination
	Channel   ids.UUID // zero means the in-app inbox
	Key       string   // the same key is stored and sent once
	Subject   string   // safe text: no matched values, no credentials
	Text      string
	Link      string // console path such as /cases/cas_…
	Ref       Ref
	Severity  string // critical, high, medium, low or info
	ExpiresAt time.Time
	// Event is notify (the default), acknowledge or resolve. A PagerDuty
	// channel turns it into the matching action on the incident of Ref.
	// Other channels show it as part of the message.
	Event string
}

// Delivery is the truth about one message.
type Delivery struct {
	ID          string     `json:"id" doc:"Also the message ID that receivers see, so that they can drop duplicates"`
	Channel     string     `json:"channel_id,omitempty" doc:"Empty for the in-app inbox"`
	ChannelName string     `json:"channel_name,omitempty"`
	Kind        string     `json:"kind" enum:"inbox,smtp,webhook,slack,teams,pagerduty"`
	Recipient   string     `json:"recipient_id,omitempty"`
	Audience    string     `json:"audience" enum:"person,room" doc:"A shared channel never counts as having told a person"`
	Key         string     `json:"key"`
	Event       string     `json:"event" enum:"notify,acknowledge,resolve"`
	Purpose     string     `json:"purpose" enum:"message,verification"`
	Subject     string     `json:"subject"`
	Severity    string     `json:"severity"`
	Link        string     `json:"link,omitempty"`
	Ref         Ref        `json:"ref"`
	State       string     `json:"state" enum:"queued,accepted,delivered,read,failed,expired"`
	Confirmed   string     `json:"confirmed_by,omitempty" enum:"response,callback,inbox," doc:"How the receiver confirmed it"`
	Attempts    int        `json:"attempts"`
	MaxAttempts int        `json:"max_attempts"`
	Created     time.Time  `json:"created_at"`
	NextAttempt *time.Time `json:"next_attempt_at,omitempty"`
	LastAttempt *time.Time `json:"last_attempt_at,omitempty"`
	AcceptedAt  *time.Time `json:"accepted_at,omitempty"`
	DeliveredAt *time.Time `json:"delivered_at,omitempty"`
	ReadAt      *time.Time `json:"read_at,omitempty"`
	FailedAt    *time.Time `json:"failed_at,omitempty"`
	ExpiredAt   *time.Time `json:"expired_at,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	ErrorCode   string     `json:"error_code,omitempty" doc:"Stable code of the last problem"`
	Error       string     `json:"error,omitempty" doc:"Safe explanation of the last problem; never message content or credentials"`
	TakenBy     int        `json:"recipients_taken,omitempty" doc:"Mail recipients whose server took the message"`
	RefusedBy   int        `json:"recipients_refused,omitempty" doc:"Mail recipients whose server refused it for good"`
}

// ToPerson reports whether this delivery counts as having told a person: the
// inbox and personal channels do, shared channels do not, and only when the
// message got as far as being accepted.
func (d Delivery) ToPerson() bool {
	return d.Audience == "person" && (d.State == Accepted || d.State == Delivered || d.State == Read)
}

// Service owns notification channels, contact points and deliveries.
type Service struct {
	DB   *db.DB
	Keys *keys.Manager
	Log  *slog.Logger
	Now  func() time.Time

	// OnResult runs in the transaction that records a new state: accepted,
	// delivered, read, failed or expired. A case uses it to escalate on another
	// channel when a delivery failed.
	OnResult func(ctx context.Context, tx db.Tx, tenant ids.UUID, d Delivery) error

	// PublicURL is the address of the console. It makes links in messages
	// absolute and gives webhook receivers a callback address for receipts.
	PublicURL string
	// Observe receives every outbound connection attempt.
	Observe netx.Observer
	// Secrets is where references to secrets outside datactl may lead.
	Secrets secretref.Place
	// Resolve looks up a host name. Tests replace it; the default uses the
	// system resolver.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)

	// Retry tuning. Zero values mean the defaults.
	MaxAttempts int             // attempts before a delivery fails; 6
	Backoff     []time.Duration // waits between attempts
	AttemptTime time.Duration   // longest single attempt; 30 seconds
	Overlap     time.Duration   // how long a rotated signing secret keeps working; 24 hours
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func (s *Service) maxAttempts() int {
	if s.MaxAttempts > 0 {
		return s.MaxAttempts
	}
	return 6
}

func (s *Service) backoff(attempt int) time.Duration {
	b := s.Backoff
	if len(b) == 0 {
		b = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute, 30 * time.Minute, 2 * time.Hour}
	}
	if attempt < 1 {
		attempt = 1
	}
	return b[min(attempt, len(b))-1]
}

func (s *Service) overlap() time.Duration {
	if s.Overlap > 0 {
		return s.Overlap
	}
	return 24 * time.Hour
}

// Handlers returns the job handlers to register with the runner.
func (s *Service) Handlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{JobDeliver: s.handleDeliver}
}

var severities = []string{"critical", "high", "medium", "low", "info"}

func severityRank(s string) int {
	for i, v := range severities {
		if v == s {
			return i
		}
	}
	return len(severities)
}

// clean removes control and format characters, which could carry line breaks
// or direction tricks into headers, chat messages and consoles.
func clean(s string, keepNewlines bool) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' && keepNewlines, r == '\t' && keepNewlines:
			b.WriteRune(r)
		case r == '\r' && keepNewlines:
			// dropped: lone carriage returns confuse some transports
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == '\u2028', r == '\u2029', r == utf8.RuneError:
			b.WriteRune(' ')
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func (m *Message) normalise() error {
	m.Key = strings.TrimSpace(m.Key)
	if m.Key == "" || len(m.Key) > maxKey || clean(m.Key, false) != m.Key {
		return fmt.Errorf("%w: a message needs a key of at most %d characters without control characters", ErrInvalid, maxKey)
	}
	m.Subject = clean(m.Subject, false)
	m.Text = clean(m.Text, true)
	if m.Subject == "" || utf8.RuneCountInString(m.Subject) > maxSubject {
		return fmt.Errorf("%w: the subject needs 1 to %d characters", ErrInvalid, maxSubject)
	}
	if utf8.RuneCountInString(m.Text) > maxText {
		return fmt.Errorf("%w: the text may have at most %d characters", ErrInvalid, maxText)
	}
	if m.Link != "" && (!strings.HasPrefix(m.Link, "/") || strings.HasPrefix(m.Link, "//") || len(m.Link) > maxLink || clean(m.Link, false) != m.Link || strings.ContainsAny(m.Link, " \\<>\"")) {
		return fmt.Errorf("%w: the link must be a console path such as /cases/cas_…", ErrInvalid)
	}
	if m.Severity == "" {
		m.Severity = "info"
	}
	if severityRank(m.Severity) == len(severities) {
		return fmt.Errorf("%w: severity must be critical, high, medium, low or info", ErrInvalid)
	}
	switch m.Event {
	case "":
		m.Event = "notify"
	case "notify", "acknowledge", "resolve":
	default:
		return fmt.Errorf("%w: event must be notify, acknowledge or resolve", ErrInvalid)
	}
	if len(m.Ref.Type) > 40 || len(m.Ref.ID) > 80 || clean(m.Ref.Type, false) != m.Ref.Type || clean(m.Ref.ID, false) != m.Ref.ID {
		return fmt.Errorf("%w: the reference is too long", ErrInvalid)
	}
	return nil
}

const deliveryColumns = `d.id::text, COALESCE(d.channel_id::text,''), COALESCE(c.name,''), COALESCE(c.kind,'inbox'), COALESCE(c.scope,'personal'), COALESCE(d.recipient_id::text,''),
	d.key, d.event, d.purpose, d.subject, d.severity, d.link, d.ref_type, d.ref_id, d.state, d.confirmed_by, d.attempts, d.max_attempts, d.created_at, d.next_attempt_at, d.last_attempt_at,
	d.accepted_at, d.delivered_at, d.read_at, d.failed_at, d.expired_at, d.expires_at, d.error_code, d.error_text, d.taken_by, d.refused_by`

const deliveryFrom = ` FROM notify_deliveries d LEFT JOIN notify_channels c ON c.tenant_id = d.tenant_id AND c.id = d.channel_id `

func scanDelivery(r interface{ Scan(...any) error }) (Delivery, error) {
	var d Delivery
	var id, ch, rec, scope string
	if err := r.Scan(&id, &ch, &d.ChannelName, &d.Kind, &scope, &rec, &d.Key, &d.Event, &d.Purpose, &d.Subject, &d.Severity, &d.Link, &d.Ref.Type, &d.Ref.ID, &d.State, &d.Confirmed,
		&d.Attempts, &d.MaxAttempts, &d.Created, &d.NextAttempt, &d.LastAttempt, &d.AcceptedAt, &d.DeliveredAt, &d.ReadAt, &d.FailedAt, &d.ExpiredAt, &d.ExpiresAt,
		&d.ErrorCode, &d.Error, &d.TakenBy, &d.RefusedBy); err != nil {
		return d, err
	}
	for _, x := range []struct {
		to     *string
		prefix string
		from   string
	}{{&d.ID, "ntf", id}, {&d.Channel, "ntc", ch}, {&d.Recipient, "usr", rec}} {
		if x.from == "" {
			continue
		}
		u, err := ids.ParseUUID(x.from)
		if err != nil {
			return d, err
		}
		*x.to = ids.Format(x.prefix, u)
	}
	d.Audience = "person"
	if scope == "shared" {
		d.Audience = "room"
	}
	return d, nil
}

func (s *Service) loadDelivery(ctx context.Context, tx db.Tx, id ids.UUID) (Delivery, error) {
	d, err := scanDelivery(tx.QueryRow(ctx, "SELECT "+deliveryColumns+deliveryFrom+"WHERE d.id = $1", id.String()))
	if db.IsNoRows(err) {
		return d, ErrNotFound
	}
	return d, err
}

// Deliveries lists what became of the messages about a reference, oldest
// first. It is bounded; callers that need more page through channels.
func (s *Service) Deliveries(ctx context.Context, tx db.Tx, ref Ref) ([]Delivery, error) {
	rows, err := tx.Query(ctx, "SELECT "+deliveryColumns+deliveryFrom+"WHERE d.ref_type = $1 AND d.ref_id = $2 ORDER BY d.id LIMIT 500", ref.Type, ref.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Delivery{}
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Delivery returns one delivery.
func (s *Service) Delivery(ctx context.Context, tx db.Tx, id ids.UUID) (Delivery, error) {
	return s.loadDelivery(ctx, tx, id)
}

func (s *Service) result(ctx context.Context, tx db.Tx, tenant, id ids.UUID) error {
	if s.OnResult == nil {
		return nil
	}
	d, err := s.loadDelivery(ctx, tx, id)
	if err != nil {
		return err
	}
	if d.Purpose == "verification" {
		return nil // a code for an address is not news for a case
	}
	return s.OnResult(ctx, tx, tenant, d)
}

type newDelivery struct {
	channel, recipient, contact ids.UUID
	purpose                     string
	m                           Message
	state                       string
	code, text                  string // for an immediate failure
}

// insert stores a delivery. It returns false with the existing ID when the key
// was used before.
func (s *Service) insert(ctx context.Context, tx db.Tx, tenant ids.UUID, n newDelivery) (ids.UUID, bool, error) {
	id := ids.New()
	now := s.now()
	var ch, rec, con *string
	for _, x := range []struct {
		from ids.UUID
		to   **string
	}{{n.channel, &ch}, {n.recipient, &rec}, {n.contact, &con}} {
		if !x.from.IsNil() {
			t := x.from.String()
			*x.to = &t
		}
	}
	var exp *time.Time
	if !n.m.ExpiresAt.IsZero() {
		t := n.m.ExpiresAt.UTC()
		exp = &t
	}
	if n.state == "" {
		n.state = Queued
	}
	tag, err := tx.Exec(ctx, `INSERT INTO notify_deliveries (tenant_id, id, channel_id, recipient_id, purpose, contact_id, key, event, subject, body, link, ref_type, ref_id, severity, state,
			max_attempts, next_attempt_at, expires_at, created_at, accepted_at, delivered_at, failed_at, confirmed_by, error_code, error_text)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16, CASE WHEN $15 = 'queued' THEN $17::timestamptz END, $18,$17,
			CASE WHEN $15 IN ('delivered','accepted') THEN $17::timestamptz END, CASE WHEN $15 = 'delivered' THEN $17::timestamptz END, CASE WHEN $15 = 'failed' THEN $17::timestamptz END,
			CASE WHEN $15 = 'delivered' THEN 'inbox' ELSE '' END, $19, $20)
		ON CONFLICT DO NOTHING`,
		tenant.String(), id.String(), ch, rec, n.purpose, con, n.m.Key, n.m.Event, n.m.Subject, n.m.Text, n.m.Link, n.m.Ref.Type, n.m.Ref.ID, n.m.Severity, n.state,
		s.maxAttempts(), now, exp, n.code, n.text)
	if err != nil {
		return ids.Nil, false, fmt.Errorf("store delivery: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return id, true, nil
	}
	var existing string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM notify_deliveries WHERE COALESCE(channel_id,'00000000-0000-0000-0000-000000000000'::uuid) = COALESCE($1::uuid,'00000000-0000-0000-0000-000000000000'::uuid)
		AND COALESCE(recipient_id,'00000000-0000-0000-0000-000000000000'::uuid) = COALESCE($2::uuid,'00000000-0000-0000-0000-000000000000'::uuid) AND key = $3`, ch, rec, n.m.Key).Scan(&existing); err != nil {
		return ids.Nil, false, err
	}
	u, err := ids.ParseUUID(existing)
	return u, false, err
}

// schedule queues the job that sends a delivery. The dedupe key names the
// attempt, so that the job of one attempt can schedule the next while it runs.
func schedule(ctx context.Context, tx db.Tx, tenant, id ids.UUID, attempts int, at time.Time, severity string) error {
	prio := 100
	if severityRank(severity) <= 1 {
		prio = 50
	}
	_, _, err := jobs.Enqueue(ctx, tx, tenant, jobs.Spec{Kind: JobDeliver, Payload: map[string]string{"delivery": id.String()},
		DedupeKey: fmt.Sprintf("%s:%d", id, attempts), RunAt: at, Priority: prio, MaxAttempts: 4})
	return err
}

// Enqueue stores a message in the caller's transaction and, for an outside
// channel, schedules its delivery. The same key for the same channel and
// recipient returns the first message and sends nothing more.
//
// The inbox is its own receiver: a message there is delivered when it is
// stored, and read when the person opens it. A message to a channel that is
// disabled, or to a person without a verified address, is stored as failed so
// that nobody believes it was sent.
func (s *Service) Enqueue(ctx context.Context, tx db.Tx, tenant ids.UUID, m Message) (ids.UUID, error) {
	if err := m.normalise(); err != nil {
		return ids.Nil, err
	}
	n := newDelivery{channel: m.Channel, recipient: m.Recipient, purpose: "message", m: m, state: Queued}
	if m.Channel.IsNil() {
		if m.Recipient.IsNil() {
			return ids.Nil, fmt.Errorf("%w: an inbox message needs a recipient", ErrInvalid)
		}
		n.state = Delivered
		id, created, err := s.insert(ctx, tx, tenant, n)
		if err != nil || !created {
			return id, err
		}
		return id, s.result(ctx, tx, tenant, id)
	}
	ch, err := s.loadChannel(ctx, tx, m.Channel)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ids.Nil, fmt.Errorf("%w: the channel does not exist", ErrInvalid)
		}
		return ids.Nil, err
	}
	if ch.Scope == "personal" && m.Recipient.IsNil() {
		return ids.Nil, fmt.Errorf("%w: a personal channel needs a recipient", ErrInvalid)
	}
	switch {
	case !ch.Enabled:
		n.state, n.code, n.text = Failed, "channel_disabled", "the channel is disabled"
	case ch.Scope == "personal":
		var have int
		var active bool
		if err := tx.QueryRow(ctx, `SELECT count(*), EXISTS (SELECT 1 FROM users WHERE id = $1 AND status = 'active') FROM notify_contacts WHERE user_id = $1 AND channel_id = $2 AND verified_at IS NOT NULL`,
			m.Recipient.String(), m.Channel.String()).Scan(&have, &active); err != nil {
			return ids.Nil, err
		}
		switch {
		case !active:
			n.state, n.code, n.text = Failed, "recipient_inactive", "the person may not sign in any more"
		case have == 0:
			n.state, n.code, n.text = Failed, "no_verified_contact", "the person has no verified address on this channel"
		}
	}
	id, created, err := s.insert(ctx, tx, tenant, n)
	if err != nil || !created {
		return id, err
	}
	if n.state == Queued {
		if err := schedule(ctx, tx, tenant, id, 0, s.now(), m.Severity); err != nil {
			return ids.Nil, err
		}
		return id, nil
	}
	return id, s.result(ctx, tx, tenant, id)
}
