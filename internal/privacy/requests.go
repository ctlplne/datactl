package privacy

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Identifier is something by which a person can be found.
type Identifier struct {
	ID     string `json:"id,omitempty" readOnly:"true"`
	Kind   string `json:"kind" enum:"name,former_name,email,phone,customer_number,birth_date"`
	Value  string `json:"value" maxLength:"320" doc:"Sealed at rest; deleted after the retention of the request"`
	Origin string `json:"origin,omitempty" enum:"requester,reviewer" readOnly:"true"`
}

// profileText is what is sealed about a request besides identifiers.
type profileText struct {
	Message         string `json:"message,omitempty"`
	ExtensionReason string `json:"extension_reason,omitempty"`
	Outcome         string `json:"outcome,omitempty"`
}

// Request is what somebody asked for about their own data.
type Request struct {
	ID         string     `json:"id"`
	Name       string     `json:"name" doc:"Short name for people, such as P-3"`
	Kind       string     `json:"kind" enum:"access,correction,export,objection,restriction,deletion,appeal"`
	State      string     `json:"state" enum:"received,open,awaiting_approval,fulfilling,verifying,completed,refused,withdrawn"`
	Channel    string     `json:"channel" enum:"staff,web"`
	Appeals    string     `json:"appeals_id,omitempty"`
	ReceivedAt time.Time  `json:"received_at"`
	DueAt      *time.Time `json:"due_at,omitempty"`
	NoRule     bool       `json:"no_rule" doc:"No deadline rule is set for this kind, so there is no deadline"`
	TimeZone   string     `json:"time_zone" doc:"Zone in which the deadline is counted"`
	Overdue    bool       `json:"overdue"`
	PausedAt   *time.Time `json:"paused_at,omitempty" doc:"Waiting for the person; the deadline moves when it is resumed"`
	ExtendedAt *time.Time `json:"extended_at,omitempty"`
	ApprovedBy string     `json:"approved_by,omitempty"`
	ApprovedAt *time.Time `json:"approved_at,omitempty"`
	EndedAt    *time.Time `json:"ended_at,omitempty"`
	PurgeAfter *time.Time `json:"purge_after,omitempty"`
	PurgedAt   *time.Time `json:"purged_at,omitempty" doc:"What the requester told us has been deleted"`
	WatchUntil *time.Time `json:"watch_until,omitempty" doc:"Until then a source that shows the deleted data again reopens the request"`
	Reopened   int        `json:"reopened"`
	Records    Tally      `json:"record_counts"`

	// What follows is only in the answer about one request.
	Person          bool         `json:"person_shown" doc:"Whether your role shows who asked"`
	Identifiers     []Identifier `json:"identifiers,omitempty"`
	Message         string       `json:"message,omitempty"`
	ExtensionReason string       `json:"extension_reason,omitempty"`
	Outcome         string       `json:"outcome,omitempty"`
	Checks          []Check      `json:"checks,omitempty"`
	Sources         []Searched   `json:"sources,omitempty"`
	Events          []Event      `json:"events,omitempty"`
}

// Tally counts the records of a request.
type Tally struct {
	Undecided int `json:"undecided" doc:"May be somebody else's; a person has to decide"`
	Matched   int `json:"matched"`
	Confirmed int `json:"confirmed"`
	Rejected  int `json:"rejected"`
	Held      int `json:"held" doc:"Under a legal hold"`
}

// Event is one line of the history of a request.
type Event struct {
	At     time.Time      `json:"at"`
	By     string         `json:"by,omitempty"`
	Event  string         `json:"event"`
	Note   string         `json:"note,omitempty"`
	Detail map[string]any `json:"detail,omitempty"`
}

// seesPerson reports whether a caller may see who asked. Reading the queue,
// for example as an auditor, does not include it.
func seesPerson(p *authn.Principal) bool {
	return p.Access.Can(authz.PrivacyWork) || p.Access.Can(authz.PrivacyApprove)
}

// NewRequest is the intake of a request.
type NewRequest struct {
	Kind        string       `json:"kind" enum:"access,correction,export,objection,restriction,deletion,appeal"`
	Identifiers []Identifier `json:"identifiers" maxItems:"30" nullable:"false"`
	Message     string       `json:"message,omitempty" maxLength:"4000"`
	ReceivedAt  *time.Time   `json:"received_at,omitempty" doc:"When it arrived, if not now"`
	Appeals     string       `json:"appeals_id,omitempty" maxLength:"40" doc:"The request that an appeal is about"`
}

type row struct {
	id                                ids.UUID
	number                            int64
	kind, state, channel              string
	rule                              *snapshot
	due, paused, extended             *time.Time
	received                          time.Time
	sealed                            []byte
	submitted, approved               string
	submittedBy, approvedBy, appealed string
	ended, purged, watch              *time.Time
	reopened                          int
}

func (r *row) name() string { return fmt.Sprintf("P-%d", r.number) }

const requestColumns = `number, kind, state, channel, rule, due_at, paused_at, extended_at, received_at, sealed, submitted_digest, approved_digest,
	COALESCE(submitted_by::text,''), COALESCE(approved_by::text,''), COALESCE(appeals::text,''), ended_at, purged_at, watch_until, reopened`

func loadRow(ctx context.Context, tx db.Tx, id ids.UUID, lock bool) (*row, error) {
	r := &row{id: id}
	var rule []byte
	sql := "SELECT " + requestColumns + " FROM privacy_requests WHERE id = $1"
	if lock {
		sql += " FOR UPDATE"
	}
	err := tx.QueryRow(ctx, sql, id.String()).Scan(&r.number, &r.kind, &r.state, &r.channel, &rule, &r.due, &r.paused, &r.extended, &r.received, &r.sealed,
		&r.submitted, &r.approved, &r.submittedBy, &r.approvedBy, &r.appealed, &r.ended, &r.purged, &r.watch, &r.reopened)
	if db.IsNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(rule) > 0 {
		r.rule = &snapshot{}
		if err := json.Unmarshal(rule, r.rule); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (r *row) in(states ...string) error {
	for _, s := range states {
		if r.state == s {
			return nil
		}
	}
	return fmt.Errorf("%w: the request is %s", ErrState, r.state)
}

// working are the states in which the search and the review go on.
var working = []string{"open", "awaiting_approval", "fulfilling", "verifying"}

// Create takes in a request that staff received.
func (s *Service) Create(ctx context.Context, p *authn.Principal, in NewRequest) (*Request, error) {
	var id ids.UUID
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var err error
		id, err = s.intake(ctx, tx, p, p.Tenant, "staff", in)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

func (s *Service) intake(ctx context.Context, tx db.Tx, p *authn.Principal, tenant ids.UUID, channel string, in NewRequest) (ids.UUID, error) {
	if err := oneOf("kind", in.Kind, Kinds...); err != nil {
		return ids.Nil, err
	}
	message, err := bounded("message", in.Message, 0, 4000)
	if err != nil {
		return ids.Nil, err
	}
	now := s.now()
	received := now
	if in.ReceivedAt != nil {
		if in.ReceivedAt.After(now.Add(time.Hour)) || in.ReceivedAt.Before(now.AddDate(-1, 0, 0)) {
			return ids.Nil, invalid("received_at must lie in the past year")
		}
		received = in.ReceivedAt.UTC().Truncate(time.Microsecond)
	}
	var appeals ids.UUID
	if in.Appeals != "" {
		if appeals, err = ids.Parse("prq", in.Appeals); err != nil {
			return ids.Nil, err
		}
		if _, err := loadRow(ctx, tx, appeals, false); err != nil {
			return ids.Nil, err
		}
	}
	settings, _, err := loadSettings(ctx, tx)
	if err != nil {
		return ids.Nil, err
	}
	var rule []byte
	var due *time.Time
	snap := snapshot{Zone: settings.TimeZone, Holidays: settings.Holidays}
	err = tx.QueryRow(ctx, "SELECT amount, unit, extension_amount FROM privacy_rules WHERE kind = $1", in.Kind).Scan(&snap.Amount, &snap.Unit, &snap.Extension)
	switch {
	case db.IsNoRows(err):
	case err != nil:
		return ids.Nil, err
	default:
		d := snap.due(received)
		due = &d
		if rule, err = json.Marshal(snap); err != nil {
			return ids.Nil, err
		}
	}
	k, err := s.keysOf(ctx, tx, tenant)
	if err != nil {
		return ids.Nil, err
	}
	id := ids.New()
	sealed, err := k.seal(profileText{Message: message}, "request", id)
	if err != nil {
		return ids.Nil, err
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('privacy/' || $1))", tenant.String()); err != nil {
		return ids.Nil, err
	}
	state := "open"
	var user *string
	if channel == "web" {
		state = "received"
	} else {
		t := p.ID.String()
		user = &t
	}
	if _, err := tx.Exec(ctx, `INSERT INTO privacy_requests (tenant_id, id, number, kind, state, channel, appeals, received_at, created_by, rule, due_at, sealed)
		VALUES ($1,$2,(SELECT COALESCE(max(number),0)+1 FROM privacy_requests),$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		tenant.String(), id.String(), in.Kind, state, channel, nilText(appeals), received, user, rule, due, sealed); err != nil {
		return ids.Nil, err
	}
	origin := "reviewer"
	if channel == "web" {
		origin = "requester"
	}
	for _, ident := range in.Identifiers {
		if err := s.addIdentifier(ctx, tx, p, k, id, ident, origin); err != nil {
			return ids.Nil, err
		}
	}
	if err := s.note(ctx, tx, p, k, id, "create", "", map[string]any{"kind": in.Kind, "channel": channel, "identifiers": len(in.Identifiers)}); err != nil {
		return ids.Nil, err
	}
	if p != nil {
		return id, worked(ctx, tx, p, id)
	}
	return id, nil
}

const maxIdentifiers = 30

func (s *Service) addIdentifier(ctx context.Context, tx db.Tx, p *authn.Principal, k sealer, request ids.UUID, in Identifier, origin string) error {
	if err := oneOf("kind", in.Kind, IdentifierKinds...); err != nil {
		return err
	}
	value, err := bounded(in.Kind, in.Value, 1, 320)
	if err != nil {
		return err
	}
	norm := normalise(in.Kind, value)
	if norm == "" {
		return invalid("that is not a %s", in.Kind)
	}
	var n int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM privacy_identifiers WHERE request_id = $1", request.String()).Scan(&n); err != nil {
		return err
	}
	if n >= maxIdentifiers {
		return invalid("a request can have at most %d identifiers", maxIdentifiers)
	}
	id := ids.New()
	sealed, err := k.seal(value, "identifier", id)
	if err != nil {
		return err
	}
	var user *string
	if p != nil {
		t := p.ID.String()
		user = &t
	}
	_, err = tx.Exec(ctx, `INSERT INTO privacy_identifiers (tenant_id, id, request_id, kind, sealed, hash, origin, added_by, added_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (tenant_id, request_id, kind, hash) DO NOTHING`,
		k.tenant.String(), id.String(), request.String(), in.Kind, sealed, k.hash(hashKind(in.Kind), norm), origin, user, s.now())
	return err
}

// change runs one step on a locked request.
func (s *Service) change(ctx context.Context, p *authn.Principal, id ids.UUID, fn func(ctx context.Context, tx db.Tx, k sealer, r *row) error) error {
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		r, err := loadRow(ctx, tx, id, true)
		if err != nil {
			return err
		}
		k, err := s.keysOf(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		return fn(ctx, tx, k, r)
	})
}

// Open accepts a request that came through the public form, after a person
// looked at it.
func (s *Service) Open(ctx context.Context, p *authn.Principal, id ids.UUID) (*Request, error) {
	err := s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if err := r.in("received"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_requests SET state = 'open' WHERE id = $1", id.String()); err != nil {
			return err
		}
		if err := worked(ctx, tx, p, id); err != nil {
			return err
		}
		return s.note(ctx, tx, p, k, id, "open", "", nil)
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

// AddIdentifier adds something that a reviewer entered.
func (s *Service) AddIdentifier(ctx context.Context, p *authn.Principal, id ids.UUID, in Identifier) (*Request, error) {
	err := s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if err := r.in(append([]string{"received"}, working...)...); err != nil {
			return err
		}
		if err := s.addIdentifier(ctx, tx, p, k, id, in, "reviewer"); err != nil {
			return err
		}
		if err := worked(ctx, tx, p, id); err != nil {
			return err
		}
		return s.note(ctx, tx, p, k, id, "identifier_add", "", map[string]any{"kind": in.Kind})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

// RemoveIdentifier takes one away, for example a wrong address.
func (s *Service) RemoveIdentifier(ctx context.Context, p *authn.Principal, id, identifier ids.UUID) (*Request, error) {
	err := s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if err := r.in(append([]string{"received"}, working...)...); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "DELETE FROM privacy_identifiers WHERE id = $1 AND request_id = $2", identifier.String(), id.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if err := worked(ctx, tx, p, id); err != nil {
			return err
		}
		return s.note(ctx, tx, p, k, id, "identifier_remove", "", nil)
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

// Pause stops the clock while the person has to answer.
func (s *Service) Pause(ctx context.Context, p *authn.Principal, id ids.UUID, reason string) (*Request, error) {
	reason, err := bounded("reason", reason, 3, 1000)
	if err != nil {
		return nil, err
	}
	err = s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if r.ended != nil || r.paused != nil {
			return ErrState
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_requests SET paused_at = $1 WHERE id = $2", s.now(), id.String()); err != nil {
			return err
		}
		return s.note(ctx, tx, p, k, id, "pause", reason, nil)
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

// Resume starts the clock again and moves the deadline by the time lost.
func (s *Service) Resume(ctx context.Context, p *authn.Principal, id ids.UUID) (*Request, error) {
	err := s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if r.ended != nil || r.paused == nil {
			return ErrState
		}
		due := r.due
		if due != nil && r.rule != nil {
			d := r.rule.resume(*due, *r.paused, s.now())
			due = &d
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_requests SET paused_at = NULL, due_at = $1 WHERE id = $2", due, id.String()); err != nil {
			return err
		}
		return s.note(ctx, tx, p, k, id, "resume", "", nil)
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

// Extend moves the deadline once, with a reason, by what the rule allows.
func (s *Service) Extend(ctx context.Context, p *authn.Principal, id ids.UUID, reason string) (*Request, error) {
	reason, err := bounded("reason", reason, 3, 1000)
	if err != nil {
		return nil, err
	}
	err = s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if r.ended != nil || r.extended != nil || r.due == nil || r.rule == nil || r.rule.Extension == 0 {
			return fmt.Errorf("%w: this request cannot be extended", ErrState)
		}
		var text profileText
		if err := k.open(r.sealed, "request", id, &text); err != nil {
			return err
		}
		text.ExtensionReason = reason
		sealed, err := k.seal(text, "request", id)
		if err != nil {
			return err
		}
		due := r.rule.extend(*r.due)
		if _, err := tx.Exec(ctx, "UPDATE privacy_requests SET due_at = $1, extended_at = $2, sealed = $3 WHERE id = $4", due, s.now(), sealed, id.String()); err != nil {
			return err
		}
		return s.note(ctx, tx, p, k, id, "extend", "", nil)
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

// Finish refuses a request or records that it was withdrawn.
func (s *Service) Finish(ctx context.Context, p *authn.Principal, id ids.UUID, outcome, reason string) (*Request, error) {
	if err := oneOf("outcome", outcome, "refused", "withdrawn"); err != nil {
		return nil, err
	}
	reason, err := bounded("reason", reason, 3, 2000)
	if err != nil {
		return nil, err
	}
	// Refusing somebody is a decision with consequences for them.
	if outcome == "refused" && !p.Access.Can(authz.PrivacyApprove) {
		return nil, authn.ErrForbidden
	}
	err = s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if r.ended != nil {
			return ErrState
		}
		var text profileText
		if err := k.open(r.sealed, "request", id, &text); err != nil {
			return err
		}
		text.Outcome = reason
		sealed, err := k.seal(text, "request", id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_requests SET sealed = $1 WHERE id = $2", sealed, id.String()); err != nil {
			return err
		}
		if err := s.end(ctx, tx, id, outcome, p); err != nil {
			return err
		}
		return s.note(ctx, tx, p, k, id, outcome, "", nil)
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

// end closes a request and starts the clocks of what is kept.
func (s *Service) end(ctx context.Context, tx db.Tx, id ids.UUID, state string, p *authn.Principal) error {
	settings, _, err := loadSettings(ctx, tx)
	if err != nil {
		return err
	}
	now := s.now()
	var by *string
	if p != nil {
		t := p.ID.String()
		by = &t
	}
	var watch *time.Time
	var kind string
	if err := tx.QueryRow(ctx, "SELECT kind FROM privacy_requests WHERE id = $1", id.String()).Scan(&kind); err != nil {
		return err
	}
	if state == "completed" && kind == "deletion" && settings.WatchDays > 0 {
		w := now.AddDate(0, 0, settings.WatchDays)
		watch = &w
	}
	if _, err := tx.Exec(ctx, `UPDATE privacy_requests SET state = $1, ended_at = $2, ended_by = $3, paused_at = NULL, purge_after = $4, watch_until = $5, purged_at = NULL WHERE id = $6`,
		state, now, by, now.AddDate(0, 0, settings.KeepDays), watch, id.String()); err != nil {
		return err
	}
	if state != "completed" {
		if _, err := tx.Exec(ctx, "UPDATE privacy_tasks SET state = 'cancelled' WHERE request_id = $1 AND state IN ('open','blocked')", id.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_packages SET state = 'expired', content = NULL WHERE request_id = $1 AND state = 'ready'", id.String()); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, "UPDATE privacy_searches SET next_try_at = NULL WHERE request_id = $1", id.String())
	return err
}

// Filter narrows the queue.
type Filter struct {
	State, Kind string
	Overdue     bool
	After       ids.UUID
	Limit       int
}

func (s *Service) view(ctx context.Context, tx db.Tx, r *row) (Request, error) {
	out := Request{ID: ids.Format("prq", r.id), Name: r.name(), Kind: r.kind, State: r.state, Channel: r.channel, ReceivedAt: r.received, DueAt: r.due, NoRule: r.rule == nil,
		PausedAt: r.paused, ExtendedAt: r.extended, EndedAt: r.ended, PurgedAt: r.purged, WatchUntil: r.watch, Reopened: r.reopened, TimeZone: "UTC"}
	if r.rule != nil {
		out.TimeZone = r.rule.Zone
	}
	out.Overdue = r.due != nil && r.ended == nil && r.paused == nil && s.now().After(*r.due)
	var err error
	if out.Appeals, err = public("prq", r.appealed); err != nil {
		return out, err
	}
	if out.ApprovedBy, err = displayName(ctx, tx, r.approvedBy); err != nil {
		return out, err
	}
	if err := tx.QueryRow(ctx, "SELECT approved_at, purge_after FROM privacy_requests WHERE id = $1", r.id.String()).Scan(&out.ApprovedAt, &out.PurgeAfter); err != nil {
		return out, err
	}
	err = tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state = 'undecided'), count(*) FILTER (WHERE state = 'matched'), count(*) FILTER (WHERE state = 'confirmed'),
		count(*) FILTER (WHERE state = 'rejected'), count(*) FILTER (WHERE disposition = 'held') FROM privacy_records WHERE request_id = $1`, r.id.String()).
		Scan(&out.Records.Undecided, &out.Records.Matched, &out.Records.Confirmed, &out.Records.Rejected, &out.Records.Held)
	return out, err
}

func displayName(ctx context.Context, tx db.Tx, user string) (string, error) {
	if user == "" {
		return "", nil
	}
	var name string
	err := tx.QueryRow(ctx, "SELECT display_name FROM users WHERE id = $1", user).Scan(&name)
	if db.IsNoRows(err) {
		return "", nil
	}
	return name, err
}

// List returns requests, newest first, without saying who asked.
func (s *Service) List(ctx context.Context, p *authn.Principal, f Filter) ([]Request, error) {
	out := []Request{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text FROM privacy_requests WHERE ($1 = '' OR state = $1 OR $1 = 'unfinished' AND ended_at IS NULL) AND ($2 = '' OR kind = $2)
			AND (NOT $3 OR ended_at IS NULL AND paused_at IS NULL AND due_at < $4) AND ($5::uuid IS NULL OR id < $5) ORDER BY id DESC LIMIT $6`,
			f.State, f.Kind, f.Overdue, s.now(), nilText(f.After), f.Limit)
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
			r, err := loadRow(ctx, tx, id, false)
			if err != nil {
				return err
			}
			v, err := s.view(ctx, tx, r)
			if err != nil {
				return err
			}
			out = append(out, v)
		}
		return nil
	})
	return out, err
}

// Get returns one request. Who asked is left out for a role that only reads
// the queue.
func (s *Service) Get(ctx context.Context, p *authn.Principal, id ids.UUID) (*Request, error) {
	var out Request
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		r, err := loadRow(ctx, tx, id, false)
		if err != nil {
			return err
		}
		if out, err = s.view(ctx, tx, r); err != nil {
			return err
		}
		k, err := s.keysOf(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		out.Person = seesPerson(p)
		if out.Person {
			var text profileText
			if err := k.open(r.sealed, "request", id, &text); err != nil {
				return err
			}
			out.Message, out.ExtensionReason, out.Outcome = text.Message, text.ExtensionReason, text.Outcome
			if out.Identifiers, err = identifiers(ctx, tx, k, id); err != nil {
				return err
			}
			if err := s.record(ctx, tx, p, "privacy.request.read", "privacy_request", out.ID, map[string]any{"identifiers": len(out.Identifiers)}); err != nil {
				return err
			}
		}
		if out.Checks, err = checks(ctx, tx, id); err != nil {
			return err
		}
		if out.Sources, err = searched(ctx, tx, id); err != nil {
			return err
		}
		out.Events, err = events(ctx, tx, k, id, out.Person)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func identifiers(ctx context.Context, tx db.Tx, k sealer, request ids.UUID) ([]Identifier, error) {
	rows, err := tx.Query(ctx, "SELECT id::text, kind, sealed, origin FROM privacy_identifiers WHERE request_id = $1 ORDER BY id", request.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Identifier{}
	for rows.Next() {
		var x Identifier
		var id string
		var sealed []byte
		if err := rows.Scan(&id, &x.Kind, &sealed, &x.Origin); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		if err := k.open(sealed, "identifier", u, &x.Value); err != nil {
			return nil, err
		}
		x.ID = ids.Format("pid", u)
		out = append(out, x)
	}
	return out, rows.Err()
}

func events(ctx context.Context, tx db.Tx, k sealer, request ids.UUID, notes bool) ([]Event, error) {
	rows, err := tx.Query(ctx, `SELECT e.id::text, e.at, COALESCE((SELECT display_name FROM users u WHERE u.id = e.user_id),''), e.event, e.detail, e.note
		FROM privacy_events e WHERE e.request_id = $1 ORDER BY e.id LIMIT 1000`, request.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var x Event
		var id string
		var detail, sealed []byte
		if err := rows.Scan(&id, &x.At, &x.By, &x.Event, &detail, &sealed); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(detail, &x.Detail); err != nil {
			return nil, err
		}
		if notes && len(sealed) > 0 {
			u, err := ids.ParseUUID(id)
			if err != nil {
				return nil, err
			}
			if err := k.open(sealed, "event", u, &x.Note); err != nil {
				return nil, err
			}
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func collect(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}) ([]string, error) {
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
