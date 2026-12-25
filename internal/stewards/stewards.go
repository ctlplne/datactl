// Package stewards records who answers for data, agents and destinations.
// Somebody is asked, and only that person can accept. An acceptance ends when
// it is not confirmed in time, when the person leaves or gives it back, and
// what is left without an owner is listed instead of forgotten.
package stewards

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
)

// Errors mapped to API answers.
var (
	ErrInvalid   = errors.New("stewards: invalid request")
	ErrNotFound  = errors.New("stewards: not found or outside your scope")
	ErrState     = errors.New("stewards: not possible in this state")
	ErrForbidden = errors.New("stewards: you may not assign this responsibility")
	ErrPersonal  = errors.New("stewards: only the person who was asked can answer, signed in and not through a token")
)

func init() {
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrState, http.StatusConflict, "wrong_state")
	api.MapError(ErrForbidden, http.StatusForbidden, "forbidden")
	api.MapError(ErrPersonal, http.StatusForbidden, "personal_answer")
}

// Roles that somebody can take on.
var Roles = []string{"owner", "deputy", "custodian", "responder"}

const (
	answerIn    = 7 * 24 * time.Hour
	attestEvery = 180 * 24 * time.Hour
	remindAhead = 14 * 24 * time.Hour
)

// Note is something a person should hear about.
type Note struct {
	User     ids.UUID
	Key      string // the same key is sent once
	Subject  string
	Text     string
	Link     string
	Severity string
	RefType  string
	RefID    ids.UUID
}

// Service manages responsibilities.
type Service struct {
	DB  *db.DB
	Now func() time.Time
	// Notify passes a note on inside the transaction that caused it.
	Notify func(ctx context.Context, tx db.Tx, tenant ids.UUID, n Note) error
	// Changed hears about every change of who owns something in a source.
	Changed func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error
	// ChangedAI hears about a change of who owns an AI system.
	ChangedAI func(ctx context.Context, tx db.Tx, tenant ids.UUID) error
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func (s *Service) notify(ctx context.Context, tx db.Tx, tenant ids.UUID, n Note) error {
	if s.Notify == nil {
		return nil
	}
	return s.Notify(ctx, tx, tenant, n)
}

// Target is what somebody answers for.
type Target struct {
	Type string   `json:"type" enum:"source,object,agent,destination,ai"`
	ID   string   `json:"id" maxLength:"40"`
	Name string   `json:"name,omitempty"`
	id   ids.UUID // parsed ID
	// source is where an object lives, or the source itself.
	source ids.UUID
	site   ids.UUID
}

var prefixes = map[string]string{"source": "src", "object": "obj", "agent": "svc", "destination": "dst", "ai": "ais"}

func (t *Target) link() string {
	switch t.Type {
	case "source":
		return "/sources/" + t.ID
	case "object":
		return "/objects/" + t.ID
	case "agent":
		return "/agents/" + t.ID
	}
	if t.Type == "ai" {
		return "/ai/" + t.ID
	}
	return "/destinations/" + t.ID
}

func resolve(ctx context.Context, tx db.Tx, typ, id string) (*Target, error) {
	prefix, ok := prefixes[typ]
	if !ok {
		return nil, fmt.Errorf("%w: unknown kind of target", ErrInvalid)
	}
	u, err := ids.Parse(prefix, id)
	if err != nil {
		return nil, err
	}
	return find(ctx, tx, typ, u)
}

func find(ctx context.Context, tx db.Tx, typ string, u ids.UUID) (*Target, error) {
	t := &Target{Type: typ, ID: ids.Format(prefixes[typ], u), id: u}
	var source, site string
	var err error
	switch typ {
	case "source":
		err = tx.QueryRow(ctx, "SELECT name, id::text, COALESCE(site_id::text, '') FROM sources WHERE id = $1 AND status <> 'retired'", u.String()).Scan(&t.Name, &source, &site)
	case "object":
		err = tx.QueryRow(ctx, "SELECT s.name || ': ' || o.path, s.id::text, COALESCE(s.site_id::text, '') FROM objects o JOIN sources s ON s.id = o.source_id WHERE o.id = $1 AND o.removed_at IS NULL", u.String()).Scan(&t.Name, &source, &site)
	case "agent":
		err = tx.QueryRow(ctx, "SELECT name FROM service_identities WHERE id = $1 AND status <> 'revoked'", u.String()).Scan(&t.Name)
	case "ai":
		err = tx.QueryRow(ctx, "SELECT name FROM ai_assets WHERE id = $1 AND merged_into IS NULL AND status <> 'retired'", u.String()).Scan(&t.Name)
	case "destination":
		err = tx.QueryRow(ctx, "SELECT name FROM destinations WHERE id = $1 AND retired_at IS NULL", u.String()).Scan(&t.Name)
	}
	if db.IsNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	for _, x := range []struct {
		to   *ids.UUID
		from string
	}{{&t.source, source}, {&t.site, site}} {
		if x.from != "" {
			if *x.to, err = ids.ParseUUID(x.from); err != nil {
				return nil, err
			}
		}
	}
	return t, nil
}

func (t *Target) allows(p *authn.Principal, perm authz.Permission) bool {
	if t.source.IsNil() {
		return p.Access.Can(perm)
	}
	return p.Access.CanOn(perm, t.source, t.site)
}

// Stewardship is one responsibility of one person.
type Stewardship struct {
	ID         string     `json:"id"`
	Target     Target     `json:"target"`
	Role       string     `json:"role" enum:"owner,deputy,custodian,responder"`
	User       string     `json:"user_id"`
	UserName   string     `json:"user_name"`
	Status     string     `json:"status" enum:"proposed,accepted,declined,ended"`
	Evidence   string     `json:"evidence,omitempty" doc:"Why this person was asked"`
	ProposedBy string     `json:"proposed_by,omitempty"`
	ProposedAt time.Time  `json:"proposed_at"`
	RespondBy  *time.Time `json:"respond_by,omitempty"`
	AnsweredAt *time.Time `json:"answered_at,omitempty"`
	ConfirmBy  *time.Time `json:"confirm_by,omitempty" doc:"The person has to confirm the responsibility again until then"`
	Overdue    bool       `json:"overdue" doc:"An answer or a confirmation is late"`
	EndedAt    *time.Time `json:"ended_at,omitempty"`
	EndReason  string     `json:"end_reason,omitempty" enum:"resigned,replaced,withdrawn,departed,"`
	Note       string     `json:"note,omitempty"`
	CanAct     bool       `json:"can_act" doc:"The person's roles let them see the target. Accepting gives nobody new rights."`
}

const columns = `w.id::text, w.target_type, w.target_id::text, w.role, w.user_id::text, u.display_name, w.status, w.evidence, COALESCE((SELECT x.display_name FROM users x WHERE x.id = w.proposed_by), ''),
	w.proposed_at, w.respond_by, w.responded_at, w.attest_by, w.ended_at, w.end_reason, w.note`

func (s *Service) scan(ctx context.Context, tx db.Tx, sql string, args ...any) ([]Stewardship, error) {
	rows, err := tx.Query(ctx, "SELECT "+columns+" FROM stewardships w JOIN users u ON u.id = w.user_id "+sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Stewardship{}
	for rows.Next() {
		var w Stewardship
		var id, target, user string
		if err := rows.Scan(&id, &w.Target.Type, &target, &w.Role, &user, &w.UserName, &w.Status, &w.Evidence, &w.ProposedBy, &w.ProposedAt, &w.RespondBy, &w.AnsweredAt, &w.ConfirmBy, &w.EndedAt, &w.EndReason, &w.Note); err != nil {
			return nil, err
		}
		for _, x := range []struct {
			to           *string
			prefix, from string
		}{{&w.ID, "stw", id}, {&w.Target.ID, prefixes[w.Target.Type], target}, {&w.User, "usr", user}} {
			u, err := ids.ParseUUID(x.from)
			if err != nil {
				return nil, err
			}
			*x.to = ids.Format(x.prefix, u)
			if x.to == &w.Target.ID {
				w.Target.id = u
			}
		}
		switch w.Status {
		case "proposed":
			w.Overdue = w.RespondBy != nil && w.RespondBy.Before(s.now())
		case "accepted":
			w.Overdue = w.ConfirmBy != nil && w.ConfirmBy.Before(s.now())
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// fill adds names and says whether each person can see their target.
func (s *Service) fill(ctx context.Context, tx db.Tx, list []Stewardship) error {
	access := map[string]*authz.Access{}
	for i := range list {
		w := &list[i]
		t, err := find(ctx, tx, w.Target.Type, w.Target.id)
		if errors.Is(err, ErrNotFound) {
			w.Target.Name = "no longer there"
			continue
		}
		if err != nil {
			return err
		}
		w.Target = *t
		a, ok := access[w.User]
		if !ok {
			u, err := ids.Parse("usr", w.User)
			if err != nil {
				return err
			}
			if a, err = authn.AccessOf(ctx, tx, u, s.now()); err != nil && !errors.Is(err, authn.ErrUnauthorized) {
				return err
			}
			access[w.User] = a
		}
		w.CanAct = a != nil && t.allows(&authn.Principal{Access: a}, authz.InventoryRead)
	}
	return nil
}

func (s *Service) one(ctx context.Context, tx db.Tx, id ids.UUID) (*Stewardship, error) {
	list, err := s.scan(ctx, tx, "WHERE w.id = $1", id.String())
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, ErrNotFound
	}
	return &list[0], s.fill(ctx, tx, list)
}

// Proposal asks a person to take something on.
type Proposal struct {
	Type     string `json:"target_type" enum:"source,object,agent,destination,ai"`
	Target   string `json:"target_id" maxLength:"40"`
	Role     string `json:"role" enum:"owner,deputy,custodian,responder"`
	User     string `json:"user_id" maxLength:"40"`
	Evidence string `json:"evidence" maxLength:"1000" doc:"Why this person; they read it"`
	Days     int    `json:"answer_in_days" minimum:"0" maximum:"90" doc:"0 means 7"`
}

// Propose asks somebody. Whoever holds the role now keeps it until the new
// person accepts.
func (s *Service) Propose(ctx context.Context, p *authn.Principal, in Proposal) (*Stewardship, error) {
	user, err := ids.Parse("usr", in.User)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(Roles, in.Role) {
		return nil, fmt.Errorf("%w: unknown role", ErrInvalid)
	}
	var out *Stewardship
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		t, err := resolve(ctx, tx, in.Type, in.Target)
		if err != nil {
			return err
		}
		if !t.allows(p, authz.OwnershipManage) {
			// An owner arranges their own help. Only a manager names an owner.
			owner := false
			if in.Role != "owner" {
				r, err := s.Route(ctx, tx, t.Type, t.id)
				if err != nil {
					return err
				}
				owner = r.Owner != nil && r.Owner.id == p.ID
			}
			switch {
			case owner:
			case !t.allows(p, authz.InventoryRead):
				return ErrNotFound
			default:
				return ErrForbidden
			}
		}
		var status string
		if err := tx.QueryRow(ctx, "SELECT status FROM users WHERE id = $1", user.String()).Scan(&status); err != nil {
			if db.IsNoRows(err) {
				return fmt.Errorf("%w: this person is not known", ErrInvalid)
			}
			return err
		}
		if status != "active" && status != "invited" {
			return fmt.Errorf("%w: this account is %s", ErrInvalid, status)
		}
		now := s.now()
		var same bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM stewardships WHERE target_type = $1 AND target_id = $2 AND role = $3 AND user_id = $4 AND status = 'accepted')", t.Type, t.id.String(), in.Role, user.String()).Scan(&same); err != nil {
			return err
		}
		if same {
			return fmt.Errorf("%w: this person has accepted it already", ErrState)
		}
		if _, err := tx.Exec(ctx, "UPDATE stewardships SET status = 'ended', ended_at = $1, ended_by = $2, end_reason = 'withdrawn' WHERE target_type = $3 AND target_id = $4 AND role = $5 AND status = 'proposed'",
			now, p.ID.String(), t.Type, t.id.String(), in.Role); err != nil {
			return err
		}
		id, due := ids.New(), now.Add(answerIn)
		if in.Days > 0 {
			due = now.AddDate(0, 0, in.Days)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO stewardships (tenant_id, id, target_type, target_id, role, user_id, evidence, proposed_by, proposed_at, respond_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
			p.Tenant.String(), id.String(), t.Type, t.id.String(), in.Role, user.String(), strings.TrimSpace(in.Evidence), p.ID.String(), now, due); err != nil {
			return err
		}
		if err := s.notify(ctx, tx, p.Tenant, Note{User: user, Key: "stw/" + id.String() + "/asked", Subject: "Please answer: " + in.Role + " of " + t.Name,
			Text: p.Name + " asks you to be the " + in.Role + " of " + t.Name + ". " + duty[in.Role] + " Accept or decline by " + due.Format("2 January 2006") + ".",
			Link: "/ownership?mine=true", Severity: "low", RefType: "stewardship", RefID: id}); err != nil {
			return err
		}
		if out, err = s.one(ctx, tx, id); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "ownership.propose", Outcome: audit.Success, Target: audit.Target{Type: t.Type, ID: t.ID}, Detail: map[string]any{"role": in.Role, "user": in.User}})
	})
	return out, err
}

var duty = map[string]string{
	"owner":     "The owner decides who may use this data and answers for it.",
	"deputy":    "The deputy acts when the owner is away or does not answer in time.",
	"custodian": "The custodian runs the system and carries out what the owner decides.",
	"responder": "The responder is called first when something is wrong.",
}

// personal finds a responsibility of the caller.
func (s *Service) personal(ctx context.Context, tx db.Tx, p *authn.Principal, id ids.UUID) (*Stewardship, error) {
	if _, err := tx.Exec(ctx, "SELECT 1 FROM stewardships WHERE id = $1 FOR UPDATE", id.String()); err != nil {
		return nil, err
	}
	w, err := s.one(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if p.Kind != "user" || w.User != ids.Format("usr", p.ID) || !p.Token.IsNil() {
		if w.Target.allows(p, authz.InventoryRead) || w.User == ids.Format("usr", p.ID) {
			return nil, ErrPersonal
		}
		return nil, ErrNotFound
	}
	return w, nil
}

// Respond is the personal answer of the person who was asked.
func (s *Service) Respond(ctx context.Context, p *authn.Principal, id ids.UUID, accept bool, note string) (*Stewardship, error) {
	var out *Stewardship
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		w, err := s.personal(ctx, tx, p, id)
		if err != nil {
			return err
		}
		if w.Status != "proposed" {
			return fmt.Errorf("%w: it is %s", ErrState, w.Status)
		}
		now, action := s.now(), "ownership.decline"
		if accept {
			action = "ownership.accept"
			if _, err := tx.Exec(ctx, "UPDATE stewardships SET status = 'ended', ended_at = $1, ended_by = $2, end_reason = 'replaced' WHERE target_type = $3 AND target_id = $4 AND role = $5 AND status = 'accepted'",
				now, p.ID.String(), w.Target.Type, w.Target.id.String(), w.Role); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE stewardships SET status = 'accepted', responded_at = $1, attested_at = $1, attest_by = $2, note = $3 WHERE id = $4", now, now.Add(attestEvery), strings.TrimSpace(note), id.String()); err != nil {
				return err
			}
			if err := s.spread(ctx, tx, p.Tenant, w); err != nil {
				return err
			}
		} else {
			if strings.TrimSpace(note) == "" {
				return fmt.Errorf("%w: say why, so that somebody better can be found", ErrInvalid)
			}
			if _, err := tx.Exec(ctx, "UPDATE stewardships SET status = 'declined', responded_at = $1, note = $2 WHERE id = $3", now, strings.TrimSpace(note), id.String()); err != nil {
				return err
			}
		}
		if err := s.answered(ctx, tx, p, id, w, accept, note); err != nil {
			return err
		}
		if out, err = s.one(ctx, tx, id); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: action, Outcome: audit.Success, Target: audit.Target{Type: w.Target.Type, ID: w.Target.ID}, Detail: map[string]any{"role": w.Role}})
	})
	return out, err
}

// answered tells whoever asked.
func (s *Service) answered(ctx context.Context, tx db.Tx, p *authn.Principal, id ids.UUID, w *Stewardship, accept bool, note string) error {
	var asked *string
	if err := tx.QueryRow(ctx, "SELECT proposed_by::text FROM stewardships WHERE id = $1", id.String()).Scan(&asked); err != nil || asked == nil {
		return err
	}
	u, err := ids.ParseUUID(*asked)
	if err != nil || u == p.ID {
		return err
	}
	n := Note{User: u, Key: "stw/" + id.String() + "/answer", Subject: p.Name + " accepted: " + w.Role + " of " + w.Target.Name, Text: p.Name + " is now the " + w.Role + " of " + w.Target.Name + ".",
		Link: w.Target.link(), Severity: "info", RefType: "stewardship", RefID: id}
	if !accept {
		n.Subject, n.Text, n.Severity = p.Name+" declined: "+w.Role+" of "+w.Target.Name, p.Name+" declined and says: "+strings.TrimSpace(note)+" Ask somebody else.", "medium"
	}
	return s.notify(ctx, tx, p.Tenant, n)
}

func (s *Service) spread(ctx context.Context, tx db.Tx, tenant ids.UUID, w *Stewardship) error {
	if w.Target.Type == "ai" && s.ChangedAI != nil {
		return s.ChangedAI(ctx, tx, tenant)
	}
	if w.Role != "owner" || w.Target.source.IsNil() {
		return nil
	}
	if w.Target.Type == "object" {
		if err := inventory.SpreadOwners(ctx, tx, w.Target.source); err != nil {
			return err
		}
	}
	if s.Changed == nil {
		return nil
	}
	return s.Changed(ctx, tx, tenant, w.Target.source)
}

// Confirm renews an accepted responsibility.
func (s *Service) Confirm(ctx context.Context, p *authn.Principal, id ids.UUID) (*Stewardship, error) {
	var out *Stewardship
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		w, err := s.personal(ctx, tx, p, id)
		if err != nil {
			return err
		}
		if w.Status != "accepted" {
			return fmt.Errorf("%w: it is %s", ErrState, w.Status)
		}
		now := s.now()
		if _, err := tx.Exec(ctx, "UPDATE stewardships SET attested_at = $1, attest_by = $2 WHERE id = $3", now, now.Add(attestEvery), id.String()); err != nil {
			return err
		}
		if out, err = s.one(ctx, tx, id); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "ownership.confirm", Outcome: audit.Success, Target: audit.Target{Type: w.Target.Type, ID: w.Target.ID}, Detail: map[string]any{"role": w.Role}})
	})
	return out, err
}

// End gives a responsibility back or takes it away.
func (s *Service) End(ctx context.Context, p *authn.Principal, id ids.UUID, note string) (*Stewardship, error) {
	var out *Stewardship
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT 1 FROM stewardships WHERE id = $1 FOR UPDATE", id.String()); err != nil {
			return err
		}
		w, err := s.one(ctx, tx, id)
		if err != nil {
			return err
		}
		own := p.Kind == "user" && w.User == ids.Format("usr", p.ID)
		switch {
		case own || w.Target.allows(p, authz.OwnershipManage):
		case w.Target.allows(p, authz.InventoryRead):
			return ErrForbidden
		default:
			return ErrNotFound
		}
		if w.Status != "accepted" && w.Status != "proposed" {
			return fmt.Errorf("%w: it is %s", ErrState, w.Status)
		}
		reason := "withdrawn"
		if own {
			reason = "resigned"
		}
		if err := s.finish(ctx, tx, p.Tenant, w, id, p.ID, reason, note); err != nil {
			return err
		}
		if out, err = s.one(ctx, tx, id); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "ownership.end", Outcome: audit.Success, Reason: reason, Target: audit.Target{Type: w.Target.Type, ID: w.Target.ID}, Detail: map[string]any{"role": w.Role, "user": w.User}})
	})
	return out, err
}

func (s *Service) finish(ctx context.Context, tx db.Tx, tenant ids.UUID, w *Stewardship, id, by ids.UUID, reason, note string) error {
	var who *string
	if !by.IsNil() {
		t := by.String()
		who = &t
	}
	if _, err := tx.Exec(ctx, "UPDATE stewardships SET status = 'ended', ended_at = $1, ended_by = $2, end_reason = $3, note = CASE WHEN $4 = '' THEN note ELSE $4 END WHERE id = $5", s.now(), who, reason, strings.TrimSpace(note), id.String()); err != nil {
		return err
	}
	return s.spread(ctx, tx, tenant, w)
}

// Tidy ends what people who left still answer for, and reminds the others in
// time. It is safe to run as often as anybody likes.
func (s *Service) Tidy(ctx context.Context, tenant ids.UUID) (int, error) {
	n := 0
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		n = 0
		gone, err := s.scan(ctx, tx, "WHERE w.status IN ('proposed','accepted') AND u.status = 'departed' ORDER BY w.id LIMIT 500 FOR UPDATE OF w SKIP LOCKED")
		if err != nil {
			return err
		}
		if err := s.fill(ctx, tx, gone); err != nil {
			return err
		}
		for i := range gone {
			w := &gone[i]
			id, err := ids.Parse("stw", w.ID)
			if err != nil {
				return err
			}
			if err := s.finish(ctx, tx, tenant, w, id, ids.Nil, "departed", ""); err != nil {
				return err
			}
			if err := audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "ownership.end", Outcome: audit.Success, Reason: "departed", Target: audit.Target{Type: w.Target.Type, ID: w.Target.ID}, Detail: map[string]any{"role": w.Role, "user": w.User}}); err != nil {
				return err
			}
			n++
		}
		late, err := s.scan(ctx, tx, "WHERE u.status = 'active' AND (w.status = 'proposed' AND w.respond_by < $1 OR w.status = 'accepted' AND w.attest_by < $2) ORDER BY w.id LIMIT 500", s.now(), s.now().Add(remindAhead))
		if err != nil {
			return err
		}
		if err := s.fill(ctx, tx, late); err != nil {
			return err
		}
		for _, w := range late {
			if err := s.remind(ctx, tx, tenant, w); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

func (s *Service) remind(ctx context.Context, tx db.Tx, tenant ids.UUID, w Stewardship) error {
	user, err := ids.Parse("usr", w.User)
	if err != nil {
		return err
	}
	id, err := ids.Parse("stw", w.ID)
	if err != nil {
		return err
	}
	// One reminder a week, however often this runs.
	year, week := s.now().ISOWeek()
	n := Note{User: user, Key: fmt.Sprintf("stw/%s/remind/%d-%d", id, year, week), Link: "/ownership?mine=true", Severity: "medium", RefType: "stewardship", RefID: id}
	if w.Status == "proposed" {
		n.Subject = "Your answer is late: " + w.Role + " of " + w.Target.Name
		n.Text = "You were asked to be the " + w.Role + " of " + w.Target.Name + ". Please accept or decline."
	} else {
		n.Subject = "Please confirm: " + w.Role + " of " + w.Target.Name
		n.Text = "You are the " + w.Role + " of " + w.Target.Name + ". Confirm by " + w.ConfirmBy.Format("2 January 2006") + " that this is still right, or give it back."
	}
	return s.notify(ctx, tx, tenant, n)
}
