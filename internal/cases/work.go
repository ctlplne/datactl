package cases

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// standing tells how the caller relates to a case.
type relation struct {
	asked bool // was asked in this round
	works bool // may work on cases of this source
}

func (s *Service) relation(ctx context.Context, tx db.Tx, p *authn.Principal, c *row) (relation, error) {
	var r relation
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM case_asked WHERE case_id = $1 AND user_id = $2 AND round = $3)", c.id.String(), p.ID.String(), c.round).Scan(&r.asked); err != nil {
		return r, err
	}
	r.asked = r.asked && p.Kind == "user"
	err := s.mayWork(ctx, tx, p, c.source)
	if err != nil && !errors.Is(err, ErrForbidden) && !errors.Is(err, ErrNotFound) {
		return r, err
	}
	r.works = err == nil
	return r, nil
}

// act runs a step of a person on a locked case.
func (s *Service) act(ctx context.Context, p *authn.Principal, id ids.UUID, action string, fn func(ctx context.Context, tx db.Tx, c *row, r relation) error) (*Case, error) {
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		c, err := lock(ctx, tx, "c.id = $1", id.String())
		if err != nil {
			return err
		}
		r, err := s.relation(ctx, tx, p, c)
		if err != nil {
			return err
		}
		if !r.asked && !r.works {
			// Do not tell strangers that the case exists.
			if err := s.may(ctx, tx, p, authz.CasesRead, c.source); err != nil {
				return ErrNotFound
			}
			return ErrForbidden
		}
		if err := fn(ctx, tx, c, r); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: action, Outcome: audit.Success, Target: target(id)})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

func (c *row) in(states ...string) error {
	if slices.Contains(states, c.state) {
		return nil
	}
	return fmt.Errorf("%w: the case is %s", ErrState, c.state)
}

// nextReminder is when somebody hears about an unfinished case again.
func (s *Service) nextReminder(c *row, now time.Time) time.Time {
	if c.fixBy != nil && c.fixBy.After(now) {
		return *c.fixBy
	}
	return c.plan.after(now, 24*time.Hour)
}

// Take is the personal promise to deal with a case. It stops the escalation
// and nothing else: the problem is as real as before.
func (s *Service) Take(ctx context.Context, p *authn.Principal, id ids.UUID, over bool) (*Case, error) {
	return s.act(ctx, p, id, "case.take", func(ctx context.Context, tx db.Tx, c *row, r relation) error {
		if p.Kind != "user" || !p.Token.IsNil() {
			return ErrPersonal
		}
		name, note := "taken", ""
		switch {
		case c.state == "open":
		case (c.state == "taken" || c.state == "fixed") && c.takenBy == p.ID:
			return nil // twice is once
		case c.state == "taken" || c.state == "fixed":
			var who string
			if err := tx.QueryRow(ctx, "SELECT display_name FROM users WHERE id = $1", c.takenBy.String()).Scan(&who); err != nil && !db.IsNoRows(err) {
				return err
			}
			if !over || !r.works {
				return fmt.Errorf("%w: %s", ErrTaken, who)
			}
			name, note = "taken_over", "From "+who+"."
		default:
			return c.in("open")
		}
		now := s.now()
		next := s.nextReminder(c, now)
		before := c.takenBy
		if _, err := tx.Exec(ctx, "UPDATE cases SET state = 'taken', assignee = $1, taken_by = $1, taken_at = $2, next_at = $3, answer_by = NULL WHERE id = $4", p.ID.String(), now, next, id.String()); err != nil {
			return err
		}
		if err := s.event(ctx, tx, p.Tenant, id, p.ID, name, note, nil); err != nil {
			return err
		}
		if err := s.tellRooms(ctx, tx, p.Tenant, c, "acknowledge", fmt.Sprintf("r%d/taken", c.round), "Somebody has taken it."); err != nil {
			return err
		}
		if name == "taken_over" && !before.IsNil() && before != p.ID {
			if _, err := s.tell(ctx, tx, p.Tenant, before, "all", nil, c.note(fmt.Sprintf("r%d/over/%d", c.round, now.Unix()), headline[c.kind], p.Name+" has taken this case over from you.")); err != nil {
				return err
			}
		}
		return nil
	})
}

// Assign hands a case to somebody else.
func (s *Service) Assign(ctx context.Context, p *authn.Principal, id ids.UUID, user, why string) (*Case, error) {
	u, err := ids.Parse("usr", user)
	if err != nil {
		return nil, err
	}
	return s.act(ctx, p, id, "case.assign", func(ctx context.Context, tx db.Tx, c *row, r relation) error {
		if err := c.in("open", "taken", "fixed"); err != nil {
			return err
		}
		// Somebody who was only asked can pass on what they hold.
		if !r.works && c.assignee != p.ID && c.takenBy != p.ID {
			return ErrForbidden
		}
		return s.assign(ctx, tx, p.Tenant, c, u, p.ID, strings.TrimSpace(why))
	})
}

// AddNote records what somebody found out.
func (s *Service) AddNote(ctx context.Context, p *authn.Principal, id ids.UUID, note string) (*Case, error) {
	return s.act(ctx, p, id, "case.note", func(ctx context.Context, tx db.Tx, c *row, _ relation) error {
		return s.event(ctx, tx, p.Tenant, c.id, p.ID, "note", strings.TrimSpace(note), nil)
	})
}

// Fixed says that the problem should be gone. When datactl can check that, it
// looks at once and only then closes the case.
func (s *Service) Fixed(ctx context.Context, p *authn.Principal, id ids.UUID, note string) (*Case, error) {
	return s.act(ctx, p, id, "case.fixed", func(ctx context.Context, tx db.Tx, c *row, _ relation) error {
		if err := c.in("open", "taken"); err != nil {
			return err
		}
		now := s.now()
		if _, err := tx.Exec(ctx, "UPDATE cases SET state = 'fixed', fixed_by = $1, fixed_at = $2, next_at = $3, taken_by = COALESCE(taken_by, $1), taken_at = COALESCE(taken_at, $2), assignee = COALESCE(taken_by, $1), answer_by = NULL WHERE id = $4",
			p.ID.String(), now, c.plan.after(now, 24*time.Hour), id.String()); err != nil {
			return err
		}
		if err := s.event(ctx, tx, p.Tenant, id, p.ID, "fixed", strings.TrimSpace(note), nil); err != nil {
			return err
		}
		if c.aboutAI() {
			return EnqueueAI(ctx, tx, p.Tenant)
		}
		if c.checkable() && !c.source.IsNil() {
			return Enqueue(ctx, tx, p.Tenant, c.source, true)
		}
		return nil
	})
}

// Check looks at the source again now.
func (s *Service) Check(ctx context.Context, p *authn.Principal, id ids.UUID) (*Case, error) {
	return s.act(ctx, p, id, "case.check", func(ctx context.Context, tx db.Tx, c *row, _ relation) error {
		if !c.checkable() || c.source.IsNil() && !c.aboutAI() {
			return fmt.Errorf("%w: datactl cannot see by itself whether this is solved", ErrState)
		}
		if err := s.event(ctx, tx, p.Tenant, id, p.ID, "check", "", nil); err != nil {
			return err
		}
		if c.aboutAI() {
			return EnqueueAI(ctx, tx, p.Tenant)
		}
		return Enqueue(ctx, tx, p.Tenant, c.source, true)
	})
}

// Close ends a case that only people can judge. For an urgent one, a second
// person has to agree with whoever fixed it.
func (s *Service) Close(ctx context.Context, p *authn.Principal, id ids.UUID, note string) (*Case, error) {
	return s.act(ctx, p, id, "case.close", func(ctx context.Context, tx db.Tx, c *row, r relation) error {
		if p.Kind != "user" || !p.Token.IsNil() {
			return ErrPersonal
		}
		if err := c.in("open", "taken", "fixed"); err != nil {
			return err
		}
		if c.checkable() && c.present {
			return fmt.Errorf("%w. datactl closes this case when a fresh look shows that it is gone. To live with it for a while, ask for an exception", ErrStillThere)
		}
		if !r.works && c.takenBy != p.ID {
			return ErrForbidden
		}
		urgent := c.severity == "critical" || c.severity == "high"
		if urgent && (c.state != "fixed" || c.fixedBy == p.ID) {
			if c.state != "fixed" {
				return fmt.Errorf("%w: say first how it was fixed; then a second person can close it", ErrState)
			}
			return ErrOwnWork
		}
		now := s.now()
		if _, err := tx.Exec(ctx, "UPDATE cases SET state = 'closed', closed_at = $1, closed_by = $2, close_note = $3, next_at = NULL, answer_by = NULL WHERE id = $4", now, p.ID.String(), strings.TrimSpace(note), id.String()); err != nil {
			return err
		}
		if err := s.tellRooms(ctx, tx, p.Tenant, c, "resolve", fmt.Sprintf("r%d/closed", c.round), "A person has closed it."); err != nil {
			return err
		}
		return s.event(ctx, tx, p.Tenant, id, p.ID, "closed", strings.TrimSpace(note), nil)
	})
}

// AskException proposes to live with a problem until a date.
func (s *Service) AskException(ctx context.Context, p *authn.Principal, id ids.UUID, until time.Time, reason string) (*Case, error) {
	return s.act(ctx, p, id, "case.exception_ask", func(ctx context.Context, tx db.Tx, c *row, _ relation) error {
		if err := c.in("open", "taken", "fixed"); err != nil {
			return err
		}
		now := s.now()
		if !until.After(now) || until.After(now.AddDate(1, 0, 1)) {
			return fmt.Errorf("%w: an exception ends within a year", ErrInvalid)
		}
		if _, err := tx.Exec(ctx, "UPDATE cases SET exception_until = $1, exception_reason = $2, exception_asked = $3, exception_by = NULL WHERE id = $4", until.UTC(), strings.TrimSpace(reason), p.ID.String(), id.String()); err != nil {
			return err
		}
		if err := s.event(ctx, tx, p.Tenant, id, p.ID, "exception_asked", strings.TrimSpace(reason), map[string]any{"until": until.UTC().Format(time.RFC3339)}); err != nil {
			return err
		}
		// The owner decides about risk to their data. Others with the right can too.
		list, _, err := s.roster(ctx, tx, c, []string{"owner", "deputy"})
		if err != nil {
			return err
		}
		for _, a := range list {
			if a.user == p.ID {
				continue
			}
			if _, err := s.tell(ctx, tx, p.Tenant, a.user, "all", nil, c.note(fmt.Sprintf("r%d/exception/%d", c.round, now.Unix()), "somebody asks to live with a problem", p.Name+" asks for an exception until "+until.Format("2 January 2006")+". Please approve or refuse it.")); err != nil {
				return err
			}
		}
		return nil
	})
}

// DecideException approves or refuses an exception. It takes the right to
// approve changes at the source and somebody other than the person who asked.
func (s *Service) DecideException(ctx context.Context, p *authn.Principal, id ids.UUID, approve bool, note string) (*Case, error) {
	action := "case.exception_refuse"
	if approve {
		action = "case.exception_approve"
	}
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		c, err := lock(ctx, tx, "c.id = $1", id.String())
		if err != nil {
			return err
		}
		if err := s.may(ctx, tx, p, authz.ChangesApprove, c.source); err != nil {
			if s.may(ctx, tx, p, authz.CasesRead, c.source) != nil {
				return ErrNotFound
			}
			return err
		}
		if err := c.in("open", "taken", "fixed"); err != nil {
			return err
		}
		if c.until == nil || c.asked.IsNil() {
			return fmt.Errorf("%w: nobody has asked for an exception", ErrState)
		}
		if c.asked == p.ID {
			return ErrOwnWork
		}
		now := s.now()
		if approve {
			if !c.until.After(now) {
				return fmt.Errorf("%w: the date that was asked for has passed", ErrState)
			}
			_, err = tx.Exec(ctx, "UPDATE cases SET state = 'accepted', exception_by = $1, next_at = exception_until, answer_by = NULL WHERE id = $2", p.ID.String(), id.String())
		} else {
			_, err = tx.Exec(ctx, "UPDATE cases SET exception_until = NULL, exception_reason = '', exception_asked = NULL WHERE id = $1", id.String())
		}
		if err != nil {
			return err
		}
		name, word := "exception_refused", "refused"
		if approve {
			name, word = "exception_approved", "approved until "+c.until.Format("2 January 2006")
		}
		if err := s.event(ctx, tx, p.Tenant, id, p.ID, name, strings.TrimSpace(note), nil); err != nil {
			return err
		}
		if _, err := s.tell(ctx, tx, p.Tenant, c.asked, "all", nil, c.note(fmt.Sprintf("r%d/decided/%d", c.round, now.Unix()), "your request was decided", "The exception you asked for was "+word+".")); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: action, Outcome: audit.Success, Target: target(id)})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

// Link ties a case to something else, for example the change that solves it.
func (s *Service) Link(ctx context.Context, p *authn.Principal, id ids.UUID, typ, ref, note string) (*Case, error) {
	prefix := map[string]string{"change": "chg", "object": "obj", "principal": "prn", "case": "cas", "decision": "dec"}[typ]
	if prefix != "" {
		if _, err := ids.Parse(prefix, ref); err != nil {
			return nil, err
		}
	} else if typ != "external" {
		return nil, fmt.Errorf("%w: unknown kind of link", ErrInvalid)
	}
	return s.act(ctx, p, id, "case.link", func(ctx context.Context, tx db.Tx, c *row, _ relation) error {
		tag, err := tx.Exec(ctx, "INSERT INTO case_links (tenant_id, case_id, type, ref, note, added_by, added_at) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING", p.Tenant.String(), id.String(), typ, ref, clip(strings.TrimSpace(note), 500), p.ID.String(), s.now())
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return s.event(ctx, tx, p.Tenant, id, p.ID, "linked", strings.TrimSpace(note), map[string]any{"type": typ, "ref": ref})
	})
}

// informHolder tells whoever holds the case.
func (s *Service) informHolder(ctx context.Context, tx db.Tx, tenant ids.UUID, c *row, key, body string) error {
	seen := map[ids.UUID]bool{}
	for _, u := range []ids.UUID{c.takenBy, c.assignee, c.fixedBy} {
		if u.IsNil() || seen[u] {
			continue
		}
		seen[u] = true
		if _, err := s.tell(ctx, tx, tenant, u, "all", nil, c.note(key, headline[c.kind], body)); err != nil {
			return err
		}
	}
	return nil
}

// Shift moves the deadlines of open cases. After a restore nobody could work
// for a while, and nobody is late because of that.
func (s *Service) Shift(ctx context.Context, tx db.Tx, gap time.Duration) error {
	_, err := tx.Exec(ctx, "UPDATE cases SET next_at = next_at + $1, answer_by = answer_by + $1, fix_by = fix_by + $1 WHERE closed_at IS NULL", gap)
	return err
}

// Tick does what is due: the next person is asked, late work is called out,
// exceptions end, and cases of people who left find somebody new. All of it
// rests on stored times, so a restart loses nothing.
func (s *Service) Tick(ctx context.Context, tenant ids.UUID) (int, error) {
	n := 0
	var due []ids.UUID
	if err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var r Report
		if err := s.blocked(ctx, tx, tenant, &r); err != nil {
			return err
		}
		// Silence is a finding too: a source that nothing reads any more has to
		// be looked at once a day.
		quiet, err := people(ctx, tx, `SELECT s.id::text FROM sources s WHERE s.status = 'active' AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.kind = $1 AND j.dedupe_key = s.id::text AND j.created_at > $2) LIMIT 1000`, JobEvaluate, s.now().Add(-24*time.Hour))
		if err != nil {
			return err
		}
		for _, id := range quiet {
			if err := Enqueue(ctx, tx, tenant, id, false); err != nil {
				return err
			}
		}
		due, err = people(ctx, tx, `SELECT c.id::text FROM cases c WHERE c.closed_at IS NULL AND (c.next_at <= $1
			OR c.state IN ('open','taken','fixed') AND EXISTS (SELECT 1 FROM users u WHERE u.id = COALESCE(c.taken_by, c.assignee) AND u.status <> 'active')) ORDER BY c.next_at NULLS FIRST LIMIT 500`, s.now())
		return err
	}); err != nil {
		return 0, err
	}
	for _, id := range due {
		if err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error { return s.advance(ctx, tx, tenant, id) }); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func (s *Service) advance(ctx context.Context, tx db.Tx, tenant, id ids.UUID) error {
	c, err := lock(ctx, tx, "c.id = $1 AND c.closed_at IS NULL", id.String())
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	now := s.now()
	holder := c.assignee
	if !c.takenBy.IsNil() {
		holder = c.takenBy
	}
	if !holder.IsNil() && c.state != "accepted" {
		var active bool
		if err := tx.QueryRow(ctx, "SELECT COALESCE((SELECT status = 'active' FROM users WHERE id = $1), false)", holder.String()).Scan(&active); err != nil {
			return err
		}
		if !active {
			if err := s.event(ctx, tx, tenant, id, ids.Nil, "left", "The person who had this case is no longer active.", map[string]any{"user": ids.Format("usr", holder)}); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE cases SET state = 'open', taken_by = NULL, taken_at = NULL, fixed_by = NULL, fixed_at = NULL WHERE id = $1", id.String()); err != nil {
				return err
			}
			c.state, c.step = "open", -1
			return s.escalate(ctx, tx, tenant, c)
		}
	}
	var next *time.Time
	if err := tx.QueryRow(ctx, "SELECT next_at FROM cases WHERE id = $1", id.String()).Scan(&next); err != nil {
		return err
	}
	if next == nil || next.After(now) {
		return nil // somebody else was here first
	}
	switch c.state {
	case "open":
		if !c.assignee.IsNil() {
			if err := s.event(ctx, tx, tenant, id, ids.Nil, "no_answer", "Nobody took the case in time.", map[string]any{"user": ids.Format("usr", c.assignee)}); err != nil {
				return err
			}
		}
		return s.escalate(ctx, tx, tenant, c)
	case "accepted":
		return s.back(ctx, tx, tenant, c, "exception_ended", "The exception ended, and the problem is still there.")
	}
	return s.late(ctx, tx, tenant, c)
}

// late calls out work that somebody promised and did not finish.
func (s *Service) late(ctx context.Context, tx db.Tx, tenant ids.UUID, c *row) error {
	now := s.now()
	if _, err := tx.Exec(ctx, "UPDATE cases SET next_at = $1 WHERE id = $2", c.plan.after(now, 24*time.Hour), c.id.String()); err != nil {
		return err
	}
	what, body := "overdue", "The time to fix this has passed. Fix it, hand it over or ask for an exception."
	if c.state == "fixed" {
		what, body = "waiting", "This was reported as fixed a day ago and nobody has confirmed it yet."
	} else if c.fixBy != nil && c.fixBy.After(now) {
		return nil
	}
	if err := s.event(ctx, tx, tenant, c.id, ids.Nil, what, "", nil); err != nil {
		return err
	}
	if err := s.informHolder(ctx, tx, tenant, c, fmt.Sprintf("r%d/late/%d", c.round, now.Unix()), body); err != nil {
		return err
	}
	// Whoever answers for the queue hears about it as well.
	list, _, err := s.roster(ctx, tx, c, []string{"deputy", "managers"})
	if err != nil {
		return err
	}
	for _, a := range list {
		if a.user == c.takenBy || a.user == c.assignee || a.user == c.fixedBy {
			continue
		}
		if _, err := s.tell(ctx, tx, tenant, a.user, "all", nil, c.note(fmt.Sprintf("r%d/late/%d", c.round, now.Unix()), headline[c.kind], "Somebody has this case, and it is late. You are told because you are the "+a.role+".")); err != nil {
			return err
		}
	}
	return nil
}

// Undelivered hears that a message to a person will never arrive. If that was
// the only way to tell them, waiting for an answer makes no sense.
func (s *Service) Undelivered(ctx context.Context, tx db.Tx, tenant, id, user ids.UUID, channel, reason string) error {
	c, err := lock(ctx, tx, "c.id = $1 AND c.closed_at IS NULL", id.String())
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := s.event(ctx, tx, tenant, id, ids.Nil, "not_delivered", clip(reason, 300), map[string]any{"user": ids.Format("usr", user), "channel": channel}); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE case_asked SET channels = array_remove(channels, $1), failed = array_append(array_remove(failed, $1), $1) WHERE case_id = $2 AND user_id = $3 AND round = $4", channel, id.String(), user.String(), c.round); err != nil {
		return err
	}
	if c.state != "open" || c.assignee != user {
		return nil
	}
	var left int
	if err := tx.QueryRow(ctx, "SELECT COALESCE(cardinality(channels), 0) FROM case_asked WHERE case_id = $1 AND user_id = $2 AND round = $3", id.String(), user.String(), c.round).Scan(&left); err != nil && !db.IsNoRows(err) {
		return err
	}
	if left > 0 {
		return nil
	}
	_, err = tx.Exec(ctx, "UPDATE cases SET next_at = $1 WHERE id = $2", s.now(), id.String())
	return err
}
