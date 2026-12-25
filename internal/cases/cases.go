// Package cases makes sure that somebody deals with a problem. A case has a
// named person, a deadline and a plan for what happens when nobody answers.
// Taking a case, or saying that it is fixed, changes nothing about the problem:
// only a fresh look at the facts closes a case that datactl can check.
package cases

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/stewards"
)

// Errors mapped to API answers.
var (
	ErrInvalid    = errors.New("cases: invalid request")
	ErrNotFound   = errors.New("cases: not found or outside your scope")
	ErrState      = errors.New("cases: not possible in this state")
	ErrForbidden  = errors.New("cases: you may not do this")
	ErrTaken      = errors.New("cases: somebody else has taken it")
	ErrStillThere = errors.New("cases: the problem is still there")
	ErrOwnWork    = errors.New("cases: a second person has to decide this")
	ErrPersonal   = errors.New("cases: a person has to do this, signed in and not through a token")
)

func init() {
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrState, http.StatusConflict, "wrong_state")
	api.MapError(ErrForbidden, http.StatusForbidden, "forbidden")
	api.MapError(ErrTaken, http.StatusConflict, "already_taken")
	api.MapError(ErrStillThere, http.StatusConflict, "still_there")
	api.MapError(ErrOwnWork, http.StatusForbidden, "own_work")
	api.MapError(ErrPersonal, http.StatusForbidden, "personal_answer")
}

// Note is what a person is told.
type Note struct {
	Key       string // the same key goes to the same person and channel once
	Subject   string
	Text      string
	Link      string
	Severity  string
	Case      ids.UUID
	ExpiresAt time.Time
	Event     string // for a paging service: notify, acknowledge or resolve
}

// Way is a channel on which a person can be reached besides the inbox.
type Way struct {
	Channel ids.UUID
	Name    string
}

// Messenger delivers notes. Everything happens in the caller's transaction, so
// a step and its messages are recorded together.
type Messenger interface {
	Ways(ctx context.Context, tx db.Tx, tenant, user ids.UUID) ([]Way, error)
	// Send puts a note in the person's inbox, or on a channel when it is set.
	Send(ctx context.Context, tx db.Tx, tenant, user, channel ids.UUID, n Note) error
	// Room names a shared channel. Send reaches it without a user.
	Room(ctx context.Context, tx db.Tx, channel ids.UUID) (string, error)
	// Told lists what was sent about a case and how far each message got.
	Told(ctx context.Context, tx db.Tx, c ids.UUID) ([]Told, error)
}

// Told is one message about a case.
type Told struct {
	Name    string    `json:"name,omitempty" doc:"The person; empty for a team channel"`
	Channel string    `json:"channel" doc:"inbox or the name of a channel"`
	Subject string    `json:"subject"`
	State   string    `json:"state" enum:"queued,accepted,delivered,read,failed,expired" doc:"accepted means that the mail server or service took it. Only read means that the person has seen it."`
	At      time.Time `json:"at"`
	Problem string    `json:"problem,omitempty"`
}

// Service runs cases.
type Service struct {
	DB        *db.DB
	Exec      *scan.Executor
	Stewards  *stewards.Service
	Messenger Messenger
	Log       *slog.Logger
	Now       func() time.Time
	// AI says which problems with AI systems exist and which ones it cannot
	// decide now.
	AI func(ctx context.Context, tx db.Tx) ([]Finding, []string, error)
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

// Goal is an access that has to end.
type Goal struct {
	Principal string `json:"principal_id" maxLength:"40"`
	Object    string `json:"object_id" maxLength:"40"`
	Action    string `json:"action" enum:"read,write,delete,admin,share,list,"`
}

// Facts are what a rule found, for people to judge by.
type Facts struct {
	Objects    int       `json:"objects,omitempty"`
	Restricted int       `json:"restricted,omitempty"`
	Identities int       `json:"identities,omitempty"`
	Classes    []string  `json:"classes,omitempty"`
	AtLeast    bool      `json:"at_least,omitempty" doc:"Not everything could be counted; the numbers are a lower bound"`
	Examples   []Example `json:"examples,omitempty"`
	Alert      *Alert    `json:"alert,omitempty" doc:"The numbers behind the latest detection of activity"`
	Principal  string    `json:"principal_id,omitempty" doc:"The account that a rule found, so that a person can open the explanation of its access"`
}

// Example is one thing a rule found.
type Example struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Text string `json:"text"`
}

// signal is a problem that a rule sees now.
type signal struct {
	key      string
	rule     string
	kind     string
	severity string
	title    string
	summary  string
	facts    Facts
	target   string // type
	targetID ids.UUID
}

type row struct {
	id       ids.UUID
	number   int64
	kind     string
	severity string
	title    string
	state    string
	rule     string
	key      string
	source   ids.UUID
	site     ids.UUID
	target   string
	targetID ids.UUID
	goal     *Goal
	present  bool
	assignee ids.UUID
	plan     Plan
	step     int
	round    int
	openedAt time.Time
	takenBy  ids.UUID
	fixBy    *time.Time
	fixedBy  ids.UUID
	fixedAt  *time.Time
	until    *time.Time
	asked    ids.UUID // who asked for the exception
	closedAt *time.Time
}

func (c *row) name() string { return fmt.Sprintf("C-%d", c.number) }

// checkable tells whether datactl itself can see that the problem is gone.
func (c *row) checkable() bool {
	// Whether new access was intended, or what an agent was up to, only people
	// can say.
	return c.rule != "" && c.rule != ruleBlocked && c.rule != ruleNew && !strings.HasPrefix(c.rule, activityPrefix) || c.goal != nil
}

func lock(ctx context.Context, tx db.Tx, where string, args ...any) (*row, error) {
	c := &row{}
	var id, source, site, target, assignee, taken, fixed, asked string
	var goal, plan []byte
	err := tx.QueryRow(ctx, `SELECT c.id::text, c.number, c.kind, c.severity, c.title, c.state, c.rule, c.signal_key, COALESCE(c.source_id::text,''), COALESCE((SELECT s.site_id::text FROM sources s WHERE s.id = c.source_id),''),
		c.target_type, COALESCE(c.target_id::text,''), c.goal, c.present, COALESCE(c.assignee::text,''), c.plan, c.step, c.reopened, c.opened_at, COALESCE(c.taken_by::text,''), c.fix_by, COALESCE(c.fixed_by::text,''), c.fixed_at,
		c.exception_until, COALESCE(c.exception_asked::text,''), c.closed_at FROM cases c WHERE `+where+` FOR UPDATE OF c`, args...).
		Scan(&id, &c.number, &c.kind, &c.severity, &c.title, &c.state, &c.rule, &c.key, &source, &site, &c.target, &target, &goal, &c.present, &assignee, &plan, &c.step, &c.round, &c.openedAt, &taken, &c.fixBy, &fixed, &c.fixedAt,
			&c.until, &asked, &c.closedAt)
	if db.IsNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	for _, x := range []struct {
		to   *ids.UUID
		from string
	}{{&c.id, id}, {&c.source, source}, {&c.site, site}, {&c.targetID, target}, {&c.assignee, assignee}, {&c.takenBy, taken}, {&c.fixedBy, fixed}, {&c.asked, asked}} {
		if x.from != "" {
			if *x.to, err = ids.ParseUUID(x.from); err != nil {
				return nil, err
			}
		}
	}
	if len(goal) > 0 {
		c.goal = &Goal{}
		if err := json.Unmarshal(goal, c.goal); err != nil {
			return nil, err
		}
	}
	return c, json.Unmarshal(plan, &c.plan)
}

func (s *Service) event(ctx context.Context, tx db.Tx, tenant ids.UUID, c ids.UUID, by ids.UUID, name, note string, detail map[string]any) error {
	if detail == nil {
		detail = map[string]any{}
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "INSERT INTO case_events (tenant_id, id, case_id, at, user_id, event, note, detail) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
		tenant.String(), ids.New().String(), c.String(), s.now(), text(by), name, clip(note, 4000), raw)
	return err
}

func text(u ids.UUID) *string {
	if u.IsNil() {
		return nil
	}
	t := u.String()
	return &t
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

func target(c ids.UUID) audit.Target { return audit.Target{Type: "case", ID: ids.Format("cas", c)} }

// New is the input for a case that a person opens.
type New struct {
	Kind     string `json:"kind" enum:"exposure,incident,other"`
	Severity string `json:"severity" enum:"critical,high,medium,low"`
	Title    string `json:"title" minLength:"3" maxLength:"300"`
	Summary  string `json:"summary" maxLength:"4000"`
	Source   string `json:"source_id" maxLength:"40"`
	Goal     *Goal  `json:"goal,omitempty" doc:"An access that has to end. The case closes when a fresh look shows that it has."`
	Assignee string `json:"assignee_id" maxLength:"40" doc:"Empty means that the escalation plan decides"`
}

// Open starts a case for a person.
func (s *Service) Open(ctx context.Context, p *authn.Principal, in New) (*Case, error) {
	var id ids.UUID
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		x := opening{kind: in.Kind, severity: in.Severity, title: strings.TrimSpace(in.Title), summary: strings.TrimSpace(in.Summary), by: p.ID}
		if in.Goal != nil {
			if in.Goal.Action == "" {
				in.Goal.Action = "read"
			}
			object, err := ids.Parse("obj", in.Goal.Object)
			if err != nil {
				return err
			}
			if _, err := ids.Parse("prn", in.Goal.Principal); err != nil {
				return err
			}
			var source string
			if err := tx.QueryRow(ctx, "SELECT source_id::text FROM objects WHERE id = $1 AND EXISTS (SELECT 1 FROM principals p WHERE p.id = $2 AND p.source_id = objects.source_id)", object.String(), uuidOf("prn", in.Goal.Principal)).Scan(&source); err != nil {
				if db.IsNoRows(err) {
					return ErrNotFound
				}
				return err
			}
			if x.source, err = ids.ParseUUID(source); err != nil {
				return err
			}
			x.goal, x.target, x.targetID = in.Goal, "object", object
			there, err := s.goalOpen(ctx, tx, *in.Goal)
			if err != nil {
				return err
			}
			if !there {
				return fmt.Errorf("%w: this access does not exist, so there is nothing to end", ErrInvalid)
			}
		} else if in.Source != "" {
			var err error
			if x.source, err = ids.Parse("src", in.Source); err != nil {
				return err
			}
			x.target, x.targetID = "source", x.source
		}
		if err := s.mayWork(ctx, tx, p, x.source); err != nil {
			return err
		}
		if in.Assignee != "" {
			u, err := ids.Parse("usr", in.Assignee)
			if err != nil {
				return err
			}
			x.assignee = u
		}
		c, err := s.open(ctx, tx, p.Tenant, x)
		if err != nil {
			return err
		}
		id = c.id
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "case.open", Outcome: audit.Success, Target: target(id), Detail: map[string]any{"kind": in.Kind, "severity": in.Severity}})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

func uuidOf(prefix, id string) string {
	u, err := ids.Parse(prefix, id)
	if err != nil {
		return ids.Nil.String()
	}
	return u.String()
}

// mayWork is true for people who work on cases and for those who keep the
// queue.
func (s *Service) mayWork(ctx context.Context, tx db.Tx, p *authn.Principal, source ids.UUID) error {
	err := s.may(ctx, tx, p, authz.CasesWork, source)
	if errors.Is(err, ErrForbidden) {
		return s.may(ctx, tx, p, authz.CasesManage, source)
	}
	return err
}

// may checks a permission for a source, or for the whole tenant when the case
// belongs to none.
func (s *Service) may(ctx context.Context, tx db.Tx, p *authn.Principal, perm authz.Permission, source ids.UUID) error {
	if p.Access.Can(perm) {
		return nil
	}
	if source.IsNil() {
		return ErrForbidden
	}
	var site *string
	if err := tx.QueryRow(ctx, "SELECT site_id::text FROM sources WHERE id = $1", source.String()).Scan(&site); err != nil {
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		return err
	}
	var at ids.UUID
	if site != nil {
		var err error
		if at, err = ids.ParseUUID(*site); err != nil {
			return err
		}
	}
	if !p.Access.CanOn(perm, source, at) {
		return ErrForbidden
	}
	return nil
}

type opening struct {
	kind, severity, title, summary string
	source                         ids.UUID
	target                         string
	targetID                       ids.UUID
	goal                           *Goal
	rule, key                      string
	facts                          Facts
	by                             ids.UUID // empty when a rule opens it
	assignee                       ids.UUID
}

// open creates a case and asks the first person.
func (s *Service) open(ctx context.Context, tx db.Tx, tenant ids.UUID, x opening) (*row, error) {
	plan, err := s.planFor(ctx, tx, x.severity)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	facts, err := json.Marshal(x.facts)
	if err != nil {
		return nil, err
	}
	var goal []byte
	if x.goal != nil {
		if goal, err = json.Marshal(x.goal); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('case-number/' || $1, 0))", tenant.String()); err != nil {
		return nil, err
	}
	id, now := ids.New(), s.now()
	var number int64
	if err := tx.QueryRow(ctx, "SELECT COALESCE(max(number), 0) + 1 FROM cases").Scan(&number); err != nil {
		return nil, err
	}
	var checked *time.Time
	if x.rule != "" || x.goal != nil {
		checked = &now
	}
	if _, err := tx.Exec(ctx, `INSERT INTO cases (tenant_id, id, number, kind, severity, title, summary, rule, signal_key, facts, source_id, target_type, target_id, goal, first_seen_at, last_seen_at, checked_at, plan, fix_by, opened_by, opened_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$15,$16,$17,$18,$19,$15)`,
		tenant.String(), id.String(), number, x.kind, x.severity, clip(x.title, 290), clip(x.summary, 4000), x.rule, x.key, facts, text(x.source), x.target, text(x.targetID), goal, now, checked,
		raw, plan.after(now, time.Duration(plan.Hours)*time.Hour), text(x.by)); err != nil {
		return nil, fmt.Errorf("open a case: %w", err)
	}
	if err := s.event(ctx, tx, tenant, id, x.by, "opened", x.summary, map[string]any{"rule": x.rule, "severity": x.severity}); err != nil {
		return nil, err
	}
	c, err := lock(ctx, tx, "c.id = $1", id.String())
	if err != nil {
		return nil, err
	}
	if !x.assignee.IsNil() {
		return c, s.assign(ctx, tx, tenant, c, x.assignee, x.by, "")
	}
	return c, s.escalate(ctx, tx, tenant, c)
}

// tell sends a note to a person's inbox and to their confirmed channels. It
// returns the channels it used.
func (s *Service) tell(ctx context.Context, tx db.Tx, tenant, user ids.UUID, channels string, used []string, n Note) ([]string, error) {
	if s.Messenger == nil {
		return nil, nil
	}
	if err := s.Messenger.Send(ctx, tx, tenant, user, ids.Nil, n); err != nil {
		return nil, err
	}
	if channels == "inbox" {
		return nil, nil
	}
	ways, err := s.Messenger.Ways(ctx, tx, tenant, user)
	if err != nil {
		return nil, err
	}
	if channels == "other" {
		// A second person on a channel that failed the first one helps nobody.
		if fresh := slices.DeleteFunc(slices.Clone(ways), func(w Way) bool { return slices.Contains(used, w.Name) }); len(fresh) > 0 {
			ways = fresh
		}
	}
	var out []string
	for _, w := range ways {
		if err := s.Messenger.Send(ctx, tx, tenant, user, w.Channel, n); err != nil {
			return nil, err
		}
		out = append(out, w.Name)
	}
	return out, nil
}

// tellRooms posts about a case where a team listens. That never counts as
// having asked a person.
func (s *Service) tellRooms(ctx context.Context, tx db.Tx, tenant ids.UUID, c *row, event, key, body string) error {
	if s.Messenger == nil {
		return nil
	}
	rooms, err := people(ctx, tx, `SELECT channel_id::text FROM case_rooms WHERE array_position(ARRAY['critical','high','medium','low'], min_severity) >= array_position(ARRAY['critical','high','medium','low'], $1) ORDER BY channel_id`, c.severity)
	if err != nil {
		return err
	}
	for _, r := range rooms {
		n := c.note(key, headline[c.kind], body)
		n.Event = event
		if err := s.Messenger.Send(ctx, tx, tenant, ids.Nil, r, n); err != nil {
			return err
		}
	}
	return nil
}

// note writes about a case in words that are safe outside datactl. Names of
// objects and people stay inside; the link leads to them.
func (c *row) note(key, subject, body string) Note {
	return Note{Key: "cas/" + c.id.String() + "/" + key, Subject: fmt.Sprintf("[%s] %s: %s", strings.ToUpper(c.severity[:1])+c.severity[1:], c.name(), subject), Text: body, Link: "/cases/" + ids.Format("cas", c.id), Severity: c.severity, Case: c.id}
}

var headline = map[string]string{
	"exposure":      "sensitive data can be reached by somebody who should not",
	"access_change": "more people can reach sensitive data",
	"ownership":     "sensitive data has no owner",
	"coverage":      "datactl can no longer see a source",
	"change":        "a change did not end as planned",
	"blocked":       "an agent keeps trying something that is blocked",
	"incident":      "an incident needs you",
	"ai":            "an AI system needs a decision",
	"other":         "something needs you",
}

// when tells a time in the zone of the person who reads it.
func (s *Service) when(ctx context.Context, tx db.Tx, user ids.UUID, t time.Time) (string, error) {
	var zone string
	if err := tx.QueryRow(ctx, "SELECT time_zone FROM users WHERE id = $1", user.String()).Scan(&zone); err != nil {
		return "", err
	}
	loc, err := time.LoadLocation(zone)
	if err != nil {
		loc = time.UTC
	}
	return t.In(loc).Format("Monday, 2 January 15:04 MST"), nil
}

// roster finds who a step means, in order. Reasons say why somebody was left
// out.
func (s *Service) roster(ctx context.Context, tx db.Tx, c *row, who []string) (list []asked, reasons []string, err error) {
	typ, id := c.target, c.targetID
	if typ != "source" && typ != "object" && typ != "agent" && typ != "destination" && typ != "ai" {
		typ, id = "source", c.source
	}
	var route stewards.Route
	if !id.IsNil() {
		if route, err = s.Stewards.Route(ctx, tx, typ, id); err != nil {
			return nil, nil, err
		}
	}
	add := func(u ids.UUID, role string) {
		if !slices.ContainsFunc(list, func(a asked) bool { return a.user == u }) {
			list = append(list, asked{u, role})
		}
	}
	for _, w := range who {
		if w == "managers" {
			m, err := s.managers(ctx, tx, c)
			if err != nil {
				return nil, nil, err
			}
			if len(m) == 0 {
				reasons = append(reasons, "nobody manages cases")
			}
			for _, u := range m {
				add(u, "manager")
			}
			continue
		}
		if strings.HasPrefix(w, "usr_") {
			u, err := ids.Parse("usr", w)
			if err != nil {
				return nil, nil, err
			}
			var active bool
			if err := tx.QueryRow(ctx, "SELECT COALESCE((SELECT status = 'active' FROM users WHERE id = $1), false)", u.String()).Scan(&active); err != nil {
				return nil, nil, err
			}
			if active {
				add(u, "named")
			} else {
				reasons = append(reasons, "a named person is no longer active")
			}
			continue
		}
		switch p := route.Of(w); {
		case p == nil:
			reasons = append(reasons, "there is no "+w)
		case p.AwayUntil != nil:
			reasons = append(reasons, "the "+w+" is away")
		default:
			add(p.UUID(), w)
		}
	}
	return list, reasons, nil
}

type asked struct {
	user ids.UUID
	role string
}

// managers are the people who keep the queue, the last resort of every plan.
func (s *Service) managers(ctx context.Context, tx db.Tx, c *row) ([]ids.UUID, error) {
	all, err := people(ctx, tx, "SELECT u.id::text FROM users u WHERE u.status = 'active' AND (u.away_until IS NULL OR u.away_until < $1) ORDER BY u.id LIMIT 2000", s.now())
	if err != nil {
		return nil, err
	}
	var out []ids.UUID
	for _, u := range all {
		a, err := authn.AccessOf(ctx, tx, u, s.now())
		if err != nil {
			return nil, err
		}
		if a.Can(authz.CasesManage) || !c.source.IsNil() && a.CanOn(authz.CasesManage, c.source, c.site) {
			out = append(out, u)
		}
	}
	return out, nil
}

// escalate moves an open case to its next step that finds somebody. The last
// step repeats, because an unanswered case must never become silent.
func (s *Service) escalate(ctx context.Context, tx db.Tx, tenant ids.UUID, c *row) error {
	now := s.now()
	used, err := s.usedChannels(ctx, tx, c)
	if err != nil {
		return err
	}
	var skipped []string
	for range len(c.plan.Steps) + 1 {
		c.step = min(c.step+1, len(c.plan.Steps)-1)
		step := c.plan.Steps[c.step]
		list, reasons, err := s.roster(ctx, tx, c, step.Who)
		if err != nil {
			return err
		}
		skipped = append(skipped, reasons...)
		if len(list) == 0 {
			if c.step == len(c.plan.Steps)-1 {
				break
			}
			continue
		}
		next := c.plan.after(now, time.Duration(step.Minutes)*time.Minute)
		var names []string
		for i, a := range list {
			due, err := s.when(ctx, tx, a.user, next)
			if err != nil {
				return err
			}
			body := "You are asked as " + a.role + ". Take the case by " + due + ", or the next person is asked."
			if a.role == "named" || a.role == "manager" {
				body = "Take the case by " + due + "."
			}
			if i > 0 {
				body = "For your information. Somebody else is asked first, and you can take it too."
			}
			// The hour in the key lets the last step repeat and a retry not.
			sent, err := s.tell(ctx, tx, tenant, a.user, step.Channels, used, c.note(fmt.Sprintf("r%d/s%d/%d", c.round, c.step, now.Unix()), headline[c.kind], body))
			if err != nil {
				return err
			}
			if sent == nil {
				sent = []string{}
			}
			if _, err := tx.Exec(ctx, `INSERT INTO case_asked (tenant_id, case_id, user_id, role, step, round, at, channels) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
				ON CONFLICT (tenant_id, case_id, user_id, round) DO UPDATE SET role = EXCLUDED.role, step = EXCLUDED.step, at = EXCLUDED.at, channels = EXCLUDED.channels`,
				tenant.String(), c.id.String(), a.user.String(), a.role, c.step, c.round, now, sent); err != nil {
				return err
			}
			names = append(names, ids.Format("usr", a.user))
		}
		c.assignee = list[0].user
		if _, err := tx.Exec(ctx, "UPDATE cases SET step = $1, assignee = $2, asked_role = $3, next_at = $4, answer_by = $4 WHERE id = $5", c.step, c.assignee.String(), list[0].role, next, c.id.String()); err != nil {
			return err
		}
		body := "The " + list[0].role + " is asked to take it."
		if list[0].role == "named" {
			body = "A named person is asked to take it."
		}
		if err := s.tellRooms(ctx, tx, tenant, c, "notify", fmt.Sprintf("r%d/s%d/%d", c.round, c.step, now.Unix()), body); err != nil {
			return err
		}
		return s.event(ctx, tx, tenant, c.id, ids.Nil, "asked", strings.Join(skipped, ", "), map[string]any{"step": c.step + 1, "people": names, "role": list[0].role, "answer_by": next.Format(time.RFC3339)})
	}
	// Nobody at all. The overview shows such cases, and they are tried again.
	again := now.Add(time.Hour)
	if _, err := tx.Exec(ctx, "UPDATE cases SET step = $1, assignee = NULL, asked_role = '', next_at = $2, answer_by = NULL WHERE id = $3", c.step, again, c.id.String()); err != nil {
		return err
	}
	if err := s.tellRooms(ctx, tx, tenant, c, "notify", fmt.Sprintf("r%d/nobody/%d", c.round, now.Unix()), "Nobody could be asked. Somebody has to pick it up."); err != nil {
		return err
	}
	return s.event(ctx, tx, tenant, c.id, ids.Nil, "nobody", "Nobody could be asked: "+strings.Join(skipped, ", ")+".", nil)
}

func (s *Service) usedChannels(ctx context.Context, tx db.Tx, c *row) ([]string, error) {
	var out []string
	// A channel that failed one person will most likely fail the next one too.
	err := tx.QueryRow(ctx, "SELECT COALESCE(array_agg(DISTINCT x), '{}') FROM case_asked a, unnest(a.channels || a.failed) x WHERE a.case_id = $1 AND a.round = $2", c.id.String(), c.round).Scan(&out)
	return out, err
}

// assign hands a case to a named person, who still has to take it.
func (s *Service) assign(ctx context.Context, tx db.Tx, tenant ids.UUID, c *row, user, by ids.UUID, why string) error {
	var status string
	if err := tx.QueryRow(ctx, "SELECT status FROM users WHERE id = $1", user.String()).Scan(&status); err != nil {
		if db.IsNoRows(err) {
			return fmt.Errorf("%w: this person is not known", ErrInvalid)
		}
		return err
	}
	if status != "active" {
		return fmt.Errorf("%w: this account is %s", ErrInvalid, status)
	}
	now := s.now()
	if c.step < 0 {
		c.step = 0
	}
	step := c.plan.Steps[c.step]
	next := c.plan.after(now, time.Duration(step.Minutes)*time.Minute)
	due, err := s.when(ctx, tx, user, next)
	if err != nil {
		return err
	}
	sent := []string{}
	if user != by {
		if sent, err = s.tell(ctx, tx, tenant, user, step.Channels, nil, c.note(fmt.Sprintf("r%d/given/%s/%d", c.round, user, now.Unix()), headline[c.kind], "The case was given to you. Take it by "+due+", or the next person is asked.")); err != nil {
			return err
		}
		if sent == nil {
			sent = []string{}
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO case_asked (tenant_id, case_id, user_id, role, step, round, at, channels) VALUES ($1,$2,$3,'named',$4,$5,$6,$7)
		ON CONFLICT (tenant_id, case_id, user_id, round) DO UPDATE SET at = EXCLUDED.at, channels = EXCLUDED.channels`, tenant.String(), c.id.String(), user.String(), c.step, c.round, now, sent); err != nil {
		return err
	}
	c.assignee, c.state, c.takenBy = user, "open", ids.Nil
	if _, err := tx.Exec(ctx, "UPDATE cases SET state = 'open', step = $1, assignee = $2, asked_role = 'named', next_at = $3, answer_by = $3, taken_by = NULL, taken_at = NULL WHERE id = $4", c.step, user.String(), next, c.id.String()); err != nil {
		return err
	}
	return s.event(ctx, tx, tenant, c.id, by, "assigned", why, map[string]any{"to": ids.Format("usr", user), "answer_by": next.Format(time.RFC3339)})
}

// JobEvaluate looks at a source and settles its cases.
const JobEvaluate = "cases.evaluate"

type payload struct {
	Source string `json:"source"`
	Fresh  bool   `json:"fresh,omitempty"` // read the permissions again first
}

// Enqueue asks for a look at a source in the background.
func Enqueue(ctx context.Context, tx db.Tx, tenant, source ids.UUID, fresh bool) error {
	key := source.String()
	if fresh {
		key += "/fresh"
	}
	_, _, err := jobs.Enqueue(ctx, tx, tenant, jobs.Spec{Kind: JobEvaluate, Payload: payload{ids.Format("src", source), fresh}, DedupeKey: key, Priority: 50, MaxAttempts: 6})
	return err
}
