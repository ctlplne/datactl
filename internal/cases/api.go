package cases

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/explorer"
	"github.com/ctlplne/datactl/internal/ids"
)

// Case is a problem somebody deals with.
type Case struct {
	ID          string     `json:"id"`
	Name        string     `json:"name" doc:"Short name for people, such as C-12"`
	Kind        string     `json:"kind" enum:"exposure,access_change,ownership,coverage,change,blocked,incident,ai,other"`
	Severity    string     `json:"severity" enum:"critical,high,medium,low"`
	Title       string     `json:"title"`
	Summary     string     `json:"summary,omitempty"`
	State       string     `json:"state" enum:"open,taken,fixed,verified,accepted,closed" doc:"Only verified means that a fresh look showed that the problem is gone"`
	Present     bool       `json:"present" doc:"The problem was there at the last look, whatever the state says"`
	Checkable   bool       `json:"checkable" doc:"datactl can see by itself whether it is solved"`
	Source      string     `json:"source_id,omitempty"`
	SourceName  string     `json:"source_name,omitempty"`
	Goal        *Goal      `json:"goal,omitempty"`
	Rule        string     `json:"rule,omitempty"`
	Facts       Facts      `json:"facts"`
	FirstSeen   time.Time  `json:"first_seen_at"`
	LastSeen    time.Time  `json:"last_seen_at"`
	CheckedAt   *time.Time `json:"checked_at,omitempty"`
	Assignee    string     `json:"assignee_id,omitempty"`
	AssigneeTo  string     `json:"assignee_name,omitempty"`
	Role        string     `json:"asked_as,omitempty"`
	AnswerBy    *time.Time `json:"answer_by,omitempty" doc:"Then the next person is asked"`
	FixBy       *time.Time `json:"fix_by,omitempty"`
	Overdue     bool       `json:"overdue"`
	TakenBy     string     `json:"taken_by,omitempty"`
	TakenAt     *time.Time `json:"taken_at,omitempty"`
	FixedBy     string     `json:"fixed_by,omitempty"`
	FixedAt     *time.Time `json:"fixed_at,omitempty"`
	Exception   *Exception `json:"exception,omitempty"`
	OpenedBy    string     `json:"opened_by,omitempty" doc:"Empty when a rule found it"`
	OpenedAt    time.Time  `json:"opened_at"`
	Reopened    int        `json:"reopened"`
	ClosedBy    string     `json:"closed_by,omitempty"`
	ClosedAt    *time.Time `json:"closed_at,omitempty"`
	CloseNote   string     `json:"close_note,omitempty"`
	Mine        bool       `json:"mine" doc:"You are the one who is expected to act"`
	CanTake     bool       `json:"can_take"`
	Asked       []Asked    `json:"asked,omitempty"`
	Deliveries  []Told     `json:"deliveries,omitempty"`
	Links       []Link     `json:"links,omitempty"`
	Events      []Event    `json:"events,omitempty"`
	Plan        *Plan      `json:"plan,omitempty"`
	CurrentStep int        `json:"current_step,omitempty"`
}

// Exception is the permission to live with a problem for a while.
type Exception struct {
	Until      time.Time `json:"until"`
	Reason     string    `json:"reason"`
	AskedBy    string    `json:"asked_by"`
	ApprovedBy string    `json:"approved_by,omitempty" doc:"Empty while nobody has decided"`
}

// Asked is a person who was asked to deal with a case.
type Asked struct {
	User     string    `json:"user_id"`
	Name     string    `json:"name"`
	Role     string    `json:"role"`
	Step     int       `json:"step"`
	At       time.Time `json:"at"`
	Channels []string  `json:"channels" doc:"Where the person was told besides the inbox. How far each message got is listed under deliveries."`
}

// Link ties a case to something else.
type Link struct {
	Type string    `json:"type" enum:"change,object,principal,case,decision,external"`
	Ref  string    `json:"ref"`
	Note string    `json:"note,omitempty"`
	At   time.Time `json:"at"`
}

// Event is one line of the history. Lines are never changed.
type Event struct {
	At     time.Time      `json:"at"`
	By     string         `json:"by,omitempty" doc:"Empty for what datactl did itself"`
	Event  string         `json:"event"`
	Note   string         `json:"note,omitempty"`
	Detail map[string]any `json:"detail,omitempty"`
}

const caseColumns = `c.id::text, c.number, c.kind, c.severity, c.title, c.summary, c.state, c.present, COALESCE(c.source_id::text,''), COALESCE((SELECT name FROM sources WHERE id = c.source_id),''), c.goal, c.rule, c.facts, c.first_seen_at, c.last_seen_at, c.checked_at,
	COALESCE(c.assignee::text,''), COALESCE((SELECT display_name FROM users WHERE id = c.assignee),''), c.asked_role, c.answer_by, c.fix_by, COALESCE((SELECT display_name FROM users WHERE id = c.taken_by),''), c.taken_at,
	COALESCE((SELECT display_name FROM users WHERE id = c.fixed_by),''), c.fixed_at, c.exception_until, c.exception_reason, COALESCE((SELECT display_name FROM users WHERE id = c.exception_asked),''), COALESCE((SELECT display_name FROM users WHERE id = c.exception_by),''),
	COALESCE((SELECT display_name FROM users WHERE id = c.opened_by),''), c.opened_at, c.reopened, COALESCE((SELECT display_name FROM users WHERE id = c.closed_by),''), c.closed_at, c.close_note,
	EXISTS (SELECT 1 FROM case_asked a WHERE a.case_id = c.id AND a.user_id = $1 AND a.round = c.reopened), c.plan, c.step`

func (s *Service) scanCase(p *authn.Principal, r interface{ Scan(...any) error }) (*Case, error) {
	var c Case
	var id, source, assignee string
	var number int64
	var goal, facts, plan []byte
	var until *time.Time
	var reason, askedBy, approvedBy string
	var asked bool
	var step int
	if err := r.Scan(&id, &number, &c.Kind, &c.Severity, &c.Title, &c.Summary, &c.State, &c.Present, &source, &c.SourceName, &goal, &c.Rule, &facts, &c.FirstSeen, &c.LastSeen, &c.CheckedAt,
		&assignee, &c.AssigneeTo, &c.Role, &c.AnswerBy, &c.FixBy, &c.TakenBy, &c.TakenAt, &c.FixedBy, &c.FixedAt, &until, &reason, &askedBy, &approvedBy,
		&c.OpenedBy, &c.OpenedAt, &c.Reopened, &c.ClosedBy, &c.ClosedAt, &c.CloseNote, &asked, &plan, &step); err != nil {
		return nil, err
	}
	for _, x := range []struct {
		to           *string
		prefix, from string
	}{{&c.ID, "cas", id}, {&c.Source, "src", source}, {&c.Assignee, "usr", assignee}} {
		if x.from == "" {
			continue
		}
		u, err := ids.ParseUUID(x.from)
		if err != nil {
			return nil, err
		}
		*x.to = ids.Format(x.prefix, u)
	}
	c.Name = fmt.Sprintf("C-%d", number)
	if len(goal) > 0 {
		c.Goal = &Goal{}
		if err := json.Unmarshal(goal, c.Goal); err != nil {
			return nil, err
		}
	}
	if err := json.Unmarshal(facts, &c.Facts); err != nil {
		return nil, err
	}
	c.Plan, c.CurrentStep = &Plan{}, step+1
	if err := json.Unmarshal(plan, c.Plan); err != nil {
		return nil, err
	}
	if until != nil {
		c.Exception = &Exception{Until: *until, Reason: reason, AskedBy: askedBy, ApprovedBy: approvedBy}
	}
	row := row{rule: c.Rule, goal: c.Goal}
	c.Checkable = row.checkable()
	c.Overdue = c.ClosedAt == nil && c.State != "accepted" && c.FixBy != nil && c.FixBy.Before(s.now())
	c.Mine = c.ClosedAt == nil && p.Kind == "user" && c.Assignee == ids.Format("usr", p.ID)
	c.CanTake = c.State == "open" && p.Kind == "user" && asked
	return &c, nil
}

// visible limits cases to the caller's scope, and always shows a person what
// they were asked.
const visible = `($2 OR c.source_id = ANY($3::uuid[]) OR EXISTS (SELECT 1 FROM sources s WHERE s.id = c.source_id AND s.site_id = ANY($4::uuid[])) OR EXISTS (SELECT 1 FROM case_asked a WHERE a.case_id = c.id AND a.user_id = $1))`

// Filter narrows a list of cases.
type Filter struct {
	State    string // a state, or open for everything that is not finished
	Kind     string
	Severity string
	Source   ids.UUID
	Mine     bool
	Overdue  bool
	Nobody   bool
	Link     string // an identifier that a case is linked to or whose goal it is, such as chg_… or obj_…
	After    ids.UUID
	Limit    int
}

// List returns cases, newest first.
func (s *Service) List(ctx context.Context, p *authn.Principal, f Filter) ([]Case, error) {
	out := []Case{}
	all, sources, sites := p.Access.Filter(authz.CasesRead)
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+caseColumns+" FROM cases c WHERE "+visible+` AND ($5 = '' OR c.state = $5 OR $5 = 'unfinished' AND c.closed_at IS NULL) AND ($6 = '' OR c.kind = $6) AND ($7 = '' OR c.severity = $7)
			AND ($8::uuid IS NULL OR c.source_id = $8) AND (NOT $9 OR c.closed_at IS NULL AND c.assignee = $1) AND (NOT $10 OR c.closed_at IS NULL AND c.state <> 'accepted' AND c.fix_by < $11) AND (NOT $12 OR c.closed_at IS NULL AND c.assignee IS NULL)
			AND ($13::uuid IS NULL OR c.id < $13)
			AND ($15 = '' OR EXISTS (SELECT 1 FROM case_links l WHERE l.case_id = c.id AND l.ref = $15) OR c.goal->>'object_id' = $15)
			ORDER BY c.id DESC LIMIT $14`,
			p.ID.String(), all, sources, sites, f.State, f.Kind, f.Severity, text(f.Source), f.Mine, f.Overdue, s.now(), f.Nobody, text(f.After), f.Limit, f.Link)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := s.scanCase(p, rows)
			if err != nil {
				return err
			}
			c.Plan = nil
			out = append(out, *c)
		}
		return rows.Err()
	})
	return out, err
}

// Get returns one case with its history.
func (s *Service) Get(ctx context.Context, p *authn.Principal, id ids.UUID) (*Case, error) {
	var out *Case
	all, sources, sites := p.Access.Filter(authz.CasesRead)
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		c, err := s.scanCase(p, tx.QueryRow(ctx, "SELECT "+caseColumns+" FROM cases c WHERE c.id = $5 AND "+visible, p.ID.String(), all, sources, sites, id.String()))
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if c.State == "open" && p.Kind == "user" && !c.CanTake {
			var source ids.UUID
			if c.Source != "" {
				if source, err = ids.Parse("src", c.Source); err != nil {
					return err
				}
			}
			c.CanTake = s.mayWork(ctx, tx, p, source) == nil
		}
		rows, err := tx.Query(ctx, "SELECT u.id::text, u.display_name, a.role, a.step + 1, a.at, a.channels FROM case_asked a JOIN users u ON u.id = a.user_id WHERE a.case_id = $1 ORDER BY a.at, a.step, u.display_name", id.String())
		if err != nil {
			return err
		}
		for rows.Next() {
			var a Asked
			var user string
			if err := rows.Scan(&user, &a.Name, &a.Role, &a.Step, &a.At, &a.Channels); err != nil {
				rows.Close()
				return err
			}
			u, err := ids.ParseUUID(user)
			if err != nil {
				rows.Close()
				return err
			}
			a.User = ids.Format("usr", u)
			c.Asked = append(c.Asked, a)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if rows, err = tx.Query(ctx, "SELECT type, ref, note, added_at FROM case_links WHERE case_id = $1 ORDER BY added_at, ref LIMIT 500", id.String()); err != nil {
			return err
		}
		for rows.Next() {
			var l Link
			if err := rows.Scan(&l.Type, &l.Ref, &l.Note, &l.At); err != nil {
				rows.Close()
				return err
			}
			c.Links = append(c.Links, l)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if rows, err = tx.Query(ctx, "SELECT e.at, COALESCE((SELECT display_name FROM users WHERE id = e.user_id),''), e.event, e.note, e.detail FROM case_events e WHERE e.case_id = $1 ORDER BY e.at, e.id LIMIT 2000", id.String()); err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e Event
			if err := rows.Scan(&e.At, &e.By, &e.Event, &e.Note, &e.Detail); err != nil {
				return err
			}
			c.Events = append(c.Events, e)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		if s.Messenger != nil {
			if c.Deliveries, err = s.Messenger.Told(ctx, tx, id); err != nil {
				return err
			}
		}
		out = c
		return nil
	})
	return out, err
}

// Attention tells the overview what needs the caller.
func (s *Service) Attention(ctx context.Context, tx db.Tx, p *authn.Principal) ([]explorer.Attention, error) {
	var out []explorer.Attention
	all, sources, sites := p.Access.Filter(authz.CasesRead)
	args := []any{p.ID.String(), all, sources, sites}
	rows, err := tx.Query(ctx, `SELECT c.id::text, c.number, c.severity, c.title, c.state, c.answer_by FROM cases c WHERE c.closed_at IS NULL AND c.state IN ('open','taken') AND c.assignee = $1
		ORDER BY array_position(ARRAY['critical','high','medium','low'], c.severity), c.opened_at LIMIT 10`, p.ID.String())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, severity, title, state string
		var number int64
		var by *time.Time
		if err := rows.Scan(&id, &number, &severity, &title, &state, &by); err != nil {
			rows.Close()
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			rows.Close()
			return nil, err
		}
		a := explorer.Attention{Kind: "case", Severity: severity, Title: title, Why: fmt.Sprintf("You have taken C-%d. It closes when a fresh look shows that the problem is gone.", number), Action: "Continue", Link: "/cases/" + ids.Format("cas", u)}
		if state == "open" {
			a.Why, a.Action = fmt.Sprintf("You are asked to deal with C-%d. If you do not answer, the next person is asked.", number), "Take it"
		}
		out = append(out, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var nobody, late int
	if err := tx.QueryRow(ctx, "SELECT count(*) FILTER (WHERE c.assignee IS NULL), count(*) FILTER (WHERE c.fix_by < $5 AND c.state <> 'accepted') FROM cases c WHERE c.closed_at IS NULL AND "+visible, append(args, s.now())...).Scan(&nobody, &late); err != nil {
		return nil, err
	}
	if nobody > 0 && (p.Access.CanSomewhere(authz.CasesWork) || p.Access.CanSomewhere(authz.CasesManage)) {
		out = append(out, explorer.Attention{Kind: "case", Severity: "high", Title: many(nobody, "case has nobody", "cases have nobody"), Why: "No owner, deputy or manager could be asked.", Action: "Give them to somebody", Link: "/cases?nobody=true"})
	}
	if late > 0 && p.Access.CanSomewhere(authz.CasesManage) {
		out = append(out, explorer.Attention{Kind: "case", Severity: "high", Title: many(late, "case is late", "cases are late"), Why: "The time to fix them has passed.", Action: "Look at them", Link: "/cases?overdue=true"})
	}
	return out, nil
}

func many(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, more)
}

type body[T any] struct{ Body T }

// Register adds the case operations to the API.
func (s *Service) Register(a *api.API) {
	const tag = "Cases"
	one := func(c *Case, err error) (*body[Case], error) {
		if err != nil {
			return nil, err
		}
		return &body[Case]{*c}, nil
	}
	type listIn struct {
		api.Limit
		After    string `query:"after" maxLength:"40"`
		State    string `query:"state" enum:"open,taken,fixed,verified,accepted,closed,unfinished,"`
		Kind     string `query:"kind" enum:"exposure,access_change,ownership,coverage,change,blocked,incident,ai,other,"`
		Severity string `query:"severity" enum:"critical,high,medium,low,"`
		Source   string `query:"source" maxLength:"40"`
		Mine     bool   `query:"mine" doc:"Only cases that wait for you"`
		Overdue  bool   `query:"overdue"`
		Nobody   bool   `query:"nobody" doc:"Only cases for which nobody could be asked"`
		Link     string `query:"link" maxLength:"60" doc:"Only cases that are linked to this identifier, for example a change, or whose goal is this object"`
	}
	// People without any role still see the cases they were asked about.
	api.Register(a, api.Op{ID: "list-cases", Method: http.MethodGet, Path: "/api/v1/cases", Tag: tag, SignedIn: true, Summary: "List cases", Description: "Within the caller's scope, and always those the caller was asked about."},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*body[api.Page[Case]], error) {
			f := Filter{State: in.State, Kind: in.Kind, Severity: in.Severity, Mine: in.Mine, Overdue: in.Overdue, Nobody: in.Nobody, Link: in.Link, Limit: in.Limit.Limit + 1}
			var err error
			if in.Source != "" {
				if f.Source, err = ids.Parse("src", in.Source); err != nil {
					return nil, err
				}
			}
			if in.After != "" {
				if f.After, err = ids.Parse("cas", in.After); err != nil {
					return nil, err
				}
			}
			list, err := s.List(ctx, p, f)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Case]]{api.PageOf(list, in.Limit.Limit, func(c Case) string { return c.ID })}, nil
		})
	type newIn struct{ Body New }
	api.Register(a, api.Op{ID: "open-case", Method: http.MethodPost, Path: "/api/v1/cases", Tag: tag, Permission: authz.CasesWork, Scoped: true, Status: http.StatusCreated, Summary: "Open a case"},
		func(ctx context.Context, p *authn.Principal, in *newIn) (*body[Case], error) {
			return one(s.Open(ctx, p, in.Body))
		})
	api.Register(a, api.Op{ID: "get-case", Method: http.MethodGet, Path: "/api/v1/cases/{id}", Tag: tag, SignedIn: true, Summary: "Show a case with its history"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Case], error) {
			id, err := ids.Parse("cas", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Get(ctx, p, id))
		})
	type takeIn struct {
		api.PathID
		Body struct {
			Over bool `json:"take_over" doc:"Take it even when somebody else has it. Needs the right to work on cases."`
		}
	}
	api.Register(a, api.Op{ID: "take-case", Method: http.MethodPost, Path: "/api/v1/cases/{id}/take", Tag: tag, SignedIn: true, Summary: "Take a case", Description: "A personal promise to deal with it. Whoever was asked can do this, and everybody who may work on cases. It stops the escalation. The problem stays open."},
		func(ctx context.Context, p *authn.Principal, in *takeIn) (*body[Case], error) {
			id, err := ids.Parse("cas", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Take(ctx, p, id, in.Body.Over))
		})
	type assignIn struct {
		api.PathID
		Body struct {
			User string `json:"user_id" maxLength:"40"`
			Note string `json:"note" maxLength:"1000"`
		}
	}
	api.Register(a, api.Op{ID: "assign-case", Method: http.MethodPost, Path: "/api/v1/cases/{id}/assign", Tag: tag, SignedIn: true, Summary: "Hand a case to somebody else", Description: "The other person still has to take it."},
		func(ctx context.Context, p *authn.Principal, in *assignIn) (*body[Case], error) {
			id, err := ids.Parse("cas", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Assign(ctx, p, id, in.Body.User, in.Body.Note))
		})
	type noteIn struct {
		api.PathID
		Body struct {
			Note string `json:"note" minLength:"3" maxLength:"4000"`
		}
	}
	for _, x := range []struct {
		op, path, summary, description string
		fn                             func(context.Context, *authn.Principal, ids.UUID, string) (*Case, error)
	}{
		{"note-case", "notes", "Add a note", "Notes are kept as they are written.", s.AddNote},
		{"fix-case", "fixed", "Say that the problem is fixed", "datactl looks at the source again. The case closes only when that look shows that the problem is gone.", s.Fixed},
		{"close-case", "close", "Close a case that only people can judge", "Refused while a look shows that the problem is still there. For critical and high cases somebody other than the person who fixed it has to close it.", s.Close},
	} {
		api.Register(a, api.Op{ID: x.op, Method: http.MethodPost, Path: "/api/v1/cases/{id}/" + x.path, Tag: tag, SignedIn: true, Summary: x.summary, Description: x.description},
			func(ctx context.Context, p *authn.Principal, in *noteIn) (*body[Case], error) {
				id, err := ids.Parse("cas", in.ID)
				if err != nil {
					return nil, err
				}
				return one(x.fn(ctx, p, id, in.Body.Note))
			})
	}
	api.Register(a, api.Op{ID: "check-case", Method: http.MethodPost, Path: "/api/v1/cases/{id}/check", Tag: tag, SignedIn: true, Status: http.StatusAccepted, Summary: "Look at the source again now"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Case], error) {
			id, err := ids.Parse("cas", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Check(ctx, p, id))
		})
	type exceptionIn struct {
		api.PathID
		Body struct {
			Until  time.Time `json:"until"`
			Reason string    `json:"reason" minLength:"10" maxLength:"2000"`
		}
	}
	api.Register(a, api.Op{ID: "ask-exception", Method: http.MethodPost, Path: "/api/v1/cases/{id}/exception", Tag: tag, SignedIn: true, Summary: "Ask to live with a problem until a date", Description: "Somebody else who may approve changes to the source decides. The case comes back when the exception ends."},
		func(ctx context.Context, p *authn.Principal, in *exceptionIn) (*body[Case], error) {
			id, err := ids.Parse("cas", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.AskException(ctx, p, id, in.Body.Until, in.Body.Reason))
		})
	type decideIn struct {
		api.PathID
		Body struct {
			Approve bool   `json:"approve"`
			Note    string `json:"note" maxLength:"2000"`
		}
	}
	api.Register(a, api.Op{ID: "decide-exception", Method: http.MethodPost, Path: "/api/v1/cases/{id}/exception/decision", Tag: tag, Permission: authz.ChangesApprove, Scoped: true, StepUp: true, Summary: "Approve or refuse an exception"},
		func(ctx context.Context, p *authn.Principal, in *decideIn) (*body[Case], error) {
			id, err := ids.Parse("cas", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.DecideException(ctx, p, id, in.Body.Approve, in.Body.Note))
		})
	type linkIn struct {
		api.PathID
		Body struct {
			Type string `json:"type" enum:"change,object,principal,case,decision,external"`
			Ref  string `json:"ref" minLength:"1" maxLength:"500"`
			Note string `json:"note" maxLength:"500"`
		}
	}
	api.Register(a, api.Op{ID: "link-case", Method: http.MethodPost, Path: "/api/v1/cases/{id}/links", Tag: tag, SignedIn: true, Summary: "Link a case to a change, an object or something outside"},
		func(ctx context.Context, p *authn.Principal, in *linkIn) (*body[Case], error) {
			id, err := ids.Parse("cas", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Link(ctx, p, id, in.Body.Type, strings.TrimSpace(in.Body.Ref), in.Body.Note))
		})

	api.Register(a, api.Op{ID: "list-case-plans", Method: http.MethodGet, Path: "/api/v1/case-plans", Tag: tag, Permission: authz.CasesRead, Scoped: true, Summary: "Show who is asked, in which order and how fast"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[PlanVersion]], error) {
			list, err := s.Plans(ctx, p)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[PlanVersion]]{api.PageOf(list, 100, func(PlanVersion) string { return "" })}, nil
		})
	type planIn struct {
		Severity string `path:"severity" enum:"critical,high,medium,low"`
		Body     struct {
			Plan Plan       `json:"plan"`
			From *time.Time `json:"from,omitempty" doc:"When it starts. A plan that gives people less time starts a day from now at the earliest, and they are told."`
		}
	}
	api.Register(a, api.Op{ID: "set-case-plan", Method: http.MethodPut, Path: "/api/v1/case-plans/{severity}", Tag: tag, Permission: authz.CasesManage, Summary: "Set the escalation plan for a severity", Description: "New cases use it. Open cases keep the plan they started with."},
		func(ctx context.Context, p *authn.Principal, in *planIn) (*body[api.Page[PlanVersion]], error) {
			list, err := s.SetPlan(ctx, p, in.Severity, in.Body.Plan, in.Body.From)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[PlanVersion]]{api.PageOf(list, 100, func(PlanVersion) string { return "" })}, nil
		})
	api.Register(a, api.Op{ID: "list-case-rooms", Method: http.MethodGet, Path: "/api/v1/case-rooms", Tag: tag, Permission: authz.CasesRead, Scoped: true, Summary: "List team channels that hear about cases"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Room]], error) {
			list, err := s.Rooms(ctx, p)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Room]]{api.PageOf(list, 200, func(Room) string { return "" })}, nil
		})
	type roomIn struct {
		Channel string `path:"channel" maxLength:"40"`
		Body    struct {
			MinSeverity string `json:"min_severity" enum:"critical,high,medium,low," doc:"Empty stops the messages"`
		}
	}
	api.Register(a, api.Op{ID: "set-case-room", Method: http.MethodPut, Path: "/api/v1/case-rooms/{channel}", Tag: tag, Permission: authz.CasesManage, Summary: "Have a team channel hear about cases", Description: "A message to a team never counts as having asked a person. A paging service is told when a case is taken and when it is solved."},
		func(ctx context.Context, p *authn.Principal, in *roomIn) (*body[api.Page[Room]], error) {
			list, err := s.SetRoom(ctx, p, in.Channel, in.Body.MinSeverity)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Room]]{api.PageOf(list, 200, func(Room) string { return "" })}, nil
		})
	api.Register(a, api.Op{ID: "list-case-rules", Method: http.MethodGet, Path: "/api/v1/case-rules", Tag: tag, Permission: authz.CasesRead, Scoped: true, Summary: "List the rules that open cases"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Rule]], error) {
			list, err := s.Rules(ctx, p)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Rule]]{api.PageOf(list, 100, func(Rule) string { return "" })}, nil
		})
	type ruleIn struct {
		Rule string `path:"rule" maxLength:"60"`
		Body struct {
			Enabled  bool   `json:"enabled"`
			Severity string `json:"severity" enum:"critical,high,medium,low," doc:"Empty leaves the choice to the rule"`
		}
	}
	api.Register(a, api.Op{ID: "set-case-rule", Method: http.MethodPut, Path: "/api/v1/case-rules/{rule}", Tag: tag, Permission: authz.CasesManage, Summary: "Turn a rule on or off, or fix its severity"},
		func(ctx context.Context, p *authn.Principal, in *ruleIn) (*body[api.Page[Rule]], error) {
			list, err := s.SetRule(ctx, p, in.Rule, in.Body.Enabled, in.Body.Severity)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Rule]]{api.PageOf(list, 100, func(Rule) string { return "" })}, nil
		})
}
