package changes

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/scan"
)

const changeColumns = `c.id::text, c.source_id::text, s.name, c.kind, c.title, c.reason, c.state, c.plan_digest, COALESCE(c.reverses::text,''),
	COALESCE((SELECT x.id::text FROM changes x WHERE x.reverses = c.id AND x.state NOT IN ('refused','cancelled','expired','failed') LIMIT 1),''),
	COALESCE((SELECT u.display_name FROM users u WHERE u.id = c.proposed_by),''), c.proposed_at, COALESCE((SELECT u.display_name FROM users u WHERE u.id = c.decided_by),''), c.decided_at, c.decision_note,
	c.execute_by, COALESCE((SELECT u.display_name FROM users u WHERE u.id = c.executed_by),''), c.applied_at, c.verified_at, c.outcome, c.observed,
	c.closed_at, COALESCE((SELECT u.display_name FROM users u WHERE u.id = c.closed_by),''), c.close_note,
	(SELECT count(*) FROM change_items i WHERE i.change_id = c.id), (SELECT count(*) FROM change_items i WHERE i.change_id = c.id AND i.state IN ('done','already'))`

func scanChange(r interface{ Scan(...any) error }, more ...any) (Change, error) {
	var c Change
	var id, source, reverses, reversedBy string
	var observed []byte
	dest := append([]any{&id, &source, &c.SourceName, &c.Kind, &c.Title, &c.Reason, &c.State, &c.Digest, &reverses, &reversedBy, &c.ProposedBy, &c.ProposedAt, &c.DecidedBy, &c.DecidedAt,
		&c.DecisionNote, &c.ExecuteBy, &c.ExecutedBy, &c.AppliedAt, &c.VerifiedAt, &c.Outcome, &observed, &c.ClosedAt, &c.ClosedBy, &c.CloseNote, &c.Steps, &c.StepsDone}, more...)
	if err := r.Scan(dest...); err != nil {
		return c, err
	}
	for _, x := range []struct {
		to     *string
		prefix string
		from   string
	}{{&c.ID, "chg", id}, {&c.Source, "src", source}, {&c.Reverses, "chg", reverses}, {&c.ReversedBy, "chg", reversedBy}} {
		if x.from == "" {
			continue
		}
		u, err := ids.ParseUUID(x.from)
		if err != nil {
			return c, err
		}
		*x.to = ids.Format(x.prefix, u)
	}
	if len(observed) > 0 {
		c.Observed = &Observation{}
		return c, json.Unmarshal(observed, c.Observed)
	}
	return c, nil
}

// Filter narrows a list of changes.
type Filter struct {
	State  string
	Source ids.UUID
	After  ids.UUID
	Limit  int
}

// List returns changes, newest first.
func (s *Service) List(ctx context.Context, p *authn.Principal, f Filter) ([]Change, error) {
	out := []Change{}
	all, sources, sites := p.Access.Filter(authz.ChangesRead)
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+changeColumns+` FROM changes c JOIN sources s ON s.id = c.source_id WHERE ($1 OR c.source_id = ANY($2::uuid[]) OR s.site_id = ANY($3::uuid[]))
			AND ($4 = '' OR c.state = $4 OR $4 = 'open' AND c.closed_at IS NULL) AND ($5::uuid IS NULL OR c.source_id = $5) AND ($6::uuid IS NULL OR c.id < $6)
			ORDER BY c.id DESC LIMIT $7`, all, sources, sites, f.State, nilText(f.Source), nilText(f.After), f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanChange(rows)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// Get returns one change with its plan, progress and history.
func (s *Service) Get(ctx context.Context, p *authn.Principal, id ids.UUID) (*Change, error) {
	var out *Change
	all, sources, sites := p.Access.Filter(authz.ChangesRead)
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var plan []byte
		c, err := scanChange(tx.QueryRow(ctx, "SELECT "+changeColumns+", c.plan FROM changes c JOIN sources s ON s.id = c.source_id WHERE c.id = $4 AND ($1 OR c.source_id = ANY($2::uuid[]) OR s.site_id = ANY($3::uuid[]))",
			all, sources, sites, id.String()), &plan)
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		c.Plan = &Plan{}
		if err := json.Unmarshal(plan, c.Plan); err != nil {
			return err
		}
		if c.Plan.Items == nil {
			c.Plan.Items = []PlanItem{}
		}
		items, err := loadItems(ctx, tx, id)
		if err != nil {
			return err
		}
		for _, it := range items {
			x := Item{State: it.state, Observed: it.observed, Attempts: it.attempts, SentAt: it.sentAt, FinishedAt: it.finished, Note: it.note}
			if it.seq <= len(c.Plan.Items) {
				x.PlanItem = c.Plan.Items[it.seq-1]
			} else {
				x.PlanItem = PlanItem{Type: it.kind, ID: fact{kind: it.kind, id: it.target}.publicID(), Text: it.before.Text, Before: it.before}
			}
			c.Items = append(c.Items, x)
		}
		if c.Progress, err = progress(ctx, tx, id, c.State); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT e.at, COALESCE((SELECT u.display_name FROM users u WHERE u.id = e.user_id),''), e.event, e.note FROM change_events e WHERE e.change_id = $1 ORDER BY e.at, e.id LIMIT 500", id.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e Event
			if err := rows.Scan(&e.At, &e.By, &e.Event, &e.Note); err != nil {
				return err
			}
			c.Events = append(c.Events, e)
		}
		out = &c
		return rows.Err()
	})
	return out, err
}

// progress tells what the work behind a change waits for.
func progress(ctx context.Context, tx db.Tx, id ids.UUID, state string) (*Progress, error) {
	kind := map[string]string{"planning": JobPlan, "executing": JobExecute, "applied": JobObserve, "partial": JobObserve, "paused": JobObserve}[state]
	if kind == "" {
		return nil, nil
	}
	var p Progress
	var js string
	var at time.Time
	err := tx.QueryRow(ctx, "SELECT attempts, max_attempts, state, run_at, COALESCE(error_detail,'') FROM jobs WHERE kind = $1 AND dedupe_key = $2 AND state IN ('queued','leased') ORDER BY created_at DESC LIMIT 1", kind, id.String()).
		Scan(&p.Attempt, &p.Of, &js, &at, &p.Problem)
	if db.IsNoRows(err) {
		return nil, nil
	}
	if js == "queued" && p.Attempt > 0 {
		p.NextAt = &at
	}
	return &p, err
}

// Readiness says whether a source can be changed from datactl.
type Readiness struct {
	Possible  bool                   `json:"possible" doc:"The account for changes answers"`
	Identity  string                 `json:"identity,omitempty"`
	Problem   string                 `json:"problem,omitempty"`
	Kinds     []connector.ChangeKind `json:"kinds" doc:"What this connector can change, with the script that sets up an account for it"`
	CheckedAt time.Time              `json:"checked_at"`
}

// Ready tests the account for changes without changing anything.
func (s *Service) Ready(ctx context.Context, p *authn.Principal, source ids.UUID) (*Readiness, error) {
	src := scan.Source{ID: source}
	if err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, _, err := scoped(ctx, tx, p, authz.ChangesRead, source); err != nil {
			return err
		}
		return scan.LoadSource(ctx, tx, &src)
	}); err != nil {
		return nil, err
	}
	out := &Readiness{Kinds: []connector.ChangeKind{}, CheckedAt: s.now()}
	if c, ok := connector.Lookup(src.Kind); ok && len(c.Descriptor().Changes) > 0 {
		out.Kinds = c.Descriptor().Changes
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c, err := s.Exec.ConnectChanger(ctx, p.Tenant, src)
	if err == nil {
		defer func() { _ = c.Close() }()
		out.Identity, err = c.Identity(ctx)
	}
	if err != nil {
		_, out.Problem = hopeless(err)
		return out, nil
	}
	out.Possible = true
	return out, nil
}

type body[T any] struct{ Body T }

// Register adds the change operations to the API.
func (s *Service) Register(a *api.API) {
	const tag = "Changes"
	one := func(c *Change, err error) (*body[Change], error) {
		if err != nil {
			return nil, err
		}
		return &body[Change]{*c}, nil
	}
	type listIn struct {
		api.Limit
		After  string `query:"after" maxLength:"40"`
		Source string `query:"source" maxLength:"40"`
		State  string `query:"state" enum:"open,planning,proposed,approved,refused,cancelled,expired,executing,paused,applied,partial,failed,verified,unverified,reversed," doc:"open means that something is still to be done"`
	}
	api.Register(a, api.Op{ID: "list-changes", Method: http.MethodGet, Path: "/api/v1/changes", Tag: tag, Permission: authz.ChangesRead, Scoped: true, Summary: "List changes at providers"},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*body[api.Page[Change]], error) {
			f := Filter{State: in.State, Limit: in.Limit.Limit + 1}
			var err error
			if in.Source != "" {
				if f.Source, err = ids.Parse("src", in.Source); err != nil {
					return nil, err
				}
			}
			if in.After != "" {
				if f.After, err = ids.Parse("chg", in.After); err != nil {
					return nil, err
				}
			}
			list, err := s.List(ctx, p, f)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Change]]{api.PageOf(list, in.Limit.Limit, func(c Change) string { return c.ID })}, nil
		})
	type proposeIn struct{ Body Proposal }
	api.Register(a, api.Op{ID: "propose-change", Method: http.MethodPost, Path: "/api/v1/changes", Tag: tag, Permission: authz.ChangesPropose, Scoped: true, Status: http.StatusCreated,
		Summary:     "Propose to remove permissions",
		Description: "Stores the wish and makes the plan in the background: datactl reads the live state of each permission and works out everything the removal ends. Nothing is changed. Another person has to approve the plan."},
		func(ctx context.Context, p *authn.Principal, in *proposeIn) (*body[Change], error) {
			return one(s.Propose(ctx, p, in.Body))
		})
	api.Register(a, api.Op{ID: "get-change", Method: http.MethodGet, Path: "/api/v1/changes/{id}", Tag: tag, Permission: authz.ChangesRead, Scoped: true, Summary: "Show a change with its plan, progress and history"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Change], error) {
			id, err := ids.Parse("chg", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Get(ctx, p, id))
		})
	type decideIn struct {
		api.PathID
		Body Decision
	}
	api.Register(a, api.Op{ID: "decide-change", Method: http.MethodPost, Path: "/api/v1/changes/{id}/decision", Tag: tag, Permission: authz.ChangesApprove, Scoped: true, StepUp: true,
		Summary:     "Approve or refuse a change",
		Description: "The person who proposed a change cannot decide about it. An approval holds for 72 hours and only for the plan with this digest. It is refused when the change would end more by now than the plan says."},
		func(ctx context.Context, p *authn.Principal, in *decideIn) (*body[Change], error) {
			id, err := ids.Parse("chg", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Decide(ctx, p, id, in.Body))
		})
	api.Register(a, api.Op{ID: "execute-change", Method: http.MethodPost, Path: "/api/v1/changes/{id}/execute", Tag: tag, Permission: authz.ChangesExecute, Scoped: true, StepUp: true, Status: http.StatusAccepted,
		Summary:     "Carry out an approved change or continue a paused one",
		Description: "Checks the approval again, compares every permission with the plan and changes nothing that differs. The effect is observed afterwards with the account that scans."},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Change], error) {
			id, err := ids.Parse("chg", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Execute(ctx, p, id))
		})
	type reasonIn struct {
		api.PathID
		Body struct {
			Reason string `json:"reason" minLength:"3" maxLength:"2000"`
		}
	}
	for _, x := range []struct {
		op string
		by authz.Permission
		as int
		// what the operation does
		summary, description string
		fn                   func(context.Context, *authn.Principal, ids.UUID, string) (*Change, error)
	}{
		{"pause", authz.ChangesExecute, 0, "Stop a running change before its next step", "A step that has been sent is finished first.", s.Pause},
		{"cancel", authz.ChangesPropose, 0, "Withdraw what has not been done yet", "Steps that were done stay done. Take them back with a reversal if that is wanted.", s.Cancel},
		{"close", authz.ChangesApprove, 0, "Accept a change that did not end as planned", "Partial, failed and unverified changes stay open until a person takes responsibility for what is left.", s.Accept},
		{"reverse", authz.ChangesPropose, http.StatusCreated, "Propose to put back what a change removed", "Creates a change of its own that another person approves. It puts back only what datactl removed, and only where nobody decided something newer.", s.Reverse},
	} {
		api.Register(a, api.Op{ID: x.op + "-change", Method: http.MethodPost, Path: "/api/v1/changes/{id}/" + x.op, Tag: tag, Permission: x.by, Scoped: true, Status: x.as, Summary: x.summary, Description: x.description},
			func(ctx context.Context, p *authn.Principal, in *reasonIn) (*body[Change], error) {
				id, err := ids.Parse("chg", in.ID)
				if err != nil {
					return nil, err
				}
				return one(x.fn(ctx, p, id, in.Body.Reason))
			})
	}
	api.Register(a, api.Op{ID: "check-change-account", Method: http.MethodGet, Path: "/api/v1/sources/{id}/change-account", Tag: tag, Permission: authz.ChangesRead, Scoped: true,
		Summary: "Test the account that makes changes at a source", Description: "Signs in and changes nothing. Also returns the script that sets up an account with the least privileges."},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[Readiness], error) {
			id, err := ids.Parse("src", in.ID)
			if err != nil {
				return nil, err
			}
			r, err := s.Ready(ctx, p, id)
			if err != nil {
				return nil, err
			}
			return &body[Readiness]{*r}, nil
		})
}
