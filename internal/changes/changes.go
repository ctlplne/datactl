// Package changes is the only way datactl changes anything at a provider. One
// person asks for a change, datactl reads the live state and works out the
// exact plan and its effect, another person approves that plan, the executor
// compares every target with what was reviewed before it acts, and the result
// is observed with the identity that scans. A lost answer is looked up, never
// repeated blindly, and a change can be taken back as long as nobody decided
// something newer.
package changes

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

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/scan"
)

// Errors mapped to API answers.
var (
	ErrInvalid  = errors.New("changes: invalid change")
	ErrNotFound = errors.New("changes: not found or outside your scope")
	ErrState    = errors.New("changes: not possible in this state")
	ErrOwnWork  = errors.New("changes: someone other than the person who proposed it must decide")
	ErrStale    = errors.New("changes: the plan is not up to date")
	// ErrUnconfirmed means that an approver has to say that they know what could
	// not be looked at.
	ErrUnconfirmed = errors.New("changes: some of the permissions that this plan rests on could not be read again, so more or fewer people may lose access; approve it with accept_unconfirmed if that is acceptable")
	ErrGone        = errors.New("changes: the permission is not there any more")
)

func init() {
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrState, http.StatusConflict, "wrong_state")
	api.MapError(ErrOwnWork, http.StatusForbidden, "own_work")
	api.MapError(ErrStale, http.StatusConflict, "plan_changed")
	api.MapError(ErrUnconfirmed, http.StatusConflict, "unconfirmed_impact")
	api.MapError(ErrGone, http.StatusConflict, "permission_gone")
}

const (
	approvalLife = 72 * time.Hour
	proposalLife = 14 * 24 * time.Hour
	maxItems     = 200
	keepObjects  = 20 // objects whose other readers are checked afterwards
	keepReaders  = 25 // readers for each of them
)

// Kinds of changes.
const (
	RemoveAccess  = "remove_access"
	RestoreAccess = "restore_access"
)

// Service runs the change contract.
type Service struct {
	DB   *db.DB
	Exec *scan.Executor
	Log  *slog.Logger
	Now  func() time.Time
	// Ended hears about every change that has ended, well or not, and about
	// every later decision to accept what is left.
	Ended func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error
}

func (s *Service) ended(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
	if s.Ended == nil {
		return nil
	}
	return s.Ended(ctx, tx, tenant, source)
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

// PlanItem is one permission in a plan.
type PlanItem struct {
	Type      string           `json:"type" enum:"membership,grant"`
	ID        string           `json:"id"`
	Text      string           `json:"text"`
	Statement string           `json:"statement" doc:"What will be sent to the provider"`
	Undo      string           `json:"undo" doc:"What would take it back"`
	Before    connector.Target `json:"before" doc:"Its live state when the plan was made. The step runs only while it is still the same."`
}

// Keeper is an identity that must still have its access afterwards.
type Keeper struct {
	Principal access.PrincipalBrief `json:"principal"`
	Object    string                `json:"object_id"`
	Path      string                `json:"path"`
	State     access.State          `json:"state"`
}

// Goal is the access that somebody wants to end.
type Goal struct {
	Principal string `json:"principal_id" maxLength:"40"`
	Object    string `json:"object_id" maxLength:"40"`
	Action    string `json:"action" enum:"read,write,delete,admin,share,list,"`
}

// Plan is what the approver decides about. Its digest covers every member.
type Plan struct {
	Schema      int            `json:"schema"`
	Source      string         `json:"source_id"`
	SourceName  string         `json:"source_name"`
	Settings    string         `json:"settings" doc:"Digest of the connection settings; the plan is for this server only"`
	Kind        string         `json:"kind" enum:"remove_access,restore_access"`
	Identity    string         `json:"identity" doc:"The account that will make the change"`
	Items       []PlanItem     `json:"items"`
	Canary      int            `json:"canary" doc:"Stop after this many steps and check their effect; 0 runs all of them"`
	Goal        *Goal          `json:"goal,omitempty"`
	Impact      *access.Impact `json:"impact,omitempty" doc:"Every access that a removal ends or narrows, or that a restoration brings back"`
	Keeps       []Keeper       `json:"keeps" doc:"Accesses to the same data that must remain; the result is checked against them"`
	CollectedAt *time.Time     `json:"collected_at,omitempty" doc:"Age of the permissions that the impact rests on"`
	SimulatedAt time.Time      `json:"simulated_at"`
	Recovery    string         `json:"recovery"`
}

func (p *Plan) action() string {
	if p.Goal != nil && p.Goal.Action != "" {
		return p.Goal.Action
	}
	return "read"
}

// Item is the progress of one permission.
type Item struct {
	PlanItem
	State      string     `json:"state" enum:"waiting,sent,done,already,conflict,refused,failed,uncertain,cancelled"`
	Observed   string     `json:"observed,omitempty" enum:"confirmed,contradicted," doc:"What a fresh look at the source showed"`
	Attempts   int        `json:"attempts"`
	SentAt     *time.Time `json:"sent_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Note       string     `json:"note,omitempty"`
}

// Event is one line of the history.
type Event struct {
	At    time.Time `json:"at"`
	By    string    `json:"by,omitempty"`
	Event string    `json:"event"`
	Note  string    `json:"note,omitempty"`
}

// Progress tells what the background work for a change is doing.
type Progress struct {
	Attempt int        `json:"attempt"`
	Of      int        `json:"of"`
	NextAt  *time.Time `json:"next_at,omitempty" doc:"When it is tried again"`
	Problem string     `json:"problem,omitempty" doc:"Why the last attempt did not finish"`
}

// Change is a reviewed change.
type Change struct {
	ID           string       `json:"id"`
	Source       string       `json:"source_id"`
	SourceName   string       `json:"source_name"`
	Kind         string       `json:"kind" enum:"remove_access,restore_access"`
	Title        string       `json:"title"`
	Reason       string       `json:"reason"`
	State        string       `json:"state" enum:"planning,proposed,approved,refused,cancelled,expired,executing,paused,applied,partial,failed,verified,unverified,reversed"`
	Digest       string       `json:"digest,omitempty" doc:"Send this with a decision; it proves which plan was read"`
	Reverses     string       `json:"reverses,omitempty"`
	ReversedBy   string       `json:"reversed_by,omitempty"`
	ProposedBy   string       `json:"proposed_by"`
	ProposedAt   time.Time    `json:"proposed_at"`
	DecidedBy    string       `json:"decided_by,omitempty"`
	DecidedAt    *time.Time   `json:"decided_at,omitempty"`
	DecisionNote string       `json:"decision_note,omitempty"`
	ExecuteBy    *time.Time   `json:"execute_by,omitempty" doc:"The approval ends then"`
	ExecutedBy   string       `json:"executed_by,omitempty"`
	AppliedAt    *time.Time   `json:"applied_at,omitempty"`
	VerifiedAt   *time.Time   `json:"verified_at,omitempty"`
	Outcome      string       `json:"outcome,omitempty"`
	Observed     *Observation `json:"observed,omitempty"`
	ClosedAt     *time.Time   `json:"closed_at,omitempty" doc:"Nothing is left to do"`
	ClosedBy     string       `json:"closed_by,omitempty"`
	CloseNote    string       `json:"close_note,omitempty"`
	Steps        int          `json:"steps"`
	StepsDone    int          `json:"steps_done"`
	Plan         *Plan        `json:"plan,omitempty"`
	Items        []Item       `json:"items,omitempty"`
	Progress     *Progress    `json:"progress,omitempty"`
	Events       []Event      `json:"events,omitempty"`
}

// Observation compares what a change should have done with what a fresh look at
// the source shows.
type Observation struct {
	At         time.Time `json:"at"`
	GoalState  string    `json:"goal_state,omitempty" doc:"State of the access that should have ended"`
	Ended      int       `json:"ended" doc:"Accesses that ended as predicted"`
	Kept       int       `json:"kept" doc:"Accesses that were to remain and do"`
	StillThere []string  `json:"still_there" doc:"What should have ended and did not"`
	Lost       []string  `json:"lost" doc:"What should have remained and did not"`
	// What the source did not let datactl read again. Nothing is claimed about it.
	Unconfirmed []string `json:"unconfirmed,omitempty" doc:"What could not be looked at again, so nothing is claimed about it"`
}

// Proposal is the input for a new change.
type Proposal struct {
	Title       string   `json:"title" minLength:"3" maxLength:"200"`
	Reason      string   `json:"reason" minLength:"10" maxLength:"2000" doc:"Why this access should end; the approver reads it"`
	Memberships []string `json:"memberships" maxItems:"200" nullable:"false"`
	Grants      []string `json:"grants" maxItems:"200" nullable:"false"`
	Goal        *Goal    `json:"goal,omitempty" doc:"The access that should end; the plan and the result are checked against it"`
	Canary      int      `json:"canary" minimum:"0" maximum:"200" doc:"Stop after this many steps and check their effect; 0 runs all of them"`
}

type fact struct {
	kind   string
	id     ids.UUID
	source ids.UUID
	ref    string
	before connector.Target // for a restoration, what it goes back to
}

func (f fact) publicID() string {
	return ids.Format(map[string]string{"membership": "mem", "grant": "agr"}[f.kind], f.id)
}

func factTable(kind string) string {
	return map[string]string{"membership": "memberships", "grant": "grants"}[kind]
}

func loadFacts(ctx context.Context, tx db.Tx, memberships, grants []string) ([]fact, error) {
	var out []fact
	seen := map[string]bool{}
	for _, x := range []struct {
		kind, prefix string
		list         []string
	}{{"membership", "mem", memberships}, {"grant", "agr", grants}} {
		for _, id := range x.list {
			u, err := ids.Parse(x.prefix, id)
			if err != nil {
				return nil, err
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			f := fact{kind: x.kind, id: u}
			var source string
			err = tx.QueryRow(ctx, "SELECT source_id::text, change_ref FROM "+factTable(x.kind)+" WHERE id = $1 AND ended_at IS NULL", u.String()).Scan(&source, &f.ref)
			if db.IsNoRows(err) {
				return nil, fmt.Errorf("%w: %s is no longer known. Read the permissions of the source again", ErrGone, id)
			}
			if err != nil {
				return nil, err
			}
			if f.ref == "" {
				return nil, fmt.Errorf("%w: datactl does not know how to remove %s at this provider", ErrInvalid, id)
			}
			if f.source, err = ids.ParseUUID(source); err != nil {
				return nil, err
			}
			if len(out) > 0 && out[0].source != f.source {
				return nil, fmt.Errorf("%w: one change covers one source", ErrInvalid)
			}
			out = append(out, f)
		}
	}
	if len(out) == 0 || len(out) > maxItems {
		return nil, fmt.Errorf("%w: name between 1 and %d permissions", ErrInvalid, maxItems)
	}
	return out, nil
}

// scoped reads a source inside the caller's authority.
func scoped(ctx context.Context, tx db.Tx, p *authn.Principal, perm authz.Permission, source ids.UUID) (name string, site ids.UUID, err error) {
	all, sources, sites := p.Access.Filter(perm)
	var at *string
	err = tx.QueryRow(ctx, "SELECT name, site_id::text FROM sources WHERE id = $1 AND ($2 OR id = ANY($3::uuid[]) OR site_id = ANY($4::uuid[]))", source.String(), all, sources, sites).Scan(&name, &at)
	if db.IsNoRows(err) {
		return "", site, ErrNotFound
	}
	if err == nil && at != nil {
		site, err = ids.ParseUUID(*at)
	}
	return name, site, err
}

// Propose stores what somebody wants to change and has the plan made in the
// background. What can be answered from known permissions is answered at once.
func (s *Service) Propose(ctx context.Context, p *authn.Principal, in Proposal) (*Change, error) {
	var id ids.UUID
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		facts, err := loadFacts(ctx, tx, in.Memberships, in.Grants)
		if err != nil {
			return err
		}
		source := facts[0].source
		name, site, err := scoped(ctx, tx, p, authz.ChangesPropose, source)
		if err != nil {
			return err
		}
		if in.Canary >= len(facts) {
			in.Canary = 0
		}
		src := scan.Source{ID: source}
		if err := scan.LoadSource(ctx, tx, &src); err != nil {
			return err
		}
		if src.Settings["change_user"] == "" {
			return fmt.Errorf("%w: %s has no account for changes. Add one in the settings of the source", ErrState, name)
		}
		if in.Goal != nil {
			if err := checkGoal(ctx, tx, *in.Goal, removal(facts)); err != nil {
				return err
			}
		}
		plan := Plan{Schema: 1, Source: ids.Format("src", source), SourceName: name, Kind: RemoveAccess, Canary: in.Canary, Goal: in.Goal, Keeps: []Keeper{},
			Recovery: "datactl can put back exactly these permissions with the same options, as long as nobody changed them in the meantime. That is a change of its own and needs another approval."}
		id, err = s.store(ctx, tx, p, source, site, plan, facts, in.Title, in.Reason, ids.Nil)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

func removal(facts []fact) access.Removal {
	var rm access.Removal
	for _, f := range facts {
		if f.kind == "membership" {
			rm.Memberships = append(rm.Memberships, f.id)
		} else {
			rm.Grants = append(rm.Grants, f.id)
		}
	}
	return rm
}

// checkGoal refuses a set of removals that would not reach what it is for.
func checkGoal(ctx context.Context, tx db.Tx, goal Goal, rm access.Removal) error {
	object, err := ids.Parse("obj", goal.Object)
	if err != nil {
		return err
	}
	who, err := ids.Parse("prn", goal.Principal)
	if err != nil {
		return err
	}
	action := goal.Action
	if action == "" {
		action = "read"
	}
	ev, err := access.LoadEvaluator(ctx, tx, object, action, time.Time{})
	if errors.Is(err, access.ErrNotFound) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	after := ev.After(rm)
	if reachable(after.StateOf(who)) {
		return fmt.Errorf("%w: the access would remain, because another way leads there: it %s. Add that permission to the change or choose another one", ErrInvalid, after.Way(who))
	}
	return nil
}

func reachable(s access.State) bool {
	return s == access.Allowed || s == access.Limited || s == access.Possible
}

// store writes a change and starts its planning.
func (s *Service) store(ctx context.Context, tx db.Tx, p *authn.Principal, source, site ids.UUID, plan Plan, facts []fact, title, reason string, reverses ids.UUID) (ids.UUID, error) {
	id := ids.New()
	// Two changes to one permission would undo each other's assumptions. The
	// lock puts proposals for one source in a row.
	if _, err := tx.Exec(ctx, "SELECT 1 FROM sources WHERE id = $1 FOR NO KEY UPDATE", source.String()); err != nil {
		return id, err
	}
	for _, f := range facts {
		var other string
		err := tx.QueryRow(ctx, `SELECT c.id::text FROM change_items i JOIN changes c ON c.id = i.change_id WHERE c.source_id = $1 AND md5(i.ref) = md5($2) AND i.ref = $2
			AND c.state IN ('planning','proposed','approved','executing','paused') LIMIT 1`, source.String(), f.ref).Scan(&other)
		if err == nil {
			u, err := ids.ParseUUID(other)
			if err != nil {
				return id, err
			}
			return id, fmt.Errorf("%w: another change is already about to touch the same permission: %s", ErrState, ids.Format("chg", u))
		}
		if !db.IsNoRows(err) {
			return id, err
		}
	}
	doc, err := json.Marshal(plan)
	if err != nil {
		return id, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO changes (tenant_id, id, source_id, kind, title, reason, plan, reverses, proposed_by, proposed_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		p.Tenant.String(), id.String(), source.String(), plan.Kind, strings.TrimSpace(title), strings.TrimSpace(reason), doc, nilText(reverses), p.ID.String(), s.now()); err != nil {
		if c, dup := db.IsUnique(err); dup && c == "changes_reversal" {
			return id, fmt.Errorf("%w: this change is already being taken back", ErrState)
		}
		return id, err
	}
	for i, f := range facts {
		before, err := json.Marshal(f.before)
		if err != nil {
			return id, err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO change_items (tenant_id, id, change_id, seq, target_type, target_id, ref, before) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
			p.Tenant.String(), ids.New().String(), id.String(), i+1, f.kind, f.id.String(), f.ref, before); err != nil {
			return id, err
		}
	}
	if err := event(ctx, tx, p.Tenant, id, p.ID, "proposed", reason); err != nil {
		return id, err
	}
	if err := s.enqueue(ctx, tx, p.Tenant, site, id, JobPlan, 4); err != nil {
		return id, err
	}
	return id, audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "change.propose", Outcome: audit.Success, Target: target(id),
		Detail: map[string]any{"source": ids.Format("src", source), "kind": plan.Kind, "items": len(facts)}})
}

func (s *Service) enqueue(ctx context.Context, tx db.Tx, tenant, site, id ids.UUID, kind string, attempts int) error {
	_, _, err := jobs.Enqueue(ctx, tx, tenant, jobs.Spec{Kind: kind, Site: site, Payload: payload{ids.Format("chg", id)}, DedupeKey: id.String(), Priority: 10, MaxAttempts: attempts})
	return err
}

// observeLater queues the look at the effect of a change. A source whose
// scanning account sees changes late is looked at after that delay, or every
// change would be reported as not confirmed.
func (s *Service) observeLater(ctx context.Context, tx db.Tx, tenant ids.UUID, r *row) error {
	var kind string
	if err := tx.QueryRow(ctx, "SELECT kind FROM sources WHERE id = $1", r.source.String()).Scan(&kind); err != nil {
		return err
	}
	spec := jobs.Spec{Kind: JobObserve, Site: r.site, Payload: payload{ids.Format("chg", r.id)}, DedupeKey: r.id.String(), Priority: 10, MaxAttempts: 8}
	if c, ok := connector.Lookup(kind); ok {
		if l, ok := c.(connector.Lagging); ok {
			spec.RunAt = s.now().Add(l.ObservationDelay())
		}
	}
	_, _, err := jobs.Enqueue(ctx, tx, tenant, spec)
	return err
}

func target(id ids.UUID) audit.Target {
	return audit.Target{Type: "change", ID: ids.Format("chg", id)}
}

func digestOf(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	var plain any
	if err := json.Unmarshal(raw, &plain); err != nil {
		return "", err
	}
	b, err := canon.Marshal(plain)
	if err != nil {
		return "", err
	}
	return crypto.Digest(b), nil
}

func event(ctx context.Context, tx db.Tx, tenant, change, user ids.UUID, name, note string) error {
	_, err := tx.Exec(ctx, "INSERT INTO change_events (tenant_id, id, change_id, user_id, event, note) VALUES ($1,$2,$3,$4,$5,$6)",
		tenant.String(), ids.New().String(), change.String(), nilText(user), name, clip(note, 2000))
	return err
}

func nilText(u ids.UUID) *string {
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

type row struct {
	id, source ids.UUID
	site       ids.UUID
	state      string
	digest     string
	plan       Plan
	proposedBy ids.UUID
	proposedAt time.Time
	decidedBy  ids.UUID
	executedBy ids.UUID
	executeBy  *time.Time
	reverses   ids.UUID
	kind       string
	title      string
}

func (s *Service) lockRow(ctx context.Context, tx db.Tx, id ids.UUID) (*row, error) {
	r := &row{id: id}
	var source, site, proposed, decided, executed, reverses string
	var plan []byte
	err := tx.QueryRow(ctx, `SELECT c.source_id::text, COALESCE((SELECT s.site_id::text FROM sources s WHERE s.id = c.source_id), ''), c.state, c.plan_digest, c.plan, c.proposed_by::text, c.proposed_at,
		COALESCE(c.decided_by::text,''), COALESCE(c.executed_by::text,''), c.execute_by, COALESCE(c.reverses::text,''), c.kind, c.title FROM changes c WHERE c.id = $1 FOR UPDATE OF c`, id.String()).
		Scan(&source, &site, &r.state, &r.digest, &plan, &proposed, &r.proposedAt, &decided, &executed, &r.executeBy, &reverses, &r.kind, &r.title)
	if db.IsNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	for _, x := range []struct {
		to   *ids.UUID
		from string
	}{{&r.source, source}, {&r.site, site}, {&r.proposedBy, proposed}, {&r.decidedBy, decided}, {&r.executedBy, executed}, {&r.reverses, reverses}} {
		if x.from == "" {
			continue
		}
		if *x.to, err = ids.ParseUUID(x.from); err != nil {
			return nil, err
		}
	}
	return r, json.Unmarshal(plan, &r.plan)
}

// act runs one step of a person on a locked change inside their authority and
// returns the change as it is afterwards.
func (s *Service) act(ctx context.Context, p *authn.Principal, id ids.UUID, perm authz.Permission, fn func(ctx context.Context, tx db.Tx, r *row) error) (*Change, error) {
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		r, err := s.lockRow(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, _, err := scoped(ctx, tx, p, perm, r.source); err != nil {
			return err
		}
		return fn(ctx, tx, r)
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

func (r *row) in(states ...string) error {
	if slices.Contains(states, r.state) {
		return nil
	}
	return fmt.Errorf("%w: the change is %s", ErrState, r.state)
}

// Decision is an approval or a refusal of one exact plan.
type Decision struct {
	Approve bool   `json:"approve"`
	Digest  string `json:"digest" minLength:"10" maxLength:"100" doc:"The digest of the plan you read"`
	Note    string `json:"note" maxLength:"2000"`
	// Whoever approves an effect that nobody could confirm has to say so.
	AcceptUnconfirmed bool `json:"accept_unconfirmed,omitempty" doc:"Needed to approve while some of the permissions that the impact rests on could not be read again"`
}

// Decide approves or refuses a proposed change.
func (s *Service) Decide(ctx context.Context, p *authn.Principal, id ids.UUID, in Decision) (*Change, error) {
	return s.act(ctx, p, id, authz.ChangesApprove, func(ctx context.Context, tx db.Tx, r *row) error {
		if err := r.in("proposed"); err != nil {
			return err
		}
		switch {
		case r.proposedBy == p.ID:
			return ErrOwnWork
		case r.digest != in.Digest:
			return fmt.Errorf("%w: it is not the one you read", ErrStale)
		case s.now().Sub(r.proposedAt) > proposalLife:
			return fmt.Errorf("%w: the proposal is older than two weeks. Propose it again on current permissions", ErrState)
		}
		state, name := "refused", "change.refuse"
		var until, closed *time.Time
		detail := map[string]any{"digest": r.digest}
		if at := s.now(); in.Approve {
			unconfirmed, err := s.sameEffect(ctx, tx, r)
			if err != nil {
				return err
			}
			if unconfirmed {
				if !in.AcceptUnconfirmed {
					return ErrUnconfirmed
				}
				detail["accept_unconfirmed"] = true
			}
			end := at.Add(approvalLife)
			state, name, until = "approved", "change.approve", &end
		} else {
			closed = &at
		}
		if _, err := tx.Exec(ctx, "UPDATE changes SET state = $1, decided_by = $2, decided_at = $3, decision_note = $4, execute_by = $5, closed_at = $6 WHERE id = $7",
			state, p.ID.String(), s.now(), strings.TrimSpace(in.Note), until, closed, id.String()); err != nil {
			return err
		}
		if err := event(ctx, tx, p.Tenant, id, p.ID, state, in.Note); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: name, Outcome: audit.Success, Target: target(id), Detail: detail})
	})
}

// sameEffect works out the effect of the open steps on the permissions known
// now. Somebody may have joined a group since the plan was made. A plan may
// turn out to end less than it says, and never more. It reports whether some of
// these permissions could not be confirmed, when the plan was made or now.
func (s *Service) sameEffect(ctx context.Context, tx db.Tx, r *row) (unconfirmed bool, err error) {
	if r.kind != RemoveAccess || r.plan.Impact == nil {
		return false, nil
	}
	items, err := loadItems(ctx, tx, r.id)
	if err != nil {
		return false, err
	}
	var open []fact
	for _, it := range items {
		if it.state == "waiting" {
			open = append(open, fact{kind: it.kind, id: it.target})
		}
	}
	g, err := access.LoadGraph(ctx, tx, r.source, time.Time{})
	if err != nil {
		return false, err
	}
	now, err := access.ImpactOf(ctx, tx, g, r.plan.action(), removal(open))
	if err != nil {
		return false, err
	}
	planned := map[string]bool{}
	for _, l := range r.plan.Impact.Losses {
		planned[l.Principal.ID+l.Object] = true
	}
	more, example := 0, ""
	for _, l := range now.Losses {
		if !planned[l.Principal.ID+l.Object] {
			if more++; example == "" {
				example = l.Principal.Name + " would lose " + l.Path
			}
		}
	}
	if len(now.Losses) < now.Total && now.Total > r.plan.Impact.Total {
		more = max(more, now.Total-r.plan.Impact.Total) // beyond the listed ones
	}
	if more > 0 {
		return false, fmt.Errorf("%w: permissions have changed since it was made, and it would now end %d more accesses than it says, for example %s. Propose it again", ErrStale, more, example)
	}
	return now.Unconfirmed || r.plan.Impact.Unconfirmed, nil
}

// Execute starts an approved change or continues a paused one.
func (s *Service) Execute(ctx context.Context, p *authn.Principal, id ids.UUID) (*Change, error) {
	return s.act(ctx, p, id, authz.ChangesExecute, func(ctx context.Context, tx db.Tx, r *row) error {
		if err := r.in("approved", "paused"); err != nil {
			return err
		}
		r.executedBy = p.ID
		if err := s.stillApproved(ctx, tx, r); err != nil {
			return err
		}
		if _, err := s.sameEffect(ctx, tx, r); err != nil {
			return err
		}
		name := "started"
		if r.state == "paused" {
			name = "continued"
		}
		if _, err := tx.Exec(ctx, "UPDATE changes SET state = 'executing', executed_by = $1, executed_at = COALESCE(executed_at, $2), outcome = '' WHERE id = $3", p.ID.String(), s.now(), id.String()); err != nil {
			return err
		}
		if err := event(ctx, tx, p.Tenant, id, p.ID, name, ""); err != nil {
			return err
		}
		if err := s.enqueue(ctx, tx, p.Tenant, r.site, id, JobExecute, 10); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "change.execute", Outcome: audit.Success, Target: target(id), Detail: map[string]any{"digest": r.digest}})
	})
}

// stillApproved checks the approval again at the moment it is used.
func (s *Service) stillApproved(ctx context.Context, tx db.Tx, r *row) error {
	if r.executeBy == nil || !r.executeBy.After(s.now()) {
		return fmt.Errorf("%w: the approval has expired. Propose the change again on current permissions", ErrState)
	}
	digest, err := digestOf(r.plan)
	if err != nil {
		return err
	}
	if digest != r.digest {
		return fmt.Errorf("%w: it was altered after the approval", ErrStale)
	}
	src := scan.Source{ID: r.source}
	if err := scan.LoadSource(ctx, tx, &src); err != nil {
		return err
	}
	settings, err := digestOf(src.Settings)
	if err != nil {
		return err
	}
	if settings != r.plan.Settings {
		return fmt.Errorf("%w: the settings of the source have changed since it was made. Propose it again", ErrStale)
	}
	for _, x := range []struct {
		user ids.UUID
		perm authz.Permission
		text string
	}{{r.decidedBy, authz.ChangesApprove, "who approved it"}, {r.executedBy, authz.ChangesExecute, "who started it"}} {
		a, err := authn.AccessOf(ctx, tx, x.user, s.now())
		if errors.Is(err, authn.ErrUnauthorized) {
			return fmt.Errorf("%w: the person %s no longer has an active account", ErrState, x.text)
		}
		if err != nil {
			return err
		}
		if !a.CanOn(x.perm, r.source, r.site) {
			return fmt.Errorf("%w: the person %s may no longer do that for this source", ErrState, x.text)
		}
	}
	return nil
}

// Pause stops a running change before its next step.
func (s *Service) Pause(ctx context.Context, p *authn.Principal, id ids.UUID, reason string) (*Change, error) {
	return s.act(ctx, p, id, authz.ChangesExecute, func(ctx context.Context, tx db.Tx, r *row) error {
		if err := r.in("executing"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE changes SET state = 'paused', outcome = $1 WHERE id = $2", "Paused: "+clip(strings.TrimSpace(reason), 400), id.String()); err != nil {
			return err
		}
		if err := event(ctx, tx, p.Tenant, id, p.ID, "paused", reason); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "change.pause", Outcome: audit.Success, Target: target(id)})
	})
}

// Cancel withdraws what has not been done yet.
func (s *Service) Cancel(ctx context.Context, p *authn.Principal, id ids.UUID, reason string) (*Change, error) {
	return s.act(ctx, p, id, authz.ChangesPropose, func(ctx context.Context, tx db.Tx, r *row) error {
		if err := r.in("planning", "proposed", "approved", "paused"); err != nil {
			return err
		}
		if err := s.stop(ctx, tx, p.Tenant, r, "cancelled", "Cancelled: "+clip(strings.TrimSpace(reason), 400), p.ID); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "change.cancel", Outcome: audit.Success, Target: target(id)})
	})
}

// stop ends a change that will not continue. Steps that were done stay done, so
// such a change is partial and its effect is looked at.
func (s *Service) stop(ctx context.Context, tx db.Tx, tenant ids.UUID, r *row, state, text string, by ids.UUID) error {
	if _, err := tx.Exec(ctx, "UPDATE change_items SET state = 'cancelled', finished_at = $1 WHERE change_id = $2 AND state = 'waiting'", s.now(), r.id.String()); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE change_items SET state = 'uncertain', finished_at = $1, note = 'It was sent, and whether it happened is not known.' WHERE change_id = $2 AND state = 'sent'", s.now(), r.id.String()); err != nil {
		return err
	}
	var done, total int
	if err := tx.QueryRow(ctx, "SELECT count(*) FILTER (WHERE state IN ('done','uncertain')), count(*) FROM change_items WHERE change_id = $1", r.id.String()).Scan(&done, &total); err != nil {
		return err
	}
	if done > 0 {
		return s.close(ctx, tx, tenant, r, "partial", fmt.Sprintf("%s. %d of %d steps had been sent before.", strings.TrimSuffix(text, "."), done, total), by)
	}
	return s.close(ctx, tx, tenant, r, state, text, by)
}

// close records the end of the execution. What was sent is observed next.
func (s *Service) close(ctx context.Context, tx db.Tx, tenant ids.UUID, r *row, state, text string, by ids.UUID) error {
	at := s.now()
	var applied, closed *time.Time
	outcome := audit.Success
	switch state {
	case "applied":
		applied = &at
	case "partial":
		applied, outcome = &at, audit.Failed
	case "failed":
		outcome = audit.Failed
	default: // cancelled or expired
		closed = &at
	}
	if _, err := tx.Exec(ctx, "UPDATE changes SET state = $1, outcome = $2, applied_at = COALESCE($3, applied_at), closed_at = $4 WHERE id = $5", state, text, applied, closed, r.id.String()); err != nil {
		return err
	}
	r.state = state
	if err := event(ctx, tx, tenant, r.id, by, state, text); err != nil {
		return err
	}
	if applied != nil {
		if err := s.observeLater(ctx, tx, tenant, r); err != nil {
			return err
		}
	}
	if state != "applied" {
		if err := s.ended(ctx, tx, tenant, r.source); err != nil {
			return err
		}
	}
	return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "change." + state, Outcome: outcome, Reason: state, Target: target(r.id)})
}

// Accept closes a change that did not end as planned, because a person takes
// responsibility for what is left.
func (s *Service) Accept(ctx context.Context, p *authn.Principal, id ids.UUID, note string) (*Change, error) {
	return s.act(ctx, p, id, authz.ChangesApprove, func(ctx context.Context, tx db.Tx, r *row) error {
		if err := r.in("partial", "unverified", "failed"); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "UPDATE changes SET closed_at = $1, closed_by = $2, close_note = $3 WHERE id = $4 AND closed_at IS NULL", s.now(), p.ID.String(), strings.TrimSpace(note), id.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: the change is closed already", ErrState)
		}
		if err := event(ctx, tx, p.Tenant, id, p.ID, "closed", note); err != nil {
			return err
		}
		if err := s.ended(ctx, tx, p.Tenant, r.source); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "change.close", Outcome: audit.Success, Reason: r.state, Target: target(id)})
	})
}

// Reverse proposes to put back what a change removed.
func (s *Service) Reverse(ctx context.Context, p *authn.Principal, id ids.UUID, reason string) (*Change, error) {
	var newID ids.UUID
	_, err := s.act(ctx, p, id, authz.ChangesPropose, func(ctx context.Context, tx db.Tx, r *row) error {
		if r.kind != RemoveAccess {
			return fmt.Errorf("%w: propose the original change again instead", ErrState)
		}
		if err := r.in("applied", "partial", "verified", "unverified"); err != nil {
			return err
		}
		items, err := loadItems(ctx, tx, id)
		if err != nil {
			return err
		}
		var facts []fact
		for _, it := range items {
			if it.state != "done" {
				continue // what somebody else removed is not ours to put back
			}
			if e := it.before.Expires; e != nil && !e.After(s.now()) {
				return fmt.Errorf("%w: %s was to end on %s anyway and is not put back", ErrState, it.before.Text, e.Format(time.DateOnly))
			}
			var newer bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM change_items i JOIN changes c ON c.id = i.change_id WHERE c.source_id = $1 AND c.kind = 'remove_access' AND c.id <> $2
				AND md5(i.ref) = md5($3) AND i.ref = $3 AND i.state = 'done' AND i.finished_at > $4)`, r.source.String(), id.String(), it.ref, it.finished).Scan(&newer); err != nil {
				return err
			}
			if newer {
				return fmt.Errorf("%w: a later change removed %s again, and that decision counts", ErrState, it.before.Text)
			}
			if why := it.before.Detail[connector.NoWayBack]; why != "" {
				return fmt.Errorf("%w: %s", ErrState, why)
			}
			facts = append(facts, fact{kind: it.kind, id: it.target, source: r.source, ref: it.ref, before: it.before})
		}
		if len(facts) == 0 {
			return fmt.Errorf("%w: this change removed nothing", ErrState)
		}
		plan := Plan{Schema: 1, Source: r.plan.Source, SourceName: r.plan.SourceName, Kind: RestoreAccess, Goal: r.plan.Goal, Impact: r.plan.Impact, Keeps: []Keeper{}, Recovery: "The original change can be proposed again."}
		newID, err = s.store(ctx, tx, p, r.source, r.site, plan, facts, "Take back: "+clip(r.title, 180), reason, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, newID)
}

// Tidy ends proposals and approvals that nobody used in time, and changes whose
// background work stopped for good.
func (s *Service) Tidy(ctx context.Context, tenant ids.UUID) (int, error) {
	type due struct{ id, state, code, detail string }
	var list []due
	err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, `SELECT c.id::text, c.state, COALESCE(j.error_code,''), COALESCE(j.error_detail,'') FROM changes c
			LEFT JOIN LATERAL (SELECT state, error_code, error_detail FROM jobs WHERE dedupe_key = c.id::text AND kind = ANY($3) ORDER BY created_at DESC, id DESC LIMIT 1) j ON true
			WHERE c.closed_at IS NULL AND (c.state = 'proposed' AND c.proposed_at < $1 OR c.state IN ('approved','paused') AND c.execute_by < $2
				OR c.state IN ('planning','executing','applied') AND COALESCE(j.state, 'dead') NOT IN ('queued','leased')) ORDER BY c.id LIMIT 200`,
			s.now().Add(-proposalLife), s.now(), []string{JobPlan, JobExecute, JobObserve})
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d due
			if err := rows.Scan(&d.id, &d.state, &d.code, &d.detail); err != nil {
				return err
			}
			list = append(list, d)
		}
		return rows.Err()
	})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, d := range list {
		id, err := ids.ParseUUID(d.id)
		if err != nil {
			return n, err
		}
		err = s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			r, err := s.lockRow(ctx, tx, id)
			if err != nil || r.state != d.state {
				return err // somebody was faster
			}
			why := d.detail
			if why == "" {
				why = "the work stopped without an explanation"
			}
			switch r.state {
			case "proposed":
				return s.stop(ctx, tx, tenant, r, "expired", "Nobody decided about it within two weeks.", ids.Nil)
			case "approved", "paused":
				return s.stop(ctx, tx, tenant, r, "expired", "The approval ended before all steps ran.", ids.Nil)
			case "planning":
				return s.stop(ctx, tx, tenant, r, "failed", "The plan could not be made: "+why, ids.Nil)
			case "executing":
				return s.halt(ctx, tx, tenant, r, "paused", "Paused, because "+why+".")
			}
			return s.observed(ctx, tx, tenant, r, "unverified", "The change was made. Its effect could not be observed: "+why, nil)
		})
		if err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
