// Package reviews runs access review campaigns. Somebody says which accesses
// are to be looked at, datactl finds them and asks the people who answer for
// the data, and each of them says for one access at a time whether it stays.
// Nobody reviews their own access. Removals are never made here: they become
// reviewed changes, one for each source, and count as done when a fresh look at
// the source shows that the access is gone.
package reviews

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
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/exposure"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/stewards"
)

// Errors mapped to API answers.
var (
	ErrInvalid  = errors.New("reviews: invalid request")
	ErrNotFound = errors.New("reviews: not found or not yours")
	ErrState    = errors.New("reviews: not possible in this state")
	ErrDenied   = errors.New("reviews: you may not do this")
)

func init() {
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrState, http.StatusConflict, "wrong_state")
	api.MapError(ErrDenied, http.StatusForbidden, "forbidden")
}

// Note is a message to a reviewer. It never names data or people.
type Note struct{ Key, Subject, Text, Link string }

// Service runs campaigns.
type Service struct {
	DB       *db.DB
	Log      *slog.Logger
	Now      func() time.Time
	Stewards *stewards.Service
	Changes  *changes.Service
	Usage    exposure.Usage
	// Notify puts a note in a person's inbox, inside the caller's transaction.
	Notify func(ctx context.Context, tx db.Tx, tenant, user ids.UUID, n Note) error
	// Changed hears when an approval changes what counts as excess in a source.
	Changed func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error
	// MaxItems bounds a campaign; 20,000 when zero. BatchSize is how many
	// objects one transaction looks at; 200 when zero.
	MaxItems, BatchSize int
}

const (
	maxItems    = 20_000
	batchSize   = 200
	mostObjects = 100 // objects of one source named in a scope
)

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

// Scope says which accesses a campaign looks at. Every given part narrows it.
type Scope struct {
	Sources    []string `json:"source_ids,omitempty" maxItems:"100" doc:"Empty means every source"`
	Tiers      []string `json:"tiers,omitempty" maxItems:"4" doc:"Empty means confidential and restricted"`
	Principals []string `json:"principal_ids,omitempty" maxItems:"100" doc:"Only these accounts"`
	Identities []string `json:"identity_ids,omitempty" maxItems:"100" doc:"Only these people, services and agents"`
	Outside    bool     `json:"outside_only,omitempty" doc:"Only accounts of other organisations"`
	UnusedDays int      `json:"unused_days,omitempty" minimum:"0" maximum:"365" doc:"Only access that was not used for this many days; needs collected activity"`
}

// Input starts a campaign.
type Input struct {
	Name          string    `json:"name" minLength:"3" maxLength:"200"`
	Scope         Scope     `json:"scope"`
	Fallback      string    `json:"fallback_user_id" maxLength:"40" doc:"Asked when no accepted owner can be"`
	Deadline      time.Time `json:"deadline"`
	ReminderHours int       `json:"reminder_hours" minimum:"1" maximum:"720"`
}

// Campaign is one review.
type Campaign struct {
	ID        string           `json:"id"`
	Name      string           `json:"name"`
	Scope     Scope            `json:"scope"`
	Fallback  string           `json:"fallback_user_id"`
	Deadline  time.Time        `json:"deadline"`
	Reminder  int              `json:"reminder_hours"`
	State     string           `json:"state" enum:"building,open,closed,cancelled,failed"`
	Problem   string           `json:"problem,omitempty"`
	Items     int              `json:"items"`
	Counts    map[string]int64 `json:"counts" doc:"Items by state and by result"`
	Limits    []string         `json:"limits" doc:"What the campaign could not look at"`
	Appeared  *int             `json:"appeared,omitempty" doc:"Accesses in scope that appeared after the start and were not reviewed; counted at the end"`
	CreatedBy string           `json:"created_by"`
	CreatedAt time.Time        `json:"created_at"`
	ClosedAt  *time.Time       `json:"closed_at,omitempty"`
}

// Jobs of this package.
const (
	JobBuild = "reviews.build"
	JobClose = "reviews.close"
)

type payload struct {
	Campaign string `json:"campaign"`
}

func (s *Service) enqueue(ctx context.Context, tx db.Tx, tenant, id ids.UUID, kind string) error {
	_, _, err := jobs.Enqueue(ctx, tx, tenant, jobs.Spec{Kind: kind, Payload: payload{ids.Format("rvc", id)}, DedupeKey: id.String(), Priority: 60, MaxAttempts: 10})
	return err
}

// Handlers runs the background work of campaigns.
func (s *Service) Handlers() map[string]jobs.Handler {
	handle := func(run func(context.Context, ids.UUID, ids.UUID) error) jobs.Handler {
		return func(ctx context.Context, j *jobs.Job) (any, error) {
			var p payload
			if err := json.Unmarshal(j.Payload, &p); err != nil {
				return nil, jobs.Permanent(err)
			}
			id, err := ids.Parse("rvc", p.Campaign)
			if err != nil {
				return nil, jobs.Permanent(err)
			}
			return nil, run(ctx, j.Tenant, id)
		}
	}
	return map[string]jobs.Handler{JobBuild: handle(s.Build), JobClose: handle(s.Finish)}
}

func target(id ids.UUID) audit.Target {
	return audit.Target{Type: "review_campaign", ID: ids.Format("rvc", id)}
}

func (s *Service) event(ctx context.Context, tx db.Tx, tenant, campaign, item, user ids.UUID, name, note string) error {
	_, err := tx.Exec(ctx, "INSERT INTO review_events (tenant_id, id, campaign_id, item_id, at, user_id, event, note) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
		tenant.String(), ids.New().String(), campaign.String(), text(item), s.now(), text(user), name, note)
	return err
}

func text(u ids.UUID) *string {
	if u.IsNil() {
		return nil
	}
	t := u.String()
	return &t
}

// Create stores a campaign and has its accesses found in the background.
func (s *Service) Create(ctx context.Context, p *authn.Principal, in Input) (*Campaign, error) {
	if !p.Access.Can(authz.ReviewsManage) {
		return nil, ErrDenied
	}
	now := s.now()
	if !in.Deadline.After(now) || in.Deadline.After(now.AddDate(1, 0, 0)) {
		return nil, fmt.Errorf("%w: the deadline is within the next year", ErrInvalid)
	}
	fallback, err := ids.Parse("usr", in.Fallback)
	if err != nil {
		return nil, err
	}
	for _, list := range []struct {
		prefix string
		ids    []string
	}{{"src", in.Scope.Sources}, {"prn", in.Scope.Principals}, {"idn", in.Scope.Identities}} {
		for _, x := range list.ids {
			if _, err := ids.Parse(list.prefix, x); err != nil {
				return nil, err
			}
		}
	}
	if slices.ContainsFunc(in.Scope.Tiers, func(t string) bool {
		return !slices.Contains([]string{"public", "internal", "confidential", "restricted"}, t)
	}) {
		return nil, fmt.Errorf("%w: unknown level", ErrInvalid)
	}
	if in.Scope.UnusedDays > 0 && s.Usage == nil {
		return nil, fmt.Errorf("%w: datactl does not collect use yet, so it cannot say which access is unused", ErrState)
	}
	if len(in.Scope.Tiers) == 0 {
		in.Scope.Tiers = []string{"confidential", "restricted"}
	}
	scope, err := json.Marshal(in.Scope)
	if err != nil {
		return nil, err
	}
	id := ids.New()
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var status string
		if err := tx.QueryRow(ctx, "SELECT status FROM users WHERE id = $1", fallback.String()).Scan(&status); err != nil {
			if db.IsNoRows(err) {
				return fmt.Errorf("%w: the fallback reviewer does not exist", ErrInvalid)
			}
			return err
		}
		if status != "active" {
			return fmt.Errorf("%w: the fallback reviewer has no active account", ErrInvalid)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO review_campaigns (tenant_id, id, name, scope, fallback_id, deadline, reminder_hours, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
			p.Tenant.String(), id.String(), strings.TrimSpace(in.Name), scope, fallback.String(), in.Deadline.UTC(), in.ReminderHours, p.ID.String(), now); err != nil {
			return err
		}
		if err := s.event(ctx, tx, p.Tenant, id, ids.Nil, p.ID, "created", ""); err != nil {
			return err
		}
		if err := s.enqueue(ctx, tx, p.Tenant, id, JobBuild); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "review.create", Outcome: audit.Success, Target: target(id),
			Detail: map[string]any{"deadline": in.Deadline.UTC().Format(time.RFC3339), "fallback": in.Fallback, "sources": in.Scope.Sources, "tiers": in.Scope.Tiers}})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

// mayRead is true for those who run campaigns and for auditors.
func mayRead(p *authn.Principal) bool {
	return p.Access.Can(authz.ReviewsManage) || p.Access.Can(authz.AuditRead)
}

const campaignColumns = `c.id::text, c.name, c.scope, c.fallback_id::text, c.deadline, c.reminder_hours, c.state, c.problem, c.items, c.limits, c.appeared,
	COALESCE((SELECT display_name FROM users u WHERE u.id = c.created_by),''), c.created_at, c.closed_at,
	COALESCE((SELECT jsonb_object_agg(k, n) FROM (SELECT state AS k, count(*) AS n FROM review_items i WHERE i.campaign_id = c.id GROUP BY state
		UNION ALL SELECT 'result.' || result, count(*) FROM review_items i WHERE i.campaign_id = c.id AND result <> '' GROUP BY result
		UNION ALL SELECT 'blocked', count(*) FROM review_items i WHERE i.campaign_id = c.id AND blocked <> '' HAVING count(*) > 0
		UNION ALL SELECT 'no_reviewer', count(*) FROM review_items i WHERE i.campaign_id = c.id AND reviewer_id IS NULL AND state = 'open' HAVING count(*) > 0) x), '{}')`

func scanCampaign(r interface{ Scan(...any) error }) (*Campaign, error) {
	c := &Campaign{Counts: map[string]int64{}, Limits: []string{}}
	var id, fallback string
	var scope, limits, counts []byte
	if err := r.Scan(&id, &c.Name, &scope, &fallback, &c.Deadline, &c.Reminder, &c.State, &c.Problem, &c.Items, &limits, &c.Appeared, &c.CreatedBy, &c.CreatedAt, &c.ClosedAt, &counts); err != nil {
		return nil, err
	}
	u, err := ids.ParseUUID(id)
	if err != nil {
		return nil, err
	}
	f, err := ids.ParseUUID(fallback)
	if err != nil {
		return nil, err
	}
	c.ID, c.Fallback = ids.Format("rvc", u), ids.Format("usr", f)
	return c, errors.Join(json.Unmarshal(scope, &c.Scope), json.Unmarshal(limits, &c.Limits), json.Unmarshal(counts, &c.Counts))
}

// Get shows one campaign with its counts.
func (s *Service) Get(ctx context.Context, p *authn.Principal, id ids.UUID) (*Campaign, error) {
	if !mayRead(p) {
		return nil, ErrDenied
	}
	var out *Campaign
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = scanCampaign(tx.QueryRow(ctx, "SELECT "+campaignColumns+" FROM review_campaigns c WHERE c.id = $1", id.String()))
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		return err
	})
	return out, err
}

// List returns campaigns, newest first.
func (s *Service) List(ctx context.Context, p *authn.Principal, after ids.UUID, limit int) ([]Campaign, error) {
	if !mayRead(p) {
		return nil, ErrDenied
	}
	out := []Campaign{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+campaignColumns+" FROM review_campaigns c WHERE ($1::uuid IS NULL OR c.id < $1) ORDER BY c.id DESC LIMIT $2", text(after), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanCampaign(rows)
			if err != nil {
				return err
			}
			out = append(out, *c)
		}
		return rows.Err()
	})
	return out, err
}
