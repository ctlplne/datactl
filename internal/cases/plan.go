package cases

import (
	"context"
	"encoding/json"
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

// Severities from the most to the least urgent.
var Severities = []string{"critical", "high", "medium", "low"}

// Step asks people. The next step follows when nobody has taken the case in
// time.
type Step struct {
	Who      []string `json:"who" minItems:"1" maxItems:"10" nullable:"false" doc:"owner, deputy, custodian, responder, managers (everybody who manages cases) or a person (usr_…). The first who can be reached is the one in charge."`
	Minutes  int      `json:"minutes" minimum:"1" maximum:"43200" doc:"How long to wait for an answer before the next step"`
	Channels string   `json:"channels" enum:"all,other,inbox" doc:"all: every confirmed channel of the person. other: only channels that no earlier step used, if there are any. inbox: only inside datactl."`
}

// Calendar limits deadlines to working time.
type Calendar struct {
	Zone     string   `json:"time_zone" maxLength:"60"`
	Days     []int    `json:"days" minItems:"1" maxItems:"7" nullable:"false" doc:"1 is Monday, 7 is Sunday"`
	From     string   `json:"from" pattern:"^([01][0-9]|2[0-3]):[0-5][0-9]$"`
	To       string   `json:"to" pattern:"^([01][0-9]|2[0-3]):[0-5][0-9]$"`
	Holidays []string `json:"holidays" maxItems:"400" nullable:"false" doc:"Dates such as 2026-12-25"`
}

// Plan says who is asked, in which order, and how long everything may take.
type Plan struct {
	Steps    []Step    `json:"steps" minItems:"1" maxItems:"10" nullable:"false"`
	Hours    int       `json:"fix_hours" minimum:"1" maximum:"8760" doc:"Time until the problem has to be gone"`
	Calendar *Calendar `json:"calendar,omitempty" doc:"Without one, every hour counts"`
}

// defaults apply until a tenant writes its own plan.
var defaults = map[string]Plan{
	"critical": {Hours: 24, Steps: []Step{{[]string{"responder", "owner"}, 30, "all"}, {[]string{"deputy"}, 30, "other"}, {[]string{"managers"}, 60, "all"}}},
	"high":     {Hours: 72, Steps: []Step{{[]string{"owner", "responder"}, 240, "all"}, {[]string{"deputy"}, 240, "other"}, {[]string{"managers"}, 480, "all"}}},
	"medium":   {Hours: 336, Steps: []Step{{[]string{"owner", "custodian"}, 2880, "all"}, {[]string{"deputy"}, 2880, "other"}, {[]string{"managers"}, 2880, "all"}}},
	"low":      {Hours: 720, Steps: []Step{{[]string{"owner", "custodian"}, 10080, "all"}, {[]string{"deputy", "managers"}, 10080, "all"}}},
}

func (p *Plan) check() error {
	for i, s := range p.Steps {
		for _, w := range s.Who {
			if slices.Contains([]string{"owner", "deputy", "custodian", "responder", "managers"}, w) {
				continue
			}
			if _, err := ids.Parse("usr", w); err != nil {
				return fmt.Errorf("%w: step %d asks %q, which is neither a role nor a person", ErrInvalid, i+1, w)
			}
		}
	}
	if p.Calendar != nil {
		c, err := p.Calendar.parse()
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		if c.to <= c.from {
			return fmt.Errorf("%w: the working day must end after it starts", ErrInvalid)
		}
	}
	return nil
}

type hours struct {
	zone     *time.Location
	days     [8]bool
	from, to time.Duration
	holidays map[string]bool
}

func (c *Calendar) parse() (*hours, error) {
	h := &hours{holidays: map[string]bool{}}
	var err error
	if h.zone, err = time.LoadLocation(c.Zone); err != nil || c.Zone == "" {
		return nil, errors.New("the time zone is not known")
	}
	for _, d := range c.Days {
		if d < 1 || d > 7 {
			return nil, errors.New("days are numbered from 1 for Monday to 7 for Sunday")
		}
		h.days[d] = true
	}
	if !slices.Contains(h.days[1:], true) {
		return nil, errors.New("there is no working day")
	}
	for _, x := range []struct {
		to   *time.Duration
		from string
	}{{&h.from, c.From}, {&h.to, c.To}} {
		t, err := time.Parse("15:04", x.from)
		if err != nil {
			return nil, errors.New("times look like 09:00")
		}
		*x.to = time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute
	}
	for _, d := range c.Holidays {
		if _, err := time.Parse(time.DateOnly, d); err != nil {
			return nil, errors.New("holidays look like 2026-12-25")
		}
		h.holidays[d] = true
	}
	return h, nil
}

// after returns the moment at which an amount of working time has passed.
// Days are taken from the calendar of the zone, so a day with a clock change
// starts and ends at the usual local time.
func (p *Plan) after(start time.Time, d time.Duration) time.Time {
	if p.Calendar == nil {
		return start.Add(d).UTC()
	}
	h, err := p.Calendar.parse()
	if err != nil {
		return start.Add(d).UTC() // plans are checked when they are written
	}
	local := start.In(h.zone)
	y, m, day := local.Date()
	for i := range 4000 {
		date := time.Date(y, m, day+i, 0, 0, 0, 0, h.zone)
		wd := int(date.Weekday())
		if wd == 0 {
			wd = 7
		}
		if !h.days[wd] || h.holidays[date.Format(time.DateOnly)] {
			continue
		}
		at := func(x time.Duration) time.Time {
			return time.Date(date.Year(), date.Month(), date.Day(), int(x/time.Hour), int(x%time.Hour/time.Minute), 0, 0, h.zone)
		}
		from, to := at(h.from), at(h.to)
		if start.After(from) {
			from = start
		}
		if !from.Before(to) {
			continue
		}
		if left := to.Sub(from); d > left {
			d -= left
			continue
		}
		return from.Add(d).UTC()
	}
	return start.Add(d).UTC()
}

// shorter lists what a new plan gives people less time for.
func (p *Plan) shorter(old *Plan) []string {
	var out []string
	if p.Hours < old.Hours {
		out = append(out, fmt.Sprintf("%d instead of %d hours to fix a problem", p.Hours, old.Hours))
	}
	for i := range min(len(p.Steps), len(old.Steps)) {
		if p.Steps[i].Minutes < old.Steps[i].Minutes {
			out = append(out, fmt.Sprintf("%s instead of %s to answer in step %d", span(p.Steps[i].Minutes), span(old.Steps[i].Minutes), i+1))
		}
	}
	if p.Calendar == nil && old.Calendar != nil {
		out = append(out, "nights and days off count too")
	}
	return out
}

func span(minutes int) string {
	switch {
	case minutes%1440 == 0:
		return plural(minutes/1440, "day")
	case minutes%60 == 0:
		return plural(minutes/60, "hour")
	}
	return plural(minutes, "minute")
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// PlanVersion is a plan with its place in the history.
type PlanVersion struct {
	Severity    string     `json:"severity" enum:"critical,high,medium,low"`
	Version     int        `json:"version" doc:"0 is the plan that datactl brings along"`
	Plan        Plan       `json:"plan"`
	EffectiveAt *time.Time `json:"effective_at,omitempty"`
	CreatedBy   string     `json:"created_by,omitempty"`
	Active      bool       `json:"active" doc:"New cases start with this plan"`
}

// standing leaves out plans that were replaced before they started.
const standing = `c.severity = $1 AND NOT EXISTS (SELECT 1 FROM case_plans x WHERE x.severity = c.severity AND x.version > c.version AND x.created_at < c.effective_at)`

// planFor returns the plan for new cases of a severity.
func (s *Service) planFor(ctx context.Context, tx db.Tx, severity string) (Plan, error) {
	var raw []byte
	err := tx.QueryRow(ctx, "SELECT c.plan FROM case_plans c WHERE "+standing+" AND c.effective_at <= $2 ORDER BY c.version DESC LIMIT 1", severity, s.now()).Scan(&raw)
	if db.IsNoRows(err) {
		return defaults[severity], nil
	}
	var p Plan
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(raw, &p)
}

// Plans lists the active and the announced plans.
func (s *Service) Plans(ctx context.Context, p *authn.Principal) ([]PlanVersion, error) {
	out := []PlanVersion{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		for _, sev := range Severities {
			// The active one is the newest that has started; the others are announced.
			rows, err := tx.Query(ctx, `SELECT c.version, c.plan, c.effective_at, COALESCE((SELECT display_name FROM users u WHERE u.id = c.created_by), '') FROM case_plans c WHERE `+standing+`
				AND (c.effective_at > $2 OR NOT EXISTS (SELECT 1 FROM case_plans y WHERE y.severity = c.severity AND y.version > c.version AND y.effective_at <= $2)) ORDER BY c.version`, sev, s.now())
			if err != nil {
				return err
			}
			active := false
			var list []PlanVersion
			for rows.Next() {
				v := PlanVersion{Severity: sev}
				var raw []byte
				if err := rows.Scan(&v.Version, &raw, &v.EffectiveAt, &v.CreatedBy); err != nil {
					rows.Close()
					return err
				}
				if err := json.Unmarshal(raw, &v.Plan); err != nil {
					rows.Close()
					return err
				}
				v.Active = !v.EffectiveAt.After(s.now())
				active = active || v.Active
				list = append(list, v)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			if !active {
				list = append([]PlanVersion{{Severity: sev, Plan: defaults[sev], Active: true}}, list...)
			}
			out = append(out, list...)
		}
		return nil
	})
	return out, err
}

// notice is how long before it counts a plan with less time must be known.
const notice = 24 * time.Hour

// SetPlan stores the next plan for a severity. Whoever gets less time hears
// about it first: such a plan starts a day later at the earliest, and never
// changes a case that is already open. While nobody answers for anything yet,
// there is nobody to warn, and it starts at once.
func (s *Service) SetPlan(ctx context.Context, p *authn.Principal, severity string, plan Plan, from *time.Time) ([]PlanVersion, error) {
	if !slices.Contains(Severities, severity) {
		return nil, fmt.Errorf("%w: unknown severity", ErrInvalid)
	}
	if err := plan.check(); err != nil {
		return nil, err
	}
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if !p.Access.Can(authz.CasesManage) {
			return ErrForbidden
		}
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('case-plan/' || $1, 0))", p.Tenant.String()+severity); err != nil {
			return err
		}
		old, err := s.planFor(ctx, tx, severity)
		if err != nil {
			return err
		}
		now := s.now()
		start := now
		if from != nil && from.After(now) {
			start = from.UTC().Truncate(time.Microsecond)
		}
		less := plan.shorter(&old)
		told, err := s.stewards(ctx, tx)
		if err != nil {
			return err
		}
		if len(less) > 0 && len(told) > 0 && start.Before(now.Add(notice)) {
			start = now.Add(notice)
		}
		raw, err := json.Marshal(plan)
		if err != nil {
			return err
		}
		// A newer announcement replaces one that has not started yet.
		if _, err := tx.Exec(ctx, `INSERT INTO case_plans (tenant_id, severity, version, plan, effective_at, created_by, created_at)
			SELECT $1, $2, COALESCE(max(version), 0) + 1, $3, $4, $5, $6 FROM case_plans WHERE severity = $2`, p.Tenant.String(), severity, raw, start, p.ID.String(), now); err != nil {
			return err
		}
		if len(less) > 0 {
			for _, u := range told {
				if _, err := s.tell(ctx, tx, p.Tenant, u, "inbox", nil, Note{Key: "plan/" + severity + "/" + start.Format(time.RFC3339), Subject: "Less time for " + severity + " cases from " + start.Format("2 January 2006 15:04 MST"),
					Text: "From then on, new " + severity + " cases give you " + strings.Join(less, " and ") + ". Cases that are open now keep their deadlines.", Link: "/cases/plans", Severity: "medium"}); err != nil {
					return err
				}
			}
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "case_plan.set", Outcome: audit.Success, Target: audit.Target{Type: "case_plan", ID: severity}, Detail: map[string]any{"effective_at": start.Format(time.RFC3339), "shorter": len(less)}})
	})
	if err != nil {
		return nil, err
	}
	return s.Plans(ctx, p)
}

// Room is a shared channel that hears about cases.
type Room struct {
	Channel     string `json:"channel_id"`
	Name        string `json:"name"`
	MinSeverity string `json:"min_severity" enum:"critical,high,medium,low"`
}

// Rooms lists the shared channels that hear about cases.
func (s *Service) Rooms(ctx context.Context, p *authn.Principal) ([]Room, error) {
	out := []Room{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT channel_id::text, min_severity FROM case_rooms ORDER BY channel_id LIMIT 200")
		if err != nil {
			return err
		}
		var list []ids.UUID
		for rows.Next() {
			var r Room
			var id string
			if err := rows.Scan(&id, &r.MinSeverity); err != nil {
				rows.Close()
				return err
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				rows.Close()
				return err
			}
			r.Channel = ids.Format("ntc", u)
			out, list = append(out, r), append(list, u)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for i, u := range list {
			if out[i].Name, err = s.Messenger.Room(ctx, tx, u); err != nil {
				out[i].Name = "no longer available"
			}
		}
		return nil
	})
	return out, err
}

// SetRoom has a shared channel hear about cases from a severity on. An empty
// severity ends that.
func (s *Service) SetRoom(ctx context.Context, p *authn.Principal, channel, severity string) ([]Room, error) {
	u, err := ids.Parse("ntc", channel)
	if err != nil {
		return nil, err
	}
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if !p.Access.Can(authz.CasesManage) {
			return ErrForbidden
		}
		if severity == "" {
			_, err = tx.Exec(ctx, "DELETE FROM case_rooms WHERE channel_id = $1", u.String())
		} else {
			if _, err := s.Messenger.Room(ctx, tx, u); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, "INSERT INTO case_rooms (tenant_id, channel_id, min_severity, updated_by, updated_at) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (tenant_id, channel_id) DO UPDATE SET min_severity = EXCLUDED.min_severity, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at",
				p.Tenant.String(), u.String(), severity, p.ID.String(), s.now())
		}
		if err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "case_room.set", Outcome: audit.Success, Target: audit.Target{Type: "notify_channel", ID: channel}, Detail: map[string]any{"min_severity": severity}})
	})
	if err != nil {
		return nil, err
	}
	return s.Rooms(ctx, p)
}

// stewards lists everybody who can be asked because of a responsibility.
func (s *Service) stewards(ctx context.Context, tx db.Tx) ([]ids.UUID, error) {
	return people(ctx, tx, "SELECT DISTINCT u.id::text FROM stewardships w JOIN users u ON u.id = w.user_id WHERE w.status = 'accepted' AND u.status = 'active' LIMIT 5000")
}

func people(ctx context.Context, tx db.Tx, sql string, args ...any) ([]ids.UUID, error) {
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ids.UUID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
