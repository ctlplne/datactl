package activity

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// GetSettings returns the thresholds and retention in effect.
func (s *Service) GetSettings(ctx context.Context, p *authn.Principal) (Settings, error) {
	var out Settings
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = loadSettings(ctx, tx)
		return err
	})
	return out, err
}

// SetSettings changes them. What is zero takes the default. The change is
// recorded with what changed.
func (s *Service) SetSettings(ctx context.Context, p *authn.Principal, in Settings) (Settings, error) {
	in = in.filled()
	if err := in.check(); err != nil {
		return in, err
	}
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		old, err := loadSettings(ctx, tx)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO activity_settings (tenant_id, settings, updated_by, updated_at) VALUES ($1,$2,$3,$4)
			ON CONFLICT (tenant_id) DO UPDATE SET settings = EXCLUDED.settings, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at`, p.Tenant.String(), raw, p.ID.String(), s.now()); err != nil {
			return err
		}
		var before, after map[string]any
		b, _ := json.Marshal(old)
		if err := json.Unmarshal(b, &before); err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &after); err != nil {
			return err
		}
		detail := map[string]any{}
		for k, v := range after {
			if before[k] != v {
				detail[k] = fmt.Sprintf("%v to %v", before[k], v)
			}
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "activity.settings", Outcome: audit.Success, Target: audit.Target{Type: "activity_settings"}, Detail: detail})
	})
	return in, err
}

// Window is a time in which a service identity of a source is expected to work.
type Window struct {
	ID        string   `json:"id"`
	Source    string   `json:"source_id"`
	Principal string   `json:"principal_id,omitempty" doc:"Empty means every service identity of the source"`
	Days      []string `json:"days" enum:"sun,mon,tue,wed,thu,fri,sat"`
	From      string   `json:"from" example:"22:00"`
	To        string   `json:"to" example:"04:00" doc:"Before from runs over midnight; 24:00 ends the day"`
	TimeZone  string   `json:"time_zone"`
	Reason    string   `json:"reason"`
}

// WindowInput adds a window.
type WindowInput struct {
	Principal string   `json:"principal_id,omitempty" maxLength:"40"`
	Days      []string `json:"days" minItems:"1" maxItems:"7" enum:"sun,mon,tue,wed,thu,fri,sat"`
	From      string   `json:"from" maxLength:"5"`
	To        string   `json:"to" maxLength:"5"`
	TimeZone  string   `json:"time_zone" maxLength:"60"`
	Reason    string   `json:"reason" minLength:"3" maxLength:"500"`
}

var dayNames = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

func minutes(s string, end bool) (int, error) {
	var h, m int
	if n, err := fmt.Sscanf(s, "%d:%d", &h, &m); err != nil || n != 2 || len(s) != 5 || h < 0 || m < 0 || m > 59 || h > 24 || h == 24 && (m != 0 || !end) {
		return 0, fmt.Errorf("%w: give times as hh:mm", ErrInvalid)
	}
	return h*60 + m, nil
}

func clock(m int) string { return fmt.Sprintf("%02d:%02d", m/60, m%60) }

// Windows lists the windows of a source.
func (s *Service) Windows(ctx context.Context, p *authn.Principal, source ids.UUID) ([]Window, error) {
	out := []Window{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		out = out[:0]
		if err := allowed(ctx, tx, p, authz.SourcesRead, source); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT id::text, COALESCE(principal_id::text,''), days, from_minute, to_minute, time_zone, reason FROM activity_windows WHERE source_id = $1 ORDER BY created_at, id LIMIT 200", source.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, principal string
			var days []int
			var from, to int
			w := Window{Source: ids.Format("src", source)}
			if err := rows.Scan(&id, &principal, &days, &from, &to, &w.TimeZone, &w.Reason); err != nil {
				return err
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			w.ID, w.From, w.To = ids.Format("win", u), clock(from), clock(to)
			if principal != "" {
				pr, err := ids.ParseUUID(principal)
				if err != nil {
					return err
				}
				w.Principal = ids.Format("prn", pr)
			}
			for _, d := range days {
				w.Days = append(w.Days, dayNames[d])
			}
			out = append(out, w)
		}
		return rows.Err()
	})
	return out, err
}

// AddWindow adds a window. A window only ever makes the rule about service
// identities speak, or keeps it quiet for more time.
func (s *Service) AddWindow(ctx context.Context, p *authn.Principal, source ids.UUID, in WindowInput) (*Window, error) {
	from, err := minutes(in.From, false)
	if err != nil {
		return nil, err
	}
	to, err := minutes(in.To, true)
	if err != nil {
		return nil, err
	}
	if from == to {
		return nil, fmt.Errorf("%w: the window is empty", ErrInvalid)
	}
	if _, err := time.LoadLocation(in.TimeZone); err != nil || in.TimeZone == "" {
		return nil, fmt.Errorf("%w: unknown time zone", ErrInvalid)
	}
	if strings.TrimSpace(in.Reason) == "" {
		return nil, fmt.Errorf("%w: say why", ErrInvalid)
	}
	var days []int
	for _, d := range in.Days {
		i := slices.Index(dayNames, d)
		if i < 0 {
			return nil, fmt.Errorf("%w: unknown day", ErrInvalid)
		}
		if !slices.Contains(days, i) {
			days = append(days, i)
		}
	}
	slices.Sort(days)
	var principal ids.UUID
	if in.Principal != "" {
		if principal, err = ids.Parse("prn", in.Principal); err != nil {
			return nil, err
		}
	}
	id := ids.New()
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := allowed(ctx, tx, p, authz.ActivityManage, source); err != nil {
			return err
		}
		if !principal.IsNil() {
			var n int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM principals WHERE id = $1 AND source_id = $2", principal.String(), source.String()).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return ErrNotFound
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO activity_windows (tenant_id, id, source_id, principal_id, days, from_minute, to_minute, time_zone, reason, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			p.Tenant.String(), id.String(), source.String(), nilText(principal), days, from, to, in.TimeZone, strings.TrimSpace(in.Reason), p.ID.String(), s.now()); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "activity_window.create", Outcome: audit.Success, Target: audit.Target{Type: "activity_window", ID: ids.Format("win", id)},
			Detail: map[string]any{"source": ids.Format("src", source), "principal": format("prn", principal), "days": strings.Join(in.Days, ","), "from": in.From, "to": in.To, "time_zone": in.TimeZone}})
	})
	if err != nil {
		return nil, err
	}
	out := &Window{ID: ids.Format("win", id), Source: ids.Format("src", source), Principal: in.Principal, From: clock(from), To: clock(to), TimeZone: in.TimeZone, Reason: strings.TrimSpace(in.Reason)}
	for _, d := range days {
		out.Days = append(out.Days, dayNames[d])
	}
	return out, nil
}

// RemoveWindow removes a window.
func (s *Service) RemoveWindow(ctx context.Context, p *authn.Principal, id ids.UUID) error {
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var source string
		if err := tx.QueryRow(ctx, "SELECT source_id::text FROM activity_windows WHERE id = $1", id.String()).Scan(&source); err != nil {
			if db.IsNoRows(err) {
				return ErrNotFound
			}
			return err
		}
		u, err := ids.ParseUUID(source)
		if err != nil {
			return err
		}
		if err := allowed(ctx, tx, p, authz.ActivityManage, u); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM activity_windows WHERE id = $1", id.String()); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "activity_window.delete", Outcome: audit.Success, Target: audit.Target{Type: "activity_window", ID: ids.Format("win", id)}})
	})
}

// AlertRecord is one detection as it was raised.
type AlertRecord struct {
	ID        string      `json:"id"`
	Rule      string      `json:"rule"`
	Severity  string      `json:"severity"`
	Title     string      `json:"title"`
	At        time.Time   `json:"at"`
	Source    string      `json:"source_id"`
	Principal string      `json:"principal_id,omitempty"`
	Actor     string      `json:"actor"`
	Case      string      `json:"case_id,omitempty"`
	Facts     cases.Alert `json:"facts"`
}

// Alerts lists detections, newest first.
func (s *Service) Alerts(ctx context.Context, p *authn.Principal, source, principal ids.UUID, rule, cursor string, limit int) ([]AlertRecord, string, error) {
	after, err := decodeCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	out := []AlertRecord{}
	next := ""
	err = s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		out, next = out[:0], ""
		all, sources, sites := p.Access.Filter(authz.ActivityRead)
		args := []any{all, sources, sites, nilText(source), nilText(principal), rule}
		where := "($1 OR a.source_id = ANY($2::uuid[]) OR a.source_id IN (SELECT id FROM sources WHERE site_id = ANY($3::uuid[]))) AND ($4::uuid IS NULL OR a.source_id = $4) AND ($5::uuid IS NULL OR a.principal_id = $5) AND ($6 = '' OR a.rule = $6)"
		if after != nil {
			args = append(args, after.At, after.ID)
			where += " AND (a.at, a.id) < ($7, $8::uuid)"
		}
		args = append(args, limit+1)
		rows, err := tx.Query(ctx, fmt.Sprintf("SELECT a.id::text, a.rule, a.severity, a.title, a.at, a.source_id::text, COALESCE(a.principal_id::text,''), a.actor, COALESCE(a.case_id::text,''), a.facts FROM activity_alerts a WHERE "+where+" ORDER BY a.at DESC, a.id DESC LIMIT $%d", len(args)), args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		var last cursorAt
		for rows.Next() {
			var a AlertRecord
			var id, src, prn, cas string
			var facts []byte
			if err := rows.Scan(&id, &a.Rule, &a.Severity, &a.Title, &a.At, &src, &prn, &a.Actor, &cas, &facts); err != nil {
				return err
			}
			if len(out) == limit {
				next = encodeCursor(last)
				break
			}
			for _, x := range []struct {
				to           *string
				prefix, from string
			}{{&a.ID, "alt", id}, {&a.Source, "src", src}, {&a.Principal, "prn", prn}, {&a.Case, "cas", cas}} {
				if x.from == "" {
					continue
				}
				u, err := ids.ParseUUID(x.from)
				if err != nil {
					return err
				}
				*x.to = ids.Format(x.prefix, u)
			}
			last = cursorAt{a.At, id}
			if err := json.Unmarshal(facts, &a.Facts); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, next, err
}

// Baseline is what is normal for an account, with whether there is enough
// history to say so.
type Baseline struct {
	Principal     string `json:"principal_id"`
	DaysOfHistory int    `json:"days_of_history"`
	DaysNeeded    int    `json:"days_needed"`
	Enough        bool   `json:"enough_history" doc:"Without enough history nothing is compared with what is normal"`
	UsualRows     int64  `json:"usual_sensitive_rows" doc:"Median per day with activity"`
	UsualBytes    int64  `json:"usual_sensitive_bytes"`
	UsualEvents   int64  `json:"usual_events"`
	KnownNetworks int    `json:"known_networks"`
	SensitiveUsed int    `json:"sensitive_objects_used"`
}

// Baseline returns what detection knows about an account.
func (s *Service) Baseline(ctx context.Context, p *authn.Principal, principal ids.UUID) (*Baseline, error) {
	out := &Baseline{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var source string
		if err := tx.QueryRow(ctx, "SELECT source_id::text FROM principals WHERE id = $1", principal.String()).Scan(&source); err != nil {
			if db.IsNoRows(err) {
				return ErrNotFound
			}
			return err
		}
		u, err := ids.ParseUUID(source)
		if err != nil {
			return err
		}
		if err := allowed(ctx, tx, p, authz.ActivityRead, u); err != nil {
			return err
		}
		set, err := loadSettings(ctx, tx)
		if err != nil {
			return err
		}
		*out = Baseline{Principal: ids.Format("prn", principal), DaysNeeded: set.MinHistoryDays}
		today := day(s.now())
		if err := tx.QueryRow(ctx, `SELECT count(*), COALESCE(percentile_cont(0.5) WITHIN GROUP (ORDER BY sensitive_rows),0)::bigint, COALESCE(percentile_cont(0.5) WITHIN GROUP (ORDER BY sensitive_bytes),0)::bigint,
				COALESCE(percentile_cont(0.5) WITHIN GROUP (ORDER BY events),0)::bigint FROM activity_baselines WHERE source_id = $1 AND actor = $2 AND day < $3 AND day >= $4`,
			source, principal.String(), today, today.AddDate(0, 0, -set.BaselineDays)).Scan(&out.DaysOfHistory, &out.UsualRows, &out.UsualBytes, &out.UsualEvents); err != nil {
			return err
		}
		out.Enough = out.DaysOfHistory >= set.MinHistoryDays
		return tx.QueryRow(ctx, "SELECT count(*) FILTER (WHERE kind = 'network'), count(*) FILTER (WHERE kind = 'object') FROM activity_seen WHERE source_id = $1 AND actor = $2", source, principal.String()).
			Scan(&out.KnownNetworks, &out.SensitiveUsed)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
