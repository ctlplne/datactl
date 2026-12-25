package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/scan"
)

// Scan is one run over a source.
type Scan struct {
	ID          string          `json:"id"`
	SourceID    string          `json:"source_id"`
	Kind        string          `json:"kind" enum:"discovery,content,access,full,changes"`
	Trigger     string          `json:"trigger"`
	Status      string          `json:"status" enum:"queued,running,succeeded,partial,failed,cancelled"`
	Counts      json.RawMessage `json:"counts"`
	Error       *Alert          `json:"error,omitempty"`
	RequestedBy string          `json:"requested_by,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	StartedAt   *time.Time      `json:"started_at,omitempty"`
	HeartbeatAt *time.Time      `json:"heartbeat_at,omitempty"`
	FinishedAt  *time.Time      `json:"finished_at,omitempty"`
}

// StartScan queues a scan. One scan per source runs at a time.
func (s *Service) StartScan(ctx context.Context, p *authn.Principal, id ids.UUID, kind string) (*Scan, error) {
	var out *Scan
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		src, err := s.scoped(ctx, tx, p, id, authz.SourcesScan)
		if err != nil {
			return err
		}
		if src.Status != "active" && src.Status != "draft" {
			return fmt.Errorf("%w: the source is %s", ErrConflict, src.Status)
		}
		out, err = s.enqueue(ctx, tx, p.Tenant, id, kind, "manual", &p.ID)
		if err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "scan.start", Outcome: audit.Success,
			Target: audit.Target{Type: "source", ID: ids.Format("src", id)}, Detail: map[string]any{"scan": out.ID, "kind": kind}})
	})
	return out, err
}

func (s *Service) enqueue(ctx context.Context, tx db.Tx, tenant, source ids.UUID, kind, trigger string, by *ids.UUID) (*Scan, error) {
	id := ids.New()
	var requested *string
	if by != nil {
		requested = nilText(*by)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO scans (tenant_id, id, source_id, kind, trigger, requested_by) VALUES ($1,$2,$3,$4,$5,$6)",
		tenant.String(), id.String(), source.String(), kind, trigger, requested); err != nil {
		if c, dup := db.IsUnique(err); dup && c == "scans_one_active" {
			return nil, ErrBusy
		}
		return nil, err
	}
	var siteText *string
	queue := "scan"
	if err := tx.QueryRow(ctx, "SELECT s.site_id::text, CASE WHEN t.read_by = 'workers' THEN $2 ELSE $3 END FROM sources s LEFT JOIN sites t ON t.id = s.site_id WHERE s.id = $1",
		source.String(), scan.QueueAway, queue).Scan(&siteText, &queue); err != nil {
		return nil, err
	}
	var site ids.UUID
	if siteText != nil {
		var err error
		if site, err = ids.ParseUUID(*siteText); err != nil {
			return nil, err
		}
	}
	if _, _, err := jobs.Enqueue(ctx, tx, tenant, jobs.Spec{Kind: scan.JobKind, Queue: queue, Site: site, Payload: scan.Payload{Scan: ids.Format("scn", id)}, DedupeKey: ids.Format("scn", id)}); err != nil {
		return nil, err
	}
	scans, err := listScans(ctx, tx, source, id.String(), 1, "")
	if err != nil {
		return nil, err
	}
	return &scans[0], nil
}

// CancelScan stops a queued or running scan at its next step.
func (s *Service) CancelScan(ctx context.Context, p *authn.Principal, scanID ids.UUID) error {
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var source string
		if err := tx.QueryRow(ctx, "SELECT source_id::text FROM scans WHERE id = $1", scanID.String()).Scan(&source); err != nil {
			if db.IsNoRows(err) {
				return ErrNotFound
			}
			return err
		}
		sid, err := ids.ParseUUID(source)
		if err != nil {
			return err
		}
		if _, err := s.scoped(ctx, tx, p, sid, authz.SourcesScan); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "UPDATE scans SET status = 'cancelled', finished_at = now(), error_code = 'cancelled' WHERE id = $1 AND status IN ('queued','running')", scanID.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: the scan already ended", ErrConflict)
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "scan.cancel", Outcome: audit.Success,
			Target: audit.Target{Type: "source", ID: ids.Format("src", sid)}, Detail: map[string]any{"scan": ids.Format("scn", scanID)}})
	})
}

// Scans lists scans of a source, newest first.
func (s *Service) Scans(ctx context.Context, p *authn.Principal, source, after ids.UUID, limit int) ([]Scan, error) {
	var out []Scan
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := s.scoped(ctx, tx, p, source, authz.SourcesRead); err != nil {
			return err
		}
		extra := ""
		if !after.IsNil() {
			extra = "AND id < '" + after.String() + "'::uuid"
		}
		var err error
		out, err = listScans(ctx, tx, source, "", limit, extra)
		return err
	})
	return out, err
}

// GetScan returns one scan.
func (s *Service) GetScan(ctx context.Context, p *authn.Principal, id ids.UUID) (*Scan, error) {
	var out *Scan
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		scans, err := listScans(ctx, tx, ids.Nil, id.String(), 1, "")
		if err != nil {
			return err
		}
		if len(scans) == 0 {
			return ErrNotFound
		}
		src, err := ids.Parse("src", scans[0].SourceID)
		if err != nil {
			return err
		}
		if _, err := s.scoped(ctx, tx, p, src, authz.SourcesRead); err != nil {
			return err
		}
		out = &scans[0]
		return nil
	})
	return out, err
}

// listScans reads scans. The extra condition is built by callers in this
// package from constants and parsed identifiers only.
func listScans(ctx context.Context, tx db.Tx, source ids.UUID, one string, limit int, extra string) ([]Scan, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, source_id::text, kind, trigger, status, counts, error_code, error_detail, COALESCE(requested_by::text,''), created_at, started_at, heartbeat_at, finished_at
		FROM scans WHERE ($1::uuid IS NULL OR source_id = $1) AND ($2 = '' OR id::text = $2) `+extra+` ORDER BY id DESC LIMIT $3`, nilText(source), one, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Scan
	for rows.Next() {
		var x Scan
		var id, src, code, detail, by string
		if err := rows.Scan(&id, &src, &x.Kind, &x.Trigger, &x.Status, &x.Counts, &code, &detail, &by, &x.CreatedAt, &x.StartedAt, &x.HeartbeatAt, &x.FinishedAt); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		x.ID = ids.Format("scn", u)
		if u, err = ids.ParseUUID(src); err != nil {
			return nil, err
		}
		x.SourceID = ids.Format("src", u)
		if by != "" {
			if u, err = ids.ParseUUID(by); err != nil {
				return nil, err
			}
			x.RequestedBy = ids.Format("usr", u)
		}
		if code != "" && code != "cancelled" {
			x.Error = &Alert{Code: code, Detail: detail}
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

var intervals = map[string]time.Duration{"hourly": time.Hour, "daily": 24 * time.Hour, "weekly": 7 * 24 * time.Hour}

// relistAfter is how long a source goes by its feed of changes. A complete
// listing finds what a feed left out, and is the only look at all permissions.
const relistAfter = 7 * 24 * time.Hour

// Schedule queues scans that are due in one tenant and outside quiet hours. A
// source with a feed of changes is listed completely once in a while and goes
// by the feed in between.
func (s *Service) Schedule(ctx context.Context, tenant ids.UUID, log *slog.Logger) (int, error) {
	n := 0
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		n = 0
		rows, err := tx.Query(ctx, `SELECT s.id::text, s.schedule, s.quiet_hours, (SELECT max(c.created_at) FROM scans c WHERE c.source_id = s.id AND c.kind IN ('full','changes')),
			s.delta_cursor <> '', (SELECT max(c.created_at) FROM scans c WHERE c.source_id = s.id AND c.kind = 'full')
			FROM sources s WHERE s.status = 'active' AND s.schedule <> 'manual'
			AND NOT EXISTS (SELECT 1 FROM scans c WHERE c.source_id = s.id AND c.status IN ('queued','running')) FOR UPDATE OF s SKIP LOCKED`)
		if err != nil {
			return err
		}
		type due struct {
			id   ids.UUID
			kind string
		}
		var list []due
		now := s.now()
		for rows.Next() {
			var id, sched string
			var quiet []byte
			var last, listed *time.Time
			var feed bool
			if err := rows.Scan(&id, &sched, &quiet, &last, &feed, &listed); err != nil {
				rows.Close()
				return err
			}
			var windows []QuietWindow
			if err := json.Unmarshal(quiet, &windows); err != nil {
				rows.Close()
				return err
			}
			if last != nil && now.Sub(*last) < intervals[sched] || Quiet(windows, now) {
				continue
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				rows.Close()
				return err
			}
			d := due{u, "full"}
			if feed && listed != nil && now.Sub(*listed) < relistAfter {
				d.kind = "changes"
			}
			list = append(list, d)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, d := range list {
			if _, err := s.enqueue(ctx, tx, tenant, d.id, d.kind, "schedule", nil); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if n > 0 {
		log.InfoContext(ctx, "scheduled scans", "count", n)
	}
	return n, err
}

// Quiet reports whether now falls into a quiet window. A window whose end is
// before its start crosses midnight and belongs to the day it started.
func Quiet(windows []QuietWindow, now time.Time) bool {
	for _, w := range windows {
		loc, err := time.LoadLocation(w.TimeZone)
		if err != nil {
			continue
		}
		t := now.In(loc)
		start, ok1 := clock(w.Start)
		end, ok2 := clock(w.End)
		if !ok1 || !ok2 {
			continue
		}
		m := t.Hour()*60 + t.Minute()
		today, yesterday := int(t.Weekday()), int(t.AddDate(0, 0, -1).Weekday())
		on := func(d int) bool { return len(w.Days) == 0 || slices.Contains(w.Days, d) }
		if start <= end {
			if on(today) && m >= start && m < end {
				return true
			}
		} else if on(today) && m >= start || on(yesterday) && m < end {
			return true
		}
	}
	return false
}

func clock(s string) (int, bool) {
	t, err := time.Parse("15:04", s)
	return t.Hour()*60 + t.Minute(), err == nil
}
