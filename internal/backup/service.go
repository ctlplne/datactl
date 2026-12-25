package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/explorer"
	"github.com/ctlplne/datactl/internal/ids"
)

// Errors mapped to API answers.
var (
	ErrNotHeld     = errors.New("backup: this installation is not held")
	ErrNewerPolicy = errors.New("backup: a gateway has a newer policy than the backup")
)

func init() {
	api.MapError(ErrNotHeld, http.StatusConflict, "wrong_state")
	api.MapError(ErrNewerPolicy, http.StatusConflict, "newer_policy")
}

// How old a success may be before the console asks for attention.
const (
	backupWithin = 26 * time.Hour
	drillWithin  = 100 * 24 * time.Hour
	givenUp      = 12 * time.Hour
)

// Service shows what became of backups, and holds the installation after a
// restore until an administrator releases it. The work itself is done by
// "datactl backup" and "datactl restore", which run beside the server with
// credentials that the server does not have.
type Service struct {
	DB  *db.DB
	Now func() time.Time
	// Released runs for every tenant, in the transaction that records the
	// release, with the time that the installation has lost.
	Released func(ctx context.Context, tx db.Tx, tenant ids.UUID, gap time.Duration) error

	mu    sync.Mutex
	state State
}

// State is what a restore left behind.
type State struct {
	Held   bool
	At     *time.Time // when it was restored
	From   *time.Time // everything after this moment is missing
	Detail json.RawMessage
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Refresh reads the state. A second server learns of a release this way.
func (s *Service) Refresh(ctx context.Context) (State, error) {
	var st State
	err := s.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT held, restored_at, restored_from, restore_detail FROM datactl.installation_state()").Scan(&st.Held, &st.At, &st.From, &st.Detail)
	})
	if err == nil {
		s.mu.Lock()
		s.state = st
		s.mu.Unlock()
	}
	return st, err
}

// Held reports whether nothing may leave datactl yet.
func (s *Service) Held() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.Held
}

// BackupRun is a backup, a check of one or a restore drill.
type BackupRun struct {
	Kind       string         `json:"kind" enum:"backup,check,drill"`
	BackupID   string         `json:"backup_id"`
	State      string         `json:"state" enum:"running,done,failed"`
	StartedAt  time.Time      `json:"started_at"`
	FinishedAt *time.Time     `json:"finished_at,omitempty"`
	SnapshotAt *time.Time     `json:"snapshot_at,omitempty" doc:"The backup holds everything up to here"`
	Place      string         `json:"place"`
	Name       string         `json:"name,omitempty"`
	Bytes      int64          `json:"bytes"`
	Rows       int64          `json:"rows"`
	Keys       []string       `json:"recovery_keys" doc:"Identifiers of the recovery keys that open it"`
	Problem    string         `json:"problem,omitempty"`
	Detail     map[string]any `json:"detail"`
	Host       string         `json:"host,omitempty"`
}

// Backups is the state of the protection against loss.
type Backups struct {
	Protected bool        `json:"protected" doc:"A backup succeeded lately and a restore of one was tried lately"`
	Problems  []string    `json:"problems"`
	Last      *BackupRun  `json:"last_backup,omitempty" doc:"The last one that succeeded"`
	Drill     *BackupRun  `json:"last_drill,omitempty" doc:"The last restore drill that succeeded"`
	Runs      []BackupRun `json:"runs"`
}

func (s *Service) runs(ctx context.Context, tx db.Tx, limit int) ([]BackupRun, error) {
	rows, err := tx.Query(ctx, `SELECT kind, backup_id::text, state, started_at, finished_at, snapshot_at, place, name, bytes, row_count, recovery_keys, problem, detail, host FROM datactl.backup_list($1)`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupRun{}
	for rows.Next() {
		var r BackupRun
		var id string
		if err := rows.Scan(&r.Kind, &id, &r.State, &r.StartedAt, &r.FinishedAt, &r.SnapshotAt, &r.Place, &r.Name, &r.Bytes, &r.Rows, &r.Keys, &r.Problem, &r.Detail, &r.Host); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		r.BackupID = ids.Format("bkp", u)
		if r.Keys == nil {
			r.Keys = []string{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Service) backups(ctx context.Context, tx db.Tx) (*Backups, error) {
	runs, err := s.runs(ctx, tx, 1000)
	if err != nil {
		return nil, err
	}
	b := &Backups{Problems: []string{}, Runs: runs}
	now := s.now()
	for i := range runs { // newest first
		r := &runs[i]
		if r.State == "running" && now.Sub(r.StartedAt) > givenUp {
			r.State, r.Problem = "failed", "It never finished. The program or its host stopped."
		}
		switch {
		case r.State != "done":
		case r.Kind == "backup" && b.Last == nil:
			b.Last = r
		case r.Kind == "drill" && b.Drill == nil:
			b.Drill = r
		}
	}
	switch {
	case b.Last == nil:
		b.Problems = append(b.Problems, "There is no backup. If this database is lost, everything in it is lost.")
	case now.Sub(b.Last.StartedAt) > backupWithin:
		b.Problems = append(b.Problems, fmt.Sprintf("The last backup is %s old.", days(now.Sub(b.Last.StartedAt))))
	}
	if len(runs) > 0 && runs[0].Kind == "backup" && runs[0].State == "failed" {
		b.Problems = append(b.Problems, "The newest backup failed: "+runs[0].Problem)
	}
	switch {
	case b.Last == nil:
	case b.Drill == nil:
		b.Problems = append(b.Problems, "Nobody has tried to restore a backup. Until then nobody knows whether it works, or where the recovery key is.")
	case now.Sub(b.Drill.StartedAt) > drillWithin:
		b.Problems = append(b.Problems, fmt.Sprintf("The last restore drill was %s ago.", days(now.Sub(b.Drill.StartedAt))))
	}
	b.Protected = len(b.Problems) == 0
	b.Runs = runs[:min(len(runs), 100)]
	return b, nil
}

func days(d time.Duration) string {
	if n := int(d.Hours() / 24); n > 1 {
		return fmt.Sprintf("%d days", n)
	}
	return fmt.Sprintf("%d hours", int(d.Hours()))
}

// Attention tells platform administrators about missing backups and about a
// restore that nobody has finished.
func (s *Service) Attention(ctx context.Context, tx db.Tx, p *authn.Principal) ([]explorer.Attention, error) {
	if !p.Access.Can(authz.PlatformHealth) || !p.PlatformTenant {
		return nil, nil
	}
	if s.Held() {
		return []explorer.Attention{{Kind: "restore", Severity: "critical", Title: "This installation was restored from a backup and is held", Why: "Gateways keep their last policy, and no change or message leaves datactl until you have looked at what the backup cannot know.", Action: "Finish the restore", Link: "/settings/restore"}}, nil
	}
	b, err := s.backups(ctx, tx)
	if err != nil || b.Protected {
		return nil, err
	}
	severity := "medium"
	if b.Last == nil || s.now().Sub(b.Last.StartedAt) > 3*backupWithin {
		severity = "high"
	}
	return []explorer.Attention{{Kind: "backup", Severity: severity, Title: "Backups need attention", Why: b.Problems[0], Action: "Look at backups", Link: "/settings/backups"}}, nil
}

// Review is what an administrator has to look at after a restore. It has only
// counts for tenants, because an administrator of the platform does not read
// what tenants keep in datactl.
type Review struct {
	Held         bool           `json:"held"`
	RestoredAt   *time.Time     `json:"restored_at,omitempty"`
	RestoredFrom *time.Time     `json:"restored_from,omitempty" doc:"Everything after this moment is missing"`
	Backup       string         `json:"backup_id,omitempty"`
	Ended        Ended          `json:"ended" doc:"What the restore ended, because the backup cannot know whether it was still valid"`
	Tenants      []TenantReview `json:"tenants"`
	NewerPolicy  bool           `json:"newer_policy" doc:"A gateway has a policy bundle that this backup does not know. Releasing replaces it with the older policy of the backup."`
}

// TenantReview counts what could have changed since the backup.
type TenantReview struct {
	Slug           string          `json:"slug"`
	LastSeq        int64           `json:"last_audit_record"`
	KnownSeq       int64           `json:"known_audit_record,omitempty" doc:"An outside checkpoint proves that the trail had gone this far"`
	People         int             `json:"active_people" doc:"Somebody who was suspended after the backup is active again"`
	Administrators int             `json:"administrators"`
	Agents         int             `json:"active_agents" doc:"An agent that was revoked after the backup is active again"`
	Paused         int             `json:"paused_changes"`
	Sources        int             `json:"sources"`
	Scanned        int             `json:"scanned_since" doc:"Sources that were read again since the restore"`
	Gateways       []GatewayReview `json:"gateways"`
}

// GatewayReview says what a gateway reports.
type GatewayReview struct {
	ID        string     `json:"id"`
	SeenAt    *time.Time `json:"seen_at,omitempty" doc:"Absent when it has not reported since the restore"`
	Sequence  int64      `json:"sequence"`
	KnownLast int64      `json:"known_sequence" doc:"The newest bundle in the backup"`
	Newer     bool       `json:"newer" doc:"It has a bundle that was made after the backup"`
}

type restoreDetail struct {
	Backup string `json:"backup"`
	Ended  Ended  `json:"ended"`
	Audit  []Lost `json:"audit"`
}

func (s *Service) review(ctx context.Context) (*Review, error) {
	st, err := s.Refresh(ctx)
	if err != nil {
		return nil, err
	}
	out := &Review{Held: st.Held, RestoredAt: st.At, RestoredFrom: st.From, Tenants: []TenantReview{}}
	if st.At == nil {
		return out, nil
	}
	var d restoreDetail
	if err := json.Unmarshal(st.Detail, &d); err != nil {
		return nil, err
	}
	out.Backup, out.Ended = d.Backup, d.Ended
	for _, l := range d.Audit {
		tenant, err := ids.Parse("ten", l.Tenant)
		if err != nil {
			return nil, err
		}
		t := TenantReview{Slug: l.Slug, LastSeq: l.Last, KnownSeq: l.Known, Gateways: []GatewayReview{}}
		if err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM users WHERE status = 'active'),
				(SELECT count(DISTINCT b.principal_id) FROM role_bindings b JOIN users u ON u.id = b.principal_id WHERE b.principal_type = 'user' AND b.role IN ('platform_admin','tenant_admin') AND u.status = 'active' AND (b.expires_at IS NULL OR b.expires_at > $1)),
				(SELECT count(*) FROM service_identities WHERE status = 'active' AND kind IN ('agent','application','integration')),
				(SELECT count(*) FROM changes WHERE state = 'paused'), (SELECT count(*) FROM sources WHERE status = 'active'),
				(SELECT count(DISTINCT c.source_id) FROM scans c JOIN sources x ON x.id = c.source_id WHERE x.status = 'active' AND c.finished_at > $1 AND c.status IN ('succeeded','partial'))`, st.At).
				Scan(&t.People, &t.Administrators, &t.Agents, &t.Paused, &t.Sources, &t.Scanned); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `SELECT i.id::text, CASE WHEN g.heartbeat_at > $1 THEN g.heartbeat_at END, COALESCE(g.sequence, 0), COALESCE(x.sequence, $2) - $2
				FROM service_identities i LEFT JOIN (SELECT gateway_id, max(heartbeat_at) AS heartbeat_at, max(sequence) AS sequence FROM gateway_copies GROUP BY 1) g ON g.gateway_id = i.id LEFT JOIN gateway_group_members m ON m.gateway_id = i.id LEFT JOIN gateway_groups x ON x.name = COALESCE(m.group_name, 'default')
				WHERE i.kind = 'gateway' AND i.status = 'active' ORDER BY i.id`, st.At, sequenceJump)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var g GatewayReview
				var id string
				if err := rows.Scan(&id, &g.SeenAt, &g.Sequence, &g.KnownLast); err != nil {
					return err
				}
				u, err := ids.ParseUUID(id)
				if err != nil {
					return err
				}
				g.ID = ids.Format("svc", u)
				g.Newer = st.Held && g.SeenAt != nil && g.Sequence > g.KnownLast
				out.NewerPolicy = out.NewerPolicy || g.Newer
				t.Gateways = append(t.Gateways, g)
			}
			return rows.Err()
		}); err != nil {
			return nil, err
		}
		out.Tenants = append(out.Tenants, t)
	}
	return out, nil
}

// Release ends the hold. From then on datactl works on what the backup knew.
func (s *Service) Release(ctx context.Context, p *authn.Principal, acceptOlder bool, note string) (*Review, error) {
	r, err := s.review(ctx)
	if err != nil {
		return nil, err
	}
	if !r.Held {
		return nil, ErrNotHeld
	}
	if r.NewerPolicy && !acceptOlder {
		return nil, fmt.Errorf("%w; releasing would replace it with the older one. Compare the policies first, then confirm", ErrNewerPolicy)
	}
	gap := s.now().Sub(*r.RestoredFrom)
	var d restoreDetail
	st, err := s.Refresh(ctx)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(st.Detail, &d); err != nil {
		return nil, err
	}
	// Each tenant is prepared first. If one fails, the hold stays, and doing it
	// again only makes another set of policy bundles.
	for _, l := range d.Audit {
		tenant, err := ids.Parse("ten", l.Tenant)
		if err != nil {
			return nil, err
		}
		if err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			var done bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM audit_events WHERE action = 'installation.release' AND at > $1)", st.At).Scan(&done); err != nil || done {
				return err
			}
			if s.Released != nil {
				if err := s.Released(ctx, tx, tenant, gap); err != nil {
					return err
				}
			}
			return audit.Append(ctx, tx, tenant, audit.Event{Actor: p.Actor(), Action: "installation.release", Outcome: audit.Success, Target: audit.Target{Type: "backup", ID: d.Backup},
				Detail: map[string]any{"missing_from": r.RestoredFrom.Format(time.RFC3339), "older_policy_accepted": acceptOlder && r.NewerPolicy, "note": clip(note, 400)}})
		}); err != nil {
			return nil, err
		}
	}
	if err := s.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "SELECT datactl.installation_release()")
		return err
	}); err != nil {
		return nil, err
	}
	return s.review(ctx)
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// Register adds the operations.
func (s *Service) Register(a *api.API) {
	const tag = "Installation"
	api.Register(a, api.Op{ID: "list-backups", Method: http.MethodGet, Path: "/api/v1/backups", Tag: tag, Permission: authz.PlatformHealth,
		Summary: "What became of backups, checks and restore drills", Description: "Backups are written by the datactl backup command, which runs beside the server."},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*struct{ Body *Backups }, error) {
			var out *Backups
			err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
				out, err = s.backups(ctx, tx)
				return err
			})
			return &struct{ Body *Backups }{out}, err
		})
	api.Register(a, api.Op{ID: "get-restore", Method: http.MethodGet, Path: "/api/v1/installation/restore", Tag: tag, Permission: authz.PlatformSettings,
		Summary: "What a restore from a backup could not know"},
		func(ctx context.Context, _ *authn.Principal, _ *struct{}) (*struct{ Body *Review }, error) {
			r, err := s.review(ctx)
			return &struct{ Body *Review }{r}, err
		})
	type releaseIn struct {
		Body struct {
			AcceptOlder bool   `json:"accept_older_policy,omitempty" doc:"Replace the newer policy of gateways with the one from the backup"`
			Note        string `json:"note,omitempty" maxLength:"400" doc:"What you checked; it goes into the audit log"`
		}
	}
	api.Register(a, api.Op{ID: "release-installation", Method: http.MethodPost, Path: "/api/v1/installation/release", Tag: tag, Permission: authz.PlatformSettings, StepUp: true,
		Summary: "End the hold after a restore", Description: "Gateways get new policy bundles, messages and changes go out again, and deadlines of open cases move by the time that was lost."},
		func(ctx context.Context, p *authn.Principal, in *releaseIn) (*struct{ Body *Review }, error) {
			r, err := s.Release(ctx, p, in.Body.AcceptOlder, in.Body.Note)
			return &struct{ Body *Review }{r}, err
		})
}
