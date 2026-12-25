// Package scan reads one source through its connector, classifies content
// locally and records what was and was not seen.
package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"math"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/secretref"
)

// JobKind is the queue name of a scan.
const JobKind = "source.scan"

// Payload names the scan to run.
type Payload struct {
	Scan string `json:"scan"`
}

// Parser turns bytes into segments. Production uses the sandboxed child.
type Parser func(ctx context.Context, name string, r io.Reader, lim parse.Limits, sink parse.Sink) (parse.Result, error)

// EngineFor builds the classification engine with a tenant's rules.
type EngineFor func(ctx context.Context, tenant ids.UUID) (*classify.Engine, error)

// Executor runs scans.
type Executor struct {
	DB      *db.DB
	Keys    *keys.Manager
	Log     *slog.Logger
	Engine  EngineFor
	Parse   Parser
	Limits  parse.Limits
	Observe netx.Observer // receives every outbound connection attempt
	Worker  string
	// Secrets is where references to secrets outside datactl may lead on the
	// host of this worker.
	Secrets secretref.Place
	// AfterAccess runs in the transaction that completes a permission
	// collection, for example to link accounts with people.
	AfterAccess func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error
	// AfterScan runs in the transaction that finishes a scan, whatever its
	// outcome was.
	AfterScan func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error
	// Now allows tests to control time.
	Now func() time.Time
}

// Source is the configuration a scan needs.
type Source struct {
	ID       ids.UUID
	Kind     string
	Name     string
	Settings map[string]string
	Scope    connector.Scope
	Budget   connector.Budget
	ReadMode string
	Secrets  map[string]Secret
}

// Secret is either sealed with the tenant key or a reference resolved on the
// worker host.
type Secret struct {
	Sealed    []byte
	Reference string
}

// Counts reports progress and outcome. Every object listed ends in exactly one
// of the inspected, skipped or failed groups.
type Counts struct {
	Listed          int64            `json:"listed"`
	New             int64            `json:"new"`
	Changed         int64            `json:"changed"`
	Missing         int64            `json:"missing"`
	Removed         int64            `json:"removed"`
	Held            int64            `json:"held"`
	Principals      int64            `json:"principals"`
	Memberships     int64            `json:"memberships"`
	Grants          int64            `json:"grants"`
	Dangling        int64            `json:"dangling_access"`
	Unreadable      map[string]int64 `json:"unreadable"` // listed objects whose content cannot be read, by state
	Inspected       map[string]int64 `json:"inspected"`
	RowsRead        int64            `json:"rows_read"`
	BytesRead       int64            `json:"bytes_read"`
	FindingsAdded   int64            `json:"findings_added"`
	AccessSupported bool             `json:"access_supported"`
	// AccessIncomplete is set when the connector read the access model but
	// said it did not cover everything (connector.ErrIncomplete). Facts it
	// did not report again stay open, because their absence proves nothing.
	AccessIncomplete string `json:"access_incomplete,omitempty"`
	// AccessGaps counts the objects and groups whose permissions could not be
	// read. What was known under them stays, shown as unconfirmed.
	AccessGaps int64 `json:"access_gaps,omitempty"`
	// Notes say what the connector left out on purpose or could not know
	// (connector.Noter).
	Notes []string `json:"notes,omitempty"`
	// Relisted says why a scan of changes listed everything instead:
	// no_position, position_expired or mass_deletion_reported.
	Relisted string `json:"relisted,omitempty"`
	// FeedProblem is set when the provider has a change feed that could not be
	// read. The next scan lists everything again.
	FeedProblem string `json:"feed_problem,omitempty"`
}

type run struct {
	x      *Executor
	tenant ids.UUID
	scan   ids.UUID
	src    Source
	kind   string
	start  time.Time
	counts Counts
	lookup crypto.Key
	last   time.Time
	quiet  bool // collects outside a scan, so there is no scan to report to
}

// kept are the counts that the stored rows cannot give back. They are saved
// with each checkpoint and continue from there after an interruption.
type kept struct {
	Changed int64 `json:"changed"`
}

// ErrCancelled means a person cancelled the scan.
var ErrCancelled = errors.New("scan: cancelled")

// Handle runs one scan job.
func (x *Executor) Handle(ctx context.Context, j *jobs.Job) (any, error) {
	var p Payload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return nil, jobs.Permanent(err)
	}
	scanID, err := ids.Parse("scn", p.Scan)
	if err != nil {
		return nil, jobs.Permanent(err)
	}
	r := &run{x: x, tenant: j.Tenant, scan: scanID, start: x.stamp(), counts: Counts{Inspected: map[string]int64{}, Unreadable: map[string]int64{}}}
	if err := r.begin(ctx); err != nil {
		if errors.Is(err, ErrCancelled) {
			return nil, nil
		}
		return nil, err
	}
	runErr := r.execute(ctx)
	return r.counts, r.finish(context.WithoutCancel(ctx), j, runErr)
}

func (x *Executor) now() time.Time {
	if x.Now != nil {
		return x.Now()
	}
	return time.Now().UTC()
}

// stamp is a time that PostgreSQL stores without rounding, so that rows can be
// found by it.
func (x *Executor) stamp() time.Time { return x.now().Truncate(time.Microsecond) }

func (r *run) begin(ctx context.Context) error {
	return r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		var source, status string
		err := tx.QueryRow(ctx, "SELECT source_id::text, kind, status FROM scans WHERE id = $1 FOR UPDATE", r.scan.String()).Scan(&source, &r.kind, &status)
		if db.IsNoRows(err) {
			return jobs.Permanent(&jobs.Coded{Code: "scan_missing", Text: "the scan no longer exists"})
		}
		if err != nil {
			return err
		}
		if status == "cancelled" || status == "succeeded" || status == "failed" || status == "partial" {
			return ErrCancelled
		}
		if r.src.ID, err = ids.ParseUUID(source); err != nil {
			return err
		}
		if err := LoadSource(ctx, tx, &r.src); err != nil {
			return err
		}
		if r.lookup, err = r.x.Keys.Data(ctx, tx, r.tenant, keys.Lookup); err != nil {
			return err
		}
		// A resumed scan keeps its start time. Everything it stored before the
		// interruption carries that time and stays part of this scan.
		var counts []byte
		if err := tx.QueryRow(ctx, `UPDATE scans SET status = 'running', started_at = COALESCE(started_at, $1), heartbeat_at = $1, worker = $2 WHERE id = $3
			RETURNING started_at, counts`, r.start, r.x.Worker, r.scan.String()).Scan(&r.start, &counts); err != nil {
			return err
		}
		var k kept
		if err := json.Unmarshal(counts, &k); err != nil {
			return err
		}
		r.counts.Changed = k.Changed
		return nil
	})
}

// LoadSource reads what a session needs to connect.
func LoadSource(ctx context.Context, tx db.Tx, s *Source) error {
	var settings, scope, budget []byte
	if err := tx.QueryRow(ctx, "SELECT kind, name, settings, scope, budget, read_mode FROM sources WHERE id = $1 AND status <> 'retired'", s.ID.String()).
		Scan(&s.Kind, &s.Name, &settings, &scope, &budget, &s.ReadMode); err != nil {
		if db.IsNoRows(err) {
			return jobs.Permanent(&jobs.Coded{Code: "source_retired", Text: "the source is retired or gone"})
		}
		return err
	}
	var spec connector.BudgetSpec
	for _, d := range []struct {
		raw []byte
		out any
	}{{settings, &s.Settings}, {scope, &s.Scope}, {budget, &spec}} {
		if err := json.Unmarshal(d.raw, d.out); err != nil {
			return err
		}
	}
	s.Budget = spec.Budget()
	rows, err := tx.Query(ctx, "SELECT key, sealed, COALESCE(reference,'') FROM source_secrets WHERE source_id = $1", s.ID.String())
	if err != nil {
		return err
	}
	defer rows.Close()
	s.Secrets = map[string]Secret{}
	for rows.Next() {
		var k string
		var v Secret
		if err := rows.Scan(&k, &v.Sealed, &v.Reference); err != nil {
			return err
		}
		s.Secrets[k] = v
	}
	return rows.Err()
}

// SecretBinding ties a sealed source secret to its row.
func SecretBinding(source ids.UUID, key string) string {
	return "source-secret/" + source.String() + "/" + key
}

// Connect opens a session for a source with an egress policy limited to the
// destinations the connector declares.
func (x *Executor) Connect(ctx context.Context, tenant ids.UUID, src Source) (connector.Session, connector.Connector, error) {
	c, ok := connector.Lookup(src.Kind)
	if !ok {
		return nil, nil, jobs.Permanent(&jobs.Coded{Code: "unknown_connector", Text: "this version has no connector for " + src.Kind})
	}
	cfg, err := x.config(ctx, tenant, src, c, "source")
	if err != nil {
		return nil, nil, err
	}
	s, err := c.Open(ctx, cfg)
	if err != nil {
		return nil, nil, classifyError(err)
	}
	return s, c, nil
}

// Lent refuses settings that use more of the host than its operator lends to
// the organisation.
func Lent(place secretref.Place, d connector.Descriptor, settings map[string]string) error {
	for _, u := range d.HostUses(settings) {
		var err error
		switch u.Kind {
		case connector.HostFolders:
			err = place.Folder(u.Value)
		case connector.HostEndpoint:
			err = place.TokenService(u.Value)
		case connector.HostIdentity:
			err = place.Identity()
		default:
			err = place.Check("file:" + u.Value)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", u.Title, err)
		}
	}
	return nil
}

// config is the only way to a configuration that opens a source, so whatever
// the settings use of the host is checked here every time, also when they were
// saved before the operator changed what is lent.
func (x *Executor) config(ctx context.Context, tenant ids.UUID, src Source, c connector.Connector, purpose string) (connector.Config, error) {
	var place secretref.Place
	if err := x.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) (err error) {
		place, err = x.Secrets.ForTenant(ctx, tx)
		return err
	}); err != nil {
		return connector.Config{}, err
	}
	if err := Lent(place, c.Descriptor(), src.Settings); err != nil {
		return connector.Config{}, jobs.Permanent(&jobs.Coded{Code: "host_refused", Text: clip(err.Error(), 300)})
	}
	policy := netx.NewPolicy()
	policy.Observe(x.Observe)
	if place.Guest != "" {
		policy.Shield(netx.OfTheHost)
	}
	cfg := connector.Config{SourceID: ids.Format("src", src.ID), Settings: src.Settings, Budget: src.Budget, Net: policy, Secrets: x.secrets(tenant, src, place),
		Own: place.Own, ReadFile: func(_ context.Context, path string) ([]byte, error) { return place.File(path) }}
	rules, err := c.Endpoints(cfg)
	if err != nil {
		return cfg, jobs.Permanent(&jobs.Coded{Code: "invalid_settings", Text: err.Error()})
	}
	for i := range rules {
		rules[i].Purpose = purpose + " " + cfg.SourceID
	}
	policy.Set(rules)
	return cfg, nil
}

// ErrNoChanger means that a source cannot be changed: its connector does not
// support it, or no account for changes is configured.
var ErrNoChanger = errors.New("scan: this source has no account for changes")

// ConnectChanger opens a session with the account that makes reviewed changes.
// Only the change contract calls it.
func (x *Executor) ConnectChanger(ctx context.Context, tenant ids.UUID, src Source) (connector.Changer, error) {
	c, ok := connector.Lookup(src.Kind)
	if !ok {
		return nil, ErrNoChanger
	}
	o, ok := c.(connector.ChangeOpener)
	if !ok || src.Settings["change_user"] == "" {
		return nil, ErrNoChanger
	}
	cfg, err := x.config(ctx, tenant, src, c, "change of source")
	if err != nil {
		return nil, err
	}
	return o.OpenChanger(ctx, cfg)
}

// CollectAccess reads the permissions of a source with the identity that scans
// and stores them. It returns the time they carry.
func (x *Executor) CollectAccess(ctx context.Context, tenant, source ids.UUID) (time.Time, error) {
	src := Source{ID: source}
	if err := x.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error { return LoadSource(ctx, tx, &src) }); err != nil {
		return time.Time{}, err
	}
	s, _, err := x.Connect(ctx, tenant, src)
	if err != nil {
		return time.Time{}, err
	}
	defer s.Close()
	r := &run{x: x, tenant: tenant, src: src, counts: Counts{Inspected: map[string]int64{}, Unreadable: map[string]int64{}}, quiet: true}
	return r.collect(ctx, s)
}

func (x *Executor) secrets(tenant ids.UUID, src Source, place secretref.Place) func(context.Context, string) (string, error) {
	return func(ctx context.Context, key string) (string, error) {
		s, ok := src.Secrets[key]
		if !ok {
			return "", nil
		}
		if s.Reference != "" {
			return place.Resolve(s.Reference)
		}
		var out []byte
		err := x.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			k, err := x.Keys.Data(ctx, tx, tenant, keys.Secrets)
			if err != nil {
				return err
			}
			out, err = k.Open(s.Sealed, SecretBinding(src.ID, key))
			return err
		})
		return string(out), err
	}
}

func classifyError(err error) error {
	switch {
	case errors.Is(err, connector.ErrDenied):
		return &jobs.Coded{Code: "access_denied", Text: "the source refused the configured identity"}
	case errors.Is(err, netx.ErrNotAllowed):
		return jobs.Permanent(&jobs.Coded{Code: "egress_refused", Text: "the connector tried to reach a destination that is not part of its settings"})
	case errors.Is(err, context.DeadlineExceeded):
		return &jobs.Coded{Code: "timeout", Text: "the source did not answer in time"}
	}
	var c *jobs.Coded
	if errors.As(err, &c) {
		return err
	}
	return &jobs.Coded{Code: "source_error", Text: clip(err.Error(), 300)}
}

func (r *run) execute(ctx context.Context) error {
	s, _, err := r.x.Connect(ctx, r.tenant, r.src)
	if err != nil {
		return err
	}
	defer s.Close()
	// Runs before Close, after whatever the scan did with the session.
	defer r.note(s)
	kind := r.kind
	if kind == "changes" {
		done, err := r.changes(ctx, s)
		if err != nil {
			return err
		}
		if !done {
			kind = "full"
		}
	}
	if kind == "discovery" || kind == "full" {
		if err := r.discover(ctx, s); err != nil {
			return err
		}
	}
	if kind == "access" || kind == "full" {
		if err := r.access(ctx, s); err != nil {
			return err
		}
	}
	if kind != "discovery" && kind != "access" && r.src.ReadMode != "metadata" {
		return r.content(ctx, s)
	}
	return nil
}

const batchSize = 200

func (r *run) note(s connector.Session) {
	n, ok := s.(connector.Noter)
	if !ok {
		return
	}
	for _, v := range n.Notes() {
		if len(r.counts.Notes) < 20 && !slices.Contains(r.counts.Notes, v) {
			r.counts.Notes = append(r.counts.Notes, clip(v, 300))
		}
	}
}

func (r *run) discover(ctx context.Context, s connector.Session) error {
	var batch []connector.Object
	flush := func(cursor string) error {
		if len(batch) == 0 && cursor == "" {
			return nil
		}
		err := r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
			ch, err := inventory.UpsertObjects(ctx, tx, r.tenant, r.src.ID, r.scan, r.start, batch)
			if err != nil {
				return err
			}
			r.counts.New += ch.New
			r.counts.Changed += ch.Changed
			r.counts.Listed += int64(len(batch))
			return r.heartbeat(ctx, tx, cursor)
		})
		batch = batch[:0]
		return err
	}
	var cursor string
	if err := r.x.DB.ReadTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT cursor FROM scans WHERE id = $1", r.scan.String()).Scan(&cursor)
	}); err != nil {
		return err
	}
	if err := r.position(ctx, s); err != nil {
		return err
	}
	err := s.Discover(ctx, r.src.Scope, cursor, func(o connector.Object) error {
		batch = append(batch, o)
		if len(batch) >= batchSize {
			return flush("")
		}
		return nil
	}, flush)
	if err == nil {
		err = flush("")
	}
	if err != nil {
		return classifyError(err)
	}
	return r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		d, err := inventory.FinishListing(ctx, tx, r.src.ID, r.start)
		if err != nil {
			return err
		}
		r.counts.Missing, r.counts.Removed, r.counts.Held = d.Missing, d.Removed, d.Held
		alert, detail := "", ""
		if d.Held > 0 {
			alert = "mass_disappearance"
			detail = fmt.Sprintf("%d objects were not listed. Check that the credential still has access. Confirm the removal if they were deleted on purpose.", d.Held)
		}
		_, err = tx.Exec(ctx, `UPDATE sources SET discovered_at = $1, delta_cursor = (SELECT feed_position FROM scans WHERE id = $5),
			changes_at = CASE WHEN (SELECT feed_position FROM scans WHERE id = $5) <> '' THEN $1 ELSE changes_at END, alert = CASE WHEN $2 <> '' THEN $2 WHEN alert IN ('mass_disappearance','access_lost') THEN '' ELSE alert END, alert_detail = $3 WHERE id = $4`,
			r.start, alert, detail, r.src.ID.String(), r.scan.String())
		return err
	})
}

func (r *run) access(ctx context.Context, s connector.Session) error {
	if _, ok := s.(connector.AccessReader); !ok {
		return nil
	}
	r.counts.AccessSupported = true
	_, err := r.collect(ctx, s)
	if errors.Is(err, connector.ErrIncomplete) {
		r.counts.AccessIncomplete = clip(err.Error(), 300) // keep going and report the gap
		return nil
	}
	return err
}

// collect reads all permissions once. An error that wraps ErrIncomplete means
// that what was read is stored and that the rest is unknown.
func (r *run) collect(ctx context.Context, s connector.Session) (time.Time, error) {
	ar, ok := s.(connector.AccessReader)
	if !ok {
		return time.Time{}, jobs.Permanent(&jobs.Coded{Code: "access_unsupported", Text: "this connector does not read permissions"})
	}
	// Permissions are always collected from the beginning, with a time of their
	// own. A grant that an interrupted attempt saw and that was revoked before
	// this one must end here.
	var at time.Time
	if err := r.x.DB.ReadTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) (err error) {
		at, err = r.x.Clock(ctx, tx)
		return err
	}); err != nil {
		return at, err
	}
	r.counts.Dangling = 0
	var batch []connector.AccessFact
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
			n, err := inventory.UpsertAccess(ctx, tx, r.tenant, r.src.ID, at, batch)
			if err != nil {
				return err
			}
			r.counts.Dangling += n
			if r.quiet {
				return nil
			}
			return r.heartbeat(ctx, tx, "")
		})
		batch = batch[:0]
		return err
	}
	err := ar.ReadAccess(ctx, r.src.Scope, func(f connector.AccessFact) error {
		switch {
		case f.Principal != nil:
			r.counts.Principals++
		case f.Membership != nil:
			r.counts.Memberships++
		case f.Grant != nil:
			r.counts.Grants++
		case f.Gap != nil:
			r.counts.AccessGaps++
		}
		batch = append(batch, f)
		if len(batch) >= 1000 {
			return flush()
		}
		return nil
	})
	incomplete := errors.Is(err, connector.ErrIncomplete)
	if err == nil || incomplete {
		if ferr := flush(); ferr != nil {
			err, incomplete = ferr, false
		}
	}
	if err == nil || incomplete {
		ferr := r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
			// An unread group is not an empty group. What an incomplete read did
			// not see stays open.
			if !incomplete {
				if _, err := inventory.FinishAccess(ctx, tx, r.src.ID, at); err != nil {
					return err
				}
			}
			if r.x.AfterAccess != nil {
				return r.x.AfterAccess(ctx, tx, r.tenant, r.src.ID)
			}
			return nil
		})
		if ferr != nil {
			err, incomplete = ferr, false
		}
	}
	if errors.Is(err, inventory.ErrSuperseded) {
		// Somebody who began later is done already. Their facts are newer.
		return at, r.x.DB.ReadTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
			return tx.QueryRow(ctx, "SELECT access_at FROM sources WHERE id = $1", r.src.ID.String()).Scan(&at)
		})
	}
	if err != nil && !incomplete {
		return at, classifyError(err)
	}
	return at, err
}

// Clock reads the time of the database. Collections on different hosts are put
// in order by it, and their own clocks may disagree.
func (x *Executor) Clock(ctx context.Context, tx db.Tx) (at time.Time, err error) {
	if x.Now != nil {
		return x.stamp(), nil
	}
	err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&at)
	return at.UTC(), err
}

func (r *run) content(ctx context.Context, s connector.Session) error {
	eng, err := r.x.Engine(ctx, r.tenant)
	if err != nil {
		return err
	}
	var after inventory.ContentCursor
	for {
		var items []inventory.Pending
		if err := r.x.DB.ReadTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) (err error) {
			items, after, err = inventory.NextContent(ctx, tx, r.src.ID, eng.Version(), r.start, after, 100)
			return err
		}); err != nil {
			return err
		}
		if len(items) == 0 {
			break
		}
		for _, it := range items {
			ins, err := r.inspect(ctx, s, eng, it)
			if err != nil {
				return err
			}
			if err := r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
				n, err := inventory.RecordInspection(ctx, tx, r.tenant, r.src.ID, r.scan, r.start, ins)
				if err != nil {
					return err
				}
				r.counts.FindingsAdded += n
				return r.heartbeat(ctx, tx, "")
			}); err != nil {
				return err
			}
			r.counts.Inspected[ins.State]++
		}
	}
	return r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE sources SET content_at = $1 WHERE id = $2", r.start, r.src.ID.String())
		return err
	})
}

// Sample limits. A full read removes the row and byte caps.
const (
	sampleRows      = 1000
	sampleBytes     = 8 << 20
	maxValueBytes   = 256 << 10
	inspectDeadline = 10 * time.Minute
)

// inspect reads and classifies one object. A failure of one object becomes its
// state; only cancellation and loss of the whole source stop the scan.
func (r *run) inspect(ctx context.Context, s connector.Session, eng *classify.Engine, it inventory.Pending) (inventory.Inspection, error) {
	ctx, cancel := context.WithTimeout(ctx, inspectDeadline)
	defer cancel()
	out := inventory.Inspection{Object: it.ID, Revision: it.Revision, EngineVersion: eng.Version(), Detail: map[string]any{}}
	plan := connector.ReadPlan{Mode: r.src.ReadMode}
	if r.src.ReadMode == "sample" {
		plan.MaxRows, plan.MaxBytes = sampleRows, sampleBytes
	}
	plan.Seed = seed(it.ID)
	sim := newSimilarity()
	var err error
	switch {
	case len(it.Columns) > 0:
		err = r.inspectTable(ctx, s, eng, it, plan, sim, &out)
	default:
		err = r.inspectObject(ctx, s, eng, it, plan, sim, &out)
	}
	if err == nil {
		for _, b := range sim.bands() {
			out.Similar = append(out.Similar, r.lookup.Lookup("similar-content", string(b)))
		}
		return out, nil
	}
	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.DeadlineExceeded) {
		return out, cause
	}
	switch {
	case errors.Is(err, connector.ErrDenied):
		out.State, out.Reason = "denied", "permission_denied"
	case errors.Is(err, connector.ErrNotFound):
		out.State, out.Reason = "failed", "gone_before_inspection"
	case errors.Is(err, context.DeadlineExceeded):
		out.State, out.Reason = "failed", "timeout"
	default:
		var c *jobs.Coded
		if errors.As(err, &c) {
			return out, err
		}
		out.State, out.Reason = "failed", "read_error"
		out.Detail["error"] = clip(err.Error(), 200)
	}
	return out, nil
}

func (r *run) inspectTable(ctx context.Context, s connector.Session, eng *classify.Engine, it inventory.Pending, plan connector.ReadPlan, sim *similarity, out *inventory.Inspection) error {
	tr, ok := s.(connector.TableReader)
	if !ok {
		out.State, out.Reason = "unsupported", "connector_reads_metadata_only"
		return nil
	}
	names := make([]string, len(it.Columns))
	for i, c := range it.Columns {
		names[i] = c.Name
	}
	insp := eng.Inspect(it.Name, names)
	// Rows come back in the order of the discovered columns. A connector whose
	// columns are not fixed by a schema, such as a document store, needs the
	// list to build them the same way.
	plan.Columns = names
	var nested int64
	stats, err := tr.ReadTable(ctx, it.Ref, plan, func(row connector.Row) error {
		for i, v := range row.Values {
			if v == nil || i >= len(names) {
				continue
			}
			text := *v
			if len(text) > maxValueBytes {
				text = strings.ToValidUTF8(text[:maxValueBytes], "")
				out.Detail["long_values_cut"] = true
			}
			sim.add(text)
			if looksNested(text) {
				if n, err := r.nested(ctx, insp, names[i], row.Number, text); err != nil {
					return err
				} else if n > 0 {
					nested++
					continue
				}
			}
			insp.Segment(parse.Segment{Kind: parse.KindCell, Field: names[i], Text: text, Record: row.Number, Loc: parse.Location{Row: row.Number}})
		}
		return ctx.Err()
	})
	if err != nil {
		return err
	}
	r.counts.RowsRead += stats.Rows
	r.counts.BytesRead += stats.Bytes
	out.Detail["method"], out.Detail["rows"], out.Detail["bytes"] = stats.Method, stats.Rows, stats.Bytes
	if stats.Note != "" {
		out.Detail["note"] = stats.Note
	}
	if nested > 0 {
		out.Detail["nested_values"] = nested
	}
	out.Report = insp.Report()
	// What a policy hides from this reader was not inspected, so the table is
	// never reported as read, let alone as empty.
	var masked []string
	for _, c := range it.Columns {
		if c.Masked != "" {
			masked = append(masked, c.Name)
		}
	}
	switch {
	case len(masked) > 0:
		out.State, out.Reason = "partial", "masked_columns"
		out.Detail["masked"] = masked
	case stats.Rows == 0 && stats.Complete:
		out.State = "empty"
	case stats.Complete:
		out.State = "complete"
	default:
		out.State, out.Reason = "sampled", "row_sample"
	}
	return nil
}

func looksNested(s string) bool {
	return len(s) > 2 && (s[0] == '{' && s[len(s)-1] == '}' || s[0] == '[' && s[len(s)-1] == ']')
}

// nested parses a JSON value inside a column, so that a personal field in a
// document column is found under its own path.
func (r *run) nested(ctx context.Context, insp *classify.Inspection, column string, record int64, text string) (int64, error) {
	var n int64
	res, err := r.x.Parse(ctx, "value.json", strings.NewReader(text), r.x.Limits, func(seg parse.Segment) error {
		if seg.Kind == parse.KindHeader {
			return nil
		}
		seg.Kind, seg.Record, seg.Loc.Row = parse.KindField, record, record
		if seg.Field == "" {
			seg.Field = column
		} else {
			seg.Field = column + "." + seg.Field
		}
		insp.Segment(seg)
		n++
		return nil
	})
	if err != nil || res.Status != parse.StatusComplete || !strings.Contains(res.MediaType, "json") {
		return 0, err
	}
	return n, nil
}

func (r *run) inspectObject(ctx context.Context, s connector.Session, eng *classify.Engine, it inventory.Pending, plan connector.ReadPlan, sim *similarity, out *inventory.Inspection) error {
	or, ok := s.(connector.ObjectReader)
	if !ok {
		out.State, out.Reason = "unsupported", "connector_reads_metadata_only"
		return nil
	}
	body, ver, err := or.OpenObject(ctx, it.Ref, plan)
	if err != nil {
		return err
	}
	defer body.Close()
	digest := crypto.NewDigest()
	counted := &countReader{r: io.TeeReader(body, digest)}
	insp := eng.Inspect(it.Name, nil)
	res, err := r.x.Parse(ctx, it.Name, counted, r.x.Limits, func(seg parse.Segment) error {
		sim.add(seg.Text)
		insp.Segment(seg)
		return nil
	})
	if err != nil {
		return err
	}
	// Whatever the parser left unread still counts toward the exact digest.
	if _, err := io.Copy(io.Discard, io.LimitReader(counted, r.x.Limits.MaxInputBytes)); err != nil {
		return err
	}
	r.counts.BytesRead += counted.n
	if ver.Revision != "" {
		out.Revision = ver.Revision
	}
	size := ver.Size
	if size == 0 {
		size = it.Size
	}
	truncated := plan.MaxBytes > 0 && size > plan.MaxBytes && counted.n >= plan.MaxBytes || counted.n < size
	out.Detail["media_type"], out.Detail["bytes"], out.Detail["segments"] = res.MediaType, counted.n, res.Segments
	if res.Entries > 0 {
		out.Detail["entries"] = res.Entries
	}
	if len(res.Reasons) > 0 {
		out.Detail["reasons"] = res.Reasons
	}
	if v := res.Properties["isolation"]; v != "" {
		out.Detail["isolation"] = v
	}
	out.Report = insp.Report()
	out.State = string(res.Status)
	if len(res.Reasons) > 0 {
		out.Reason = res.Reasons[0].Code
	}
	if truncated && (res.Status == parse.StatusComplete || res.Status == parse.StatusPartial) {
		out.State, out.Reason = "sampled", "byte_sample"
		out.Detail["size"] = size
	}
	if !truncated && counted.n > 0 {
		out.Exact = r.lookup.Lookup("exact-content", crypto.FormatDigest(digest.Sum(nil)))
	}
	return nil
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// heartbeat stores progress and stops the scan when someone cancelled it.
func (r *run) heartbeat(ctx context.Context, tx db.Tx, cursor string) error {
	if cursor == "" && time.Since(r.last) < 2*time.Second {
		var status string
		if err := tx.QueryRow(ctx, "SELECT status FROM scans WHERE id = $1", r.scan.String()).Scan(&status); err != nil {
			return err
		}
		if status == "cancelled" {
			return ErrCancelled
		}
		return nil
	}
	counts, err := json.Marshal(r.counts)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, "UPDATE scans SET heartbeat_at = $1, counts = $2, cursor = CASE WHEN $3 = '' THEN cursor ELSE $3 END WHERE id = $4 AND status = 'running'",
		r.x.now(), counts, cursor, r.scan.String())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrCancelled
	}
	r.last = time.Now()
	return nil
}

func (r *run) finish(ctx context.Context, j *jobs.Job, runErr error) error {
	// The rows decide what this scan covered. A counter in memory would forget
	// what happened before an interruption.
	var open int64
	if err := r.x.DB.ReadTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		t, err := inventory.ScanTotals(ctx, tx, r.src.ID, r.start)
		if err != nil {
			return err
		}
		r.counts.Listed, r.counts.New, r.counts.Unreadable, r.counts.Inspected = t.Listed, t.New, t.Unreadable, t.Inspected
		r.counts.RowsRead, r.counts.BytesRead, r.counts.FindingsAdded = t.Rows, t.Bytes, t.Findings
		open = t.Open
		return nil
	}); err != nil {
		return err
	}
	status, code, detail := "succeeded", "", ""
	// Files that are encrypted, damaged or of an unknown kind are a result, and
	// the counts name them. What somebody can still open makes it partial.
	if runErr == nil && (r.counts.Dangling+r.counts.Held+open > 0 || r.counts.AccessIncomplete != "" || r.counts.AccessGaps > 0) {
		status, code = "partial", "incomplete_coverage"
	}
	retry := false
	if runErr != nil {
		var c *jobs.Coded
		if errors.Is(runErr, ErrCancelled) || errors.Is(runErr, context.Canceled) {
			status, code = "cancelled", "cancelled"
		} else {
			if errors.As(runErr, &c) {
				code, detail = c.Code, c.Text
			} else {
				code, detail = "internal", clip(runErr.Error(), 300)
			}
			status = "failed"
			retry = !j.Last() && !isPermanent(runErr)
		}
	}
	if errors.Is(runErr, context.Canceled) {
		// The worker is shutting down. Leave the scan running; the job goes
		// back to the queue and resumes from its checkpoint.
		return runErr
	}
	counts, err := json.Marshal(r.counts)
	if err != nil {
		return err
	}
	err = r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		if retry {
			_, err := tx.Exec(ctx, "UPDATE scans SET counts = $1, error_code = $2, error_detail = $3, heartbeat_at = $4 WHERE id = $5 AND status = 'running'", counts, code, detail, r.x.now(), r.scan.String())
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE scans SET status = CASE WHEN status = 'cancelled' THEN status ELSE $1 END, counts = $2, error_code = $3, error_detail = $4, finished_at = $5 WHERE id = $6",
			status, counts, code, detail, r.x.now(), r.scan.String()); err != nil {
			return err
		}
		if status == "failed" {
			alert := "scan_failed"
			if code == "access_denied" {
				alert = "access_lost"
			}
			if _, err := tx.Exec(ctx, "UPDATE sources SET alert = $1, alert_detail = $2 WHERE id = $3", alert, detail, r.src.ID.String()); err != nil {
				return err
			}
		} else if runErr == nil && r.counts.Held == 0 {
			if _, err := tx.Exec(ctx, "UPDATE sources SET alert = '', alert_detail = '' WHERE id = $1 AND alert IN ('scan_failed','access_lost')", r.src.ID.String()); err != nil {
				return err
			}
		}
		if r.x.AfterScan != nil {
			if err := r.x.AfterScan(ctx, tx, r.tenant, r.src.ID); err != nil {
				return err
			}
		}
		outcome := audit.Success
		if status == "failed" {
			outcome = audit.Failed
		}
		return audit.Append(ctx, tx, r.tenant, audit.Event{Actor: audit.System, Action: "scan.finish", Outcome: outcome, Reason: code,
			Target: audit.Target{Type: "source", ID: ids.Format("src", r.src.ID)}, Detail: map[string]any{"scan": ids.Format("scn", r.scan), "status": status,
				"listed": r.counts.Listed, "findings_added": r.counts.FindingsAdded, "bytes_read": r.counts.BytesRead, "rows_read": r.counts.RowsRead}})
	})
	if err != nil {
		return err
	}
	if retry {
		return runErr
	}
	if status == "failed" {
		return jobs.Permanent(runErr)
	}
	return nil
}

func isPermanent(err error) bool {
	var c *jobs.Coded
	if errors.As(err, &c) {
		switch c.Code {
		case "invalid_settings", "unknown_connector", "egress_refused", "source_retired", "scan_missing", "access_denied":
			return true
		}
	}
	return false
}

func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

func seed(id ids.UUID) int64 {
	return int64(binary.BigEndian.Uint64(id[8:]) & math.MaxInt64)
}

// similarity computes MinHash bands over word shingles. Two documents that
// share most of their text share at least one band with high probability, which
// finds edited copies without storing any text.
type similarity struct {
	words []uint64
	mins  [numHashes]uint64
	seen  bool
	total int
}

const (
	numHashes = 64
	bandSize  = 4
	shingle   = 5
	maxTokens = 2_000_000
)

func newSimilarity() *similarity {
	s := &similarity{}
	for i := range s.mins {
		s.mins[i] = math.MaxUint64
	}
	return s
}

func (s *similarity) add(text string) {
	if s.total >= maxTokens {
		return
	}
	for w := range strings.FieldsFuncSeq(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		h := fnv.New64a()
		_, _ = h.Write(bytes.ToLower([]byte(w)))
		s.words = append(s.words, h.Sum64())
		s.total++
		if len(s.words) == shingle {
			x := uint64(14695981039346656037)
			for _, v := range s.words {
				x = (x ^ v) * 1099511628211
			}
			for i := range s.mins {
				// Cheap independent permutations: multiply by odd constants.
				y := (x ^ uint64(i)*0x9E3779B97F4A7C15) * (0xff51afd7ed558ccd + 2*uint64(i))
				y ^= y >> 33
				s.mins[i] = min(s.mins[i], y)
			}
			s.seen = true
			copy(s.words, s.words[1:])
			s.words = s.words[:shingle-1]
		}
	}
}

// bands returns the band keys, or nothing for texts too short to compare.
func (s *similarity) bands() [][]byte {
	if !s.seen || s.total < 40 {
		return nil
	}
	var out [][]byte
	for b := 0; b < numHashes; b += bandSize {
		key := make([]byte, 1, 1+8*bandSize)
		key[0] = byte(b / bandSize)
		for _, v := range s.mins[b : b+bandSize] {
			key = binary.BigEndian.AppendUint64(key, v)
		}
		out = append(out, key)
	}
	return out
}
