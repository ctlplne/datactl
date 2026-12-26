// Package scan reads one source through its connector, classifies content
// locally and records what was and was not seen.
package scan

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/reader"
	"github.com/ctlplne/datactl/internal/secretref"
)

// JobKind is the kind of the job of a scan.
const JobKind = "source.scan"

// QueueAway is the queue of scans that workers of other sites carry out. The
// server only waits for them, so many can be under way at the same time.
const QueueAway = "scan-away"

// Payload names the scan to run.
type Payload struct {
	Scan string `json:"scan"`
}

// EngineFor builds the classification engine with a tenant's rules.
type EngineFor func(ctx context.Context, tenant ids.UUID) (*classify.Engine, error)

// Source is the configuration a scan needs.
type Source = reader.Source

// Secret is a credential of a source.
type Secret = reader.Secret

// ErrNoChanger means that a source cannot be changed.
var ErrNoChanger = reader.ErrNoChanger

// Sites reaches the sources of sites that workers read.
type Sites interface {
	Open(ctx context.Context, tenant ids.UUID, src Source) (connector.Session, error)
	OpenChanger(ctx context.Context, tenant ids.UUID, src Source) (connector.Changer, error)
}

var errAway = jobs.Permanent(&jobs.Coded{Code: "read_by_workers", Text: "the workers of its site read this source, not this process"})

// inspecting is a session whose other end looks at content by itself.
type inspecting interface {
	Engine() string
	Inspect(ctx context.Context, items []reader.Item, emit func(reader.Result) error) error
}

// Executor runs scans.
type Executor struct {
	DB     *db.DB
	Keys   *keys.Manager
	Log    *slog.Logger
	Engine EngineFor
	Parse  reader.Parser
	// NewParser, when set, makes a parser for the content of one scan of one
	// source and says how to end it. It takes the place of Parse, which may
	// then share parser processes among the small texts of that scan.
	NewParser func() (reader.Parser, func())
	Limits    parse.Limits
	Observe   netx.Observer // receives every outbound connection attempt
	Worker    string
	// Secrets is where references to secrets outside datactl may lead on the
	// host of this worker.
	Secrets secretref.Place
	// Sites opens what this process does not reach itself; optional.
	Sites Sites
	// AfterAccess runs in the transaction that completes a permission
	// collection, for example to link accounts with people.
	AfterAccess func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error
	// AfterScan runs in the transaction that finishes a scan, whatever its
	// outcome was.
	AfterScan func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error
	// Now allows tests to control time.
	Now func() time.Time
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
	// AccessOff counts the services that the source says are turned off and
	// where nothing was ever seen. They do not make a scan partial.
	AccessOff int64 `json:"access_off,omitempty"`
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
	var site *string
	if err := tx.QueryRow(ctx, `SELECT s.kind, s.name, s.settings, s.scope, s.budget, s.read_mode, s.site_id::text, COALESCE(t.read_by = 'workers', false), COALESCE(t.detail = 'opaque_names', false)
		FROM sources s LEFT JOIN sites t ON t.id = s.site_id WHERE s.id = $1 AND s.status <> 'retired'`, s.ID.String()).
		Scan(&s.Kind, &s.Name, &settings, &scope, &budget, &s.ReadMode, &site, &s.Away, &s.Opaque); err != nil {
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
	if site != nil {
		var err error
		if s.Site, err = ids.ParseUUID(*site); err != nil {
			return err
		}
	}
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
func (x *Executor) Connect(ctx context.Context, tenant ids.UUID, src Source) (connector.Session, error) {
	if src.Away {
		if x.Sites == nil {
			return nil, errAway
		}
		return x.Sites.Open(ctx, tenant, src)
	}
	c, err := reader.Known(src.Kind)
	if err != nil {
		return nil, err
	}
	cfg, err := x.config(ctx, tenant, src, c, "source")
	if err != nil {
		return nil, err
	}
	s, err := c.Open(ctx, cfg)
	if err != nil {
		return nil, reader.Explain(err)
	}
	return s, nil
}

func (x *Executor) config(ctx context.Context, tenant ids.UUID, src Source, c connector.Connector, purpose string) (connector.Config, error) {
	var place secretref.Place
	if err := x.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) (err error) {
		place, err = x.Secrets.ForTenant(ctx, tx)
		return err
	}); err != nil {
		return connector.Config{}, err
	}
	return reader.Host{Place: place, Observe: x.Observe}.Config(src, c, purpose, x.secrets(tenant, src, place))
}

// ConnectChanger opens a session with the account that makes reviewed changes.
// Only the change contract calls it.
func (x *Executor) ConnectChanger(ctx context.Context, tenant ids.UUID, src Source) (connector.Changer, error) {
	if src.Away {
		if x.Sites == nil {
			return nil, errAway
		}
		return x.Sites.OpenChanger(ctx, tenant, src)
	}
	c, o, err := reader.Changes(src)
	if err != nil {
		return nil, err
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
	s, err := x.Connect(ctx, tenant, src)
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

func (r *run) execute(ctx context.Context) error {
	s, err := r.x.Connect(ctx, r.tenant, r.src)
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
			r.counts.Notes = append(r.counts.Notes, reader.Clip(v, 300))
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
		return reader.Explain(err)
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
	if _, ok := connector.As[connector.AccessReader](s); !ok {
		return nil
	}
	r.counts.AccessSupported = true
	_, err := r.collect(ctx, s)
	if errors.Is(err, connector.ErrIncomplete) {
		r.counts.AccessIncomplete = reader.Clip(err.Error(), 300) // keep going and report the gap
		return nil
	}
	return err
}

// collect reads all permissions once. An error that wraps ErrIncomplete means
// that what was read is stored and that the rest is unknown.
func (r *run) collect(ctx context.Context, s connector.Session) (time.Time, error) {
	ar, ok := connector.As[connector.AccessReader](s)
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
		case f.Gap != nil && f.Gap.Off:
			r.counts.AccessOff++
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
			counted, err := inventory.SettleOffGaps(ctx, tx, r.src.ID, cloudstore.ContainerKinds)
			if err != nil {
				return err
			}
			r.counts.AccessGaps, r.counts.AccessOff = r.counts.AccessGaps+counted, max(r.counts.AccessOff-counted, 0)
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
		return at, reader.Explain(err)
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
	// Content is looked at here, or where the source is.
	var version string
	var look func(ctx context.Context, items []reader.Item, emit func(reader.Result) error) error
	if far, ok := s.(inspecting); ok {
		version, look = far.Engine(), far.Inspect
	} else {
		eng, err := r.x.Engine(ctx, r.tenant)
		if err != nil {
			return err
		}
		version = eng.Version()
		here := reader.Inspector{Engine: eng, Parse: r.x.Parse, Limits: r.x.Limits}
		if r.x.NewParser != nil {
			parser, done := r.x.NewParser()
			defer done()
			here.Parse = parser
		}
		look = func(ctx context.Context, items []reader.Item, emit func(reader.Result) error) error {
			return here.InspectAll(ctx, s, r.src.ReadMode, items, emit)
		}
	}
	found := &results{r: r, flushed: time.Now()}
	var after inventory.ContentCursor
	for {
		var items []inventory.Pending
		if err := r.x.DB.ReadTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) (err error) {
			items, after, err = inventory.NextContent(ctx, tx, r.src.ID, version, r.start, after, 100)
			return err
		}); err != nil {
			return err
		}
		if len(items) == 0 {
			break
		}
		ask := make([]reader.Item, len(items))
		for i, it := range items {
			ask[i] = item(it)
		}
		err := look(ctx, ask, func(one reader.Result) error { return found.add(ctx, one) })
		// What is finished is stored, also when the rest failed or the server is
		// shutting down: the next attempt then goes on after it.
		save, done := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		serr := found.store(save)
		done()
		if err = cmp.Or(err, serr); err != nil {
			return err
		}
	}
	return r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE sources SET content_at = $1 WHERE id = $2", r.start, r.src.ID.String())
		return err
	})
}

// Results are stored together: at most this many, and no longer apart than
// this, so that progress and a cancellation are seen soon.
const (
	resultsAtOnce  = 100
	resultsAtLeast = 2 * time.Second
)

// results collects what was found until it is stored.
type results struct {
	r       *run
	waiting []inventory.Inspection
	flushed time.Time
}

func (c *results) add(ctx context.Context, found reader.Result) error {
	object, err := ids.ParseUUID(found.ID)
	if err != nil {
		return err
	}
	c.waiting = append(c.waiting, c.r.inspection(object, found))
	if len(c.waiting) < resultsAtOnce && time.Since(c.flushed) < resultsAtLeast {
		return nil
	}
	return c.store(ctx)
}

// store records what waits in one transaction, so that an object is either
// read and stored or read again. After an error nothing is kept: a scan that
// was cancelled stores no more.
func (c *results) store(ctx context.Context) error {
	if len(c.waiting) == 0 {
		return nil
	}
	r, waiting := c.r, c.waiting
	c.waiting, c.flushed = nil, time.Now()
	for _, ins := range waiting {
		r.counts.Inspected[ins.State]++
	}
	before := r.counts.FindingsAdded
	err := r.x.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		r.counts.FindingsAdded = before // the transaction may run again
		for _, ins := range waiting {
			n, err := inventory.RecordInspection(ctx, tx, r.tenant, r.src.ID, r.scan, r.start, ins)
			if err != nil {
				return err
			}
			r.counts.FindingsAdded += n
		}
		return r.heartbeat(ctx, tx, "")
	})
	if err != nil {
		r.counts.FindingsAdded = before
		for _, ins := range waiting {
			r.counts.Inspected[ins.State]--
		}
	}
	return err
}

func item(p inventory.Pending) reader.Item {
	return reader.Item{ID: p.ID.String(), Ref: p.Ref, Name: p.Name, Size: p.Size, Columns: p.Columns, Revision: p.Revision}
}

// inspection prepares what was found for the inventory. Digests of content are
// stored under a key of the organisation.
func (r *run) inspection(object ids.UUID, f reader.Result) inventory.Inspection {
	r.counts.RowsRead += f.Rows
	r.counts.BytesRead += f.Bytes
	out := inventory.Inspection{Object: object, Revision: f.Revision, State: f.State, Reason: f.Reason, Detail: f.Detail, Report: f.Report, EngineVersion: f.Engine}
	if f.Exact != "" {
		out.Exact = r.lookup.Lookup("exact-content", f.Exact)
	}
	for _, b := range f.Similar {
		out.Similar = append(out.Similar, r.lookup.Lookup("similar-content", string(b)))
	}
	return out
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
				code, detail = "internal", reader.Clip(runErr.Error(), 300)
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
