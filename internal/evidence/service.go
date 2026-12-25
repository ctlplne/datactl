package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/keys"
)

// JobKind is the background job that builds a bundle.
const JobKind = "evidence.build"

const (
	chunkSize        = 1 << 20
	maxOpen          = 5 // bundles waiting or being built for one tenant
	defaultRetention = 7 * 24 * time.Hour
	maxRetention     = 365 * 24 * time.Hour
)

// Service requests, builds, lists and serves bundles.
type Service struct {
	DB       *db.DB
	Keys     *keys.Manager
	Log      *slog.Logger
	Instance string
	// Retention is how long a built bundle is kept; 7 days when zero.
	Retention time.Duration
	// Sections are contributions of other packages.
	Sections []Section
	// Limits default to DefaultLimits.
	Limits Limits
	Now    func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func (s *Service) retention() time.Duration {
	switch {
	case s.Retention <= 0:
		return defaultRetention
	case s.Retention > maxRetention:
		return maxRetention
	}
	return s.Retention
}

func (s *Service) limits() Limits {
	if s.Limits.AuditEvents == 0 {
		return DefaultLimits
	}
	return s.Limits
}

// Export is a requested bundle.
type Export struct {
	ID           string           `json:"id"`
	State        string           `json:"state" enum:"queued,building,ready,failed,expired"`
	Problem      string           `json:"problem,omitempty" doc:"Why a build failed"`
	RequestedBy  string           `json:"requested_by" doc:"An opaque reference"`
	RequestedAt  time.Time        `json:"requested_at"`
	Scope        Scope            `json:"scope"`
	IncludeNames bool             `json:"include_names"`
	Restricted   bool             `json:"restricted" doc:"The requester could see only part of the data; the rest is declared as left out"`
	BuiltAt      *time.Time       `json:"built_at,omitempty"`
	ExpiresAt    time.Time        `json:"expires_at" doc:"The bundle is deleted then; the record of the request stays"`
	Size         int64            `json:"size_bytes"`
	Digest       string           `json:"digest,omitempty" doc:"SHA-256 of the ZIP file, for checking a download"`
	Files        []FileSummary    `json:"files"`
	Gaps         []map[string]any `json:"gaps" doc:"What the bundle declares as not included"`
	Downloads    int              `json:"downloads"`
}

// RequestIn is the input of a request.
type RequestIn struct {
	Scope        Scope `json:"scope"`
	IncludeNames bool  `json:"include_names,omitempty" doc:"Add people.json with names and include full plans of changes. Needs permission to read users."`
}

type buildPayload struct {
	Export string `json:"export"`
}

func visibilityOf(p *authn.Principal) Visibility {
	all, sources, sites := p.Access.Filter(authz.EvidenceExport)
	_, _, readable := p.Access.Filter(authz.DecisionsRead)
	decisionSites := []string{}
	for _, s := range sites {
		if slices.Contains(readable, s) {
			decisionSites = append(decisionSites, s)
		}
	}
	return Visibility{All: all, Sources: sources, Sites: sites, Audit: p.Access.Can(authz.AuditRead), Decisions: p.Access.Can(authz.DecisionsRead), DecisionSites: decisionSites}
}

// Request records the wish and starts the build in the background. Asking twice
// for the same scope gives two exports, each of them audited.
func (s *Service) Request(ctx context.Context, p *authn.Principal, in RequestIn) (*Export, error) {
	scope, err := s.normalise(in.Scope)
	if err != nil {
		return nil, err
	}
	if in.IncludeNames && !p.Access.Can(authz.UsersRead) {
		return nil, ErrNames
	}
	vis := visibilityOf(p)
	id := ids.New()
	var out *Export
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if scope.Kind == "changes" {
			for _, c := range scope.Changes {
				u, _ := ids.Parse("chg", c) // checked by normalise
				var one int
				err := tx.QueryRow(ctx, `SELECT 1 FROM changes c JOIN sources s ON s.id = c.source_id WHERE c.id = $1 AND `+vis0(2), u.String(), vis.All, vis.Sources, vis.Sites).Scan(&one)
				if db.IsNoRows(err) {
					return fmt.Errorf("%w: a requested change does not exist or is outside your scope", ErrNotFound)
				}
				if err != nil {
					return err
				}
			}
		}
		var open int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM evidence_exports WHERE state IN ('queued','building')").Scan(&open); err != nil {
			return err
		}
		if open >= maxOpen {
			return ErrBusy
		}
		scopeJSON, _ := json.Marshal(scope)
		visJSON, _ := json.Marshal(vis)
		now := s.now()
		if _, err := tx.Exec(ctx, `INSERT INTO evidence_exports (tenant_id, id, requested_by, requested_at, scope, include_names, visibility, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			p.Tenant.String(), id.String(), p.ID.String(), now, scopeJSON, in.IncludeNames, visJSON, now.Add(s.retention())); err != nil {
			return err
		}
		if _, _, err := jobs.Enqueue(ctx, tx, p.Tenant, jobs.Spec{Kind: JobKind, Payload: buildPayload{ids.Format("evd", id)}, DedupeKey: id.String(), Priority: 50, MaxAttempts: 3}); err != nil {
			return err
		}
		detail := map[string]any{"kind": scope.Kind, "names": in.IncludeNames, "restricted": vis.Restricted()}
		if scope.Kind == "changes" {
			detail["changes"] = len(scope.Changes)
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "evidence.request", Outcome: audit.Success,
			Target: audit.Target{Type: "evidence", ID: ids.Format("evd", id)}, Detail: detail, RequestID: requestID(ctx)}); err != nil {
			return err
		}
		var err error
		out, err = s.load(ctx, tx, id)
		return err
	})
	return out, err
}

// vis0 is the filter of sources, for changes c and sources s, with the three
// placeholders starting at first.
func vis0(first int) string { return vis(first) }

// requestID is set by the API layer; it is left empty for background work.
var requestID = func(context.Context) string { return "" }

// SetRequestID lets the API layer say how to read the request identifier,
// without this package importing the API.
func SetRequestID(f func(context.Context) string) { requestID = f }

func (s *Service) normalise(in Scope) (Scope, error) {
	switch in.Kind {
	case "range":
		if len(in.Changes) > 0 {
			return in, fmt.Errorf("%w: changes belong to the scope kind changes", ErrInvalid)
		}
		if in.From != nil {
			t := in.From.UTC()
			in.From = &t
		}
		if in.To != nil {
			t := in.To.UTC()
			in.To = &t
		}
		if in.From != nil && in.To != nil && !in.From.Before(*in.To) {
			return in, fmt.Errorf("%w: from must be before to", ErrInvalid)
		}
		if in.To != nil && in.To.After(s.now().Add(time.Minute)) {
			return in, fmt.Errorf("%w: to is in the future", ErrInvalid)
		}
	case "changes":
		if in.From != nil || in.To != nil {
			return in, fmt.Errorf("%w: a set of changes has no time range", ErrInvalid)
		}
		if len(in.Changes) == 0 || len(in.Changes) > 100 {
			return in, fmt.Errorf("%w: name between 1 and 100 changes", ErrInvalid)
		}
		seen := map[string]bool{}
		var list []string
		for _, c := range in.Changes {
			if _, err := ids.Parse("chg", c); err != nil {
				return in, fmt.Errorf("%w: %w", ErrInvalid, err)
			}
			if !seen[c] {
				seen[c] = true
				list = append(list, c)
			}
		}
		in.Changes = list
	default:
		return in, fmt.Errorf("%w: the scope kind is range or changes", ErrInvalid)
	}
	return in, nil
}

const exportColumns = `id::text, requested_by::text, requested_at, scope, include_names, visibility, state, problem, built_at, expires_at, size_bytes, digest, summary, downloads`

func scanExport(r interface{ Scan(...any) error }) (*Export, error) {
	var e Export
	var id, by string
	var scope, vis, summary []byte
	if err := r.Scan(&id, &by, &e.RequestedAt, &scope, &e.IncludeNames, &vis, &e.State, &e.Problem, &e.BuiltAt, &e.ExpiresAt, &e.Size, &e.Digest, &summary, &e.Downloads); err != nil {
		return nil, err
	}
	u, err := ids.ParseUUID(id)
	if err != nil {
		return nil, err
	}
	e.ID = ids.Format("evd", u)
	if b, err := ids.ParseUUID(by); err == nil {
		e.RequestedBy = ids.Format("usr", b)
	}
	if err := json.Unmarshal(scope, &e.Scope); err != nil {
		return nil, err
	}
	var v Visibility
	if err := json.Unmarshal(vis, &v); err != nil {
		return nil, err
	}
	e.Restricted = v.Restricted()
	e.Files, e.Gaps = []FileSummary{}, []map[string]any{}
	if len(summary) > 0 {
		var sum Summary
		if err := json.Unmarshal(summary, &sum); err != nil {
			return nil, err
		}
		if sum.Files != nil {
			e.Files = sum.Files
		}
		if sum.Gaps != nil {
			e.Gaps = sum.Gaps
		}
	}
	return &e, nil
}

func (s *Service) load(ctx context.Context, tx db.Tx, id ids.UUID) (*Export, error) {
	return scanExport(tx.QueryRow(ctx, "SELECT "+exportColumns+" FROM evidence_exports WHERE id = $1", id.String()))
}

// seen is the filter of exports that a person may see: everything with a
// tenant-wide permission, otherwise what they asked for themselves.
func seen(p *authn.Principal) (all bool, who string) {
	return p.Access.Can(authz.EvidenceExport), p.ID.String()
}

// List returns exports, newest first.
func (s *Service) List(ctx context.Context, p *authn.Principal, after ids.UUID, limit int) ([]Export, error) {
	all, who := seen(p)
	var after0 *string
	if !after.IsNil() {
		t := after.String()
		after0 = &t
	}
	out := []Export{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+exportColumns+" FROM evidence_exports WHERE ($1 OR requested_by = $2::uuid) AND ($3::uuid IS NULL OR id < $3::uuid) ORDER BY id DESC LIMIT $4", all, who, after0, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanExport(rows)
			if err != nil {
				return err
			}
			out = append(out, *e)
		}
		return rows.Err()
	})
	return out, err
}

// Get returns one export.
func (s *Service) Get(ctx context.Context, p *authn.Principal, id ids.UUID) (*Export, error) {
	all, who := seen(p)
	var out *Export
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		e, err := scanExport(tx.QueryRow(ctx, "SELECT "+exportColumns+" FROM evidence_exports WHERE id = $1 AND ($2 OR requested_by = $3::uuid)", id.String(), all, who))
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		out = e
		return err
	})
	return out, err
}

// Download is the metadata of a bundle that is about to be streamed.
type Download struct {
	ID     ids.UUID
	Tenant ids.UUID
	Size   int64
	Digest string
	Chunks int
}

// Open checks access and state and writes the audit record of the download
// before any byte leaves.
func (s *Service) Open(ctx context.Context, p *authn.Principal, id ids.UUID) (*Download, error) {
	all, who := seen(p)
	var d *Download
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var state, digest string
		var size int64
		var chunks int
		err := tx.QueryRow(ctx, "SELECT state, size_bytes, digest, chunk_count FROM evidence_exports WHERE id = $1 AND ($2 OR requested_by = $3::uuid) FOR UPDATE", id.String(), all, who).Scan(&state, &size, &digest, &chunks)
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state != "ready" {
			return fmt.Errorf("%w: the bundle is %s", ErrState, state)
		}
		if _, err := tx.Exec(ctx, "UPDATE evidence_exports SET downloads = downloads + 1 WHERE id = $1", id.String()); err != nil {
			return err
		}
		d = &Download{ID: id, Tenant: p.Tenant, Size: size, Digest: digest, Chunks: chunks}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "evidence.download", Outcome: audit.Success,
			Target: audit.Target{Type: "evidence", ID: ids.Format("evd", id)}, Detail: map[string]any{"digest": digest, "bytes": size}, RequestID: requestID(ctx)})
	})
	return d, err
}

// Stream copies the stored chunks to w, one short transaction each.
func (s *Service) Stream(ctx context.Context, d *Download, w io.Writer) error {
	for seq := 0; seq < d.Chunks; seq++ {
		var data []byte
		err := s.DB.ReadTenant(ctx, d.Tenant, func(ctx context.Context, tx db.Tx) error {
			return tx.QueryRow(ctx, "SELECT data FROM evidence_chunks WHERE export_id = $1 AND seq = $2", d.ID.String(), seq).Scan(&data)
		})
		if err != nil {
			return fmt.Errorf("evidence: chunk %d: %w", seq, err)
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	return nil
}

// Handlers returns the job handlers for the runner.
func (s *Service) Handlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{JobKind: s.build}
}

// chunkSink stores what the builder writes, one megabyte at a time.
type chunkSink struct {
	s      *Service
	ctx    context.Context
	tenant ids.UUID
	export ids.UUID
	buf    bytes.Buffer
	seq    int
	size   int64
}

func (c *chunkSink) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		room := chunkSize - c.buf.Len()
		take := min(room, len(p))
		c.buf.Write(p[:take])
		p = p[take:]
		if c.buf.Len() >= chunkSize {
			if err := c.flush(); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

func (c *chunkSink) flush() error {
	if c.buf.Len() == 0 {
		return nil
	}
	data := bytes.Clone(c.buf.Bytes())
	c.buf.Reset()
	err := c.s.DB.InTenant(c.ctx, c.tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO evidence_chunks (tenant_id, export_id, seq, data) VALUES ($1,$2,$3,$4)", c.tenant.String(), c.export.String(), c.seq, data)
		return err
	})
	if err != nil {
		return err
	}
	c.seq++
	c.size += int64(len(data))
	return nil
}

func (s *Service) build(ctx context.Context, j *jobs.Job) (any, error) {
	var pl buildPayload
	if err := json.Unmarshal(j.Payload, &pl); err != nil {
		return nil, jobs.Permanent(err)
	}
	id, err := ids.Parse("evd", pl.Export)
	if err != nil {
		return nil, jobs.Permanent(err)
	}
	var req Request
	req.Tenant, req.Export = j.Tenant, id
	proceed := false
	err = s.DB.InTenant(ctx, j.Tenant, func(ctx context.Context, tx db.Tx) error {
		var state, by string
		var scope, vis []byte
		err := tx.QueryRow(ctx, "SELECT state, requested_by::text, scope, include_names, visibility FROM evidence_exports WHERE id = $1 FOR UPDATE", id.String()).Scan(&state, &by, &scope, &req.IncludeNames, &vis)
		if err != nil {
			return err
		}
		if state != "queued" && state != "building" {
			return nil // somebody else finished it
		}
		if err := j.Hold(ctx, tx); err != nil {
			return err
		}
		if req.RequestedBy, err = ids.ParseUUID(by); err != nil {
			return err
		}
		if err := json.Unmarshal(scope, &req.Scope); err != nil {
			return err
		}
		if err := json.Unmarshal(vis, &req.Visibility); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM evidence_chunks WHERE export_id = $1", id.String()); err != nil {
			return err
		}
		proceed = true
		_, err = tx.Exec(ctx, "UPDATE evidence_exports SET state = 'building' WHERE id = $1", id.String())
		return err
	})
	if err != nil || !proceed {
		return nil, err
	}
	sink := &chunkSink{s: s, ctx: ctx, tenant: j.Tenant, export: id}
	b := &Builder{DB: s.DB, Keys: s.Keys, Instance: s.Instance, Limits: s.limits(), Sections: s.Sections, Now: s.Now}
	sum, err := b.Build(ctx, req, sink)
	if err == nil {
		err = sink.flush()
	}
	if err != nil {
		if s.Log != nil {
			s.Log.Error("evidence bundle failed", "export", pl.Export, "attempt", j.Attempt, "error", err)
		}
		if j.Last() || errors.Is(err, ErrInvalid) {
			s.fail(ctx, j.Tenant, id)
			return nil, jobs.Permanent(err)
		}
		return nil, err
	}
	doc, _ := json.Marshal(sum)
	err = s.DB.InTenant(ctx, j.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := j.Hold(ctx, tx); err != nil {
			return err
		}
		now := s.now()
		if _, err := tx.Exec(ctx, `UPDATE evidence_exports SET state = 'ready', built_at = $1, expires_at = $2, size_bytes = $3, chunk_count = $4, digest = $5, summary = $6, problem = ''
			WHERE id = $7`, now, now.Add(s.retention()), sum.Size, sink.seq, sum.Digest, doc, id.String()); err != nil {
			return err
		}
		return audit.Append(ctx, tx, j.Tenant, audit.Event{Actor: audit.System, Action: "evidence.build", Outcome: audit.Success, Target: audit.Target{Type: "evidence", ID: pl.Export},
			Detail: map[string]any{"files": len(sum.Files), "gaps": len(sum.Gaps), "bytes": sum.Size, "digest": sum.Digest}})
	})
	return nil, err
}

// fail ends a build for good and removes what was stored of it.
func (s *Service) fail(ctx context.Context, tenant, id ids.UUID) {
	err := s.DB.InTenant(context.WithoutCancel(ctx), tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "DELETE FROM evidence_chunks WHERE export_id = $1", id.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE evidence_exports SET state = 'failed', problem = 'The bundle could not be built. Ask for it again; if it keeps failing, give the export identifier to your administrator.' WHERE id = $1 AND state IN ('queued','building')`, id.String()); err != nil {
			return err
		}
		return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "evidence.build", Outcome: audit.Failed, Target: audit.Target{Type: "evidence", ID: ids.Format("evd", id)}})
	})
	if err != nil && s.Log != nil {
		s.Log.Error("evidence failure could not be recorded", "export", ids.Format("evd", id), "error", err)
	}
}

// Tidy deletes bundles whose retention ended and gives up on builds that never
// finished. It returns the number of bundles deleted.
func (s *Service) Tidy(ctx context.Context, tenant ids.UUID) (int, error) {
	n := 0
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "UPDATE evidence_exports SET state = 'expired' WHERE state = 'ready' AND expires_at <= $1 RETURNING id::text, digest", s.now())
		if err != nil {
			return err
		}
		type gone struct{ id, digest string }
		var list []gone
		for rows.Next() {
			var g gone
			if err := rows.Scan(&g.id, &g.digest); err != nil {
				rows.Close()
				return err
			}
			list = append(list, g)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, g := range list {
			if _, err := tx.Exec(ctx, "DELETE FROM evidence_chunks WHERE export_id = $1", g.id); err != nil {
				return err
			}
			u, err := ids.ParseUUID(g.id)
			if err != nil {
				return err
			}
			if err := audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "evidence.expire", Outcome: audit.Success,
				Target: audit.Target{Type: "evidence", ID: ids.Format("evd", u)}, Detail: map[string]any{"digest": g.digest}}); err != nil {
				return err
			}
			n++
		}
		_, err = tx.Exec(ctx, `UPDATE evidence_exports e SET state = 'failed', problem = 'The build did not finish.' WHERE state IN ('queued','building') AND requested_at < $1
			AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.kind = $2 AND j.dedupe_key = e.id::text AND j.state IN ('queued','leased'))`, s.now().Add(-6*time.Hour), JobKind)
		return err
	})
	return n, err
}
