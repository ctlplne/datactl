package remote

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/reader"
)

// Notifications go through one channel of the database.
const notifyChannel = "datactl_worker"

// How the two ends notice that the other one is gone. A worker gives a sign every
// few seconds, also while it waits for a slow source.
const (
	workerGone = 45 * time.Second
	readerGone = 2 * time.Minute
	takeWithin = 30 * time.Second
	poll       = 2 * time.Second
	ahead      = 8 // frames that may wait for whoever reads them
)

// Hub is the server's side.
type Hub struct {
	DB   *db.DB
	Keys *keys.Manager
	Log  *slog.Logger
	// Bus wakes what waits here when another server changed something.
	Bus interface {
		Subscribe(key string) (<-chan struct{}, func())
	}
	// Rules exports how an organisation classifies.
	Rules func(ctx context.Context, tx db.Tx, tenant ids.UUID) (*classifiers.RuleSet, error)
	// Load reads the configuration of a source.
	Load func(ctx context.Context, tx db.Tx, s *reader.Source) error
	// Binding ties a sealed credential to its source.
	Binding func(source ids.UUID, key string) string
	// Gone overrides after which silence a worker counts as gone, for tests.
	Gone time.Duration
}

func (h *Hub) gone() time.Duration {
	if h.Gone > 0 {
		return h.Gone
	}
	return workerGone
}

func notify(ctx context.Context, tx db.Tx, key string) error {
	_, err := tx.Exec(ctx, "SELECT pg_notify($1, $2)", notifyChannel, key)
	return err
}

func takeKey(site ids.UUID) string  { return "take/" + site.String() }
func frameKey(call ids.UUID) string { return "frames/" + call.String() }
func readKey(call ids.UUID) string  { return "read/" + call.String() }

// call is one step that somebody here waits for.
type call struct {
	h      *Hub
	tenant ids.UUID
	id     ids.UUID
	site   string // its name
	items  map[string]bool
	read   int64
}

// problem is an error that a person reads next to a source.
func problem(code, format string, args ...any) error {
	return &jobs.Coded{Code: code, Text: fmt.Sprintf(format, args...)}
}

// begin puts a call where the workers of the site find it. When nobody can take
// it, the reason comes back at once: a person who waits can act on it, and a job
// tries again later instead of blocking others.
func (h *Hub) begin(ctx context.Context, tenant ids.UUID, src reader.Source, method string, args Args) (*call, error) {
	body, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	c := &call{h: h, tenant: tenant, id: ids.New(), items: map[string]bool{}}
	for _, it := range args.Items {
		c.items[it.ID] = true
	}
	err = h.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var heard *time.Time
		var here, knows, changer bool
		var fits bool
		if err := tx.QueryRow(ctx, `SELECT s.name, max(w.seen_at), COALESCE(bool_or(w.up), false), COALESCE(bool_or(w.up AND w.fits), false), COALESCE(bool_or(w.up AND w.fits AND $3 = ANY(w.kinds)), false),
				COALESCE(bool_or(w.up AND w.fits AND $3 = ANY(w.kinds) AND w.changes), false)
			FROM sites s LEFT JOIN (SELECT x.*, x.stopped_at IS NULL AND x.seen_at > clock_timestamp() - $2::interval AS up,
					x.opaque = (y.detail = 'opaque_names') AND (NOT x.opaque OR x.names_key = y.names_key) AS fits FROM workers x JOIN sites y ON y.id = x.site_id) w ON w.site_id = s.id
			WHERE s.id = $1 GROUP BY s.name`, src.Site.String(), h.gone(), src.Kind).Scan(&c.site, &heard, &here, &fits, &knows, &changer); err != nil {
			return err
		}
		switch {
		case src.Opaque && !reader.Sealable[src.Kind]:
			return jobs.Permanent(problem("names_stay", "Sources of the kind %s cannot be read at the site %s, whose names stay there.", src.Kind, c.site))
		case src.Opaque && changes(method):
			return jobs.Permanent(problem("names_stay", "Nothing is changed at the site %s, whose names stay there: nobody here could read what they approve.", c.site))
		case !here && heard == nil:
			return problem("no_worker", "No worker of the site %s has ever connected. Start one there.", c.site)
		case !here:
			return problem("no_worker", "No worker of the site %s is connected. One was last heard on %s UTC.", c.site, heard.UTC().Format("2006-01-02 at 15:04"))
		case !fits:
			return problem("names_stay", "The workers of the site %s and its settings disagree about whether names leave it. What each worker says about it is in its log and in the list of workers.", c.site)
		case !knows:
			return problem("worker_cannot", "The workers of the site %s cannot read sources of the kind %s. They may be older than this server.", c.site, src.Kind)
		case changes(method) && !changer:
			return jobs.Permanent(problem("worker_cannot", "No worker of the site %s makes changes. Whoever runs one there has to allow it.", c.site))
		}
		if _, err := tx.Exec(ctx, `INSERT INTO worker_calls (tenant_id, id, site_id, source_id, kind, method, changes, args, take_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8, clock_timestamp() + $9::interval)`,
			tenant.String(), c.id.String(), src.Site.String(), src.ID.String(), src.Kind, method, changes(method), body, takeWithin); err != nil {
			return err
		}
		return notify(ctx, tx, takeKey(src.Site))
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// run waits for the answer. It gives each frame to each, in order, and stops the
// worker when that fails or when ctx ends.
func (c *call) run(ctx context.Context, each func(f *Frame) error) (*End, error) {
	defer c.forget(ctx)
	for {
		woken, cancel := c.h.Bus.Subscribe(frameKey(c.id))
		frames, err := c.next(ctx)
		if err != nil || len(frames) > 0 {
			cancel()
		}
		if err != nil {
			return nil, err
		}
		for _, f := range frames {
			if f.Seq != c.read+1 {
				return nil, problem("worker_failed", "A part of the answer from the site %s is missing.", c.site)
			}
			if err := c.fits(f); err != nil {
				c.h.Log.WarnContext(ctx, "a worker sent something that cannot be right", "site", c.site, "problem", err)
				return nil, problem("worker_failed", "The worker of the site %s sent something that cannot be right.", c.site)
			}
			if each != nil {
				if err := each(f); err != nil {
					return nil, err
				}
			}
			c.read = f.Seq
			if f.End != nil {
				return f.End, f.End.Failure.Err()
			}
		}
		if len(frames) > 0 {
			continue
		}
		select {
		case <-ctx.Done():
			cancel()
			return nil, context.Cause(ctx)
		case <-woken:
		case <-time.After(poll):
		}
		cancel()
	}
}

func (c *call) fits(f *Frame) error {
	if err := f.check(); err != nil {
		return err
	}
	for _, r := range f.Found {
		if !c.items[r.ID] {
			return errors.New("a result for an object that nobody asked about")
		}
		delete(c.items, r.ID)
	}
	return nil
}

// next confirms what was read and returns what has arrived since.
func (c *call) next(ctx context.Context) ([]*Frame, error) {
	var out []*Frame
	err := c.h.DB.InTenant(ctx, c.tenant, func(ctx context.Context, tx db.Tx) error {
		out = nil
		var had int64
		var taken, late, silent bool
		err := tx.QueryRow(ctx, `UPDATE worker_calls c SET read_seq = $2, reader_at = clock_timestamp() FROM (SELECT id, read_seq FROM worker_calls WHERE id = $1 FOR UPDATE) b WHERE c.id = b.id
			RETURNING b.read_seq, c.worker_id IS NOT NULL, c.take_by < clock_timestamp(), COALESCE(c.seen_at < clock_timestamp() - $3::interval, false)`, c.id.String(), c.read, c.h.gone()).
			Scan(&had, &taken, &late, &silent)
		if db.IsNoRows(err) {
			return problem("worker_lost", "The step at the site %s was lost, for example because the database was restarted.", c.site)
		}
		if err != nil {
			return err
		}
		if had < c.read {
			if _, err := tx.Exec(ctx, "DELETE FROM worker_frames WHERE call_id = $1 AND seq <= $2", c.id.String(), c.read); err != nil {
				return err
			}
			if err := notify(ctx, tx, readKey(c.id)); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, "SELECT body FROM worker_frames WHERE call_id = $1 AND seq > $2 ORDER BY seq LIMIT 4", c.id.String(), c.read)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b []byte
			if err := rows.Scan(&b); err != nil {
				return err
			}
			f := &Frame{}
			if err := json.Unmarshal(b, f); err != nil {
				return problem("worker_failed", "The worker of the site %s sent something that this server cannot read.", c.site)
			}
			out = append(out, f)
		}
		if err := rows.Err(); err != nil || len(out) > 0 {
			return err
		}
		switch {
		case !taken && late:
			return problem("no_worker", "All workers of the site %s are busy or do not answer.", c.site)
		case taken && silent:
			return problem("worker_lost", "The worker of the site %s stopped answering.", c.site)
		}
		return nil
	})
	return out, err
}

// forget removes the call. A worker that is still at it learns so with its next
// frame.
func (c *call) forget(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := c.h.DB.InTenant(ctx, c.tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "DELETE FROM worker_calls WHERE id = $1", c.id.String()); err != nil {
			return err
		}
		return notify(ctx, tx, readKey(c.id))
	}); err != nil {
		c.h.Log.WarnContext(ctx, "a finished step of a worker was not cleared away; it is removed later", "error", err)
	}
}

// ask runs a call whose answer has no parts.
func (h *Hub) ask(ctx context.Context, tenant ids.UUID, src reader.Source, method string, args Args) (*End, error) {
	c, err := h.begin(ctx, tenant, src, method, args)
	if err != nil {
		return nil, err
	}
	return c.run(ctx, nil)
}

// take gives the oldest call to a worker that can do it. A call is given away
// once. If the worker never gets the answer, the call counts as lost.
func (h *Hub) take(ctx context.Context, p *authn.Principal, in Hello, worker ids.UUID) (*Call, error) {
	var out *Call
	var no error
	err := h.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		out, no = nil, nil
		if err := h.seen(ctx, tx, p, in, worker); err != nil || in.Stopping {
			return err
		}
		var err error
		if no, err = agree(ctx, tx, p, in); err != nil || no != nil {
			return err // the worker is on the list, and is told why it gets nothing
		}
		var id, source, method string
		var args []byte
		err = tx.QueryRow(ctx, `UPDATE worker_calls c SET worker_id = $1, service_id = $2, seen_at = clock_timestamp()
			FROM (SELECT w.id FROM worker_calls w JOIN sites s ON s.id = w.site_id WHERE w.site_id = $3 AND w.worker_id IS NULL AND w.take_by > clock_timestamp() AND s.read_by = 'workers'
				AND w.kind = ANY($4) AND ($5 OR NOT w.changes) ORDER BY w.created_at, w.id LIMIT 1 FOR UPDATE OF w SKIP LOCKED) n
			WHERE c.id = n.id RETURNING c.id::text, c.source_id::text, c.method, c.args`,
			worker.String(), p.ID.String(), p.Site.String(), in.Kinds, in.Changes).Scan(&id, &source, &method, &args)
		if db.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		c := &Call{ID: id, Method: method}
		if err := json.Unmarshal(args, &c.Args); err != nil {
			return err
		}
		if c.Source, err = h.source(ctx, tx, p.Tenant, source, changes(method)); err != nil {
			return err
		}
		out = c
		return nil
	})
	return out, cmp.Or(err, no)
}

// agree says why a worker gets no work when it and the settings of its site do
// not say the same about names. A worker that sends names never gets to a site
// that keeps them, and one that keeps them never mixes seals into an inventory
// of names.
func agree(ctx context.Context, tx db.Tx, p *authn.Principal, in Hello) (no, err error) {
	var detail, key string
	if err := tx.QueryRow(ctx, "SELECT detail, names_key FROM sites WHERE id = $1", p.Site.String()).Scan(&detail, &key); err != nil {
		return nil, err
	}
	keeps := detail == "opaque_names"
	switch {
	case keeps && !in.Opaque:
		return api.Fail(http.StatusConflict, "names_stay", "The names of this site stay there. Start this worker with --names-key."), nil
	case !keeps && in.Opaque:
		return api.Fail(http.StatusConflict, "names_stay", "This worker keeps names at its site, and the site is set to send them. Change the site before its sources are listed, or start the worker without --names-key."), nil
	case !keeps || in.NamesKey == key:
		return nil, nil
	}
	if key == "" {
		// The first worker decides. Of two that come at once, one does.
		if err := tx.QueryRow(ctx, "UPDATE sites SET names_key = CASE WHEN names_key = '' THEN $2 ELSE names_key END WHERE id = $1 RETURNING names_key", p.Site.String(), in.NamesKey).Scan(&key); err != nil {
			return nil, err
		}
		if key == in.NamesKey {
			return nil, audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "site.names_key", Outcome: audit.Success, Target: audit.Target{Type: "site", ID: ids.Format("sit", p.Site)}, Detail: map[string]any{"names_key": key}})
		}
	}
	return api.Fail(http.StatusConflict, "names_key", "This worker has another key for names than the first worker of its site. Give it a copy of the same key: with another one, everything at the site would get a second name."), nil
}

func (h *Hub) seen(ctx context.Context, tx db.Tx, p *authn.Principal, in Hello, worker ids.UUID) error {
	tag, err := tx.Exec(ctx, `INSERT INTO workers AS w (tenant_id, id, service_id, site_id, host, version, kinds, changes, opaque, slots, busy, stopped_at, names_key)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11, CASE WHEN $12 THEN clock_timestamp() END, $13)
		ON CONFLICT (tenant_id, id) DO UPDATE SET site_id = EXCLUDED.site_id, host = EXCLUDED.host, version = EXCLUDED.version, kinds = EXCLUDED.kinds, changes = EXCLUDED.changes, opaque = EXCLUDED.opaque, names_key = EXCLUDED.names_key,
			slots = EXCLUDED.slots, busy = EXCLUDED.busy, seen_at = clock_timestamp(), stopped_at = EXCLUDED.stopped_at WHERE w.service_id = EXCLUDED.service_id`,
		p.Tenant.String(), worker.String(), p.ID.String(), p.Site.String(), reader.Clip(in.Host, 200), reader.Clip(in.Version, 100), in.Kinds, in.Changes, in.Opaque, min(max(in.Slots, 1), 256), max(in.Busy, 0), in.Stopping, in.NamesKey)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("remote: this worker belongs to another identity")
	}
	return nil
}

// source is what a worker is told about a source. A call that only reads never
// comes with the credentials of the account that makes changes.
func (h *Hub) source(ctx context.Context, tx db.Tx, tenant ids.UUID, id string, change bool) (Source, error) {
	u, err := ids.ParseUUID(id)
	if err != nil {
		return Source{}, err
	}
	src := reader.Source{ID: u}
	if err := h.Load(ctx, tx, &src); err != nil {
		return Source{}, err
	}
	out := Source{ID: ids.Format("src", u), Kind: src.Kind, Name: src.Name, Settings: src.Settings, Scope: src.Scope, Budget: src.Budget, ReadMode: src.ReadMode, Opaque: src.Opaque, Credentials: map[string]Credential{}}
	c, ok := connector.Lookup(src.Kind)
	if !ok {
		return out, nil // the worker may know it
	}
	for _, set := range c.Descriptor().Settings {
		s, ok := src.Secrets[set.Key]
		if !ok || set.Group == "changes" && !change {
			continue
		}
		if s.Reference != "" {
			out.Credentials[set.Key] = Credential{Reference: s.Reference}
			continue
		}
		k, err := h.Keys.Data(ctx, tx, tenant, keys.Secrets)
		if err != nil {
			return out, err
		}
		v, err := k.Open(s.Sealed, h.Binding(u, set.Key))
		if err != nil {
			return out, err
		}
		out.Credentials[set.Key] = Credential{Value: string(v)}
	}
	return out, nil
}

// store keeps a frame until it is read. It returns false when nobody waits for
// it, and how many frames are waiting.
func (h *Hub) store(ctx context.Context, p *authn.Principal, id, worker ids.UUID, seq int64, body []byte) (wanted bool, waiting int64, err error) {
	err = h.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		wanted, waiting = false, 0
		var read int64
		err := tx.QueryRow(ctx, `UPDATE worker_calls SET seen_at = clock_timestamp() WHERE id = $1 AND worker_id = $2 AND service_id = $3 AND reader_at > clock_timestamp() - $4::interval RETURNING read_seq`,
			id.String(), worker.String(), p.ID.String(), readerGone).Scan(&read)
		if db.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE workers SET seen_at = clock_timestamp() WHERE id = $1", worker.String()); err != nil {
			return err
		}
		wanted, waiting = true, seq-read
		if seq <= read { // sent twice, or only a sign of life
			waiting = 0
			return nil
		}
		if _, err := tx.Exec(ctx, "INSERT INTO worker_frames (tenant_id, call_id, seq, body) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING", p.Tenant.String(), id.String(), seq, body); err != nil {
			return err
		}
		return notify(ctx, tx, frameKey(id))
	})
	return wanted, waiting, err
}

// Tidy removes what nobody waits for any more, and workers that were gone for a
// month.
func (h *Hub) Tidy(ctx context.Context, tenant ids.UUID) error {
	return h.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "DELETE FROM worker_calls WHERE reader_at < clock_timestamp() - interval '10 minutes'"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "DELETE FROM workers WHERE seen_at < clock_timestamp() - interval '30 days'")
		return err
	})
}
