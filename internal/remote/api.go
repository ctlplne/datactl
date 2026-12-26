package remote

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/explorer"
	"github.com/ctlplne/datactl/internal/ids"
)

const tag = "Workers"

type body[T any] struct{ Body T }

// What goes to a worker is described by the types of this package and not by the
// API description: only workers of the same product speak this protocol.
type raw struct {
	Status int
	Body   json.RawMessage
}

func answer(status int, v any) (*raw, error) {
	if v == nil {
		return &raw{Status: status}, nil
	}
	b, err := json.Marshal(v)
	return &raw{Status: status, Body: b}, err
}

// Worker is a process that reads the sources of a site.
type Worker struct {
	ID        string     `json:"id"`
	Service   string     `json:"service" doc:"The identity that it signs in with"`
	Name      string     `json:"name"`
	Site      string     `json:"site_id"`
	Host      string     `json:"host"`
	Version   string     `json:"version"`
	Kinds     []string   `json:"kinds" doc:"Kinds of sources that it can read"`
	Changes   bool       `json:"changes" doc:"Its operator lets it make reviewed changes"`
	Opaque    bool       `json:"opaque" doc:"Its operator keeps names at the site"`
	Slots     int        `json:"slots"`
	Busy      int        `json:"busy"`
	State     string     `json:"state" enum:"connected,stopped,lost"`
	StartedAt time.Time  `json:"started_at"`
	SeenAt    time.Time  `json:"seen_at"`
	StoppedAt *time.Time `json:"stopped_at,omitempty"`
}

var kindForm = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

func (in *Hello) check() (ids.UUID, error) {
	w, err := ids.Parse("wrk", in.Worker)
	if err != nil {
		return w, api.Fail(http.StatusUnprocessableEntity, "invalid", "The worker does not say which process it is.")
	}
	if in.Protocol != Protocol {
		return w, api.Fail(http.StatusConflict, "worker_version", "This worker speaks another version of the protocol. Install the version of the server.")
	}
	if len(in.Kinds) > 200 || slices.ContainsFunc(in.Kinds, func(k string) bool { return !kindForm.MatchString(k) }) {
		return w, api.Fail(http.StatusUnprocessableEntity, "invalid", "The kinds of sources are not valid.")
	}
	if in.Kinds == nil {
		in.Kinds = []string{}
	}
	if in.Opaque != (in.NamesKey != "") || len(in.NamesKey) > 64 {
		return w, api.Fail(http.StatusUnprocessableEntity, "invalid", "The worker does not say which key it seals names with.")
	}
	return w, nil
}

// site refuses an identity that belongs to no site.
func site(p *authn.Principal) error {
	if p.Site.IsNil() {
		return api.Fail(http.StatusForbidden, "worker_without_site", "This identity belongs to no site. Make a new one for the worker and choose its site.")
	}
	return nil
}

// Register adds the operations.
func (h *Hub) Register(a *api.API) {
	services := []string{"worker"}
	type takeIn struct {
		Wait int `query:"wait" minimum:"0" maximum:"30" doc:"Seconds to wait for something to do"`
		Body Hello
	}
	api.Register(a, api.Op{ID: "worker-take-call", Method: http.MethodPost, Path: "/api/v1/worker/calls/take", Tag: tag, Services: services, WhileHeld: true, Secret: true,
		Summary: "Ask for the next step at a source of the site", Description: "Answers 204 when there is nothing to do within the wait. A step is given away once. It comes with the credentials that it needs."},
		func(ctx context.Context, p *authn.Principal, in *takeIn) (*raw, error) {
			worker, err := in.Body.check()
			if err == nil {
				err = site(p)
			}
			if err != nil {
				return nil, err
			}
			deadline := time.Now().Add(time.Duration(in.Wait) * time.Second)
			for {
				// Subscribe before looking, so that nothing is missed in between.
				woken, cancel := h.Bus.Subscribe(takeKey(p.Site))
				c, err := h.take(ctx, p, in.Body, worker)
				if err != nil || c != nil {
					cancel()
					if err != nil {
						return nil, err
					}
					return answer(http.StatusOK, c)
				}
				left := time.Until(deadline)
				if left <= 0 || in.Body.Stopping {
					cancel()
					return answer(http.StatusNoContent, nil)
				}
				select {
				case <-ctx.Done():
					cancel()
					return nil, ctx.Err()
				case <-woken:
				case <-time.After(min(left, 5*time.Second)):
				}
				cancel()
			}
		})
	type frameIn struct {
		ID      string `path:"id" maxLength:"40"`
		RawBody []byte
	}
	api.Register(a, api.Op{ID: "worker-send-frame", Method: http.MethodPost, Path: "/api/v1/worker/calls/{id}/frames", Tag: tag, Services: services, WhileHeld: true, MaxBody: MaxFrame,
		Summary: "Send a part of an answer, or a sign of life", Description: "The answer waits while the server is behind. When it says go: false, nobody waits for the rest any more. Sending the same part again changes nothing."},
		func(ctx context.Context, p *authn.Principal, in *frameIn) (*body[Answer], error) {
			if err := site(p); err != nil {
				return nil, err
			}
			id, err := ids.ParseUUID(in.ID)
			if err != nil {
				return nil, api.Fail(http.StatusNotFound, "not_found", "There is no such step.")
			}
			var head struct {
				Worker string `json:"worker"`
				Seq    int64  `json:"seq"`
			}
			if err := json.Unmarshal(in.RawBody, &head); err != nil || head.Seq < 0 {
				return nil, api.Fail(http.StatusUnprocessableEntity, "invalid", "The part cannot be read.")
			}
			worker, err := ids.Parse("wrk", head.Worker)
			if err != nil {
				return nil, api.Fail(http.StatusUnprocessableEntity, "invalid", "The worker does not say which process it is.")
			}
			ok, waiting, err := h.store(ctx, p, id, worker, head.Seq, in.RawBody)
			for deadline := time.Now().Add(20 * time.Second); err == nil && ok && waiting >= ahead && time.Now().Before(deadline); {
				woken, cancel := h.Bus.Subscribe(readKey(id))
				if ok, waiting, err = h.behind(ctx, p, id, worker, head.Seq); err == nil && ok && waiting >= ahead {
					select {
					case <-ctx.Done():
						cancel()
						return nil, ctx.Err()
					case <-woken:
					case <-time.After(poll):
					}
				}
				cancel()
			}
			if err != nil {
				return nil, err
			}
			return &body[Answer]{Answer{Go: ok}}, nil
		})
	api.Register(a, api.Op{ID: "worker-get-rules", Method: http.MethodGet, Path: "/api/v1/worker/rules", Tag: tag, Services: services, WhileHeld: true, Secret: true,
		Summary: "Fetch the rules that the organisation classifies with", Description: "Lists of exact values come as keyed digests, never as values."},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*raw, error) {
			if err := site(p); err != nil {
				return nil, err
			}
			var out *classifiers.RuleSet
			err := h.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
				out, err = h.Rules(ctx, tx, p.Tenant)
				return err
			})
			if err != nil {
				return nil, err
			}
			return answer(http.StatusOK, out)
		})
	type listIn struct {
		SiteID string `query:"site_id" maxLength:"40"`
	}
	api.Register(a, api.Op{ID: "list-workers", Method: http.MethodGet, Path: "/api/v1/workers", Tag: tag, Permission: authz.ServicesRead, Summary: "List the workers that read the sources of other sites"},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*body[api.Page[Worker]], error) {
			only := ""
			if in.SiteID != "" {
				u, err := ids.Parse("sit", in.SiteID)
				if err != nil {
					return nil, err
				}
				only = u.String()
			}
			var out []Worker
			err := h.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
				out, err = h.list(ctx, tx, only)
				return err
			})
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Worker]]{api.PageOf(out, 500, func(Worker) string { return "" })}, nil
		})
}

func (h *Hub) list(ctx context.Context, tx db.Tx, only string) ([]Worker, error) {
	rows, err := tx.Query(ctx, `SELECT w.id::text, w.service_id::text, s.name, w.site_id::text, w.host, w.version, w.kinds, w.changes, w.opaque, w.slots, w.busy, w.started_at, w.seen_at, w.stopped_at,
			CASE WHEN w.stopped_at IS NOT NULL THEN 'stopped' WHEN w.seen_at > clock_timestamp() - $2::interval THEN 'connected' ELSE 'lost' END
		FROM workers w JOIN service_identities s ON s.id = w.service_id WHERE $1 = '' OR w.site_id::text = $1 ORDER BY w.stopped_at IS NOT NULL, w.seen_at DESC, w.id LIMIT 500`, only, h.gone())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Worker
	for rows.Next() {
		var w Worker
		var id, svc, st string
		if err := rows.Scan(&id, &svc, &w.Name, &st, &w.Host, &w.Version, &w.Kinds, &w.Changes, &w.Opaque, &w.Slots, &w.Busy, &w.StartedAt, &w.SeenAt, &w.StoppedAt, &w.State); err != nil {
			return nil, err
		}
		for _, x := range []struct {
			prefix, id string
			out        *string
		}{{"wrk", id, &w.ID}, {"svc", svc, &w.Service}, {"sit", st, &w.Site}} {
			u, err := ids.ParseUUID(x.id)
			if err != nil {
				return nil, err
			}
			*x.out = ids.Format(x.prefix, u)
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// behind tells how many frames wait to be read.
func (h *Hub) behind(ctx context.Context, p *authn.Principal, id, worker ids.UUID, seq int64) (wanted bool, waiting int64, err error) {
	err = h.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var read int64
		err := tx.QueryRow(ctx, "UPDATE worker_calls SET seen_at = clock_timestamp() WHERE id = $1 AND worker_id = $2 AND reader_at > clock_timestamp() - $3::interval RETURNING read_seq",
			id.String(), worker.String(), readerGone).Scan(&read)
		if db.IsNoRows(err) {
			wanted = false
			return nil
		}
		wanted, waiting = err == nil, seq-read
		return err
	})
	return wanted, waiting, err
}

// Attention tells the operator about sites whose sources nobody reads.
func (h *Hub) Attention(ctx context.Context, tx db.Tx, p *authn.Principal) ([]explorer.Attention, error) {
	if !p.Access.Can(authz.ServicesRead) {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT s.name, count(DISTINCT src.id), max(w.seen_at) FROM sites s
			JOIN sources src ON src.site_id = s.id AND src.status = 'active' LEFT JOIN workers w ON w.site_id = s.id
		WHERE s.read_by = 'workers' GROUP BY s.id, s.name
		HAVING NOT COALESCE(bool_or(w.stopped_at IS NULL AND w.seen_at > clock_timestamp() - interval '5 minutes'), false) ORDER BY s.name LIMIT 20`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []explorer.Attention
	for rows.Next() {
		var name string
		var n int64
		var seen *time.Time
		if err := rows.Scan(&name, &n, &seen); err != nil {
			return nil, err
		}
		since := "No worker has ever connected from there."
		if seen != nil {
			since = "The last sign of one was on " + seen.UTC().Format("2006-01-02 at 15:04") + " UTC."
		}
		out = append(out, explorer.Attention{Kind: "site_without_worker", Severity: "high", Title: "Nobody reads the sources of the site " + name,
			Why: fmt.Sprintf("Sources that wait for a worker: %d. %s What datactl knows about them gets old.", n, since), Action: "Look at the site", Link: "/sources/sites"})
	}
	return out, rows.Err()
}
