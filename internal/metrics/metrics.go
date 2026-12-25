// Package metrics gives the operator of an installation numbers to watch and
// alert on, as OpenMetrics text. They are sums over all organisations: no
// metric and no label names a tenant, a source, a person, a file or a value.
// Every label has a fixed set of values, so the number of series is bounded.
package metrics

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Service collects the numbers.
type Service struct {
	DB      *db.DB
	Log     *slog.Logger
	Version string
	Now     func() time.Time
	// Token, when set, must be sent as a bearer token.
	Token string
	// Cache is how long collected numbers are served again, so that a scraper
	// cannot load the database; 30 seconds when zero, none when negative.
	Cache time.Duration

	mu   sync.Mutex
	text []byte
	at   time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Handler serves GET /metrics.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		if s.Token != "" {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			// Compare digests, so that the time taken says nothing about the token.
			if !ok || crypto.Digest([]byte(got)) != crypto.Digest([]byte(s.Token)) {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "a token is needed", http.StatusUnauthorized)
				return
			}
		}
		text, err := s.Collect(r.Context())
		if err != nil {
			s.Log.Warn("metrics could not be collected", "error", err)
		}
		w.Header().Set("Content-Type", "application/openmetrics-text; version=1.0.0; charset=utf-8")
		_, _ = w.Write(text)
	})
	return mux
}

// family is one metric with its samples by label value.
type family struct {
	name, help, kind, label string
	// values are the label values that exist. Anything else counts as other.
	values  []string
	samples map[string]float64
}

func (f *family) add(value string, n float64) {
	if f.label != "" && !slices.Contains(f.values, value) {
		value = "other"
	}
	f.samples[value] += n
}

func (f *family) set(value string, n float64) {
	f.samples[value] = n
}

func (f *family) max(value string, n float64) {
	if f.label != "" && !slices.Contains(f.values, value) {
		value = "other"
	}
	if old, ok := f.samples[value]; !ok || n > old {
		f.samples[value] = n
	}
}

type registry struct{ list []*family }

// gauge declares a metric. With a label, every value of its set is present from
// the start, so that an alert can tell zero from missing.
func (r *registry) gauge(name, help, label string, values ...string) *family {
	f := &family{name: name, help: help, kind: "gauge", label: label, values: values, samples: map[string]float64{}}
	for _, v := range values {
		f.samples[v] = 0
	}
	r.list = append(r.list, f)
	return f
}

func (r *registry) write(w io.Writer) {
	for _, f := range r.list {
		fmt.Fprintf(w, "# TYPE %s %s\n# HELP %s %s\n", f.name, f.kind, f.name, f.help)
		keys := make([]string, 0, len(f.samples))
		for k := range f.samples {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			name := f.name
			if f.kind == "info" {
				name += "_info"
			}
			if f.label != "" {
				name += "{" + f.label + "=" + strconv.Quote(k) + "}"
			}
			fmt.Fprintf(w, "%s %s\n", name, strconv.FormatFloat(f.samples[k], 'g', -1, 64))
		}
	}
	fmt.Fprint(w, "# EOF\n")
}

// Collect returns the metrics as text. When the database does not answer, it
// still returns text that says so.
func (s *Service) Collect(ctx context.Context) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := s.Cache
	if keep == 0 {
		keep = 30 * time.Second
	}
	if s.text != nil && s.now().Sub(s.at) < keep {
		return s.text, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r := &registry{}
	build := r.gauge("datactl_build", "The version that runs.", "version", s.Version)
	build.kind = "info"
	build.set(s.Version, 1)
	up := r.gauge("datactl_database_up", "1 when the database answered this collection.", "")
	full := &registry{}
	err := s.collect(ctx, full)
	if err != nil {
		up.set("", 0)
	} else {
		up.set("", 1)
		r.list = append(r.list, full.list...)
	}
	var b strings.Builder
	r.write(&b)
	s.text, s.at = []byte(b.String()), s.now()
	return s.text, err
}

// JobKinds are the kinds of background work, the values of the label kind.
var JobKinds = []string{"ai.discover", "ai.observe", "cases.evaluate", "cases.evaluate_ai", "change.execute", "change.observe", "change.plan", "evidence.build", "exposure.compute",
	"notify.deliver", "report.build", "reviews.build", "reviews.close", "source.scan"}

func (s *Service) collect(ctx context.Context, r *registry) error {
	now := s.now()
	jobs := r.gauge("datactl_jobs", "Background jobs by state.", "state", "queued", "leased", "failed", "dead")
	age := r.gauge("datactl_jobs_oldest_queued_seconds", "Age of the oldest job that is due and waits, by kind.", "kind", JobKinds...)
	sources := r.gauge("datactl_sources", "Sources by state.", "status", "draft", "active", "paused")
	stale := r.gauge("datactl_sources_stale", "Active scheduled sources not listed completely for three times their schedule.", "")
	never := r.gauge("datactl_sources_never_listed", "Active sources that were never listed completely.", "")
	alerts := r.gauge("datactl_sources_alerting", "Sources with an alert, such as lost access.", "")
	objects := r.gauge("datactl_objects", "Data objects by how far their content was inspected.", "content_state",
		"not_inspected", "complete", "sampled", "partial", "unsupported", "encrypted", "corrupt", "denied", "throttled", "failed", "empty")
	latency := r.gauge("datactl_gateway_added_latency_seconds", "Time gateways added to requests, as they reported it, over records received in the last 5 minutes. Absent without records.", "quantile")
	decisions := r.gauge("datactl_gateway_decisions_5m", "Decision records received in the last 5 minutes.", "")
	spool := r.gauge("datactl_gateway_spool_records", "Records that running gateway copies still held at their last report.", "")
	spoolMost := r.gauge("datactl_gateway_spool_records_max", "The most that one running gateway copy held.", "")
	copies := r.gauge("datactl_gateway_copies", "Gateway copies by state.", "state", "running", "lost")
	gaps := r.gauge("datactl_gateway_record_gaps", "Gateway copies with a gap in their records.", "")
	dbSize := r.gauge("datactl_database_size_bytes", "Size of the database.", "")
	backupOK := r.gauge("datactl_backup_succeeded", "1 when at least one backup succeeded.", "")
	backupAge := r.gauge("datactl_backup_age_seconds", "Time since the data of the newest successful backup was taken. Absent without one.", "")
	cases := r.gauge("datactl_cases_open", "Open cases by severity.", "severity", "critical", "high", "medium", "low")
	late := r.gauge("datactl_cases_overdue", "Open cases past the time to fix them.", "")
	streams := r.gauge("datactl_export_streams", "Export streams by state.", "state", "active", "paused", "failing")
	lag := r.gauge("datactl_export_lag_seconds", "Age of the oldest event that an active stream has not delivered; the largest over streams.", "")
	waiting := r.gauge("datactl_export_waiting_events", "Events kept for export.", "")
	dropped := r.gauge("datactl_export_dropped_events", "Events removed by the bound before a stream took them, over the life of the present streams.", "")
	ranks := r.gauge("datactl_exposure_sources_waiting", "Sources whose exposure ranks are older than their data.", "")
	age.samples = map[string]float64{}
	for _, k := range JobKinds {
		age.samples[k] = 0
	}
	latency.values = []string{"0.5", "0.95", "0.99"}
	lag.set("", 0)

	var tenants []ids.UUID
	err := s.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		tenants = tenants[:0]
		rows, err := tx.Query(ctx, "SELECT id::text FROM datactl.tenant_list() WHERE status = 'active' LIMIT 10000")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x string
			if err := rows.Scan(&x); err != nil {
				return err
			}
			u, err := ids.ParseUUID(x)
			if err != nil {
				return err
			}
			tenants = append(tenants, u)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		var size int64
		if err := tx.QueryRow(ctx, "SELECT pg_database_size(current_database())").Scan(&size); err != nil {
			return err
		}
		dbSize.set("", float64(size))
		var newest *time.Time
		if err := tx.QueryRow(ctx, "SELECT max(COALESCE(snapshot_at, finished_at)) FROM datactl.backup_list(1000) WHERE kind = 'backup' AND state = 'done'").Scan(&newest); err != nil {
			return err
		}
		backupOK.set("", 0)
		if newest != nil {
			backupOK.set("", 1)
			backupAge.set("", now.Sub(*newest).Seconds())
		}
		return nil
	})
	if err != nil {
		return err
	}
	var times []float64
	for _, tenant := range tenants {
		err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			// group runs a query that returns a label value and a number.
			group := func(into func(string, float64), sql string, args ...any) error {
				rows, err := tx.Query(ctx, sql, args...)
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					var k string
					var n float64
					if err := rows.Scan(&k, &n); err != nil {
						return err
					}
					into(k, n)
				}
				return rows.Err()
			}
			number := func(f *family, largest bool, sql string, args ...any) error {
				var n float64
				if err := tx.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
					return err
				}
				if largest {
					f.max("", n)
				} else {
					f.add("", n)
				}
				return nil
			}
			for _, q := range []struct {
				into func(string, float64)
				sql  string
				args []any
			}{
				{jobs.add, "SELECT state, count(*) FROM jobs WHERE state IN ('queued','leased','failed','dead') GROUP BY 1", nil},
				{age.max, "SELECT kind, GREATEST(EXTRACT(EPOCH FROM $1::timestamptz - min(run_at)), 0) FROM jobs WHERE state = 'queued' AND run_at <= $1 GROUP BY 1", []any{now}},
				{sources.add, "SELECT status, count(*) FROM sources WHERE status <> 'retired' GROUP BY 1", nil},
				{objects.add, "SELECT content_state, count(*) FROM objects WHERE removed_at IS NULL AND content_state <> 'not_applicable' GROUP BY 1", nil},
				{copies.add, "SELECT CASE WHEN lost_at IS NULL THEN 'running' ELSE 'lost' END, count(*) FROM gateway_copies WHERE stopped_at IS NULL GROUP BY 1", nil},
				{cases.add, "SELECT severity, count(*) FROM cases WHERE closed_at IS NULL GROUP BY 1", nil},
				{streams.add, "SELECT CASE WHEN state = 'paused' THEN 'paused' WHEN attempts > 0 THEN 'failing' ELSE 'active' END, count(*) FROM export_streams GROUP BY 1", nil},
			} {
				if err := group(q.into, q.sql, q.args...); err != nil {
					return err
				}
			}
			for _, q := range []struct {
				f       *family
				largest bool
				sql     string
				args    []any
			}{
				{stale, false, `SELECT count(*) FROM sources WHERE status = 'active' AND schedule <> 'manual' AND discovered_at < $1::timestamptz - 3 * CASE schedule WHEN 'hourly' THEN interval '1 hour' WHEN 'daily' THEN interval '1 day' ELSE interval '7 days' END`, []any{now}},
				{never, false, "SELECT count(*) FROM sources WHERE status = 'active' AND discovered_at IS NULL", nil},
				{alerts, false, "SELECT count(*) FROM sources WHERE status <> 'retired' AND alert <> ''", nil},
				{spool, false, "SELECT COALESCE(sum(waiting), 0) FROM gateway_copies WHERE stopped_at IS NULL", nil},
				{spoolMost, true, "SELECT COALESCE(max(waiting), 0) FROM gateway_copies WHERE stopped_at IS NULL", nil},
				{gaps, false, "SELECT count(*) FROM gateway_copies WHERE record_gap AND stopped_at IS NULL", nil},
				{late, false, "SELECT count(*) FROM cases WHERE closed_at IS NULL AND fix_by < $1", []any{now}},
				{lag, true, `SELECT COALESCE(max(EXTRACT(EPOCH FROM $1::timestamptz - (SELECT min(o.at) FROM outbox o WHERE o.class = ANY(x.classes) AND (o.xid, o.seq) > (x.pos_xid, x.pos_seq)))), 0)
					FROM export_streams x WHERE x.state = 'active'`, []any{now}},
				{waiting, false, "SELECT count(*) FROM (SELECT 1 FROM outbox LIMIT 1000000) x", nil},
				{dropped, false, "SELECT COALESCE(sum(dropped), 0) FROM export_streams", nil},
				{ranks, false, "SELECT count(*) FROM exposure_sources WHERE dirty > computed", nil},
			} {
				if err := number(q.f, q.largest, q.sql, q.args...); err != nil {
					return err
				}
			}
			rows, err := tx.Query(ctx, `SELECT (record->'release'->>'latency_ms')::float8 / 1000 FROM decisions WHERE at > $1::timestamptz - interval '1 hour' AND received_at > $1::timestamptz - interval '5 minutes'
				AND jsonb_typeof(record->'release'->'latency_ms') = 'number' LIMIT 20000`, now)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var v float64
				if err := rows.Scan(&v); err != nil {
					return err
				}
				times = append(times, v)
			}
			return rows.Err()
		})
		if err != nil {
			return err
		}
	}
	decisions.set("", float64(len(times)))
	if len(times) > 0 {
		slices.Sort(times)
		for _, q := range []struct {
			name string
			at   float64
		}{{"0.5", 0.5}, {"0.95", 0.95}, {"0.99", 0.99}} {
			latency.set(q.name, times[min(len(times)-1, int(q.at*float64(len(times))))])
		}
	}
	return nil
}
