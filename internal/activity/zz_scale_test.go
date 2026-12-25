//go:build scale

package activity_test

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/activity"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil && n > 0 {
		return n
	}
	return def
}

// TestScale measures the three timeline questions and one detection pass over
// millions of rows. It is run by hand:
//
//	go test -tags scale -run Scale -v -timeout 60m ./internal/activity
func TestScale(t *testing.T) {
	rows := envInt("DATACTL_TEST_ACTIVITY_ROWS", 5_000_000)
	fresh := envInt("DATACTL_TEST_ACTIVITY_NEW", 100_000)
	w := newWorld(t)
	ctx := context.Background()
	src := w.source(w.tenant, "postgres", "shop")
	const accounts, objects, days = 500, 2000, 90
	var who, what []string
	identity := ids.New()
	w.exec1("INSERT INTO identities (tenant_id, id, kind, name) VALUES ($1,$2,'person','Kim')", w.tenant.String(), identity.String())
	var first ids.UUID
	var obj ids.UUID
	for i := range accounts {
		p := w.account(w.tenant, src, "user", "pg:1:role:"+strconv.Itoa(i), "user"+strconv.Itoa(i))
		if i == 7 {
			first = p
			w.exec1("UPDATE principals SET identity_id = $1 WHERE id = $2", identity.String(), p.String())
		}
		who = append(who, p.String())
	}
	for i := range objects {
		tier := "internal"
		if i%5 == 0 {
			tier = "restricted"
		}
		o := w.object(w.tenant, src, "pg:1:5:r"+strconv.Itoa(i), "app", "public/t"+strconv.Itoa(i), tier)
		if i == 10 {
			obj = o
		}
		what = append(what, o.String())
	}
	if _, err := w.svc.Partitions(ctx, []ids.UUID{w.tenant}, nil); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, w.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("SET datactl.maintenance = 'on'")
	exec("SET search_path = datactl, pg_catalog, public")
	// Months of the data: the partitions exist before the rows arrive.
	for m := range 5 {
		exec("SELECT datactl.partition_ensure('activity', ($1::timestamptz - make_interval(months => $2))::date)", start, m)
	}
	span := float64(days*24*3600) / float64(rows)
	began := time.Now()
	const chunk = 500_000
	for from := 0; from < rows; from += chunk {
		exec(`INSERT INTO activity (tenant_id, id, source_id, at, received_at, principal_id, object_id, action, outcome, native, volume, volume_unit, address, event_key, event_ref)
			SELECT $1, gen_random_uuid(), $2, $3::timestamptz - make_interval(secs => i * $4), $3, ($5::uuid[])[1 + (i::bigint * 7919 % $7)], ($6::uuid[])[1 + (i::bigint * 104729 % $8)],
				CASE WHEN i % 10 = 0 THEN 'write' ELSE 'read' END, CASE WHEN i % 1000 = 0 THEN 'denied' ELSE 'success' END, 'SELECT', i % 50, 'rows', '10.1.0.7', sha256(i::text::bytea), 'session x line ' || i
			FROM generate_series($9::int, $10::int) AS i`,
			w.tenant.String(), src.String(), start, span, who, what, accounts, objects, from, min(from+chunk, rows)-1)
	}
	t.Logf("inserted %d rows in %s", rows, time.Since(began).Round(time.Second))
	// Ten days of history and then the new events, which detection looks at.
	exec(`INSERT INTO activity_baselines (tenant_id, source_id, actor, day, events, sensitive_events, sensitive_rows, sensitive_bytes)
		SELECT $1, $2, p, ($3::timestamptz - make_interval(days => d))::date, 2000, 400, 10000, 0 FROM unnest($4::uuid[]) p, generate_series(1, 30) d`, w.tenant.String(), src.String(), start, who)
	exec(`INSERT INTO activity_seen (tenant_id, source_id, actor, kind, ref, first_at, last_at) SELECT $1, $2, p, 'network', '10.1.0.0/24', $3, $3 FROM unnest($4::uuid[]) p`, w.tenant.String(), src.String(), start.AddDate(0, 0, -20), who)
	exec(`INSERT INTO activity_seen (tenant_id, source_id, actor, kind, ref, first_at, last_at) SELECT DISTINCT tenant_id, source_id, principal_id::text, 'object', object_id::text, $2::timestamptz - interval '2 days', $2::timestamptz - interval '2 days'
		FROM activity WHERE source_id = $1 AND at >= $2::timestamptz - interval '3 days' AND object_id IS NOT NULL`, src.String(), start)
	exec("INSERT INTO activity_pending (tenant_id, source_id, at, id) SELECT tenant_id, source_id, at, id FROM activity ORDER BY at DESC LIMIT $1", fresh)
	exec("ANALYZE")
	var size, parts string
	if err := conn.QueryRow(ctx, "SELECT pg_size_pretty(sum(pg_total_relation_size(c.oid))), count(*)::text FROM pg_class c JOIN pg_inherits i ON i.inhrelid = c.oid WHERE i.inhparent = 'datactl.activity'::regclass").Scan(&size, &parts); err != nil {
		t.Fatal(err)
	}
	t.Logf("activity: %s in %s partitions", size, parts)

	from := start.AddDate(0, 0, -30)
	plan := func(label, where string, arg any) {
		w.in(w.tenant, func(ctx context.Context, tx db.Tx) error {
			r, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT * FROM activity a WHERE a.at >= $1 AND a.at < $2 AND "+where+" ORDER BY a.at DESC, a.id DESC LIMIT 51", from, start.Add(time.Hour), arg)
			if err != nil {
				return err
			}
			lines, err := pgx.CollectRows(r, pgx.RowTo[string])
			if err != nil {
				return err
			}
			var short []string
			for _, l := range lines {
				if len(short) < 14 || strings.Contains(l, "Time") {
					short = append(short, l)
				}
			}
			t.Logf("plan of %s:\n%s", label, strings.Join(short, "\n"))
			return nil
		})
	}
	plan("who read this object", "a.object_id = $3", obj.String())
	plan("what did this account do", "a.principal_id = $3", first.String())
	// An identity is asked about account by account, as the timeline does it.
	w.in(w.tenant, func(ctx context.Context, tx db.Tx) error {
		r, err := tx.Query(ctx, `EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT a.* FROM principals who CROSS JOIN LATERAL (SELECT * FROM activity a WHERE a.principal_id = who.id AND a.at >= $1 AND a.at < $2 ORDER BY a.at DESC, a.id DESC LIMIT 51) a
			WHERE who.identity_id = $3 ORDER BY a.at DESC, a.id DESC LIMIT 51`, from, start.Add(time.Hour), identity.String())
		if err != nil {
			return err
		}
		lines, err := pgx.CollectRows(r, pgx.RowTo[string])
		t.Logf("plan of what did this identity do:\n%s", strings.Join(lines, "\n"))
		return err
	})
	for _, q := range []struct {
		name string
		q    activity.Query
	}{{"object", activity.Query{Object: obj}}, {"account", activity.Query{Principal: first}}, {"identity", activity.Query{Identity: identity}}, {"source", activity.Query{Source: src}}} {
		q.q.From, q.q.To = from, start.Add(time.Hour)
		var times []time.Duration
		var n int
		for range 5 {
			began := time.Now()
			a, err := w.svc.Timeline(ctx, w.who(w.tenant, "security_analyst"), q.q)
			if err != nil {
				t.Fatal(err)
			}
			times, n = append(times, time.Since(began)), len(a.Items)
		}
		t.Logf("timeline by %s: %d entries, first %s, last of five %s", q.name, n, times[0].Round(time.Millisecond), times[4].Round(time.Millisecond))
	}
	began = time.Now()
	res, err := w.svc.Detect(ctx, w.tenant, src)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("detection pass over %d new events: %d alerts in %s", res.Events, res.Alerts, time.Since(began).Round(time.Millisecond))
}
