package activity_test

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/activity"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/secretref"
	"github.com/ctlplne/datactl/internal/stewards"
)

// Marker is a literal value that statements in the generated logs carry. It
// must never reach the database, the logs or an answer.
const marker = "zq-literal-7741-marker"

var start = time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC)

type world struct {
	dbtest.Env
	t      *testing.T
	tenant ids.UUID
	user   ids.UUID
	root   string // folder that the operator of the host lends
	clock  time.Time
	exec   *scan.Executor
	svc    *activity.Service
	cases  *cases.Service
	logs   *bytes.Buffer
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{Env: dbtest.New(t), t: t, clock: start, logs: &bytes.Buffer{}}
	w.tenant = w.RunsHost(t, w.NewTenant(t, "acme"))
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w.root = root
	rk, _ := crypto.GenerateKey()
	km, err := keys.New(rk)
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return w.clock }
	log := slog.New(slog.NewTextHandler(w.logs, nil))
	w.exec = &scan.Executor{DB: w.DB, Keys: km, Log: log, Worker: "test", Now: now, Secrets: secretref.Place{Folders: []string{root}}}
	w.cases = &cases.Service{DB: w.DB, Exec: w.exec, Stewards: &stewards.Service{DB: w.DB, Now: now}, Log: log, Now: now}
	w.svc = &activity.Service{DB: w.DB, Keys: km, Exec: w.exec, Cases: w.cases, Log: log, Now: now}
	w.user = ids.New()
	w.exec1("INSERT INTO users (tenant_id, id, email, display_name) VALUES ($1,$2,'ana@example.test','Ana')", w.tenant.String(), w.user.String())
	return w
}

func (w *world) in(tenant ids.UUID, fn func(ctx context.Context, tx db.Tx) error) {
	w.t.Helper()
	if err := w.DB.InTenant(context.Background(), tenant, fn); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) exec1(sql string, args ...any) {
	w.t.Helper()
	w.in(w.tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, sql, args...)
		return err
	})
}

func (w *world) int1(sql string, args ...any) (n int) {
	w.t.Helper()
	w.in(w.tenant, func(ctx context.Context, tx db.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&n) })
	return n
}

// principal of a person with all rights of a role, in the tenant.
func (w *world) who(tenant ids.UUID, role string, scopes ...authz.Binding) *authn.Principal {
	b := scopes
	if len(b) == 0 {
		b = []authz.Binding{{Role: role, Scope: authz.Scope{Type: "tenant"}}}
	}
	return &authn.Principal{Kind: "user", Tenant: tenant, ID: w.user, Access: authz.Resolve(b, false, time.Now())}
}

func (w *world) source(tenant ids.UUID, kind, name string) ids.UUID {
	w.t.Helper()
	id := ids.New()
	w.in(tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO sources (tenant_id, id, kind, name, status) VALUES ($1,$2,$3,$4,'active')", tenant.String(), id.String(), kind, name)
		return err
	})
	return id
}

func (w *world) account(tenant, source ids.UUID, kind, providerID, name string) ids.UUID {
	w.t.Helper()
	id := ids.New()
	w.in(tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO principals (tenant_id, id, source_id, provider_id, kind, name) VALUES ($1,$2,$3,$4,$5,$6)", tenant.String(), id.String(), source.String(), providerID, kind, name)
		return err
	})
	return id
}

func (w *world) object(tenant, source ids.UUID, providerID, namespace, path, tier string) ids.UUID {
	w.t.Helper()
	id := ids.New()
	w.in(tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO objects (tenant_id, id, source_id, provider_id, namespace, kind, name, path, max_tier) VALUES ($1,$2,$3,$4,$5,'table',$6,$7,$8)",
			tenant.String(), id.String(), source.String(), providerID, namespace, path[strings.LastIndexByte(path, '/')+1:], path, tier)
		return err
	})
	return id
}

// shop is a PostgreSQL source with the accounts and tables that the logs name.
type shop struct {
	source                      ids.UUID
	alice, bob, etl             ids.UUID
	customers, orders, salaries ids.UUID
}

func (w *world) shop(tenant ids.UUID) *shop {
	s := &shop{source: w.source(tenant, "postgres", "shop")}
	s.alice = w.account(tenant, s.source, "user", "pg:1:role:10", "alice")
	s.bob = w.account(tenant, s.source, "user", "pg:1:role:11", "bob")
	s.etl = w.account(tenant, s.source, "service", "pg:1:role:12", "etl")
	s.customers = w.object(tenant, s.source, "pg:1:5:r1", "app", "public/customers", "restricted")
	s.orders = w.object(tenant, s.source, "pg:1:5:r2", "app", "public/orders", "internal")
	s.salaries = w.object(tenant, s.source, "pg:1:5:r3", "app", "hr/salaries", "confidential")
	return s
}

// pg writes lines the way PostgreSQL with pgaudit writes csvlog.
type pg struct {
	line int
}

type stmt struct {
	at                        time.Time
	user, db, class, command  string
	object, text, client, app string
	rows                      int // -1: pgaudit.log_rows is off
	state, severity, message  string
}

func (g *pg) csv(s stmt) string {
	g.line++
	if s.db == "" {
		s.db = "app"
	}
	if s.client == "" {
		s.client = "10.1.0.7:5512"
	}
	msg, sev, state := s.message, s.severity, s.state
	if msg == "" {
		objType := ""
		if s.object != "" {
			objType = "TABLE"
		}
		var a bytes.Buffer
		cw := csv.NewWriter(&a)
		f := []string{"SESSION", strconv.Itoa(g.line), "1", s.class, s.command, objType, s.object, s.text, "<not logged>"}
		if s.rows >= 0 {
			f = append(f, strconv.Itoa(s.rows))
		}
		_ = cw.Write(f)
		cw.Flush()
		msg, sev, state = "AUDIT: "+strings.TrimRight(a.String(), "\n"), "LOG", "00000"
	}
	if sev == "" {
		sev = "ERROR"
	}
	ts := s.at.UTC().Format("2006-01-02 15:04:05.000") + " UTC"
	var out bytes.Buffer
	cw := csv.NewWriter(&out)
	_ = cw.Write([]string{ts, s.user, s.db, "4211", s.client, "65c1a2b3.1073", strconv.Itoa(g.line), strings.SplitN(s.command, " ", 2)[0], ts, "3/1", "0", sev, state, msg, "", "", "", "", "", s.text, "", "", s.app, "client backend", "", "0"})
	cw.Flush()
	return out.String()
}

func (w *world) write(name, content string) string {
	w.t.Helper()
	p := filepath.Join(w.root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return p
}

func (w *world) append(name, content string) {
	w.t.Helper()
	f, err := os.OpenFile(filepath.Join(w.root, name), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := io.WriteString(f, content); err != nil {
		w.t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		w.t.Fatal(err)
	}
}

// folderFeed adds a feed that reads a folder below the lent one.
func (w *world) folderFeed(source ids.UUID, kind, dir string) ids.UUID {
	w.t.Helper()
	if err := os.MkdirAll(filepath.Join(w.root, dir), 0o700); err != nil {
		w.t.Fatal(err)
	}
	f, err := w.svc.CreateFeed(context.Background(), w.who(w.tenant, "tenant_admin"), source, activity.FeedInput{Kind: kind, Name: dir, Settings: activity.FeedSettings{Folder: filepath.Join(w.root, dir)}})
	if err != nil {
		w.t.Fatal(err)
	}
	id, err := ids.Parse("afd", f.ID)
	if err != nil {
		w.t.Fatal(err)
	}
	return id
}

func (w *world) collect(feed ids.UUID) *activity.CollectResult {
	w.t.Helper()
	r, err := w.svc.Collect(context.Background(), w.tenant, feed, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

// work runs every queued job of the kinds of this package and of cases.
func (w *world) work() {
	w.t.Helper()
	handlers := w.svc.Handlers()
	handlers[cases.JobEvaluate] = w.cases.Handle
	for range 50 {
		var id, kind string
		var payload []byte
		found := true
		w.in(w.tenant, func(ctx context.Context, tx db.Tx) error {
			err := tx.QueryRow(ctx, "SELECT id::text, kind, payload FROM jobs WHERE state = 'queued' ORDER BY priority, created_at, id LIMIT 1").Scan(&id, &kind, &payload)
			if db.IsNoRows(err) {
				found = false
				return nil
			}
			if err != nil {
				return err
			}
			// Leased, as the runner does it, so that a handler can prove that it
			// still holds the job.
			_, err = tx.Exec(ctx, "UPDATE jobs SET state = 'leased', fence = 1 WHERE id = $1", id)
			return err
		})
		if !found {
			return
		}
		h := handlers[kind]
		if h == nil {
			w.exec1("UPDATE jobs SET state = 'succeeded' WHERE id = $1", id)
			continue
		}
		u, _ := ids.ParseUUID(id)
		if _, err := h(context.Background(), &jobs.Job{Tenant: w.tenant, ID: u, Kind: kind, Payload: payload, Attempt: 1, Max: 1, Fence: 1}); err != nil {
			w.t.Fatalf("job %s: %v", kind, err)
		}
		w.exec1("UPDATE jobs SET state = 'succeeded', finished_at = now() WHERE id = $1", id)
	}
	w.t.Fatal("jobs do not end")
}

func (w *world) timeline(q activity.Query) *activity.Answer {
	w.t.Helper()
	if q.From.IsZero() {
		q.From = start.AddDate(0, -1, 0)
	}
	if q.To.IsZero() {
		q.To = w.clock.Add(time.Hour)
	}
	q.Limit = max(q.Limit, 500)
	a, err := w.svc.Timeline(context.Background(), w.who(w.tenant, "security_analyst"), q)
	if err != nil {
		w.t.Fatal(err)
	}
	return a
}

// everything returns the text of every row of every table.
func (w *world) everything() string {
	w.t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, w.OwnerDSN)
	if err != nil {
		w.t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "SET datactl.maintenance = 'on'"); err != nil {
		w.t.Fatal(err)
	}
	rows, err := conn.Query(ctx, "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'datactl' AND c.relkind = 'r'")
	if err != nil {
		w.t.Fatal(err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		w.t.Fatal(err)
	}
	var b strings.Builder
	for _, n := range names {
		var text string
		if err := conn.QueryRow(ctx, "SELECT COALESCE(string_agg(t::text, E'\\n'), '') FROM datactl."+pgx.Identifier{n}.Sanitize()+" t").Scan(&text); err != nil {
			w.t.Fatal(err)
		}
		b.WriteString(n + ":\n" + text + "\n")
	}
	if !strings.Contains(b.String(), "activity") {
		w.t.Fatal("the dump holds nothing")
	}
	return b.String()
}

func jsonText(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func count(a *activity.Answer, match func(activity.Entry) bool) int {
	n := 0
	for _, e := range a.Items {
		if match(e) {
			n++
		}
	}
	return n
}

func feedID(t *testing.T, f *activity.Feed) ids.UUID {
	t.Helper()
	id, err := ids.Parse("afd", f.ID)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
