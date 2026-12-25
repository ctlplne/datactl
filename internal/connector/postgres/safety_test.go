package postgres

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/connector"
)

var (
	allowedStart = regexp.MustCompile(`(?is)^(select|with|show|begin|rollback|commit|savepoint|release savepoint|declare|fetch|close|set transaction read only|set local synchronize_seqscans|set idle_session_timeout)\b`)
	forbidden    = regexp.MustCompile(`(?i)\b(insert|update|delete|truncate|create|alter|drop|grant|revoke|copy|vacuum|analyze|nextval|setval|pg_advisory\w*|pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_stat_reset\w*|lo_\w+|do|call|refresh|reindex|cluster|lock)\b`)
)

// statementsFromLog extracts statement texts the server logged.
func statementsFromLog(t testing.TB, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.Join(cur, "\n"))
			cur = nil
		}
	}
	for _, line := range strings.Split(string(b), "\n") {
		if i := strings.Index(line, "LOG:  "); i >= 0 && strings.Contains(line[:i], "[") {
			flush()
			rest := line[i+len("LOG:  "):]
			switch {
			case strings.HasPrefix(rest, "statement: "):
				cur = []string{strings.TrimPrefix(rest, "statement: ")}
			case strings.HasPrefix(rest, "execute "):
				if j := strings.Index(rest, ": "); j > 0 {
					cur = []string{rest[j+2:]}
				}
			}
			continue
		}
		if len(cur) > 0 && strings.HasPrefix(line, "\t") {
			cur = append(cur, strings.TrimPrefix(line, "\t"))
			continue
		}
		flush()
	}
	flush()
	return out
}

// TestNoStatementWrites drives every operation as a role whose statements the
// server logs, and checks the log: nothing but reads, cursors and
// transaction control reaches the server.
func TestNoStatementWrites(t *testing.T) {
	e := newEnv(t)
	role := e.createRole("logged", "")
	e.exec(`
		CREATE TABLE people (id int, name text); INSERT INTO people SELECT g, 'n' || g FROM generate_series(1, 300) g; ANALYZE people;
		CREATE VIEW v AS SELECT * FROM people;
		ALTER TABLE people ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON people USING (true);
		GRANT USAGE ON SCHEMA public TO ` + role + `; GRANT SELECT ON ALL TABLES IN SCHEMA public TO ` + role + `;
		ALTER ROLE ` + role + ` SET log_statement = 'all'`)
	var mu sync.Mutex
	var seen []string
	s := e.open(role)
	s.onStatement = func(sql string) { mu.Lock(); seen = append(seen, sql); mu.Unlock() }
	ctx := context.Background()
	if _, err := s.Check(ctx); err != nil {
		t.Fatal(err)
	}
	objs := discoverAll(t, s, connector.Scope{})
	if _, err := s.Estimate(ctx, connector.Scope{}); err != nil {
		t.Fatal(err)
	}
	accessAll(t, s, connector.Scope{})
	_, _ = s.ReadActivity(ctx, time.Now().Add(-time.Hour), func(connector.Activity) error { return nil })
	for _, o := range objs {
		if o.Kind == "table" || o.Kind == "view" {
			for _, mode := range []string{"sample", "full"} {
				if _, _, err := readAll(t, s, o.Ref, connector.ReadPlan{Mode: mode, MaxRows: 50}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}

	check := func(source string, stmts []string) {
		t.Helper()
		if len(stmts) < 20 {
			t.Fatalf("%s: only %d statements were recorded", source, len(stmts))
		}
		var readOnly int
		for _, q := range stmts {
			q = strings.TrimSpace(q)
			if !allowedStart.MatchString(q) {
				t.Errorf("%s: statement may write: %.200s", source, q)
			}
			// Keywords inside quoted names or policy text are fine in a SELECT, so
			// only the leading statement and data-modifying CTEs are judged.
			if forbidden.MatchString(strings.ToLower(strings.SplitN(q, "(", 2)[0])) && !strings.HasPrefix(strings.ToLower(q), "select") && !strings.HasPrefix(strings.ToLower(q), "with") {
				t.Errorf("%s: forbidden keyword: %.200s", source, q)
			}
			if regexp.MustCompile(`(?i)\b(nextval|setval|pg_advisory\w*|pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_stat_reset\w*|lo_import|lo_export|lo_unlink)\b`).MatchString(q) {
				t.Errorf("%s: side-effect function: %.200s", source, q)
			}
			if regexp.MustCompile(`(?i)^with\b.*\b(insert\s+into|update\s+\S+\s+set|delete\s+from)\b`).MatchString(q) {
				t.Errorf("%s: data-modifying CTE: %.200s", source, q)
			}
			if strings.HasPrefix(strings.ToLower(q), "begin") && strings.Contains(strings.ToLower(q), "read only") {
				readOnly++
			}
		}
		if readOnly == 0 {
			t.Errorf("%s: no transaction was opened READ ONLY", source)
		}
	}
	mu.Lock()
	check("client", seen)
	mu.Unlock()
	// The server's own log is the independent witness.
	if logged := statementsFromLog(t, filepath.Join(e.sock, "log")); len(logged) > 0 {
		check("server log", logged)
		var ro bool
		for _, q := range logged {
			ro = ro || strings.Contains(strings.ToLower(q), "set transaction read only")
		}
		if !ro {
			t.Error("server log shows no SET TRANSACTION READ ONLY")
		}
	} else {
		t.Log("the server log is not reachable on this server; only the client record was checked")
	}
}

// TestSessionRefusesWrites proves that the session itself rejects writes even
// if a statement slipped through.
func TestSessionRefusesWrites(t *testing.T) {
	e := newEnv(t)
	e.exec(`CREATE TABLE t (a int)`)
	s := e.open("postgres") // a superuser: only the session mode stands in the way
	ctx := context.Background()
	for _, q := range []string{"INSERT INTO public.t VALUES (1)", "CREATE TABLE public.x (a int)", "TRUNCATE public.t", "DROP TABLE public.t", "GRANT SELECT ON public.t TO PUBLIC"} {
		err := s.inTx(ctx, e.db, func(tx pgx.Tx, _ *pconn) error { _, err := tx.Exec(ctx, q); return err })
		if err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Errorf("%s was not refused by the read-only transaction: %v", q, err)
		}
	}
	pc, err := s.acquire(ctx, e.db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.release(pc)
	if _, err := pc.conn.Exec(ctx, "INSERT INTO public.t VALUES (1)"); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Errorf("a statement outside any transaction must also be refused by default_transaction_read_only: %v", err)
	}
	if n := e.query1(`SELECT count(*)::text FROM t`); n != "0" {
		t.Fatalf("table has %s rows", n)
	}
}
