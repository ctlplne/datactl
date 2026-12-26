package worker_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/remote"
	"github.com/ctlplne/datactl/internal/testpg"
	"github.com/ctlplne/datactl/internal/worker"
)

// companyDatabase makes a database with names that tell something, and roles,
// memberships, privileges and row policies by chance.
func companyDatabase(t *testing.T, seed uint64) (settings map[string]string, prefix string) {
	t.Helper()
	ctx := context.Background()
	dsn := testpg.NewDatabase(t)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(testpg.Address(t, dsn))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	prefix = fmt.Sprintf("lohnbuero%d_%d", os.Getpid(), seed)
	var roles []string
	t.Cleanup(func() {
		for _, r := range roles {
			_, _ = conn.Exec(ctx, "DROP OWNED BY "+pgx.Identifier{r}.Sanitize())
		}
		for _, r := range roles {
			_, _ = conn.Exec(ctx, "DROP ROLE IF EXISTS "+pgx.Identifier{r}.Sanitize())
		}
		_ = conn.Close(ctx)
	})
	exec := func(sql string) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	q := func(s ...string) string { return pgx.Identifier(s).Sanitize() }
	r := rand.New(rand.NewPCG(seed, 9))
	for i := range 9 {
		name := fmt.Sprintf("%s_%d", prefix, i)
		roles = append(roles, name)
		extra := []string{"", " LOGIN", " LOGIN NOINHERIT", " LOGIN BYPASSRLS"}[r.IntN(4)]
		if i == 8 {
			extra = " LOGIN SUPERUSER"
		}
		exec("CREATE ROLE " + q(name) + extra)
	}
	scan := prefix + "_scan"
	roles = append(roles, scan)
	exec("CREATE ROLE " + q(scan) + " LOGIN PASSWORD 'names-" + scan + "'")
	for i := range 8 {
		for j := i + 1; j < 8; j++ {
			if r.IntN(4) == 0 {
				exec("GRANT " + q(roles[j]) + " TO " + q(roles[i]))
			}
		}
	}
	exec("GRANT pg_read_all_data TO " + q(roles[r.IntN(4)]))
	for s, schema := range []string{"gehaltsdaten", "krankmeldungen"} {
		exec("CREATE SCHEMA " + q(schema) + " AUTHORIZATION " + q(roles[r.IntN(8)]))
		exec("GRANT USAGE ON SCHEMA " + q(schema) + " TO " + q(scan))
		for i := range 8 {
			if r.IntN(2) == 0 {
				exec("GRANT USAGE ON SCHEMA " + q(schema) + " TO " + q(roles[i]))
			}
		}
		for n := range 3 {
			table := fmt.Sprintf("mitarbeiter_%d", n)
			exec("CREATE TABLE " + q(schema, table) + " (vorname text, steuer_id text, e_mail text, akte jsonb)")
			exec("INSERT INTO " + q(schema, table) + " SELECT 'Ilse', '86095742719', 'ilse.brandtner@firma.example', '{\"krankenkasse\":{\"iban\":\"DE89370400440532013000\"}}' FROM generate_series(1, 20)")
			exec("COMMENT ON TABLE " + q(schema, table) + " IS 'Only for the works council'")
			exec("ALTER TABLE " + q(schema, table) + " OWNER TO " + q(roles[r.IntN(8)]))
			if s == 0 || n > 0 {
				exec("GRANT SELECT ON " + q(schema, table) + " TO " + q(scan))
			}
			for i := range 8 {
				switch r.IntN(6) {
				case 0:
					exec("GRANT SELECT ON " + q(schema, table) + " TO " + q(roles[i]))
				case 1:
					exec("GRANT SELECT (vorname, e_mail) ON " + q(schema, table) + " TO " + q(roles[i]))
				case 2:
					exec("GRANT SELECT, INSERT, UPDATE ON " + q(schema, table) + " TO " + q(roles[i]) + " WITH GRANT OPTION")
				}
			}
			if r.IntN(2) == 0 {
				exec("ALTER TABLE " + q(schema, table) + " ENABLE ROW LEVEL SECURITY")
				exec("CREATE POLICY nur_eigene ON " + q(schema, table) + " USING (vorname = current_user)")
			}
		}
	}
	return map[string]string{"hosts": host, "port": port, "database": strings.TrimPrefix(u.Path, "/"), "user": scan, "sslmode": "disable"}, prefix
}

// TestDatabaseNamesStayAtTheSite does for a real database what
// TestNamesStayAtTheSite does for a folder: random roles and privileges have to
// give the same answers when the server knows only seals.
func TestDatabaseNamesStayAtTheSite(t *testing.T) {
	for seed := range uint64(3) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			w := start(t)
			settings, prefix := companyDatabase(t, seed)
			k, _ := crypto.GenerateKey()
			veil := remote.NewVeil(k)
			quietSite := w.siteWith("Quiet", "workers", "opaque_names")
			sealed := &tap{}
			w.worker(&tap{}, nil)
			w.worker(sealed, func(c *worker.Config) { c.Token, c.Names = w.token("worker", quietSite), veil })
			w.eventually("two workers", func() bool { return w.connected() == 2 })
			secret := map[string]string{"password": "names-" + prefix + "_scan"}
			clear, kept := w.source("postgres", "Clear", w.site, settings, secret), w.source("postgres", "Kept", quietSite, settings, secret)
			for _, id := range []string{clear, kept} {
				w.activate(id)
				if s := w.scan(id, "full"); s.Status != "succeeded" && s.Status != "partial" {
					t.Fatalf("scan: %+v", s)
				}
			}

			u, _ := ids.Parse("src", kept)
			rows := strings.ToLower(strings.Join(w.lines(`SELECT row_to_json(o)::text FROM objects o WHERE source_id = $1 UNION ALL SELECT row_to_json(f)::text FROM findings f WHERE source_id = $1
				UNION ALL SELECT row_to_json(p)::text FROM principals p WHERE source_id = $1 UNION ALL SELECT row_to_json(g)::text FROM grants g WHERE source_id = $1
				UNION ALL SELECT row_to_json(m)::text FROM memberships m WHERE source_id = $1 UNION ALL SELECT row_to_json(s)::text FROM scans s WHERE source_id = $1`, u.String()), "\n"))
			said := strings.ToLower(sealed.text())
			// What an administrator typed into the source goes to the worker.
			for _, typed := range []string{prefix + "_scan", settings["database"]} {
				said = strings.ReplaceAll(said, strings.ToLower(typed), "")
			}
			for _, name := range []string{"gehaltsdaten", "krankmeldungen", "mitarbeiter", "vorname", "steuer_id", "e_mail", "krankenkasse", "nur_eigene", "works council", prefix, "brandtner", "86095742719", "de8937"} {
				if strings.Contains(said, strings.ToLower(name)) {
					t.Errorf("%q is on the line", name)
				}
				if strings.Contains(rows, strings.ToLower(name)) {
					t.Errorf("%q is in the database", name)
				}
			}

			was, is := revealed(nil, w.known(clear, "ROOT")), revealed(veil, w.known(kept, "ROOT"))
			if a, b := onlyIn(was, is), onlyIn(is, was); len(was) < 20 || len(a)+len(b) > 0 {
				t.Errorf("only in clear (%d):\n%s\nonly behind the veil (%d):\n%s", len(a), strings.Join(a[:min(len(a), 6)], "\n"), len(b), strings.Join(b[:min(len(b), 6)], "\n"))
			}
			was, is = w.readers(clear), w.readers(kept)
			for i := range is {
				is[i] = veil.Reveal(is[i], nil)
			}
			slices.Sort(is)
			if len(was) < 20 || !slices.Equal(was, is) {
				t.Errorf("who can read what differs (%d and %d):\nclear  %s\nsealed %s", len(was), len(is), strings.Join(onlyIn(was, is), "\n       "), strings.Join(onlyIn(is, was), "\n       "))
			}
			states := map[string]int{}
			for _, l := range was {
				states[l[strings.LastIndex(l, " ")+1:]]++
			}
			t.Logf("%d answers: %v", len(was), states)
		})
	}
}
