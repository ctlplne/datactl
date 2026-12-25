//go:build scale

// The measurement of ranking at size. It is not part of the normal tests:
//
//	DATACTL_SCALE_OBJECTS=1000000 go test -tags scale -run Scale -v -timeout 30m ./internal/exposure
package exposure_test

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/exposure"
	"github.com/ctlplne/datactl/internal/ids"
)

func TestScaleOfRanking(t *testing.T) {
	objects, err := strconv.Atoi(os.Getenv("DATACTL_SCALE_OBJECTS"))
	if err != nil {
		t.Fatal("set DATACTL_SCALE_OBJECTS to the number of objects")
	}
	const people, groups, folders = 100_000, 1_000, 1_000
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "scale")
	source := ids.New()
	start := time.Now()
	// Loading goes through the owner, without the time limit of the server's
	// statements.
	owner, err := pgx.Connect(context.Background(), e.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	run := func(sql string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(context.Background(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	run("SET datactl.maintenance = 'on'")
	run("SET statement_timeout = 0")
	run("SET search_path = datactl")
	tn, src := tenant.String(), source.String()
	run(`INSERT INTO sources (tenant_id, id, kind, name, status, schedule, access_at) VALUES ($1,$2,'generic','Scale','active','daily', now())`, tn, src)
	// Accounts: people, then groups. Every person is in one group of 100.
	run(`INSERT INTO principals (tenant_id, id, source_id, provider_id, kind, name) SELECT $1, datactl.new_id(), $2, 'u' || n, 'user', 'u' || n FROM generate_series(1, $3) n`, tn, src, people)
	run(`INSERT INTO principals (tenant_id, id, source_id, provider_id, kind, name) SELECT $1, datactl.new_id(), $2, 'g' || n, 'group', 'g' || n FROM generate_series(0, $3) n`, tn, src, groups-1)
	run(`INSERT INTO principals (tenant_id, id, source_id, provider_id, kind, name) VALUES ($1, datactl.new_id(), $2, 'all', 'everyone', 'everyone')`, tn, src)
	run("ANALYZE principals")
	run(`INSERT INTO memberships (tenant_id, id, source_id, member_id, group_id) SELECT $1, datactl.new_id(), $2, u.id, g.id FROM principals u
		JOIN principals g ON g.provider_id = 'g' || (substr(u.provider_id, 2)::int % $3) AND g.kind = 'group' WHERE u.kind = 'user'`, tn, src, groups)
	run(`INSERT INTO objects (tenant_id, id, source_id, provider_id, kind, name, path) SELECT $1, datactl.new_id(), $2, 'd' || n, 'folder', 'd' || n, '/d' || n FROM generate_series(0, $3) n`, tn, src, folders-1)
	for from := 0; from < objects; from += 100_000 {
		run(`INSERT INTO objects (tenant_id, id, source_id, provider_id, parent_id, kind, name, path, content_state, max_tier, content_at)
			SELECT $1, datactl.new_id(), $2, 'f' || n, d.id, 'file', 'f' || n, d.path || '/f' || n, CASE WHEN n % 10 = 0 THEN 'not_inspected' ELSE 'complete' END,
				CASE n % 10 WHEN 0 THEN '' WHEN 1 THEN 'restricted' WHEN 2 THEN 'confidential' WHEN 3 THEN 'internal' ELSE '' END, now()
			FROM generate_series($3::int, $4::int) n JOIN objects d ON d.source_id = $2 AND d.provider_id = 'd' || (n % $5)`, tn, src, from+1, min(from+100_000, objects), folders)
	}
	run("ANALYZE objects")
	grant := `INSERT INTO grants (tenant_id, id, source_id, object_id, principal_id, actions, native, effect, fingerprint) SELECT $1, datactl.new_id(), $2, o.id, p.id, '{read}', 'read', 'allow', uuid_send(gen_random_uuid()) `
	// Two groups on each folder, everybody on five of them, and one file in a
	// hundred shared with one person of its own.
	run(grant+`FROM objects o JOIN principals p ON p.kind = 'group' AND (p.provider_id = 'g' || (substr(o.provider_id, 2)::int % $3) OR p.provider_id = 'g' || ((substr(o.provider_id, 2)::int + 7) % $3)) WHERE o.kind = 'folder'`, tn, src, groups)
	run(grant+`FROM objects o JOIN principals p ON p.kind = 'everyone' WHERE o.kind = 'folder' AND substr(o.provider_id, 2)::int < 5`, tn, src)
	run(grant+`FROM objects o JOIN principals p ON p.kind = 'user' AND p.provider_id = 'u' || ((substr(o.provider_id, 2)::int / 100) % $3 + 1) WHERE o.kind = 'file' AND substr(o.provider_id, 2)::int % 100 = 0`, tn, src, people)
	run("ANALYZE")
	t.Logf("%d objects, %d accounts written in %s", objects, people+groups+1, time.Since(start).Round(time.Second))

	svc := &exposure.Service{DB: e.DB}
	for _, pass := range []string{"first ranking", "again with nothing changed"} {
		start = time.Now()
		sum, err := svc.Compute(context.Background(), tenant, source)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %d objects, %d moved, %s", pass, sum.Objects, sum.Changed, time.Since(start).Round(time.Second))
		if sum.Objects != int64(objects) {
			t.Fatalf("ranked %d of %d", sum.Objects, objects)
		}
	}
}
