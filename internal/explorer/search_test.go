package explorer_test

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/explorer"
	"github.com/ctlplne/datactl/internal/ids"
)

type shelfOf struct {
	e      dbtest.Env
	t      *testing.T
	tenant ids.UUID
	source ids.UUID
}

func newShelf(t *testing.T, e dbtest.Env, name string) shelfOf {
	s := shelfOf{e: e, t: t, tenant: e.NewTenant(t, name), source: ids.New()}
	s.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO sources (tenant_id, id, kind, name, status, read_mode) VALUES ($1,$2,'s3','x','active','metadata')", s.tenant.String(), s.source.String())
		return err
	})
	return s
}

func (s shelfOf) tx(fn func(ctx context.Context, tx db.Tx) error) {
	s.t.Helper()
	if err := s.e.DB.InTenant(context.Background(), s.tenant, fn); err != nil {
		s.t.Fatal(err)
	}
}

// add stores objects whose paths are made by a format with their number.
func (s shelfOf) add(format string, from, to int) {
	s.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO objects (tenant_id, id, source_id, provider_id, kind, name, path) SELECT $1, datactl.new_id(), $2, gen_random_uuid()::text, 'file', 'f', format($3, n) FROM generate_series($4::int, $5::int) n",
			s.tenant.String(), s.source.String(), format, from, to)
		return err
	})
}

func (s shelfOf) search(text string, most int) (paths []string) {
	s.tx(func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT o.path FROM datactl.search_objects($1, $2) x JOIN objects o ON o.id = x ORDER BY 1", text, most)
		if err != nil {
			return err
		}
		paths, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return paths
}

// cost is what the database read for one search, and whether it used the index.
func (s shelfOf) cost(text string) (buffers int64, indexed bool) {
	s.tx(func(ctx context.Context, tx db.Tx) error {
		var scans, after int64
		const count = "SELECT pg_stat_get_xact_numscans('datactl.objects_search'::regclass)"
		if err := tx.QueryRow(ctx, count).Scan(&scans); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) SELECT datactl.search_objects($1, 100)", text)
		if err != nil {
			return err
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		// The first count of buffers is that of the whole statement.
		for _, l := range lines {
			if m := regexp.MustCompile(`Buffers: shared hit=(\d+)`).FindStringSubmatch(l); m != nil {
				buffers, _ = strconv.ParseInt(m[1], 10, 64)
				break
			}
		}
		if err := tx.QueryRow(ctx, count).Scan(&after); err != nil {
			return err
		}
		indexed = after > scans
		return nil
	})
	return buffers, indexed
}

// TestSearchUsesItsIndexAndKeepsOrganisationsApart: the search goes through the
// index under row security, returns only the organisation's own objects, and
// reads the same whether another organisation stores paths that match or paths
// that do not, so that its names cannot be guessed from how long it takes.
func TestSearchUsesItsIndexAndKeepsOrganisationsApart(t *testing.T) {
	// Two installations that differ only in the names of the other
	// organisation's objects: in one they match the search, in the other not.
	var read [2]int64
	for world, otherNames := range []string{"board/takeover-plan-%s.docx", "board/holiday-rota-x%s.docx"} {
		e := dbtest.New(t)
		mine, other := newShelf(t, e, "mine"), newShelf(t, e, "other")
		mine.add("ledger/entry-%s.csv", 1, 3000)
		mine.add("Board/Takeover-Plan-%s.docx", 1, 3)
		other.add(otherNames, 1000, 9000)
		vacuum(t, e)

		want := []string{"Board/Takeover-Plan-1.docx", "Board/Takeover-Plan-2.docx", "Board/Takeover-Plan-3.docx"}
		if got := mine.search("takeover-PLAN", 100); !slices.Equal(got, want) {
			t.Errorf("found %q", got)
		}
		buffers, indexed := mine.cost("takeover-plan")
		if !indexed {
			t.Error("the search did not use its index")
		}
		read[world] = buffers
		if world > 0 {
			continue
		}
		if got := mine.search("plan-100", 100); len(got) != 0 {
			t.Errorf("another organisation's objects: %q", got)
		}
		for text, n := range map[string]int{"ta": 0, "": 0, "%%%": 0, "___": 0, "entry-": 100, "nothing like this": 0} {
			if got := mine.search(text, 100); len(got) != n {
				t.Errorf("%q found %d objects, want %d", text, len(got), n)
			}
		}
		// Outside a tenant transaction there is no tenant, and so nothing.
		if err := e.DB.Lookup(context.Background(), func(ctx context.Context, tx db.Tx) error {
			var n int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM datactl.search_objects('takeover', 100)").Scan(&n); err != nil {
				return err
			}
			if n != 0 {
				t.Errorf("%d objects without a tenant", n)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Reading the other organisation's matching entries would take a buffer for
	// every few of its 8,000 objects.
	if d := read[0] - read[1]; d > 3 || d < -3 {
		t.Errorf("the search read %d buffers beside matching names of another organisation and %d beside others", read[0], read[1])
	}
	mine := newShelf(t, dbtest.New(t), "errors")
	// An error of the function says nothing about data: the only input it can
	// refuse is its own.
	mine.tx(func(ctx context.Context, tx db.Tx) error {
		for _, text := range []string{`\`, `%`, `'); DROP TABLE objects; --`} {
			if _, err := tx.Exec(ctx, "SELECT datactl.search_objects($1, -5)", text); err != nil {
				return fmt.Errorf("%q: %w", text, err)
			}
		}
		return nil
	})
}

// vacuum writes the entries that still wait into the index and gathers
// statistics, as the database does by itself after many rows.
func vacuum(t *testing.T, e dbtest.Env) {
	t.Helper()
	owner, err := pgx.Connect(context.Background(), e.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(context.Background()) }()
	if _, err := owner.Exec(context.Background(), "VACUUM ANALYZE datactl.objects"); err != nil {
		t.Fatal(err)
	}
}

// The list of the console answers the same however the search finds its
// objects: by the index, or for a short text and a very common one by reading
// the list in its order.
func TestTheListFindsByAnyPartOfThePath(t *testing.T) {
	w := start(t)
	w.scan(t)
	for q, n := range map[string]int{"memo": 3, "MEMO-co": 1, "me": 3, "board/": 3, "notes/fish": 1, "no such path": 0, "%": 0} {
		if got := list[explorer.Object](t, w.admin, "/api/v1/objects?kind=file&q="+url.QueryEscape(q)); len(got) != n {
			t.Errorf("%q lists %d files, want %d", q, len(got), n)
		}
	}
}
