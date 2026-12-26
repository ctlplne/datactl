package inventory_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/inventory"
)

func grantOn(object, principal string) connector.AccessFact {
	return connector.AccessFact{Grant: &connector.Grant{Resource: object, Principal: principal, Actions: []string{"read"}, Native: "read"}}
}

func shut(object string) connector.AccessFact {
	return connector.AccessFact{Gap: &connector.Gap{Object: object, Reason: "refused"}}
}

func unlisted(group string) connector.AccessFact {
	return connector.AccessFact{Gap: &connector.Gap{Group: group, Reason: "refused"}}
}

// open lists what has not ended, and the gaps with the minute they began.
func (d *desk) open() []string {
	d.t.Helper()
	var out []string
	d.tx(func(ctx context.Context, tx db.Tx) error {
		out = nil
		rows, err := tx.Query(ctx, `SELECT 'grant ' || o.provider_id || ' ' || p.provider_id FROM grants g JOIN objects o ON o.id = g.object_id JOIN principals p ON p.id = g.principal_id WHERE g.ended_at IS NULL
			UNION ALL SELECT 'member ' || m.provider_id || ' ' || g.provider_id FROM memberships x JOIN principals m ON m.id = x.member_id JOIN principals g ON g.id = x.group_id WHERE x.ended_at IS NULL
			UNION ALL SELECT 'principal ' || provider_id FROM principals WHERE ended_at IS NULL
			UNION ALL SELECT 'gap ' || COALESCE(o.provider_id, p.provider_id) || ' ' || (extract(epoch FROM a.first_seen_at - $1)::int / 60)::text
				FROM access_gaps a LEFT JOIN objects o ON o.id = a.target_id LEFT JOIN principals p ON p.id = a.target_id WHERE a.ended_at IS NULL`, d.start)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	slices.Sort(out)
	return out
}

func (d *desk) read(at time.Time, facts ...connector.AccessFact) []string {
	d.t.Helper()
	if err := d.put(at, facts...); err != nil {
		d.t.Fatal(err)
	}
	if err := d.finish(at); err != nil {
		d.t.Fatal(err)
	}
	return d.open()
}

// TestAGapKeepsWhatIsUnderItAndNothingElse: a closed site keeps every grant on
// anything inside it, with the groups that those grants name and their members,
// and an unreadable group keeps its members. Everything else that a read did
// not report ends.
func TestAGapKeepsWhatIsUnderItAndNothingElse(t *testing.T) {
	d := newDesk(t)
	// shut > folder > file, and open > other. "crew" is nested in "staff".
	d.listed(0, map[string]string{"shut": "", "folder": "shut", "file": "folder", "open": "", "other": "open"})
	people := []connector.AccessFact{person("ann", "user"), person("bo", "user"), person("cy", "user"), person("dee", "user"),
		person("link", "group"), person("crew", "group"), person("staff", "group"), person("club", "group"), person("desk", "group")}
	first := append(slices.Clone(people),
		member("crew", "link", true), member("ann", "crew", true), // only the closed site uses these
		member("bo", "staff", true), member("cy", "club", true), member("dee", "desk", true),
		grantOn("file", "link"), grantOn("folder", "ann"), grantOn("open", "staff"), grantOn("other", "club"), grantOn("other", "bo"), grantOn("open", "desk"))
	d.read(d.at(1), first...)

	// The site "shut" refuses and the group "staff" cannot be listed. Bo's grant
	// on "other" and Cy's membership are gone at the source.
	got := d.read(d.at(2), person("ann", "user"), person("bo", "user"), person("cy", "user"), person("dee", "user"), person("staff", "group"), person("club", "group"),
		grantOn("open", "staff"), grantOn("other", "club"), shut("shut"), unlisted("staff"))
	want := []string{
		"gap shut 2", "gap staff 2",
		"grant file link", "grant folder ann", "grant open staff", "grant other club",
		"member ann crew", "member bo staff", "member crew link",
		"principal ann", "principal bo", "principal club", "principal crew", "principal cy", "principal dee", "principal link", "principal staff",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("with gaps:\n%q\nwant\n%q", got, want)
	}

	// The gaps keep the time they began.
	got = d.read(d.at(3), person("staff", "group"), grantOn("open", "staff"), shut("shut"), unlisted("staff"))
	if !slices.Contains(got, "gap shut 2") || !slices.Contains(got, "gap staff 2") || !slices.Contains(got, "member ann crew") {
		t.Fatalf("a second read with the same gaps: %q", got)
	}

	// Everything can be read again, and the site has nothing any more.
	got = d.read(d.at(4), person("staff", "group"), grantOn("open", "staff"))
	if want := []string{"grant open staff", "principal staff"}; !slices.Equal(got, want) {
		t.Fatalf("after the gaps: %q", got)
	}
}

// TestAGapOfSomethingUnknownIsCounted: a connector that names an object or a
// group that is not on record cannot protect anything with it.
func TestAGapOfSomethingUnknownIsCounted(t *testing.T) {
	d := newDesk(t)
	d.tx(func(ctx context.Context, tx db.Tx) error {
		n, err := inventory.UpsertAccess(ctx, tx, d.tenant, d.source, d.at(1), []connector.AccessFact{shut("nowhere"), unlisted("nobody"), {Gap: &connector.Gap{}}})
		if err == nil && n != 3 {
			t.Errorf("dangling %d", n)
		}
		return err
	})
}

// TestReadingSingleObjectsAndGaps: a fresh look at an object ends what it does
// not report, except under a gap that it reports itself, and closes the gap of
// an object with nothing inside.
func TestReadingSingleObjectsAndGaps(t *testing.T) {
	d := newDesk(t)
	d.listed(0, map[string]string{"box": "", "leaf": "box", "odd": "box"})
	d.read(d.at(1), person("ann", "user"), grantOn("box", "ann"), grantOn("leaf", "ann"), grantOn("odd", "ann"), shut("box"))
	look := func(minute int, ids []string, facts ...connector.AccessFact) []string {
		t.Helper()
		if err := d.put(d.at(minute), facts...); err != nil {
			t.Fatal(err)
		}
		refs := make([]connector.Ref, len(ids))
		for i, id := range ids {
			refs[i] = connector.Ref{ID: id}
		}
		d.tx(func(ctx context.Context, tx db.Tx) error {
			return inventory.FinishObjectAccess(ctx, tx, d.source, refs, d.at(minute))
		})
		return d.open()
	}
	got := look(2, []string{"leaf", "odd"}, shut("odd"))
	if slices.Contains(got, "grant leaf ann") || !slices.Contains(got, "grant odd ann") || !slices.Contains(got, "gap odd 2") || !slices.Contains(got, "gap box 1") {
		t.Fatalf("%q", got)
	}
	got = look(3, []string{"odd", "box"})
	// The leaf's gap is closed by reading it; the container's waits.
	if slices.Contains(got, "gap odd 2") || !slices.Contains(got, "gap box 1") || slices.Contains(got, "grant odd ann") || slices.Contains(got, "grant box ann") {
		t.Fatalf("%q", got)
	}
}

// TestAServiceThatIsOffIsAGapOnlyWhereSomethingWasSeen: a source that says a
// service is turned off has nothing there to read, unless datactl saw
// something there before. Then what it saw is kept and the gap counts.
func TestAServiceThatIsOffIsAGapOnlyWhereSomethingWasSeen(t *testing.T) {
	d := newDesk(t)
	// "used" holds a file. "never" holds nothing, and "shell" only containers.
	d.listed(0, map[string]string{"used": "", "file": "used", "never": "", "shell": "", "inner": "shell"})
	d.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE objects SET kind = 'cloud_service' WHERE provider_id IN ('used','never','shell','inner')")
		return err
	})
	d.listed(0, map[string]string{"file": "used"})
	off := func(object string) connector.AccessFact {
		return connector.AccessFact{Gap: &connector.Gap{Object: object, Reason: "turned off", Off: true}}
	}
	state := func() []string {
		var out []string
		d.tx(func(ctx context.Context, tx db.Tx) error {
			out = nil
			rows, err := tx.Query(ctx, `SELECT o.provider_id || ' ' || a.off::text FROM access_gaps a JOIN objects o ON o.id = a.target_id WHERE a.ended_at IS NULL`)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var s string
				if err := rows.Scan(&s); err != nil {
					return err
				}
				out = append(out, s)
			}
			return rows.Err()
		})
		slices.Sort(out)
		return out
	}
	for minute := 1; minute <= 2; minute++ {
		d.read(d.at(minute), person("ann", "user"), off("used"), off("never"), off("shell"))
		var counted int64
		d.tx(func(ctx context.Context, tx db.Tx) (err error) {
			counted, err = inventory.SettleOffGaps(ctx, tx, d.source, []string{"cloud_service"})
			return err
		})
		if want := []string{"never true", "shell true", "used false"}; !slices.Equal(state(), want) || counted != 1 {
			t.Fatalf("read %d: %q, %d counted", minute, state(), counted)
		}
	}
}
