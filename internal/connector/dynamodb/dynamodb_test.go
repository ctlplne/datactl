package dynamodb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

// card is put together at run time so that no scanner takes it for a real one.
var card = "45391488" + "03436467"

func s_(v string) m { return m{"S": v} }

// shop has a table with something of every kind and two plain ones.
func shop(t testing.TB) *fakeAWS {
	f := newFake(t)
	var items []m
	for i := range 40 {
		items = append(items, m{"id": s_(fmt.Sprintf("c%02d", i)), "email": s_("ada@example.org")})
	}
	items[0] = m{"id": s_("c00"), "email": s_("ada@example.org"),
		"address": m{"M": m{"city": s_("Lyon")}},
		"phones":  m{"L": []any{s_("p1"), s_("p2")}},
		"tags":    m{"SS": []string{"a", "b"}},
		"photo":   m{"B": "aGVsbG8="},
		"note":    s_("card number " + card),
	}
	f.tables["customers"] = &fakeTable{name: "customers", keys: []string{"id"}, items: items, rcu: 100, size: 1000, stream: true, pitr: true, ttl: "expires",
		backups: []string{"before-move"}, exports: []string{"01"},
		extra: m{"GlobalSecondaryIndexes": []m{{"IndexName": "by_email"}}, "Replicas": []m{{"RegionName": "eu-central-1"}}}}
	f.tables["orders"] = &fakeTable{name: "orders", keys: []string{"id", "at"}, items: []m{{"id": s_("o1"), "at": s_("2026")}},
		extra: m{"LocalSecondaryIndexes": []m{{"IndexName": "by_day"}}}}
	f.tables["sessions"] = &fakeTable{name: "sessions", keys: []string{"id"}}
	f.start()
	return f
}

func open(t testing.TB, f *fakeAWS, extra map[string]string) *session {
	t.Helper()
	s, err := New().Open(context.Background(), f.config(extra))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s.(*session)
}

func discover(t testing.TB, s *session) map[string]connector.Object {
	t.Helper()
	out := map[string]connector.Object{}
	if err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
		out[o.Ref.Path] = o
		return nil
	}, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTablesAreListedWithTheirCopiesAndColumns(t *testing.T) {
	f := shop(t)
	objs := discover(t, open(t, f, nil))
	var paths []string
	for p := range objs {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	want := []string{acct, acct + "/" + region, region + "/customers", region + "/customers/backup/before-move", region + "/customers/export/01", region + "/orders", region + "/sessions"}
	if !slices.Equal(paths, want) {
		t.Fatalf("%q", paths)
	}
	c := objs[region+"/customers"]
	var cols []string
	for _, x := range c.Columns {
		cols = append(cols, x.Name+":"+x.Type)
	}
	if got := strings.Join(cols, "|"); got != "id:string|address.city:string|email:string|note:string|phones[]:string|photo:binary|tags:string set|_other:json" {
		t.Errorf("columns %q", got)
	}
	a := c.Attributes
	if c.Ref.ID != tableARN("customers") || c.Rows != 40 || a["ttl_attribute"] != "expires" || a["replicas"] != "eu-central-1" || a["indexes"] != "by_email" ||
		a["stream"] != "NEW_AND_OLD_IMAGES" || c.Protection["point_in_time_recovery"] != "enabled" || a["billing"] != "provisioned" || a["store_type"] != "dynamodb_table" {
		t.Errorf("%+v %v %v", c, a, c.Protection)
	}
	o := objs[region+"/orders"]
	if o.Attributes["billing"] != "on_demand" || o.Attributes["item_collections"] == "" || o.Columns[1].Comment != "sort key" {
		t.Errorf("%+v", o)
	}
	e := objs[region+"/customers/export/01"].Attributes
	if e["bucket"] != "shop-exports" || e["bucket_of_account"] != "999999999999" {
		t.Errorf("export %v", e)
	}
}

func TestARefusalIsNeverAnEmptyAnswerAndNeverQuotesAWS(t *testing.T) {
	f := shop(t)
	f.deny["DescribeTable"] = true
	s := open(t, f, nil)
	o := discover(t, s)[region+"/customers"]
	if o.State != connector.StateDenied || strings.Contains(o.StateNote, "canary") {
		t.Errorf("%+v", o)
	}
	f.deny = map[string]bool{"ListTables": true}
	objs := discover(t, s)
	if n := objs[acct+"/"+region]; n.State != connector.StateDenied {
		t.Errorf("region %+v", n)
	}
	got := readFacts(t, s)
	if got.gaps[regionNode(acct, region)] == "" {
		t.Errorf("no gap for the region: %v", got.gaps)
	}
	if _, err := s.ReadDelta(context.Background(), connector.Scope{}, "", nil); !errors.Is(err, connector.ErrDenied) {
		t.Errorf("a feed over a region that cannot be listed: %v", err)
	}
}

func TestAWrongKeyIsRefused(t *testing.T) {
	f := shop(t)
	cfg := f.config(nil)
	cfg.Secrets = func(context.Context, string) (string, error) { return "wrong", nil }
	if _, err := New().Open(context.Background(), cfg); !errors.Is(err, connector.ErrDenied) {
		t.Errorf("%v", err)
	}
}

func read(t testing.TB, s *session, o connector.Object, plan connector.ReadPlan) ([]string, connector.ReadStats) {
	t.Helper()
	for _, c := range o.Columns {
		plan.Columns = append(plan.Columns, c.Name)
	}
	var rows []string
	stats, err := s.ReadTable(context.Background(), o.Ref, plan, func(r connector.Row) error {
		var v []string
		for _, x := range r.Values {
			if x == nil {
				v = append(v, "-")
			} else {
				v = append(v, *x)
			}
		}
		rows = append(rows, strings.Join(v, ";"))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return rows, stats
}

func TestItemsAreReadInBoundsAndWithinTheShareOfCapacity(t *testing.T) {
	f := shop(t)
	// The segments of a full scan ask to pause concurrently. ReadTable joins
	// them all before the assertion below.
	var mu sync.Mutex
	var waited time.Duration
	old := pause
	pause = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		waited = max(waited, d)
		mu.Unlock()
		return ctx.Err()
	}
	t.Cleanup(func() { pause = old })
	s := open(t, f, nil)
	o := discover(t, s)[region+"/customers"]
	// A table that is larger than one part.
	f.tables["customers"].size = 5 << 20

	full, stats := read(t, s, o, connector.ReadPlan{Mode: "full"})
	slices.Sort(full)
	want := `c00;Lyon;ada@example.org;card number ` + card + `;["p1","p2"];-;["a","b"];-`
	if len(full) != 40 || full[0] != want || !stats.Complete || stats.Note != "about 20 read capacity units" {
		t.Errorf("%d %q %+v", len(full), full[0], stats)
	}
	// 100 provisioned units, a share of 10 percent, 20 units read and the units
	// of the sample: the next page has to wait for about two seconds or more.
	if waited < time.Second || waited > 30*time.Second {
		t.Errorf("waited %v", waited)
	}
	one, stats := read(t, s, o, connector.ReadPlan{Mode: "sample", MaxRows: 5, Seed: 3})
	two, _ := read(t, s, o, connector.ReadPlan{Mode: "sample", MaxRows: 5, Seed: 3})
	differs := false
	for seed := range int64(8) {
		other, _ := read(t, s, o, connector.ReadPlan{Mode: "sample", MaxRows: 5, Seed: seed})
		differs = differs || !slices.Equal(one, other)
	}
	if len(one) != 5 || !slices.Equal(one, two) || !differs || stats.Complete {
		t.Errorf("%q\n%q %v %+v", one, two, differs, stats)
	}
	for _, c := range f.scans {
		if c["ReturnConsumedCapacity"] != "TOTAL" && c["Limit"] != 1.0 {
			t.Errorf("a scan that does not ask what it used: %v", c)
		}
	}
	// What the sample did not show is read into one column.
	f.tables["customers"].items[1]["surprise"] = s_("later")
	rows, _ := read(t, s, o, connector.ReadPlan{Mode: "full"})
	if !slices.ContainsFunc(rows, func(r string) bool { return strings.HasSuffix(r, `{"surprise":"later"}`) }) {
		t.Error("an attribute that the sample did not show is lost")
	}
}

func TestTheStreamTellsWhichTablesChanged(t *testing.T) {
	ctx := context.Background()
	f := shop(t)
	f.tables["customers"].records = []time.Time{time.Now().Add(-3 * time.Hour)}
	s := open(t, f, nil)
	var got []string
	delta := func(cursor string) string {
		t.Helper()
		got = nil
		next, err := s.ReadDelta(ctx, connector.Scope{}, cursor, func(c connector.Change) error {
			got = append(got, c.Kind+" "+c.Object.Ref.ID[strings.LastIndexByte(c.Object.Ref.ID, '/')+1:])
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	at := delta("")
	if len(got) != 0 {
		t.Fatalf("the first position reports %q", got)
	}
	at = delta(at)
	if len(got) != 0 {
		t.Fatalf("an old record is a change: %q", got)
	}
	f.tables["customers"].records = append(f.tables["customers"].records, time.Now().Add(time.Second))
	f.tables["new"] = &fakeTable{name: "new", keys: []string{"id"}}
	delete(f.tables, "orders")
	delta(at)
	if !slices.Equal(got, []string{"upsert customers", "upsert new", "delete orders"}) {
		t.Errorf("%q", got)
	}
	if strings.Contains(strings.Join(s.Notes(), " "), "canary") {
		t.Error("a record was kept")
	}
	old, err := json.Marshal(feed{At: time.Now().Add(-25 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadDelta(ctx, connector.Scope{}, string(old), nil); !errors.Is(err, connector.ErrCursorExpired) {
		t.Errorf("an old cursor: %v", err)
	}
}
