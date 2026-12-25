package bigquery

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

func discover(t *testing.T, s *session, cursor string) (map[string]connector.Object, []string) {
	t.Helper()
	out := map[string]connector.Object{}
	var cursors []string
	if err := s.Discover(context.Background(), connector.Scope{}, cursor, func(o connector.Object) error { out[o.Kind+" "+o.Ref.Path] = o; return nil },
		func(c string) error { cursors = append(cursors, c); return nil }); err != nil {
		t.Fatal(err)
	}
	return out, cursors
}

func column(o connector.Object, name string) connector.Column {
	for _, c := range o.Columns {
		if c.Name == name {
			return c
		}
	}
	return connector.Column{}
}

func TestDiscoverPagesResumesAndKeepsStates(t *testing.T) {
	f := newFake(t)
	estate(f)
	f.pageSize, f.throttle = 2, 2
	set := map[string]string{"listing_location": "eu"}
	objs, cursors := discover(t, f.session(set), "")
	var got []string
	for k := range objs {
		got = append(got, k)
	}
	slices.Sort(got)
	want := []string{"dataset reports", "dataset sales", "external_table sales/lake", "project proj-one-12345", "share listings/partner sales", "snapshot sales/snap",
		"table " + objectPath("sales", odd), "table sales/filtered", "table sales/orders", "view reports/v_sales"}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	o := objs["table sales/orders"]
	if o.Rows != 3 || o.Ref.ID != "bigquery://proj-one-12345/sales/orders" || column(o, "ssn").Masked == "" || column(o, "note").Masked != "" {
		t.Errorf("orders: %+v", o)
	}
	if l := objs["external_table sales/lake"]; l.State != connector.StateUnsupported || l.Attributes["biglake"] != "true" || l.Attributes["source_uri"] != "gs://b/p" {
		t.Errorf("external: %+v", l)
	}
	if s := objs["snapshot sales/snap"]; s.Attributes["snapshot_of"] != "sales.orders" {
		t.Errorf("snapshot: %+v", s.Attributes)
	}
	if len(cursors) < 3 {
		t.Fatalf("checkpoints %d", len(cursors))
	}
	// Stopping at any checkpoint and going on from there misses nothing.
	for _, stop := range cursors {
		all := map[string]bool{}
		done := errors.New("stop")
		err := f.session(set).Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error { all[o.Kind+" "+o.Ref.Path] = true; return nil },
			func(c string) error {
				if c == stop {
					return done
				}
				return nil
			})
		if !errors.Is(err, done) {
			t.Fatal(err)
		}
		rest, _ := discover(t, f.session(set), stop)
		for k := range rest {
			all[k] = true
		}
		if len(all) != len(objs) {
			t.Errorf("stopped at %s: %d of %d objects", stop, len(all), len(objs))
		}
	}
	f.denied["/datasets/sales/tables"], f.denied["/datasets/reports"] = true, true
	f.denied["/dataExchanges"] = true
	objs, _ = discover(t, f.session(set), "")
	for _, k := range []string{"dataset sales", "dataset reports", "share listings"} {
		if objs[k].State != connector.StateDenied {
			t.Errorf("%s: %+v", k, objs[k])
		}
	}
}

func read(t *testing.T, s *session, o connector.Object, plan connector.ReadPlan) (connector.ReadStats, [][]*string, error) {
	t.Helper()
	for _, c := range o.Columns {
		plan.Columns = append(plan.Columns, c.Name)
	}
	var rows [][]*string
	st, err := s.ReadTable(context.Background(), o.Ref, plan, func(r connector.Row) error { rows = append(rows, r.Values); return nil })
	return st, rows, err
}

func TestRowsAreListedWithoutAQueryAndTaggedColumnsAreNotAskedFor(t *testing.T) {
	f := newFake(t)
	estate(f)
	s := f.session(nil)
	objs, _ := discover(t, s, "")
	before := len(f.seen())
	st, rows, err := read(t, s, objs["table sales/orders"], connector.ReadPlan{Mode: "sample", MaxRows: 10})
	if err != nil || len(rows) != 3 || st.Complete || st.Method != "tabledata.list" {
		t.Fatalf("%+v %d %v", st, len(rows), err)
	}
	if rows[0][5] != nil || *rows[0][3] != `{"email":"value-mail","phones":["value-phone"]}` || *rows[0][4] != `{"k":"value-json"}` || *rows[0][2] != "2020-09-13T12:26:40Z" {
		t.Errorf("values: %v %v %v", *rows[0][3], *rows[0][4], *rows[0][2])
	}
	for _, r := range f.seen()[before:] {
		if strings.Contains(r, "ssn") || strings.Contains(r, "/queries") {
			t.Errorf("sent %s", r)
		}
	}
	// A row access policy: nothing returned is not an empty table.
	st, rows, err = read(t, s, objs["table sales/filtered"], connector.ReadPlan{Mode: "sample"})
	if err != nil || len(rows) != 0 || st.Complete || !strings.Contains(st.Note, "row access policy") {
		t.Errorf("filtered: %+v %v", st, err)
	}
	// Completely read, and with policies that cannot be listed it is not.
	o := objs["table "+objectPath("sales", odd)]
	if st, _, err = read(t, s, o, connector.ReadPlan{Mode: "sample"}); err != nil || !st.Complete {
		t.Errorf("odd: %+v %v", st, err)
	}
	f.denied["/rowAccessPolicies"] = true
	if st, _, err = read(t, s, o, connector.ReadPlan{Mode: "sample"}); err != nil || st.Complete {
		t.Errorf("unknown policies: %+v %v", st, err)
	}
	f.denied["/data"] = true
	if _, _, err = read(t, s, o, connector.ReadPlan{Mode: "sample"}); !errors.Is(err, connector.ErrDenied) || strings.Contains(err.Error(), "secret-name") {
		t.Errorf("denied: %v", err)
	}
}

func TestViewsAreQueriedOnlyOnRequestAndWithinTheByteCap(t *testing.T) {
	f := newFake(t)
	estate(f)
	f.addTable("sales", "EXPENSIVE", "VIEW", 0, fld("x", "STRING"))
	s := f.session(map[string]string{"query_views": "true", "max_bytes_billed": "20000000"})
	objs, _ := discover(t, s, "")
	o := objs["view reports/v_sales"]
	st, rows, err := read(t, s, o, connector.ReadPlan{Mode: "sample", MaxRows: 5})
	if err != nil || len(rows) != 1 || st.Complete {
		t.Fatalf("%+v %v", st, err)
	}
	last := f.bodies[len(f.bodies)-1]
	if last["query"] != "SELECT `note` FROM `proj-one-12345`.`reports`.`v_sales` LIMIT 5" || last["maximumBytesBilled"] != "20000000" {
		t.Errorf("%v", last)
	}
	if _, _, err := read(t, s, objs["view sales/EXPENSIVE"], connector.ReadPlan{Mode: "sample"}); !errors.Is(err, ErrBytesBilled) {
		t.Errorf("%v", err)
	}
	off := f.session(nil)
	if _, _, err := read(t, off, o, connector.ReadPlan{Mode: "sample"}); !errors.Is(err, errUnsupported) {
		t.Errorf("without query_views: %v", err)
	}
	if quote("a`b\\") != "`a\\`b\\\\`" {
		t.Errorf("%s", quote("a`b\\"))
	}
}

func TestActivityAndCheck(t *testing.T) {
	f := newFake(t)
	estate(f)
	hour := time.Now().UTC().Add(-10 * time.Hour).Truncate(time.Hour)
	f.history = [][]string{{itoa(hour.UnixMilli()), "job_a", "ana@example.com", "proj-one-12345", "sales", "orders"}}
	s := f.session(map[string]string{"activity_region": "region-eu"})
	var got []connector.Activity
	if _, err := s.ReadActivity(context.Background(), hour.Add(-time.Hour), func(a connector.Activity) error { got = append(got, a); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Resource != "bigquery://proj-one-12345/sales/orders" || got[0].Principal != "bigquery://member/user:ana@example.com" || !got[0].At.Equal(hour) || got[0].Attributes["event_id"] != "job_a/sales.orders" {
		t.Errorf("%+v", got)
	}
	rep, err := s.Check(context.Background())
	if err != nil || !rep.Reachable || rep.Identity != "service account "+scanEmail || len(rep.Missing) != 0 || len(rep.Excess) != 0 || !strings.Contains(rep.ReadProof, "tabledata.list") {
		t.Fatalf("%+v %v", rep, err)
	}
	f.policies["excess"] = obj{}
	f.denied["/data"], f.denied["proj-one-12345:getIamPolicy"], f.denied["/roles/bigquery.dataViewer"] = true, true, true
	rep, err = f.session(nil).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rep.Missing, "\n")
	for _, w := range []string{"sample: ", "permissions: cannot read the IAM policy of the project", "permissions: cannot read what roles allow"} {
		if !strings.Contains(all, w) {
			t.Errorf("missing lacks %q: %s", w, all)
		}
	}
	if !slices.Contains(rep.Excess, "bigquery.tables.create on project proj-one-12345") {
		t.Errorf("excess %q", rep.Excess)
	}
}

func TestAScanAsksForTheReadOnlyScopeAndTheChangerForTheBroadOne(t *testing.T) {
	f := newFake(t)
	estate(f)
	s := f.session(map[string]string{"change_user": changeEmail})
	objs, _ := discover(t, s, "")
	_, _, _ = read(t, s, objs["table sales/orders"], connector.ReadPlan{Mode: "sample"})
	const base = "https://www.googleapis.com/auth/"
	if got := f.scopes[scanEmail]; !slices.Equal(got, []string{base + "cloud-platform.read-only"}) {
		t.Errorf("discovery and sampling asked for %q", got)
	}
	_ = s.ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil })
	if got := f.scopes[scanEmail]; !slices.Equal(got, []string{base + "cloud-platform.read-only", base + "iam"}) {
		t.Errorf("reading permissions asked for %q", got)
	}
	c := f.changer()
	if _, err := c.Inspect(context.Background(), changeRef{Op: opBinding, Level: levelProject, Role: "roles/viewer", Member: "user:vic@example.com"}.String()); err != nil {
		t.Fatal(err)
	}
	if got := f.scopes[changeEmail]; !slices.Equal(got, []string{base + "cloud-platform"}) {
		t.Errorf("the changer asked for %q", got)
	}
}

func TestOnlyGoogleHostsAndOnlyReads(t *testing.T) {
	for name, set := range map[string]map[string]string{
		"other api":     {"api_endpoint": "https://evil.example"},
		"look alike":    {"resource_manager_endpoint": "https://googleapis.com.evil.example"},
		"plain http":    {"api_endpoint": "http://bigquery.googleapis.com"},
		"other token":   {"token_endpoint": "https://evil.example/token"},
		"no project":    {"project": "x"},
		"same account":  {"change_user": "a@p.iam.gserviceaccount.com", "service_account_email": "a@p.iam.gserviceaccount.com"},
		"no byte cap":   {"max_bytes_billed": "0"},
		"region inject": {"activity_region": "region-eu`.x"},
		"default chain": {"credential_mode": ""},
	} {
		full := map[string]string{"project": "proj-one-12345", "credential_mode": ModeServiceAccountKey}
		for k, v := range set {
			full[k] = v
		}
		if _, err := New().Endpoints(connector.Config{Settings: full}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	rules, err := New().Endpoints(connector.Config{Settings: map[string]string{"project": "proj-one-12345", "credential_mode": ModeServiceAccountKey}})
	var hosts []string
	for _, r := range rules {
		hosts = append(hosts, r.Host)
	}
	if want := []string{"bigquery.googleapis.com", "cloudresourcemanager.googleapis.com", "iam.googleapis.com", "oauth2.googleapis.com"}; err != nil || !slices.Equal(hosts, want) {
		t.Errorf("%v %v", hosts, err)
	}
	f := newFake(t)
	estate(f)
	s := f.session(map[string]string{"listing_location": "eu"})
	var seen []netx.Attempt
	s.cfg.Net.Observe(func(a netx.Attempt) { seen = append(seen, a) })
	objs, _ := discover(t, s, "")
	_, _, _ = read(t, s, objs["table sales/orders"], connector.ReadPlan{Mode: "sample"})
	_ = s.ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil })
	for _, r := range f.seen() {
		if method, _, _ := strings.Cut(r, " "); method != "GET" && !strings.Contains(r, ":getIamPolicy ") {
			t.Errorf("a scan sent %s", r)
		}
	}
	for _, a := range seen {
		if "http://"+a.Address != f.srv.URL {
			t.Errorf("a connection to %s", a.Address)
		}
	}
}
