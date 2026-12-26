package redshift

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

var grantReader = map[string]string{"grant_reader": "true", "grant_reader_user": "datactl_grants"}

func TestDiscoverPagesResumesAndSaysWhatIsUnknown(t *testing.T) {
	f := newFake(t)
	estate(f)
	f.pageSize, f.slow, f.throttle = 2, 1, 2
	objs, cursors := discover(t, f.session(nil), "")
	for _, want := range []string{"database dev", "schema dev/public", "schema dev/hr", "schema dev/lake", "table dev/public/orders", "table " + objectPath("dev", "public", odd),
		"view dev/public/report", "view dev/public/late", "table dev/hr/people", "external_table dev/lake/events", "share dev/datashares/partner", "share dev/datashares"} {
		if _, ok := objs[want]; !ok {
			t.Errorf("lacks %s", want)
		}
	}
	if _, ok := objs["schema dev/pg_catalog"]; ok {
		t.Error("a system schema is listed")
	}
	o := objs["table dev/public/orders"]
	if o.Ref.ID != "redshift://analytics/table/dev/500" || o.Rows != 2 || o.Size != 6<<20 || o.Protection["row_level_security"] != "unknown" || !strings.HasPrefix(o.Protection["masking"], "unknown") {
		t.Errorf("orders: %+v", o)
	}
	for _, c := range o.Columns {
		if c.Masked != "" {
			t.Errorf("a policy that cannot be read names a column: %+v", c)
		}
	}
	if p := objs["table dev/hr/people"]; p.Protection["row_level_security"] != "enabled" {
		t.Errorf("what SVV_RLS_RELATION shows is true: %+v", p.Protection)
	}
	if l := objs["view dev/public/late"]; l.Attributes["late_binding"] != "true" || len(l.Columns) != 1 {
		t.Errorf("late-binding view: %+v", l)
	}
	if e := objs["external_table dev/lake/events"]; e.State != connector.StateUnsupported {
		t.Errorf("external: %+v", e)
	}
	// A view that answers a user without sys:secadmin with no rows and no
	// error does not make the policies known.
	f.quiet = true
	objs2, _ := discover(t, f.session(nil), "")
	if o := objs2["table dev/public/orders"]; o.Protection["row_level_security"] != "unknown" {
		t.Errorf("an empty answer was taken for no policy: %+v", o.Protection)
	}
	f.quiet = false
	// With the second user, the policies are known.
	objs, _ = discover(t, f.session(grantReader), "")
	o = objs["table dev/public/orders"]
	if o.Protection["row_level_security"] != "" || o.Protection["masking"] != "" {
		t.Errorf("orders with policies read: %+v", o.Protection)
	}
	masked := map[string]string{}
	for _, c := range o.Columns {
		masked[c.Name] = c.Masked
	}
	if masked["email"] != "hide_mail" || masked["id"] != "" || objs["table dev/hr/people"].Protection["row_access_policy"] != "own_region" {
		t.Errorf("%v", masked)
	}
	if len(cursors) != 3 {
		t.Fatalf("checkpoints %q", cursors)
	}
	again, _ := discover(t, f.session(nil), cursors[0])
	if _, ok := again["table dev/public/orders"]; !ok {
		t.Error("a later schema is missing after a resume")
	}
	if _, ok := again["table dev/hr/people"]; ok {
		t.Error("a schema that was delivered is read again")
	}
	f.denied["svv_all_tables"] = true
	objs, _ = discover(t, f.session(nil), "")
	if objs["schema dev/public"].State != connector.StateDenied {
		t.Errorf("a schema that is denied: %+v", objs["schema dev/public"])
	}
}

func read(t *testing.T, s *session, o connector.Object) (connector.ReadStats, [][]*string, error) {
	t.Helper()
	plan := connector.ReadPlan{Mode: "sample", MaxRows: 10}
	for _, c := range o.Columns {
		plan.Columns = append(plan.Columns, c.Name)
	}
	var rows [][]*string
	st, err := s.ReadTable(context.Background(), o.Ref, plan, func(r connector.Row) error { rows = append(rows, r.Values); return nil })
	return st, rows, err
}

func TestSamplesAreBoundedAndMaskedColumnsAreNotSelected(t *testing.T) {
	f := newFake(t)
	estate(f)
	s := f.session(grantReader)
	objs, _ := discover(t, s, "")
	st, rows, err := read(t, s, objs["table dev/public/orders"])
	if err != nil || len(rows) != 2 || rows[0][1] != nil || rows[0][0] == nil || st.Complete || !strings.Contains(st.Note, "email") {
		t.Fatalf("%+v %v %v", st, rows, err)
	}
	sql := f.statements()
	if want := `SELECT "id", "note" FROM "public"."orders" LIMIT 10`; sql[len(sql)-1] != want || f.asUser[len(f.asUser)-1] != "datactl_scan" {
		t.Errorf("%s as %s", sql[len(sql)-1], f.asUser[len(f.asUser)-1])
	}
	if st, _, err = read(t, s, objs["table "+objectPath("dev", "public", odd)]); err != nil || !st.Complete {
		t.Errorf("odd: %+v %v", st, err)
	}
	f.data[qualified("hr", "people")] = [][]*string{}
	if st, _, err = read(t, s, objs["table dev/hr/people"]); err != nil || st.Complete {
		t.Errorf("row-level security: nothing seen is not empty: %+v %v", st, err)
	}
	if st, _, err = read(t, s, objs["view dev/public/report"]); err != nil || st.Complete {
		t.Errorf("a view is never complete: %+v %v", st, err)
	}
	// Without the policies, nothing is complete.
	plain := f.session(nil)
	if st, _, err = read(t, plain, objs["table "+objectPath("dev", "public", odd)]); err != nil || st.Complete || !strings.Contains(st.Note, "unknown") {
		t.Errorf("unknown policies: %+v %v", st, err)
	}
	f.denied[`FROM "public"."orders"`] = true
	_, _, err = read(t, s, objs["table dev/public/orders"])
	if !errors.Is(err, connector.ErrDenied) || strings.Contains(err.Error(), "secret-name") {
		t.Errorf("denied: %v", err)
	}
}

func TestErrorsNameNoMessageAndAStatementThatRunsOnIsCancelled(t *testing.T) {
	f := newFake(t)
	estate(f)
	cfg := f.config(nil)
	cfg.Secrets = func(context.Context, string) (string, error) { return "another-" + "secret", nil }
	s, err := New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Check(context.Background())
	if !errors.Is(err, ErrCredential) || strings.Contains(err.Error(), "secret-name") || strings.Contains(err.Error(), "another-") {
		t.Fatalf("%v", err)
	}
	f.slow = 1 << 30
	ctx, stop := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer stop()
	err = each(ctx, f.session(nil).scan, qSelf, nil, func(record) {})
	if !errors.Is(err, context.DeadlineExceeded) || f.cancelled != 1 {
		t.Fatalf("%v, %d cancelled", err, f.cancelled)
	}
}

func TestCheckNamesWhatIsNotVisibleWithTheStatementThatOpensIt(t *testing.T) {
	f := newFake(t)
	estate(f)
	rep, err := f.session(grantReader).Check(context.Background())
	if err != nil || !rep.Reachable || rep.Identity != "datactl_scan" || len(rep.Missing) != 0 || !strings.Contains(rep.ReadProof, `"hr"."people"`) || rep.Product == "" {
		t.Fatalf("%+v %v", rep, err)
	}
	if len(rep.Excess) != 1 || !strings.Contains(rep.Excess[0], "sys:secadmin: it can create and drop users") {
		t.Errorf("the powers of the second user: %q", rep.Excess)
	}
	f.users["datactl_scan"] = &user{}
	f.denied["sys_query_detail"] = true
	f.view(qRelationPriv, rec{"namespace_name": "public", "relation_name": "orders", "privilege_type": "INSERT", "identity_name": "datactl_scan", "identity_type": "user"})
	rep, err = f.session(nil).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rep.Missing, "\n")
	for _, w := range []string{`GRANT ACCESS SYSTEM TABLE TO ROLE`, `ALTER USER "datactl_scan" SYSLOG ACCESS UNRESTRICTED`, "row-level security and masking are unknown", "activity: cannot read sys_query_detail"} {
		if !strings.Contains(all, w) {
			t.Errorf("missing lacks %q: %s", w, all)
		}
	}
	if !slices.Contains(rep.Excess, "INSERT on public.orders") {
		t.Errorf("excess %q", rep.Excess)
	}
}

func TestSettingsAreValidatedEndpointsExactAndScansOnlyRead(t *testing.T) {
	base := map[string]string{"database": "dev", "region": "eu-central-1", "cluster_identifier": "c", "credential_mode": ModeStatic}
	for name, set := range map[string]map[string]string{
		"other host":       {"endpoint": "https://evil.example"},
		"look alike":       {"endpoint": "https://amazonaws.com.evil.example"},
		"two targets":      {"workgroup": "wg"},
		"same user":        {"user": "a", "change_user": "A"},
		"same as reader":   {"grant_reader": "true", "grant_reader_user": "g", "change_user": "g"},
		"reader not named": {"grant_reader": "true"},
		"wire no host":     {"transport": TransportWire},
		"no database":      {"database": ""},
	} {
		full := map[string]string{}
		for k, v := range base {
			full[k] = v
		}
		for k, v := range set {
			full[k] = v
		}
		if _, err := New().Endpoints(connector.Config{Settings: full}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	rules, err := New().Endpoints(connector.Config{Settings: base})
	if err != nil || len(rules) != 1 || rules[0].Host != "redshift-data.eu-central-1.amazonaws.com" || rules[0].Port != 443 {
		t.Errorf("%v %v", rules, err)
	}
	f := newFake(t)
	estate(f)
	s := f.session(grantReader)
	var seen []netx.Attempt
	s.cfg.Net.Observe(func(a netx.Attempt) { seen = append(seen, a) })
	objs, _ := discover(t, s, "")
	_, _, _ = read(t, s, objs["table dev/public/orders"])
	if _, err := s.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if f.asked == 0 {
		t.Error("the views were never compared with the warehouse")
	}
	for _, sql := range f.statements() {
		if !strings.HasPrefix(sql, "SELECT ") {
			t.Errorf("a scan sent %s", sql)
		}
	}
	for _, a := range seen {
		if "http://"+a.Address != f.srv.URL {
			t.Errorf("a connection to %s", a.Address)
		}
	}
}

func TestActivityIsRefusedWhenOnlyOwnQueriesShow(t *testing.T) {
	f := newFake(t)
	estate(f)
	at := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Microsecond)
	f.view(qActivity, rec{"query_id": "7", "username": "ana", "table_name": "dev.public.orders", "started": at.Format(stamp)})
	f.view(qActivity, rec{"query_id": "7", "username": "ana", "table_name": "other.public.orders", "started": at.Format(stamp)})
	var got []connector.Activity
	s := f.session(nil)
	if _, err := s.ReadActivity(context.Background(), at.Add(-time.Hour), func(a connector.Activity) error { got = append(got, a); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Resource != "redshift://analytics/table/dev/500" || got[0].Principal != "redshift://analytics/user/ana" || !got[0].At.Equal(at) {
		t.Fatalf("%+v", got)
	}
	f.users["datactl_scan"].syslog = false
	_, err := f.session(nil).ReadActivity(context.Background(), at, nil)
	if err == nil || !strings.Contains(err.Error(), "SYSLOG ACCESS UNRESTRICTED") {
		t.Errorf("%v", err)
	}
}
