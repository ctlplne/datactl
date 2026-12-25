package activity_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/activity"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

func (w *world) alerts() []string {
	w.t.Helper()
	list, _, err := w.svc.Alerts(context.Background(), w.who(w.tenant, "security_analyst"), ids.Nil, ids.Nil, "", "", 500)
	if err != nil {
		w.t.Fatal(err)
	}
	var out []string
	for _, a := range list {
		name := a.Actor
		w.in(w.tenant, func(ctx context.Context, tx db.Tx) error {
			err := tx.QueryRow(ctx, "SELECT name FROM principals WHERE id::text = $1", a.Actor).Scan(&name)
			if db.IsNoRows(err) {
				return nil
			}
			return err
		})
		out = append(out, strings.TrimPrefix(a.Rule, "activity.")+" "+name)
	}
	slices.Sort(out)
	return out
}

func TestUnusualUseIsNoticedAndOrdinaryUseIsNot(t *testing.T) {
	w := newWorld(t)
	s := w.shop(w.tenant)
	carol := w.account(w.tenant, s.source, "user", "pg:1:role:13", "carol")
	w.account(w.tenant, s.source, "user", "pg:1:role:14", "dave")
	w.object(w.tenant, s.source, "pg:1:5:r4", "app", "hr/payroll", "restricted")
	g := &pg{}
	var history strings.Builder
	read := func(at time.Time, user, object string, rows int, client string) string {
		return g.csv(stmt{at: at, user: user, class: "READ", command: "SELECT", object: object, text: "<not logged>", rows: rows, client: client})
	}
	day := func(back int) time.Time { return start.AddDate(0, 0, -back).Add(-time.Hour) }
	// Ten ordinary days of alice and etl, two of bob. bob used the salaries a
	// long time ago.
	history.WriteString(read(day(100), "bob", "hr.salaries", 3, ""))
	for d := 10; d >= 1; d-- {
		history.WriteString(read(day(d), "alice", "public.customers", 5, ""))
		history.WriteString(read(day(d), "etl", "public.customers", 100, ""))
		if d <= 2 {
			history.WriteString(read(day(d), "bob", "public.customers", 5, ""))
			history.WriteString(read(day(d), "dave", "public.customers", 5, ""))
		}
	}
	w.write("pg/log.csv", history.String())
	feed := w.folderFeed(s.source, activity.FeedPostgresCSV, "pg")
	w.collect(feed)
	w.work()
	if got := w.alerts(); len(got) != 0 {
		t.Fatalf("ordinary days raised %v", got)
	}
	base, err := w.svc.Baseline(context.Background(), w.who(w.tenant, "security_analyst"), s.alice)
	if err != nil || !base.Enough || base.DaysOfHistory != 10 || base.UsualRows != 5 {
		t.Fatalf("baseline of alice: %+v %v", base, err)
	}
	if base, err := w.svc.Baseline(context.Background(), w.who(w.tenant, "security_analyst"), s.bob); err != nil || base.Enough || base.DaysOfHistory != 2 {
		t.Fatalf("baseline of bob: %+v %v", base, err)
	}

	// The accounts of a maintenance window and an approval that ended.
	if _, err := w.svc.AddWindow(context.Background(), w.who(w.tenant, "security_analyst"), s.source, activity.WindowInput{Days: []string{"mon", "tue"}, From: "01:00", To: "02:00", TimeZone: "UTC", Reason: "nightly load"}); err != nil {
		t.Fatal(err)
	}
	w.exec1(`INSERT INTO access_approvals (tenant_id, id, source_id, principal_id, object_id, action, reason, until, state, asked_by, asked_at, decided_by, decided_at, ended_at)
		VALUES ($1,$2,$3,$4,$5,'read','audit work',$6,'ended',$7,$8,$9,$8,$10)`, w.tenant.String(), ids.New().String(), s.source.String(), carol.String(), s.customers.String(),
		start.AddDate(0, 0, 30), w.user.String(), start.AddDate(0, 0, -20), ids.New().String(), start.AddDate(0, 0, -5))

	var today strings.Builder
	at := start.Add(-time.Hour)
	// alice: a thousand times her usual day, two objects she never used, a new network.
	today.WriteString(read(at, "alice", "public.customers", 5000, ""))
	today.WriteString(read(at.Add(time.Second), "alice", "hr.salaries", 2, ""))
	today.WriteString(read(at.Add(2*time.Second), "alice", "hr.payroll", 2, "10.9.0.3:4000"))
	// bob: much, but too little history to compare; salaries after 100 days.
	today.WriteString(read(at, "bob", "public.customers", 5000, ""))
	today.WriteString(read(at.Add(time.Second), "bob", "hr.salaries", 2, ""))
	// dave: above the fixed limit whatever is normal.
	today.WriteString(read(at, "dave", "public.customers", 200000, ""))
	// carol after her approval ended.
	today.WriteString(read(at, "carol", "public.customers", 1, ""))
	// The service outside its window, at an hour of 8.
	today.WriteString(read(at.Add(3*time.Second), "etl", "public.customers", 100, ""))
	for i := range 25 {
		t := at.Add(time.Duration(i) * time.Second)
		today.WriteString(g.csv(stmt{at: t, user: "eve", command: "SELECT", state: "42501", severity: "ERROR", message: "permission denied for table customers", text: "x"}))
		if i < 19 {
			today.WriteString(g.csv(stmt{at: t, user: "frank", command: "SELECT", state: "42501", severity: "ERROR", message: "permission denied for table customers", text: "x"}))
		}
		today.WriteString(g.csv(stmt{at: t, user: "grace", class: "ROLE", command: "GRANT", text: "GRANT SELECT ON public.orders TO someone"}))
	}
	today.WriteString(g.csv(stmt{at: at, user: "heidi", class: "WRITE", command: "DELETE", object: "public.orders", text: "x", rows: 150000}))
	w.append("pg/log.csv", today.String())
	w.collect(feed)
	w.work()

	want := []string{
		"bulk_read alice", "bulk_read dave", "denied ref:eve", "dormant_access bob", "exception_ended carol",
		"first_access alice", "first_access alice", "mass_delete ref:heidi", "mass_sharing ref:grace",
		"new_network alice", "outside_window etl",
	}
	if got := w.alerts(); !slices.Equal(got, want) {
		t.Errorf("alerts:\n got %v\nwant %v", got, want)
	}
	// Every alert explains itself.
	list, _, err := w.svc.Alerts(context.Background(), w.who(w.tenant, "security_analyst"), ids.Nil, ids.Nil, "", "", 500)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		if a.Facts.Rule != a.Rule || len(a.Facts.Numbers) == 0 || a.Facts.Normal == "" || a.Facts.Quiet == "" || len(a.Facts.Unknown) == 0 || a.Facts.Affected == nil || a.Case == "" {
			t.Errorf("%s is not explained: %s", a.Rule, jsonText(a.Facts))
		}
		if a.Rule == "activity.bulk_read" && a.Principal != "" {
			numbers := map[string]int64{}
			for _, n := range a.Facts.Numbers {
				numbers[n.Name] = n.Value
			}
			switch a.Principal {
			case ids.Format("prn", s.alice):
				if numbers["today"] != 5004 || numbers["usual_day"] != 5 || numbers["days_of_history"] != 10 {
					t.Errorf("alice's numbers: %v", numbers)
				}
				if a.Facts.Affected.Observed != 3 || a.Facts.Affected.Transferred != 0 {
					t.Errorf("observed %d, transferred %d, want 3 and 0", a.Facts.Affected.Observed, a.Facts.Affected.Transferred)
				}
			default:
				if !strings.Contains(a.Facts.Normal, "not enough history") {
					t.Errorf("without history: %s", a.Facts.Normal)
				}
			}
		}
	}
	// Similar signals join one case: two first uses of alice are one case.
	if n := w.int1("SELECT count(*) FROM cases WHERE rule = 'activity.first_access'"); n != 1 {
		t.Errorf("%d cases for first access", n)
	}
	cases, alerts := w.int1("SELECT count(*) FROM cases WHERE rule LIKE 'activity.%'"), w.int1("SELECT count(*) FROM activity_alerts")
	if cases != alerts-1 {
		t.Errorf("%d cases for %d alerts", cases, alerts)
	}
	if n := w.int1("SELECT count(*) FROM cases WHERE rule LIKE 'activity.%' AND kind = 'incident' AND state = 'open'"); n != cases {
		t.Errorf("%d open incidents", n)
	}
	// Looking again, reading again and rebuilding raise nothing new.
	if _, err := w.svc.Detect(context.Background(), w.tenant, s.source); err != nil {
		t.Fatal(err)
	}
	w.exec1("DELETE FROM activity_positions")
	w.collect(feed)
	w.work()
	before := w.int1("SELECT sum(sensitive_rows)::int FROM activity_baselines")
	if err := w.svc.Rebuild(context.Background(), w.tenant, s.source); err != nil {
		t.Fatal(err)
	}
	if after := w.int1("SELECT sum(sensitive_rows)::int FROM activity_baselines"); after != before {
		t.Errorf("rebuilt baselines hold %d rows, before %d", after, before)
	}
	if got := w.alerts(); len(got) != len(want) {
		t.Errorf("after looking again: %v", got)
	}
	// A case about use that happened is closed by a person, not by a look.
	if _, err := w.cases.Evaluate(context.Background(), w.tenant, s.source); err != nil {
		t.Fatal(err)
	}
	if n := w.int1("SELECT count(*) FROM cases WHERE rule LIKE 'activity.%' AND closed_at IS NOT NULL"); n != 0 {
		t.Errorf("%d cases closed by themselves", n)
	}
}

func TestSlicedBatchesCountTheSameAsOne(t *testing.T) {
	w := newWorld(t)
	s := w.shop(w.tenant)
	g := &pg{}
	var log strings.Builder
	for i := range 4500 {
		log.WriteString(g.csv(stmt{at: start.Add(-time.Hour).Add(time.Duration(i) * time.Millisecond), user: "alice", class: "READ", command: "SELECT", object: "public.customers", text: "x", rows: 1}))
	}
	w.write("pg/log.csv", log.String())
	w.collect(w.folderFeed(s.source, activity.FeedPostgresCSV, "pg"))
	stop := errors.New("killed")
	calls := 0
	w.svc.Interrupt = func() error {
		calls++
		return stop
	}
	if _, err := w.svc.Detect(context.Background(), w.tenant, s.source); !errors.Is(err, stop) {
		t.Fatalf("stopped after the first batch: %v", err)
	}
	// The job that would have finished the pass is gone: the schedule notices
	// that events wait.
	w.svc.Interrupt = nil
	w.exec1("DELETE FROM jobs")
	w.clock = w.clock.Add(time.Minute)
	if _, err := w.svc.Schedule(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	w.work()
	if n := w.int1("SELECT sum(events)::int FROM activity_baselines"); n != 4500 {
		t.Errorf("baselines count %d events, want 4500", n)
	}
	if n := w.int1("SELECT count(*) FROM activity_pending"); n != 0 {
		t.Errorf("%d events still wait", n)
	}
}

func TestTuningIsCheckedAndRecorded(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	admin := w.who(w.tenant, "tenant_admin")
	for name, in := range map[string]activity.Settings{
		"short retention":        {RetentionDays: 30},
		"below the floor":        {RetentionDays: 60, DormantDays: 30},
		"short decision history": {DecisionRetentionDays: 30},
		"history over retention": {BaselineDays: 200, RetentionDays: 100},
		"no factor":              {BulkFactor: 1},
	} {
		if _, err := w.svc.SetSettings(ctx, admin, in); !errors.Is(err, activity.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	got, err := w.svc.SetSettings(ctx, admin, activity.Settings{BulkRows: 5000})
	if err != nil || got.BulkRows != 5000 || got.DeniedPerHour != 20 {
		t.Fatalf("%+v %v", got, err)
	}
	var detail string
	w.in(w.tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT detail::text FROM audit_events WHERE action = 'activity.settings'").Scan(&detail)
	})
	if !strings.Contains(detail, "100000 to 5000") && !strings.Contains(detail, "1e+05 to 5000") {
		t.Errorf("the change is not recorded with old and new: %s", detail)
	}
}
