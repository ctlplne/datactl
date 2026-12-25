package activity_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/activity"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// traffic generates a day of work and keeps its own list of what was done,
// which is compared with what datactl says afterwards.
func traffic(g *pg, at time.Time, rounds int) (log string, ledger map[string]int) {
	ledger = map[string]int{}
	var b strings.Builder
	for i := range rounds {
		t := at.Add(time.Duration(i) * time.Second)
		b.WriteString(g.csv(stmt{at: t, user: "alice", class: "READ", command: "SELECT", object: "public.customers",
			text: "SELECT * FROM public.customers WHERE email = '" + marker + "'", rows: 3}))
		ledger["alice public/customers read success"]++
		// Without log_relation the table is only in the text.
		b.WriteString(g.csv(stmt{at: t, user: "bob", class: "WRITE", command: "INSERT", rows: 1,
			text: "INSERT INTO orders (note) VALUES ('" + marker + "'), ($tag$" + marker + "$tag$)"}))
		ledger["bob public/orders write success"]++
		b.WriteString(g.csv(stmt{at: t, user: "etl", class: "READ", command: "SELECT", rows: 10,
			text: "SELECT s.* FROM hr.salaries s /* " + marker + " */ WHERE s.name = E'\\'" + marker + "'"}))
		ledger["etl hr/salaries read success"]++
		b.WriteString(g.csv(stmt{at: t, user: "mallory", command: "SELECT", state: "42501", severity: "ERROR", message: "permission denied for table customers",
			text: "SELECT '" + marker + "' FROM customers"}))
		ledger["mallory public/customers read denied"]++
		// A table that the inventory does not have: its name is not kept, since a
		// reader of statements can be wrong about what is a name.
		b.WriteString(g.csv(stmt{at: t, user: "alice", class: "READ", command: "SELECT", rows: 1, text: `SELECT 1 FROM "` + marker + `"`}))
		ledger["alice  read success"]++
		b.WriteString(t.UTC().Format("2006-01-02 15:04:05.000") + ` UTC,,,812,,x.1,1,,,,0,LOG,00000,"checkpoint starting: time",,,,,,,,,"","checkpointer",,0` + "\n")
	}
	return b.String(), ledger
}

func observed(a *activity.Answer) map[string]int {
	out := map[string]int{}
	for _, e := range a.Items {
		out[e.ActorName+" "+e.ObjectName+" "+e.Action+" "+e.Outcome]++
	}
	return out
}

func same(t *testing.T, got, want map[string]int, when string) {
	t.Helper()
	var keys []string
	for k := range got {
		keys = append(keys, k)
	}
	for k := range want {
		if _, ok := got[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if got[k] != want[k] {
			t.Errorf("%s: %q: %d, want %d", when, k, got[k], want[k])
		}
	}
}

func TestPostgresLogIsStoredExactlyOnceWithoutAnyValue(t *testing.T) {
	w := newWorld(t)
	s := w.shop(w.tenant)
	g := &pg{}
	log, ledger := traffic(g, start.Add(-time.Hour), 8)
	half := strings.Index(log[len(log)/2:], "\n") + len(log)/2 + 1
	w.write("pg/postgresql-1.csv", log[:half])
	feed := w.folderFeed(s.source, activity.FeedPostgresCSV, "pg")
	w.collect(feed)

	// The server keeps writing, and a last line is only half written.
	w.append("pg/postgresql-1.csv", log[half:]+`2026-03-02 09:00:00.000 UTC,"alice","ap`)
	w.collect(feed)
	all := w.timeline(activity.Query{})
	same(t, observed(all), ledger, "after two reads")
	if got := all.Items[0]; got.Source == "" || got.Reference == "" || got.ReceivedAt.IsZero() || !got.At.Before(got.ReceivedAt) {
		t.Errorf("an entry lacks the time at the source, the time received or the reference: %+v", got)
	}
	if n := count(all, func(e activity.Entry) bool { return e.ActorName == "mallory" && !e.Resolved && e.Principal == "" }); n != 8 {
		t.Errorf("an actor that is not known stays visible as unresolved: %d", n)
	}
	if n := count(all, func(e activity.Entry) bool { return e.Attributes["object"] == "not_in_inventory" && e.ObjectName == "" }); n != 8 {
		t.Errorf("a name that only the text holds is not kept: %d", n)
	}

	// Again, from the start, renamed as a rotation does: nothing twice.
	if err := os.Rename(filepath.Join(w.root, "pg/postgresql-1.csv"), filepath.Join(w.root, "pg/postgresql-1-old.csv")); err != nil {
		t.Fatal(err)
	}
	w.collect(feed)
	w.exec1("DELETE FROM activity_positions")
	w.collect(feed)
	same(t, observed(w.timeline(activity.Query{})), ledger, "after reading everything again")
	if n := w.int1("SELECT count(*) FROM activity"); n != 40 {
		t.Errorf("%d events stored, want 40", n)
	}
	if n := w.int1("SELECT count(*) FROM activity_gaps WHERE lost"); n != 0 {
		t.Errorf("a rename is no loss: %d gaps", n)
	}

	w.work() // detection and cases
	for name, text := range map[string]string{"the database": w.everything(), "the logs": w.logs.String(), "the timeline": jsonText(w.timeline(activity.Query{}))} {
		if strings.Contains(text, marker) || strings.Contains(text, "7741") {
			t.Errorf("a literal value of a statement reached %s", name)
		}
	}

	// Who read one table, and what one identity did.
	byObject := w.timeline(activity.Query{Object: s.customers})
	same(t, observed(byObject), map[string]int{"alice public/customers read success": 8, "mallory public/customers read denied": 8}, "who read customers")
	byAccount := w.timeline(activity.Query{Principal: s.bob})
	same(t, observed(byAccount), map[string]int{"bob public/orders write success": 8}, "what bob did")

	// Pages by cursor give every event once, in order.
	var got []string
	q := activity.Query{From: start.AddDate(0, 0, -1), To: w.clock, Limit: 7}
	for {
		a, err := w.svc.Timeline(context.Background(), w.who(w.tenant, "security_analyst"), q)
		if err != nil {
			t.Fatal(err)
		}
		for i, e := range a.Items {
			if i > 0 && e.At.After(a.Items[i-1].At) {
				t.Fatal("not newest first")
			}
			got = append(got, e.ID)
		}
		if q.Cursor = a.Next; a.Next == "" {
			break
		}
	}
	seen := map[string]bool{}
	for _, id := range got {
		seen[id] = true
	}
	if len(got) != 40 || len(seen) != 40 {
		t.Errorf("paging gave %d entries, %d different, want 40", len(got), len(seen))
	}
	if n := w.int1("SELECT count(*) FROM audit_events WHERE action = 'activity.read'"); n == 0 {
		t.Error("looking at the timeline is not recorded")
	}
}

func TestAReaderStoppedInTheMiddleLosesAndRepeatsNothing(t *testing.T) {
	w := newWorld(t)
	s := w.shop(w.tenant)
	log, ledger := traffic(&pg{}, start.Add(-time.Hour), 12)
	w.write("pg/log.csv", log)
	feed := w.folderFeed(s.source, activity.FeedPostgresCSV, "pg")
	w.svc.BatchSize = 7
	batches := 0
	stop := errors.New("killed")
	w.svc.Interrupt = func() error {
		if batches++; batches == 3 {
			return stop
		}
		return nil
	}
	if _, err := w.svc.Collect(context.Background(), w.tenant, feed, nil); !errors.Is(err, stop) {
		t.Fatalf("the reader was to be stopped: %v", err)
	}
	stored := w.int1("SELECT count(*) FROM activity")
	if stored == 0 || stored >= 60 {
		t.Fatalf("%d events at the stop, want a part", stored)
	}
	w.svc.Interrupt = nil
	w.collect(feed)
	same(t, observed(w.timeline(activity.Query{})), ledger, "after the restart")
	if n := w.int1("SELECT events FROM activity_feeds WHERE id = $1", feed.String()); n != 60 {
		t.Errorf("the feed counts %d events, want 60", n)
	}
}

func gapReasons(w *world, feed ids.UUID) string {
	list, err := w.svc.Gaps(context.Background(), w.who(w.tenant, "tenant_admin"), feed)
	if err != nil {
		w.t.Fatal(err)
	}
	var out []string
	for _, g := range list {
		out = append(out, g.Reason)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func uncoveredReasons(a *activity.Answer) string {
	var out []string
	for _, c := range a.Coverage {
		for _, s := range c.Uncovered {
			out = append(out, s.Reason)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func TestLostRecordsAreNamedAsGaps(t *testing.T) {
	w := newWorld(t)
	s := w.shop(w.tenant)
	g := &pg{}
	read := func(at time.Time) string {
		return g.csv(stmt{at: at, user: "alice", class: "READ", command: "SELECT", object: "public.customers", text: "<not logged>", rows: 1})
	}
	early := start.Add(-3 * time.Hour)
	first := read(early)
	w.write("pg/a.csv", first)
	feed := w.folderFeed(s.source, activity.FeedPostgresCSV, "pg")
	w.collect(feed)
	w.append("pg/a.csv", read(early.Add(time.Minute)))
	w.collect(feed)
	if got := gapReasons(w, feed); got != "" {
		t.Fatalf("reading what was appended is no gap: %s", got)
	}
	// Truncated: the file begins the same and is shorter than what was read.
	w.write("pg/a.csv", first)
	w.collect(feed)
	if got := gapReasons(w, feed); got != "truncated" {
		t.Errorf("gaps: %q, want truncated", got)
	}
	// A new file is read in part and then disappears.
	big := read(early.Add(2*time.Minute)) + read(early.Add(3*time.Minute))
	w.write("pg/b.csv", big+`2026-03-02 06:04:00.000 UTC,"alice`)
	w.collect(feed)
	if err := os.Remove(filepath.Join(w.root, "pg/b.csv")); err != nil {
		t.Fatal(err)
	}
	w.collect(feed)
	if got := gapReasons(w, feed); got != "rotated_away,truncated" {
		t.Errorf("gaps: %q", got)
	}
	// An unreadable line, a hostile one and a zone that names no offset.
	hostile := "this is not a log line\n" + strings.Repeat("A", 1<<20) + "\n\xff\xfe,bad\n" +
		strings.Replace(read(early.Add(4*time.Minute)), " UTC", " CET", 1) + read(early.Add(5*time.Minute))
	w.write("pg/c.csv", read(early.Add(4*time.Minute))+hostile)
	r := w.collect(feed)
	if r.Unreadable != 4 {
		t.Errorf("%d unreadable records, want 4: %+v", r.Unreadable, r)
	}
	if got := gapReasons(w, feed); got != "rotated_away,time_zone,truncated,unreadable" {
		t.Errorf("gaps: %q", got)
	}
	a := w.timeline(activity.Query{Object: s.customers, From: early.Add(-time.Hour), To: start})
	reasons := uncoveredReasons(a)
	for _, want := range []string{"before_first_record", "after_known_through", "rotated_away", "truncated", "unreadable", "time_zone"} {
		if !strings.Contains(reasons, want) {
			t.Errorf("the answer does not say %s: %s", want, reasons)
		}
	}
	if n := count(a, func(e activity.Entry) bool { return true }); n != 6 {
		t.Errorf("%d events, want 6: the good lines around the bad ones are read", n)
	}
}

func TestSilenceAndLostAccessAreNotHealthy(t *testing.T) {
	w := newWorld(t)
	s := w.shop(w.tenant)
	log, _ := traffic(&pg{}, start.Add(-time.Minute), 1)
	w.write("pg/log.csv", log)
	feed := w.folderFeed(s.source, activity.FeedPostgresCSV, "pg")
	if r := w.collect(feed); r.State != "ok" {
		t.Fatalf("%+v", r)
	}
	w.work()
	coverageCases := func() (open, closed int) {
		return w.int1("SELECT count(*) FROM cases WHERE rule = 'coverage.activity' AND closed_at IS NULL"),
			w.int1("SELECT count(*) FROM cases WHERE rule = 'coverage.activity' AND closed_at IS NOT NULL")
	}
	if open, _ := coverageCases(); open != 0 {
		t.Fatal("a healthy feed has no case")
	}
	w.clock = w.clock.Add(30 * time.Hour)
	if r := w.collect(feed); r.State != "quiet" || r.Code != "silent" {
		t.Fatalf("a silent feed: %+v", r)
	}
	w.work()
	if open, _ := coverageCases(); open != 1 {
		t.Fatal("a silent feed raises a case")
	}
	var sev string
	w.in(w.tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT severity FROM cases WHERE rule = 'coverage.activity'").Scan(&sev)
	})
	if sev != "high" {
		t.Errorf("severity %s for a source with restricted data", sev)
	}
	// Records arrive again: the case closes on that evidence.
	g := &pg{}
	g.line = 100
	w.append("pg/log.csv", g.csv(stmt{at: w.clock.Add(-time.Minute), user: "alice", class: "READ", command: "SELECT", object: "public.orders", text: "x", rows: 1}))
	w.collect(feed)
	w.work()
	if open, closed := coverageCases(); open != 0 || closed != 1 {
		t.Errorf("after records arrived: %d open, %d closed", open, closed)
	}
	// Permission lost.
	if os.Geteuid() == 0 {
		t.Fatal("this test needs a user that file permissions bind")
	}
	dir := filepath.Join(w.root, "pg")
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	w.clock = w.clock.Add(time.Minute)
	r := w.collect(feed)
	if r.State != "blind" || r.Code != "access_lost" {
		t.Fatalf("lost access: %+v", r)
	}
	w.work()
	if open, _ := coverageCases(); open != 1 {
		t.Error("lost access raises a case")
	}
	a := w.timeline(activity.Query{Object: s.customers, To: w.clock.Add(time.Hour)})
	if len(a.Coverage) != 1 || a.Coverage[0].Feeds[0].State != "blind" || !strings.Contains(uncoveredReasons(a), "after_known_through") {
		t.Errorf("the answer must say that nothing is known: %s", jsonText(a.Coverage))
	}
	// A feed nobody reads any more is noticed too.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	w.collect(feed)
	w.work()
	w.clock = w.clock.Add(3 * time.Hour)
	if n, err := w.svc.Schedule(context.Background(), w.tenant); err != nil || n != 1 {
		t.Fatalf("scheduled %d, %v", n, err)
	}
	w.exec1("DELETE FROM jobs WHERE kind = 'activity.collect'") // the collector is stuck
	w.work()
	if open, _ := coverageCases(); open != 1 {
		t.Error("a feed that was not read for hours raises a case")
	}
}

func TestTenantsWithTheSameNamesStayApart(t *testing.T) {
	w := newWorld(t)
	other := w.NewTenant(t, "beta")
	a, b := w.shop(w.tenant), w.shop(other)
	log, ledger := traffic(&pg{}, start.Add(-time.Hour), 3)
	w.write("pg/log.csv", log)
	feed := w.folderFeed(a.source, activity.FeedPostgresCSV, "pg")
	w.collect(feed)
	same(t, observed(w.timeline(activity.Query{})), ledger, "acme")
	theirs, err := w.svc.Timeline(context.Background(), w.who(other, "security_analyst"), activity.Query{From: start.AddDate(0, -1, 0), To: start.AddDate(0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	if len(theirs.Items) != 0 || uncoveredReasons(theirs) != "no_feed" {
		t.Errorf("beta sees %d entries, coverage %s", len(theirs.Items), uncoveredReasons(theirs))
	}
	for name, q := range map[string]activity.Query{"object": {Object: a.customers}, "account": {Principal: a.alice}, "source": {Source: a.source}} {
		if _, err := w.svc.Timeline(context.Background(), w.who(other, "security_analyst"), q); !errors.Is(err, activity.ErrNotFound) {
			t.Errorf("beta asked about acme's %s: %v", name, err)
		}
	}
	if _, err := w.svc.Collect(context.Background(), other, feed, nil); err == nil {
		t.Error("beta ran acme's feed")
	}
	_ = b
	// Somebody whose rights are limited to another source sees nothing of this one.
	second := w.source(w.tenant, "postgres", "warehouse")
	scoped := w.who(w.tenant, "", authz.Binding{Role: "data_owner", Scope: authz.Scope{Type: "source", ID: second}})
	ans, err := w.svc.Timeline(context.Background(), scoped, activity.Query{From: start.AddDate(0, -1, 0), To: start.AddDate(0, 0, 1)})
	if err != nil || len(ans.Items) != 0 || len(ans.Coverage) != 1 || ans.Coverage[0].SourceName != "warehouse" {
		t.Errorf("scoped: %d entries, %s, %v", len(ans.Items), jsonText(ans.Coverage), err)
	}
	if _, err := w.svc.Timeline(context.Background(), scoped, activity.Query{Object: a.customers}); !errors.Is(err, activity.ErrNotFound) {
		t.Errorf("scoped asked outside: %v", err)
	}
	// A folder that is not lent cannot be read.
	_, err = w.svc.CreateFeed(context.Background(), w.who(w.tenant, "tenant_admin"), a.source, activity.FeedInput{Kind: activity.FeedPostgresCSV, Name: "etc", Settings: activity.FeedSettings{Folder: "/etc"}})
	if !errors.Is(err, activity.ErrInvalid) {
		t.Errorf("a folder outside what is lent: %v", err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.csv"), []byte(strings.Repeat("x,y\n", 10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.csv"), filepath.Join(w.root, "pg/link.csv")); err != nil {
		t.Fatal(err)
	}
	if r := w.collect(feed); r.State != "blind" || r.Code != "host_refused" {
		t.Errorf("a link out of the folder: %+v", r)
	}
	// Also into a folder that is lent, but is not the folder of this feed.
	if err := os.Remove(filepath.Join(w.root, "pg/link.csv")); err != nil {
		t.Fatal(err)
	}
	w.write("elsewhere/other.csv", strings.Repeat("x,y\n", 10))
	if err := os.Symlink(filepath.Join(w.root, "elsewhere/other.csv"), filepath.Join(w.root, "pg/link.csv")); err != nil {
		t.Fatal(err)
	}
	if r := w.collect(feed); r.State != "blind" || r.Code != "host_refused" {
		t.Errorf("a link to another lent folder: %+v", r)
	}
}
