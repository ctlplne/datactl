package reviews_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/evidence"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/reviews"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
	"github.com/ctlplne/datactl/internal/stewards"
)

var estate = connectortest.NewEstate("estate")

func init() { connector.Register(estate) }

type world struct {
	*apitest.Env
	t        *testing.T
	svc      *reviews.Service
	exec     *scan.Executor
	handlers map[string]jobs.Handler
	tenant   ids.UUID
	source   ids.UUID
	skew     time.Duration

	mu    sync.Mutex
	notes []string

	admin, analyst, approver, operator, olga, fay, other *apitest.Client
}

// olga owns the data and also has access to some of it herself; fay is the
// fallback.
var company = []string{
	"hana in payroll-readers", "fred in payroll-readers", "olga in payroll-readers",
	"payroll-readers on payroll.csv", "hana on ledger.csv", "fred on ledger.csv", "sam in sales", "sales on orders.csv", "sales on leads.csv",
}

func (w *world) userID(email string) string {
	var id string
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text FROM users WHERE email_norm = $1", email).Scan(&id)
	})
	return id
}

func public(prefix, id string) string {
	u, _ := ids.ParseUUID(id)
	return ids.Format(prefix, u)
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t}
	estate.Reset(company...)
	now := func() time.Time { return time.Now().Add(w.skew) }
	w.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		w.exec = &scan.Executor{DB: e.DB, Keys: e.Keys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Worker: "test", Now: now}
		owners := &stewards.Service{DB: e.DB, Now: now}
		ch := &changes.Service{DB: e.DB, Exec: w.exec, Now: now}
		w.svc = &reviews.Service{DB: e.DB, Now: now, Stewards: owners, Changes: ch, BatchSize: 1,
			Notify: func(_ context.Context, _ db.Tx, _, user ids.UUID, n reviews.Note) error {
				w.mu.Lock()
				defer w.mu.Unlock()
				w.notes = append(w.notes, user.String()+" "+n.Subject+" "+n.Text)
				return nil
			}}
		w.handlers = ch.Handlers()
		w.handlers[scan.JobKind] = w.exec.Handle
		for kind, h := range w.svc.Handlers() {
			w.handlers[kind] = h
		}
		return []api.Extension{&sources.Service{DB: e.DB, Keys: e.Keys, Exec: w.exec}, &access.Service{DB: e.DB, Now: now}, owners, ch, w.svc}
	})
	w.admin = w.Admin(t)
	if err := w.DB.Lookup(context.Background(), func(ctx context.Context, tx db.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM datactl.tenant_list() LIMIT 1").Scan(&id); err != nil {
			return err
		}
		var err error
		w.tenant, err = ids.ParseUUID(id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var src sources.Source
	w.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "estate", "name": "Estate", "description": "", "site_id": "", "environment": "production",
		"settings": map[string]string{"label": "x", "change_user": "fixer"}, "secrets": map[string]string{"change_password": "correct horse"}, "scope": map[string]any{}, "budget": map[string]any{},
		"read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, nil)
	w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
	w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/scans", map[string]any{"kind": "full"}, nil)
	var err error
	if w.source, err = ids.Parse("src", src.ID); err != nil {
		t.Fatal(err)
	}
	w.work()
	w.analyst = w.admin.Join("ana@halden.example", apitest.Role("security_analyst"))
	w.approver = w.admin.Join("omar@halden.example", apitest.Role("approver"))
	w.operator = w.admin.Join("kim@halden.example", apitest.Role("change_operator"))
	w.olga = w.admin.Join("olga@halden.example", apitest.Role("data_owner"))
	w.fay = w.admin.Join("fay@halden.example", apitest.Role("data_owner"))
	w.other = w.admin.Join("lee@halden.example", apitest.Role("viewer"))
	w.exec1(`UPDATE objects SET max_tier = 'restricted', content_state = 'complete' WHERE path IN ('payroll.csv','ledger.csv')`)
	w.exec1(`UPDATE objects SET max_tier = 'confidential', content_state = 'complete' WHERE path = 'orders.csv'`)
	// olga accepted the whole source; her account there is known to be hers.
	w.exec1(`INSERT INTO stewardships (tenant_id, id, target_type, target_id, role, user_id, status) VALUES (datactl.current_tenant(), $1, 'source', $2, 'owner', $3, 'accepted')`,
		ids.New().String(), w.source.String(), w.userID("olga@halden.example"))
	identity := ids.New().String()
	w.exec1(`INSERT INTO identities (tenant_id, id, kind, name, user_id) VALUES (datactl.current_tenant(), $1, 'person', 'Olga', $2)`, identity, w.userID("olga@halden.example"))
	w.exec1(`UPDATE principals SET identity_id = $1 WHERE name = 'olga'`, identity)
	return w
}

func (w *world) tx(fn func(ctx context.Context, tx db.Tx) error) {
	w.t.Helper()
	if err := w.DB.InTenant(context.Background(), w.tenant, fn); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) exec1(sql string, args ...any) {
	w.t.Helper()
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, sql, args...)
		return err
	})
}

func (w *world) work() {
	w.t.Helper()
	for range 200 {
		j := &jobs.Job{Tenant: w.tenant}
		var id string
		found := true
		w.tx(func(ctx context.Context, tx db.Tx) error {
			err := tx.QueryRow(ctx, `UPDATE jobs SET state = 'leased', lease_owner = 'test', lease_until = now() + interval '1 minute', fence = fence + 1, attempts = attempts + 1
				WHERE id = (SELECT id FROM jobs WHERE state = 'queued' ORDER BY created_at, id LIMIT 1) RETURNING id::text, kind, payload, attempts, max_attempts, fence`).
				Scan(&id, &j.Kind, &j.Payload, &j.Attempt, &j.Max, &j.Fence)
			if db.IsNoRows(err) {
				found = false
				return nil
			}
			return err
		})
		if !found {
			return
		}
		var err error
		if j.ID, err = ids.ParseUUID(id); err != nil {
			w.t.Fatal(err)
		}
		if _, err := w.handlers[j.Kind](context.Background(), j); err != nil {
			w.t.Fatalf("%s: %v", j.Kind, err)
		}
		w.exec1("UPDATE jobs SET state = 'succeeded', lease_owner = NULL, lease_until = NULL WHERE id = $1", id)
	}
	w.t.Fatal("the jobs never end")
}

func (w *world) campaign() reviews.Campaign {
	w.t.Helper()
	var c reviews.Campaign
	w.analyst.Must("POST", "/api/v1/reviews", map[string]any{"name": "Winter review", "scope": map[string]any{}, "fallback_user_id": public("usr", w.userID("fay@halden.example")),
		"deadline": time.Now().Add(14 * 24 * time.Hour), "reminder_hours": 48}, &c)
	w.work()
	w.analyst.Must("GET", "/api/v1/reviews/"+c.ID, nil, &c)
	return c
}

// mine returns what a reviewer is asked about, by "who on what".
func (w *world) mine(c *apitest.Client) map[string]reviews.Item {
	w.t.Helper()
	var page api.Page[reviews.Item]
	c.Must("GET", "/api/v1/review-items?limit=100", nil, &page)
	out := map[string]reviews.Item{}
	for _, x := range page.Items {
		out[x.Principal.Name+" "+x.Path] = x
	}
	return out
}

func decide(c *apitest.Client, id, decision string) (int, string) {
	body := map[string]any{"decision": decision}
	if decision == "keep" {
		body["reason"], body["until"] = "needed for the monthly close", time.Now().Add(60*24*time.Hour)
	}
	return c.Do("POST", "/api/v1/review-items/"+id+"/decision", body, nil)
}

func (w *world) item(id string) reviews.Item {
	w.t.Helper()
	var x reviews.Item
	w.analyst.Must("GET", "/api/v1/review-items/"+id, nil, &x)
	return x
}

func keys(m map[string]reviews.Item) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func TestEachReviewerSeesTheirOwnItemsAndNobodyReviewsThemselves(t *testing.T) {
	w := newWorld(t)
	c := w.campaign()
	if c.State != "open" || c.Items != 6 {
		t.Fatalf("campaign %+v", c)
	}
	olga, fay := w.mine(w.olga), w.mine(w.fay)
	if got := keys(olga); !slices.Equal(got, []string{"fred ledger.csv", "fred payroll.csv", "hana ledger.csv", "hana payroll.csv", "sam orders.csv"}) {
		t.Fatalf("the owner is asked about %v", got)
	}
	if got := keys(fay); !slices.Equal(got, []string{"olga payroll.csv"}) {
		t.Fatalf("the fallback is asked about %v", got)
	}
	if len(w.mine(w.other)) != 0 {
		t.Fatal("somebody who is not asked sees items")
	}
	own := fay["olga payroll.csv"].ID
	if status, _ := w.olga.Do("GET", "/api/v1/review-items/"+own, nil, nil); status != 404 {
		t.Fatalf("olga sees the item about herself: %d", status)
	}
	if status, _ := decide(w.olga, own, "keep"); status != 404 {
		t.Fatalf("olga decided about herself: %d", status)
	}
	if status, _ := w.other.Do("GET", "/api/v1/reviews/"+c.ID+"/items", nil, nil); status != 403 {
		t.Fatalf("a viewer reads the campaign: %d", status)
	}
	x := w.item(olga["hana payroll.csv"].ID)
	if x.Way == "" || !strings.Contains(x.Way, "payroll-readers") || x.TakesAway == nil || x.TakesAway.Total != 1 || x.TakesAway.Others != 0 || x.UsageKnown {
		t.Fatalf("what is shown: %+v %+v", x, x.TakesAway)
	}
	// Notes name no data and nobody's access.
	for _, n := range w.notes {
		if strings.Contains(n, "payroll") || strings.Contains(n, "hana") {
			t.Fatalf("a note names data: %s", n)
		}
	}
	if len(w.notes) != 2 {
		t.Fatalf("notes %v", w.notes)
	}
	// A reminder after two days, once.
	w.skew = 49 * time.Hour
	for range 2 {
		if err := w.svc.Tick(context.Background(), w.tenant); err != nil {
			t.Fatal(err)
		}
	}
	if len(w.notes) != 4 {
		t.Fatalf("notes after the reminder %v", w.notes)
	}
}

func TestDecisionsNotMineAndTwoAnswersAtOnce(t *testing.T) {
	w := newWorld(t)
	c := w.campaign()
	olga := w.mine(w.olga)
	if status, _ := w.olga.Do("POST", "/api/v1/review-items/"+olga["hana ledger.csv"].ID+"/decision", map[string]any{"decision": "keep"}, nil); status != 400 {
		t.Fatalf("kept without a reason and a date: %d", status)
	}
	var wg sync.WaitGroup
	statuses := make([]int, 6)
	for i := range statuses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses[i], _ = decide(w.olga, olga["hana ledger.csv"].ID, []string{"keep", "remove"}[i%2])
		}()
	}
	wg.Wait()
	slices.Sort(statuses)
	if !slices.Equal(statuses, []int{200, 409, 409, 409, 409, 409}) {
		t.Fatalf("answers at the same time: %v", statuses)
	}
	if status, _ := decide(w.olga, olga["fred ledger.csv"].ID, "keep"); status != 200 {
		t.Fatal("keep")
	}
	var approvals int
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM access_approvals a JOIN principals p ON p.id = a.principal_id WHERE p.name = 'fred' AND a.state = 'approved'").Scan(&approvals)
	})
	if approvals != 1 {
		t.Fatalf("%d approvals for the kept access", approvals)
	}
	if status, _ := decide(w.olga, olga["sam orders.csv"].ID, "not_mine"); status != 200 {
		t.Fatal("not mine")
	}
	moved, ok := w.mine(w.fay)["sam orders.csv"]
	if !ok || moved.AskedAs != "fallback" {
		t.Fatalf("the fallback was not asked: %+v", w.mine(w.fay))
	}
	if _, still := w.mine(w.olga)["sam orders.csv"]; still {
		t.Fatal("still with the owner")
	}
	if status, _ := decide(w.fay, moved.ID, "not_mine"); status != 409 {
		t.Fatalf("the fallback passed it on: %d", status)
	}
	// Past the deadline nothing is decided any more, and what is open is said.
	w.skew = 15 * 24 * time.Hour
	if err := w.svc.Tick(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	w.work()
	w.analyst.Must("GET", "/api/v1/reviews/"+c.ID, nil, &c)
	if c.State != "closed" || c.Counts["open"] != 4 || c.Appeared == nil || *c.Appeared != 0 {
		t.Fatalf("after the deadline %+v", c)
	}
	if status, _ := decide(w.olga, olga["hana payroll.csv"].ID, "remove"); status != 409 {
		t.Fatalf("decided after the deadline: %d", status)
	}
}

func TestReviewQueueSeparatesOverdueAndClosedWorkFromHistory(t *testing.T) {
	w := newWorld(t)
	c := w.campaign()
	queue := func() int {
		t.Helper()
		var page api.Page[reviews.Item]
		w.olga.Must("GET", "/api/v1/review-items?state=open&limit=100", nil, &page)
		return len(page.Items)
	}
	n := queue()
	if n == 0 {
		t.Fatal("the reviewer was never asked")
	}
	w.skew = 15 * 24 * time.Hour
	if got := queue(); got != 0 {
		t.Errorf("offered %d decisions after the deadline and before the scheduler ran", got)
	}
	if err := w.svc.Tick(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	w.work()
	if got := queue(); got != 0 {
		t.Errorf("offered %d decisions after the campaign closed", got)
	}
	if len(w.mine(w.olga)) != n {
		t.Error("the reviewer lost their history")
	}
	var history api.Page[reviews.Item]
	w.analyst.Must("GET", "/api/v1/reviews/"+c.ID+"/items?state=open&limit=100", nil, &history)
	if len(history.Items) != c.Items {
		t.Error("undecided accesses disappeared from the campaign record")
	}
}

func TestPeopleWhoLeaveAndAccessThatMovesInTheMiddle(t *testing.T) {
	w := newWorld(t)
	c := w.campaign()
	olga := w.mine(w.olga)
	estate.Edit("no hana on ledger.csv")
	estate.Edit("zoe on ledger.csv")
	w.collect()
	// The access that is gone needs no decision.
	if status, code := decide(w.olga, olga["hana ledger.csv"].ID, "remove"); status != 409 {
		t.Fatalf("decided about access that is gone: %d %s", status, code)
	}
	if got := w.item(olga["hana ledger.csv"].ID).State; got != "gone" {
		t.Fatalf("state %s", got)
	}
	// The owner leaves: the fallback is asked instead.
	w.exec1("UPDATE users SET status = 'departed' WHERE email_norm = 'olga@halden.example'")
	if err := w.svc.Tick(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	fay := w.mine(w.fay)
	if len(fay) != 5 {
		t.Fatalf("the fallback has %v", keys(fay))
	}
	w.analyst.Must("POST", "/api/v1/reviews/"+c.ID+"/close", nil, &c)
	w.work()
	w.analyst.Must("GET", "/api/v1/reviews/"+c.ID, nil, &c)
	if c.Appeared == nil || *c.Appeared != 1 || c.Counts["gone"] != 1 {
		t.Fatalf("appeared and gone: %+v", c)
	}
}

func (w *world) collect() {
	w.t.Helper()
	if _, err := w.exec.CollectAccess(context.Background(), w.tenant, w.source); err != nil {
		w.t.Fatal(err)
	}
	w.work()
}

func TestRemovalsBecomeOneReviewedChangeAndAreSeenToBeGone(t *testing.T) {
	w := newWorld(t)
	c := w.campaign()
	olga := w.mine(w.olga)
	before := estate.Lines()
	for _, x := range []string{"hana payroll.csv", "hana ledger.csv"} {
		if status, _ := decide(w.olga, olga[x].ID, "remove"); status != 200 {
			t.Fatal(x)
		}
	}
	// The sales group gives sam both orders.csv and nothing else in scope; fred
	// keeps the ledger.
	if status, _ := decide(w.olga, olga["fred ledger.csv"].ID, "keep"); status != 200 {
		t.Fatal("keep")
	}
	var out struct{ Items []reviews.Applied }
	w.analyst.Must("POST", "/api/v1/reviews/"+c.ID+"/changes", nil, &out)
	if len(out.Items) != 1 || out.Items[0].Items != 2 || out.Items[0].Blocked != 0 || out.Items[0].Change == "" {
		t.Fatalf("applied %+v", out.Items)
	}
	w.work()
	if !slices.Equal(estate.Lines(), before) {
		t.Fatalf("something changed at the source before anybody approved: %v", estate.Lines())
	}
	var ch changes.Change
	w.approver.Must("GET", "/api/v1/changes/"+out.Items[0].Change, nil, &ch)
	if ch.State != "proposed" || len(ch.Items) != 2 {
		t.Fatalf("change %+v", ch)
	}
	w.approver.Must("POST", "/api/v1/changes/"+ch.ID+"/decision", map[string]any{"approve": true, "digest": ch.Digest, "note": ""}, nil)
	w.operator.Must("POST", "/api/v1/changes/"+ch.ID+"/execute", nil, nil)
	w.work()
	lines := estate.Lines()
	if slices.Contains(lines, "hana in payroll-readers") || slices.Contains(lines, "hana on ledger.csv") || !slices.Contains(lines, "fred in payroll-readers") {
		t.Fatalf("the source has %v", lines)
	}
	w.skew = 2 * time.Hour
	w.collect()
	if err := w.svc.Tick(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{"hana payroll.csv", "hana ledger.csv"} {
		if got := w.item(olga[x].ID); got.Result != "removed" || got.Change != ch.ID {
			t.Fatalf("%s: %+v", x, got)
		}
	}
	w.analyst.Must("POST", "/api/v1/reviews/"+c.ID+"/close", nil, &c)
	w.work()
	w.checkEvidence(c)
}

func TestARemovalThatWouldTakeAKeptAccessIsNotProposed(t *testing.T) {
	w := newWorld(t)
	estate.Edit("sales on payroll.csv")
	w.collect()
	c := w.campaign()
	olga := w.mine(w.olga)
	// sam has orders and payroll through the same membership.
	if status, _ := decide(w.olga, olga["sam orders.csv"].ID, "remove"); status != 200 {
		t.Fatal("remove")
	}
	if status, _ := decide(w.olga, olga["sam payroll.csv"].ID, "keep"); status != 200 {
		t.Fatal("keep")
	}
	var out struct{ Items []reviews.Applied }
	w.analyst.Must("POST", "/api/v1/reviews/"+c.ID+"/changes", nil, &out)
	if len(out.Items) != 1 || out.Items[0].Change != "" || out.Items[0].Blocked != 1 {
		t.Fatalf("applied %+v", out.Items)
	}
	if got := w.item(olga["sam orders.csv"].ID); !strings.Contains(got.Blocked, "kept") {
		t.Fatalf("blocked: %+v", got)
	}
}

func TestAnInterruptedBuildGoesOnAndAScopeIsBounded(t *testing.T) {
	w := newWorld(t)
	var c reviews.Campaign
	w.analyst.Must("POST", "/api/v1/reviews", map[string]any{"name": "Interrupted", "scope": map[string]any{}, "fallback_user_id": public("usr", w.userID("fay@halden.example")),
		"deadline": time.Now().Add(24 * time.Hour), "reminder_hours": 1}, &c)
	id, err := ids.Parse("rvc", c.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The worker stops after the first batch.
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	clock := w.svc.Now
	w.svc.Now = func() time.Time {
		if n++; n == 2 {
			cancel()
		}
		return clock()
	}
	if err := w.svc.Build(ctx, w.tenant, id); err == nil {
		t.Fatal("the interruption did not stop the build")
	}
	w.svc.Now = clock
	w.work()
	w.analyst.Must("GET", "/api/v1/reviews/"+c.ID, nil, &c)
	if c.State != "open" || c.Items != 6 {
		t.Fatalf("after going on: %+v", c)
	}
	w.svc.MaxItems = 2
	big := w.campaign()
	if big.State != "failed" || big.Items != 0 || big.Problem == "" {
		t.Fatalf("a scope beyond the bound: %+v", big)
	}
}

// checkEvidence builds a bundle that covers the campaign, checks it with the
// real verifier and reads what it says.
func (w *world) checkEvidence(c reviews.Campaign) {
	w.t.Helper()
	b := &evidence.Builder{DB: w.DB, Keys: w.Keys, Instance: "test", Sections: []evidence.Section{reviews.Evidence{}}}
	var buf bytes.Buffer
	user, err := ids.ParseUUID(w.userID("ana@halden.example"))
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := b.Build(context.Background(), evidence.Request{Tenant: w.tenant, Export: ids.New(), RequestedBy: user, Scope: evidence.Scope{Kind: "range"},
		Visibility: evidence.Visibility{All: true, Audit: true, Decisions: true}}, &buf); err != nil {
		w.t.Fatal(err)
	}
	dir := w.t.TempDir()
	path := filepath.Join(dir, "bundle.zip")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		w.t.Fatal(err)
	}
	bin := filepath.Join(dir, "datactl-verify")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/ctlplne/datactl/cmd/datactl-verify").CombinedOutput(); err != nil {
		w.t.Fatalf("%s: %v", out, err)
	}
	out, _ := exec.Command(bin, path, "--json").Output()
	var verdict struct {
		Findings []struct{ Severity, Code, File string } `json:"findings"`
		Contents map[string]int                          `json:"contents"`
	}
	if err := json.Unmarshal(out, &verdict); err != nil {
		w.t.Fatalf("%v: %s", err, out)
	}
	for _, f := range verdict.Findings {
		if f.Severity == "error" && !strings.HasPrefix(f.Code, "key") && !strings.HasPrefix(f.Code, "signature") {
			w.t.Errorf("the verifier: %+v", f)
		}
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		w.t.Fatal(err)
	}
	f, err := zr.Open("reviews.jsonl")
	if err != nil {
		w.t.Fatal(err)
	}
	text, err := io.ReadAll(f)
	if err != nil {
		w.t.Fatal(err)
	}
	got := string(text)
	for _, want := range []string{`"record":"campaign"`, `"not_decided":3`, `"decision":"remove"`, `"result":"removed"`, `"decision":"keep"`, `"decision":"open"`, c.ID} {
		if !strings.Contains(got, want) {
			w.t.Errorf("reviews.jsonl misses %s:\n%s", want, got)
		}
	}
	for _, leak := range []string{"payroll", "hana", "halden", "monthly close", "Winter"} {
		if strings.Contains(got, leak) {
			w.t.Errorf("reviews.jsonl holds %q", leak)
		}
	}
}

func (w *world) gap(path string) {
	w.exec1(`INSERT INTO access_gaps (tenant_id, id, source_id, target_type, target_id, first_seen_at, last_seen_at)
		SELECT tenant_id, $1, source_id, 'object', id, now(), now() FROM objects WHERE path = $2`, ids.New().String(), path)
}

func (w *world) audited(action string) (n int) {
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action = $1", action).Scan(&n)
	})
	return n
}

// An item under a gap says so, and a removal is never confirmed from a place
// that could not be read.
func TestARemovalIsNotConfirmedWhereThePermissionsCannotBeRead(t *testing.T) {
	w := newWorld(t)
	w.gap("ledger.csv")
	c := w.campaign()
	olga := w.mine(w.olga)
	if x := olga["hana ledger.csv"]; x.Unconfirmed == nil {
		t.Fatalf("an item under a gap does not say so: %+v", x)
	}
	if olga["hana payroll.csv"].Unconfirmed != nil || !slices.ContainsFunc(c.Limits, func(l string) bool { return strings.Contains(l, "Places whose permissions could not be read: 1.") }) {
		t.Fatalf("only the ledger is under a gap: %v", c.Limits)
	}
	for _, x := range []string{"hana ledger.csv"} {
		if status, _ := decide(w.olga, olga[x].ID, "remove"); status != 200 {
			t.Fatal(x)
		}
	}
	var out struct{ Items []reviews.Applied }
	w.analyst.Must("POST", "/api/v1/reviews/"+c.ID+"/changes", nil, &out)
	w.work()
	var ch changes.Change
	w.approver.Must("GET", "/api/v1/changes/"+out.Items[0].Change, nil, &ch)
	if ch.Plan.Impact == nil || !ch.Plan.Impact.Unconfirmed {
		t.Fatal("the proposed removal does not disclose the gap")
	}
	path := "/api/v1/changes/" + ch.ID + "/decision"
	body := map[string]any{"approve": true, "digest": ch.Digest, "note": ""}
	if status, code := w.approver.Do("POST", path, body, nil); status != 409 || code != "unconfirmed_impact" {
		t.Fatalf("approval without accepting the gap: %d %s", status, code)
	}
	if w.audited("change.approve") != 0 || len(estate.Effects()) != 0 {
		t.Fatal("a refused approval changed the estate or recorded an approval")
	}
	body["accept_unconfirmed"] = true
	w.approver.Must("POST", path, body, nil)
	w.operator.Must("POST", "/api/v1/changes/"+ch.ID+"/execute", nil, nil)
	w.work()
	if got := estate.Lines(); slices.Contains(got, "hana on ledger.csv") || !slices.Contains(got, "fred on ledger.csv") {
		t.Fatal("the provider did not remove just the reviewed grant")
	}
	w.skew = 2 * time.Hour
	w.collect()
	w.exec1("UPDATE access_gaps SET ended_at = NULL")
	if err := w.svc.Tick(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	id := olga["hana ledger.csv"].ID
	if got := w.item(id); got.Result != "not_verified" || w.audited("review.removed") != 0 || w.audited("review.not_verified") != 1 {
		t.Fatalf("confirmed from a place that could not be read: %+v", got)
	}
	// Once it can be read again, the removal is confirmed and recorded.
	w.exec1("UPDATE access_gaps SET ended_at = now()")
	w.skew = 4 * time.Hour
	if err := w.svc.Tick(context.Background(), w.tenant); err != nil {
		t.Fatal(err)
	}
	if got := w.item(id); got.Result != "removed" || got.Unconfirmed != nil || w.audited("review.removed") != 1 {
		t.Fatalf("after the gap closed: %+v", got)
	}
}

// What disappears and comes back is in the audit record.
func TestAccessThatGoesAndComesBackIsAudited(t *testing.T) {
	w := newWorld(t)
	c := w.campaign()
	tick := func(after time.Duration) {
		w.skew = after
		if err := w.svc.Tick(context.Background(), w.tenant); err != nil {
			t.Fatal(err)
		}
	}
	estate.Edit("no hana on ledger.csv")
	w.collect()
	tick(2 * time.Hour)
	estate.Edit("hana on ledger.csv")
	w.collect()
	tick(4 * time.Hour)
	if w.audited("review.gone") != 1 || w.audited("review.reappeared") != 1 || w.mine(w.olga)["hana ledger.csv"].State != "open" {
		t.Fatalf("campaign %s: gone %d, back %d", c.ID, w.audited("review.gone"), w.audited("review.reappeared"))
	}
}

type observed struct {
	since time.Time
	used  map[ids.UUID]map[ids.UUID]time.Time
}

func (o observed) LastUsed(context.Context, db.Tx, ids.UUID, []ids.UUID) (time.Time, map[ids.UUID]map[ids.UUID]time.Time, error) {
	return o.since, o.used, nil
}

// "Unused" is only what the evidence covers for the whole time.
func TestOnlyWhatIsKnownToBeUnusedIsReviewedAsUnused(t *testing.T) {
	w := newWorld(t)
	items := func(u observed) int {
		w.svc.Usage = u
		var c reviews.Campaign
		w.analyst.Must("POST", "/api/v1/reviews", map[string]any{"name": "Unused", "scope": map[string]any{"unused_days": 90}, "fallback_user_id": public("usr", w.userID("fay@halden.example")),
			"deadline": time.Now().Add(24 * time.Hour), "reminder_hours": 1}, &c)
		w.work()
		w.analyst.Must("GET", "/api/v1/reviews/"+c.ID, nil, &c)
		return c.Items
	}
	var hana string
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text FROM principals WHERE name = 'hana'").Scan(&hana)
	})
	h, err := ids.ParseUUID(hana)
	if err != nil {
		t.Fatal(err)
	}
	long := time.Now().AddDate(-1, 0, 0)
	if n := items(observed{since: time.Now().AddDate(0, 0, -10)}); n != 0 {
		t.Fatalf("%d items unused on ten days of evidence", n)
	}
	if n := items(observed{since: long}); n != 6 {
		t.Fatalf("%d items unused with a year of evidence", n)
	}
	// hana used something that the records do not name: nothing of theirs is
	// known to be unused.
	if n := items(observed{since: long, used: map[ids.UUID]map[ids.UUID]time.Time{ids.Nil: {h: time.Now()}}}); n != 4 {
		t.Fatalf("%d items unused", n)
	}
}
