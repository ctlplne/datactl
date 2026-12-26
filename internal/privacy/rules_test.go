package privacy_test

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/privacy"
)

func queryInt(query string, n *int) func(context.Context, db.Tx) error {
	return func(ctx context.Context, tx db.Tx) error { return tx.QueryRow(ctx, query).Scan(n) }
}

func TestThePublicFormAnswersTheSameWhoeverWrites(t *testing.T) {
	w := newWorld(t)
	var settings privacy.Settings
	on := map[string]any{"time_zone": "UTC", "holidays": []string{}, "keep_days": 30, "watch_days": 0, "download_hours": 72, "require_identity": true, "intake_enabled": true, "intake_notice": "Halden Outfitters"}
	w.refuse(w.reviewer, "PUT", base+"/settings", on, 403, "forbidden")
	w.officer.Must("PUT", base+"/settings", on, &settings)
	if resp, page := w.browse("GET", settings.IntakePath, nil); resp.StatusCode != http.StatusOK || !strings.Contains(page, "Halden Outfitters") {
		t.Fatalf("form %d %s", resp.StatusCode, page)
	}
	send := func(who, mail string) (int, string) {
		resp, page := w.browse("POST", settings.IntakePath, url.Values{"kind": {"access"}, "name": {who}, "email": {mail}})
		return resp.StatusCode, page
	}
	known, knownPage := send(name, email)
	unknown, unknownPage := send("Nobody Atall", "nobody@example.org")
	if known != 200 || unknown != 200 || knownPage != unknownPage {
		t.Fatalf("a known and an unknown person are answered differently: %d %d", known, unknown)
	}
	w.stored("SELECT count(*) FROM privacy_requests WHERE state = 'received' AND channel = 'web' AND created_by IS NULL", 2)
	w.stored("SELECT count(*) FROM jobs WHERE kind = 'privacy.search'", 0)
	for range 3 {
		send("Ada Byron", "ada@example.org")
	}
	if status, _ := send("Ada Byron", "ada@example.org"); status != 429 {
		t.Errorf("the sixth submission of one address: %d", status)
	}
	w.stored("SELECT count(*) FROM privacy_requests", 5)
	if strings.Contains(w.Log.String(), "example.org") {
		t.Error("the log holds what was typed into the form")
	}
	var list struct{ Items []privacy.Request }
	w.auditor.Must("GET", base+"/requests?state=received", nil, &list)
	first := req{w, list.Items[0].ID}
	var seen privacy.Request
	w.reviewer.Must("POST", first.path("/open"), nil, &seen)
	if seen.State != "open" || len(seen.Identifiers) < 2 || seen.Identifiers[0].Origin != "requester" {
		t.Errorf("opened %+v", seen)
	}
	on["intake_enabled"] = false
	w.officer.Must("PUT", base+"/settings", on, nil)
	w.skew += 2 * time.Hour
	if resp, _ := w.browse("GET", settings.IntakePath, nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a switched-off form: %d", resp.StatusCode)
	}
}

func TestWhoSeesWhatAndWhoMayApprove(t *testing.T) {
	w := newWorld(t)
	r := w.create("access", "email", email)
	// Security roles do not see requests at all.
	w.refuse(w.analyst, "GET", base+"/requests", nil, 403, "forbidden")
	w.refuse(w.admin, "GET", r.path(""), nil, 403, "forbidden")
	// An auditor sees the queue and not who asked.
	var seen privacy.Request
	w.auditor.Must("GET", r.path(""), nil, &seen)
	if seen.Person || len(seen.Identifiers) != 0 {
		t.Errorf("an auditor sees who asked: %+v", seen)
	}
	w.refuse(w.auditor, "GET", r.path("/review"), nil, 403, "forbidden")
	w.refuse(w.fulfiller, "POST", r.path("/search"), nil, 403, "forbidden")
	w.refuse(w.reviewer, "POST", r.path("/end"), map[string]any{"outcome": "refused", "reason": "no"}, 422, "invalid_request")
	w.refuse(w.reviewer, "POST", r.path("/end"), map[string]any{"outcome": "refused", "reason": "not this time"}, 403, "forbidden")

	// The officer may do both, but not both on one request.
	w.officer.Must("POST", r.path("/search"), nil, nil)
	w.work()
	var checked privacy.Checked
	w.officer.Must("POST", r.path("/checks"), map[string]any{"method": "document_seen", "document": "passport"}, &checked)
	w.reviewer.Must("POST", r.path("/submit"), map[string]any{}, nil)
	var review privacy.Review
	w.officer.Must("GET", r.path("/review"), nil, &review)
	w.refuse(w.officer, "POST", r.path("/approve"), map[string]any{"digest": review.Digest}, 403, "own_work")
	w.approver.Must("POST", r.path("/approve"), map[string]any{"digest": review.Digest}, nil)

	// A hold needs a second person, also for somebody who may do both.
	var hold privacy.Hold
	w.officer.Must("POST", base+"/holds", map[string]any{"title": "A dispute", "reason": "Keep the mail.", "scopes": []any{map[string]any{"kind": "identifier", "identifier_kind": "email", "value": email}}}, &hold)
	w.refuse(w.officer, "POST", base+"/holds/"+hold.ID+"/approve", nil, 403, "own_work")
	if hold.InForce {
		t.Error("a proposed hold is in force")
	}
}

func TestACodeFailsAfterFiveTriesAndExpires(t *testing.T) {
	w := newWorld(t)
	r := w.create("access", "email", email)
	w.reviewer.Must("POST", r.path("/search"), nil, nil)
	w.work()
	record := r.find("CRM", cust).ID
	start := func() privacy.Checked {
		var out privacy.Checked
		w.reviewer.Must("POST", r.path("/checks"), map[string]any{"method": "contact_code", "delivery": "by_hand", "record_id": record}, &out)
		return out
	}
	c := start()
	for range 5 {
		w.refuse(w.reviewer, "POST", r.path("/checks/"+c.Check.ID+"/confirm"), map[string]any{"code": "AAAAAAAA"}, 403, "wrong_code")
	}
	w.refuse(w.reviewer, "POST", r.path("/checks/"+c.Check.ID+"/confirm"), map[string]any{"code": c.Code}, 409, "wrong_state")
	c = start()
	w.skew += 25 * time.Hour
	w.refuse(w.reviewer, "POST", r.path("/checks/"+c.Check.ID+"/confirm"), map[string]any{"code": c.Code}, 403, "wrong_code")
	if got := r.get(); slices.ContainsFunc(got.Checks, func(c privacy.Check) bool { return c.State == "passed" }) {
		t.Errorf("checks %+v", got.Checks)
	}
}

func TestDeadlines(t *testing.T) {
	w := newWorld(t)
	w.officer.Must("PUT", base+"/settings", map[string]any{"time_zone": "Europe/Berlin", "holidays": []string{"2027-01-01"}, "keep_days": 1, "watch_days": 0, "download_hours": 72,
		"require_identity": false, "intake_enabled": false, "intake_notice": ""}, nil)
	w.officer.Must("PUT", base+"/rules", map[string]any{"kind": "access", "amount": 5, "unit": "business_days", "extension_amount": 2}, nil)
	// Without a rule there is no deadline, and that is said.
	if got := w.create("objection", "email", email).get(); !got.NoRule || got.DueAt != nil {
		t.Errorf("no rule: %+v", got)
	}
	berlin, _ := time.LoadLocation("Europe/Berlin")
	// Received on Wednesday 2026-12-30: five business days end on Friday
	// 2027-01-08, because Friday the 1st is a holiday.
	received := time.Date(2026, 12, 30, 10, 0, 0, 0, berlin)
	w.skew = time.Until(received.Add(time.Hour))
	var made privacy.Request
	w.reviewer.Must("POST", base+"/requests", map[string]any{"kind": "access", "identifiers": []any{}, "received_at": received.UTC()}, &made)
	due := func(want string, got *time.Time) {
		t.Helper()
		if got == nil || got.In(berlin).Format("2006-01-02 15:04:05") != want+" 23:59:59" {
			t.Errorf("due %v, want the end of %s in Berlin", got, want)
		}
	}
	r := req{w, made.ID}
	due("2027-01-07", made.DueAt)

	var got privacy.Request
	w.reviewer.Must("POST", r.path("/pause"), map[string]any{"reason": "asked which account"}, &got)
	if got.Overdue {
		t.Error("a paused request is overdue")
	}
	w.skew += 4 * 24 * time.Hour // to Sunday; only Thursday counts, the 1st being a holiday
	w.reviewer.Must("POST", r.path("/resume"), nil, &got)
	due("2027-01-08", got.DueAt)
	w.reviewer.Must("POST", r.path("/extend"), map[string]any{"reason": "many systems"}, &got)
	due("2027-01-12", got.DueAt)
	w.refuse(w.reviewer, "POST", r.path("/extend"), map[string]any{"reason": "again"}, 409, "wrong_state")
	w.skew += 30 * 24 * time.Hour
	if got = r.get(); !got.Overdue {
		t.Error("not overdue a month later")
	}
}

func TestWhatARequesterSaidIsDeletedAfterItsTime(t *testing.T) {
	w := newWorld(t)
	r := w.create("access", "name", name, "email", email)
	w.reviewer.Must("POST", r.path("/pause"), map[string]any{"reason": "asked " + name + " which account"}, nil)
	w.reviewer.Must("POST", r.path("/end"), map[string]any{"outcome": "withdrawn", "reason": name + " wrote that it is not needed"}, nil)
	w.leaks()
	w.later(29 * 24 * time.Hour)
	if got := r.get(); got.PurgedAt != nil || len(got.Identifiers) != 2 {
		t.Fatalf("deleted too early: %+v", got)
	}
	w.later(2 * 24 * time.Hour)
	got := r.get()
	if got.PurgedAt == nil || len(got.Identifiers) != 0 || got.Outcome != "" || got.Message != "" {
		t.Fatalf("still kept: %+v", got)
	}
	for _, e := range got.Events {
		if e.Note != "" {
			t.Errorf("a note survived: %q", e.Note)
		}
	}
	w.stored("SELECT count(*) FROM privacy_identifiers", 0)
	w.stored("SELECT count(*) FROM privacy_requests WHERE sealed IS NOT NULL", 0)
}

func TestAHoldOnAFolderCoversWhatIsInIt(t *testing.T) {
	w := newWorld(t)
	var root string
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT o.id::text FROM objects o JOIN sources s ON s.id = o.source_id WHERE s.name = 'Billing' AND o.kind = 'folder'").Scan(&root)
	})
	var hold privacy.Hold
	w.reviewer.Must("POST", base+"/holds", map[string]any{"title": "Audit", "reason": "Keep it.", "scopes": []any{map[string]any{"kind": "object", "target_id": objectID(t, root)}}}, &hold)
	r := w.create("deletion", "customer_number", cust)
	w.reviewer.Must("POST", r.path("/search"), nil, nil)
	w.work()
	held := func() []string {
		var out []string
		for _, x := range r.records() {
			if x.SourceName == "Billing" {
				out = append(out, x.Holds...)
			}
		}
		return out
	}
	if len(held()) != 0 {
		t.Error("a proposed hold covers something")
	}
	w.approver.Must("POST", base+"/holds/"+hold.ID+"/approve", nil, nil)
	if got := held(); len(got) != 1 || got[0] != hold.Name {
		t.Errorf("holds %v", got)
	}
}

func objectID(t *testing.T, stored string) string {
	t.Helper()
	u, err := ids.ParseUUID(stored)
	if err != nil {
		t.Fatal(err)
	}
	return ids.Format("obj", u)
}

// A record that another unfinished request holds is nobody's until a person
// decided, also when it looks certain.
func TestARecordThatTwoRequestsClaim(t *testing.T) {
	w := newWorld(t)
	first := w.create("access", "email", email)
	w.reviewer.Must("POST", first.path("/search"), nil, nil)
	w.work()
	// Somebody else with the same customer record would be matched by their
	// own number, were it not already taken.
	second := w.create("access", "customer_number", cust)
	w.reviewer.Must("POST", second.path("/search"), nil, nil)
	w.work()
	for _, x := range second.records() {
		if x.SourceName == "CRM" && (x.State != "undecided" || !slices.Contains(x.Against, "claimed_by_another_request")) {
			t.Errorf("claimed twice: %+v", x)
		}
	}
}

func TestAWatchedDeletionKeepsOnlyWhatItNeeds(t *testing.T) {
	w := newWorld(t)
	w.officer.Must("PUT", base+"/settings", map[string]any{"time_zone": "UTC", "holidays": []string{}, "keep_days": 1, "watch_days": 30, "download_hours": 72,
		"require_identity": false, "intake_enabled": false, "intake_notice": ""}, nil)
	r := w.create("deletion", "name", name, "email", email, "customer_number", cust)
	w.reviewer.Must("POST", r.path("/search"), nil, nil)
	w.work()
	for _, x := range r.records() {
		if x.State == "undecided" {
			r.decide(x.ID, "reject")
		}
	}
	w.reviewer.Must("POST", r.path("/submit"), map[string]any{}, nil)
	review := r.review()
	// A decision after the look changes what would be approved.
	r.decide(review.Records[0].ID, "reject")
	w.refuse(w.approver, "POST", r.path("/approve"), map[string]any{"digest": review.Digest}, 409, "content_changed")
	r.decide(review.Records[0].ID, "confirm")
	w.approver.Must("POST", r.path("/return"), map[string]any{"reason": "start again"}, nil)
	w.reviewer.Must("POST", r.path("/submit"), map[string]any{}, nil)
	w.approver.Must("POST", r.path("/approve"), map[string]any{"digest": r.review().Digest}, nil)

	// The data goes; the request completes on what a look showed, also when the
	// report came while no job could be queued for it.
	crm.Set(func(m *connectortest.Memory) {
		m.Tables["customers"] = [][]string{rowB, rowBare}
		m.Files["export/newsletter.csv"] = "name,email\n" + exportB + "\n"
	})
	billing.Set(func(m *connectortest.Memory) { m.Tables["invoices"] = [][]string{invoiceB} })
	support.Set(func(m *connectortest.Memory) { m.Files["tickets.txt"] = ticketHead + ticketB + "\n" })
	for _, task := range r.tasks() {
		if task.Kind == "delete" {
			w.fulfiller.Must("POST", base+"/tasks/"+task.ID+"/complete", map[string]any{"result": "deleted", "proof": "done"}, nil)
		}
	}
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM jobs WHERE state = 'queued'")
		return err
	})
	if got := r.get(); got.State != "verifying" {
		t.Fatalf("nothing was looked at and the request is %s", got.State)
	}
	w.later(time.Minute)
	if got := r.get(); got.State != "completed" {
		t.Fatalf("the request is %s: %+v", got.State, r.records())
	}

	// The values go after their time; the hashes stay while the data is watched
	// for, and what comes back is still recognised.
	w.later(48 * time.Hour)
	w.stored("SELECT count(*) FROM privacy_identifiers WHERE sealed IS NOT NULL", 0)
	w.stored("SELECT count(*) FROM privacy_identifiers", 3)
	billing.Set(func(m *connectortest.Memory) {
		m.Tables["invoices"] = [][]string{invoiceB, {cust, name, "41.00", thirdName}}
	})
	w.scan("Billing")
	if got := r.get(); got.State != "fulfilling" || got.Reopened != 1 {
		t.Fatalf("a returned record after the values were deleted: %s", got.State)
	}

	// The watch runs out while the request is open again. What it needs stays.
	w.later(40 * 24 * time.Hour)
	w.stored("SELECT count(*) FROM privacy_identifiers", 3)
	w.leaks()
}

// Before anybody decided, what there is to approve already holds nothing of a
// record that may be somebody else's, and a search that is still running holds
// a deletion open.
func TestNothingUndecidedIsShownAndARunningSearchHoldsTheRequestOpen(t *testing.T) {
	w := newWorld(t)
	access := w.create("access", "name", name, "email", email)
	w.reviewer.Must("POST", access.path("/search"), nil, nil)
	w.work()
	if access.get().Records.Undecided == 0 {
		t.Fatal("nothing is undecided")
	}
	for _, item := range access.review().Content.Items {
		for _, f := range item.Fields {
			for _, theirs := range []string{otherEmail, otherCust, otherBorn} {
				if strings.Contains(f.Value, theirs) {
					t.Errorf("the content to approve holds %q of a namesake", theirs)
				}
			}
		}
	}

	w.officer.Must("PUT", base+"/settings", map[string]any{"time_zone": "UTC", "holidays": []string{}, "keep_days": 30, "watch_days": 0, "download_hours": 72,
		"require_identity": false, "intake_enabled": false, "intake_notice": ""}, nil)
	r := w.create("deletion", "email", email)
	w.reviewer.Must("POST", r.path("/search"), nil, nil)
	w.work()
	for _, x := range r.records() {
		if x.State == "undecided" {
			r.decide(x.ID, "reject")
		}
	}
	w.reviewer.Must("POST", r.path("/submit"), map[string]any{}, nil)
	w.approver.Must("POST", r.path("/approve"), map[string]any{"digest": r.review().Digest}, nil)
	w.reviewer.Must("POST", r.path("/search"), nil, nil) // its jobs have not run
	for _, task := range r.tasks() {
		if task.Kind != "delete" {
			continue
		}
		var records []any
		for _, x := range r.records() {
			if x.Source == task.Source && x.Approved {
				records = append(records, map[string]any{"record_id": x.ID, "result": "deleted", "checked_by_hand": true})
			}
		}
		w.fulfiller.Must("POST", base+"/tasks/"+task.ID+"/complete", map[string]any{"records": records, "proof": "looked myself"}, nil)
	}
	if got := r.get(); got.State != "fulfilling" {
		t.Errorf("the request is %s while its sources are being searched", got.State)
	}
}
